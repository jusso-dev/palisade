//! Cryptographic operations for offline challenge/response elevation (#159).
//!
//! Backed by workspace `ring` primitives via
//! [`palisade_proto::approvals::elevation_cr_crypto`]:
//! - Mode S: HKDF-SHA256 per-device key derivation with 2-key rotation overlap
//!   and HMAC-SHA256 truncated to 8 decimal digits.
//! - Mode L / P / T: X25519 + HKDF-SHA256 + AES-256-GCM confidential request
//!   blobs and Ed25519 signed authorisations verified against pinned tenant
//!   public keys with overlapping validity windows.

use std::fmt;

use palisade_core::elevation_cr::{
    AuthorisationPeriod, ElevationCrError, ElevationCrMode, MODE_L_KDF_SALT, MODE_L_WIRE_VERSION,
    MODE_S_HKDF_INFO_PREFIX, ModeLRequestPayload, ModeSChallenge, ModeSContext,
    ModeSExpectedPeriod, ModeSPeriodSpec, ModeSResponse, SealedModeLRequest,
    SignedAuthorisationClaims, SignedAuthorisationEnvelope, candidate_windows,
    canonical_context_digest_input, canonical_hkdf_info, canonical_response_input,
    context_digest_from_sha256,
};
use palisade_proto::approvals::elevation_cr_crypto as prim;
use zeroize::Zeroizing;

/// Cryptographic or verification error in offline elevation challenge/response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrCryptoError {
    /// Underlying `ring` primitive failure.
    Primitive(&'static str),
    /// Wire/canonical encoding or policy-bounds error from `palisade-core`.
    Core(ElevationCrError),
    /// Mode S challenge context digest does not match the local request context.
    ContextDigestMismatch,
    /// Candidate Mode S response did not match any active/previous key, period,
    /// or skew window.
    InvalidModeSResponse,
    /// Signing key ID is not pinned or is outside its validity window.
    KeyNotPinned,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Signed authorisation claims do not match the expected device, user,
    /// target hash, or request nonce.
    ContextMismatch(&'static str),
    /// Signed authorisation is not yet valid or has expired (including against
    /// the monotonic clock-rollback floor).
    OutsideValidityWindow(&'static str),
}

impl fmt::Display for CrCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Primitive(msg) => write!(f, "cryptographic primitive error: {msg}"),
            Self::Core(e) => write!(f, "{e}"),
            Self::ContextDigestMismatch => {
                f.write_str("Mode S challenge context digest does not match request context")
            }
            Self::InvalidModeSResponse => {
                f.write_str("Mode S response did not match expected context or key")
            }
            Self::KeyNotPinned => f.write_str(
                "authorisation signing key is not pinned or is outside its validity window",
            ),
            Self::InvalidSignature => f.write_str("Ed25519 authorisation signature is invalid"),
            Self::ContextMismatch(detail) => {
                write!(f, "authorisation context mismatch: {detail}")
            }
            Self::OutsideValidityWindow(detail) => {
                write!(f, "authorisation outside validity window: {detail}")
            }
        }
    }
}

impl std::error::Error for CrCryptoError {}

impl From<prim::CryptoError> for CrCryptoError {
    fn from(value: prim::CryptoError) -> Self {
        Self::Primitive(value.0)
    }
}

impl From<ElevationCrError> for CrCryptoError {
    fn from(value: ElevationCrError) -> Self {
        Self::Core(value)
    }
}

/// 256-bit tenant Mode S master key used to derive isolated per-device keys
/// `K_device = HKDF-SHA256(master_key, device_id)` (#159).
#[derive(Clone)]
pub struct MasterCrKey(Zeroizing<[u8; 32]>);

impl MasterCrKey {
    /// Generates a fresh 256-bit random master key from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError::Primitive`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CrCryptoError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        prim::fill_random(&mut *raw)?;
        Ok(Self(raw))
    }

    /// Wraps raw 32-byte master key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Derives the per-device key `K_device = HKDF-SHA256(master, device_id)`.
    ///
    /// Compromising one device's derived key does not expose any other device.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError`] if `device_id` is empty or HKDF fails.
    pub fn derive_device_key(&self, device_id: &str) -> Result<DeviceCrKey, CrCryptoError> {
        let info = canonical_hkdf_info(device_id)?;
        let okm = prim::hkdf_sha256(MODE_S_HKDF_INFO_PREFIX, &*self.0, &info)?;
        Ok(DeviceCrKey(okm))
    }
}

impl fmt::Debug for MasterCrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterCrKey([REDACTED])")
    }
}

/// Per-device Mode S symmetric key `K_device` derived from the tenant master key.
#[derive(Clone)]
pub struct DeviceCrKey(Zeroizing<[u8; 32]>);

impl DeviceCrKey {
    /// Wraps raw 32-byte per-device key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Returns the raw 32-byte derived key material (for sealed storage only).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Non-secret 4-byte fingerprint of this derived key (first 4 bytes of
    /// `SHA-256(K_device)`).
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 4] {
        let h = prim::sha256(&*self.0);
        [h[0], h[1], h[2], h[3]]
    }
}

impl fmt::Debug for DeviceCrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceCrKey([REDACTED])")
    }
}

/// Per-device Mode S key ring supporting 2-key rotation overlap (#159).
#[derive(Clone, Debug)]
pub struct DeviceCrKeyRing {
    /// Currently active derived device key.
    pub active: DeviceCrKey,
    /// Previous derived device key accepted during the rotation overlap window.
    pub previous: Option<DeviceCrKey>,
}

impl DeviceCrKeyRing {
    /// Creates a key ring with only an active key.
    #[must_use]
    pub const fn new(active: DeviceCrKey) -> Self {
        Self {
            active,
            previous: None,
        }
    }

    /// Rotates to `next_active`, keeping the old active key as `previous` for
    /// 2-key overlap.
    pub fn rotate(&mut self, next_active: DeviceCrKey) {
        let old = std::mem::replace(&mut self.active, next_active);
        self.previous = Some(old);
    }

    /// Retires the previous overlapping key once rotation completes.
    pub fn retire_previous(&mut self) {
        self.previous = None;
    }
}

/// Which slot in [`DeviceCrKeyRing`] matched a Mode S response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchedKeySlot {
    /// Verified under the currently active key.
    Active,
    /// Verified under the previous overlapping rotation key.
    Previous,
}

/// Verified Mode S response result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedModeS {
    /// Period embedded in the verified response.
    pub period: ModeSPeriodSpec,
    /// `issued_window` bucket that matched within the clock-skew tolerance.
    pub issued_window: i64,
    /// Key slot that verified the HMAC.
    pub key_slot: MatchedKeySlot,
}

/// Generates a Mode S 8-digit challenge (`3-digit context digest + 5-digit
/// CSPRNG nonce`) for `ctx` (#159).
///
/// Uses rejection sampling over `u32` so the 5-digit nonce (`0..100_000`) has
/// zero modulo bias.
///
/// # Errors
///
/// Returns [`CrCryptoError`] if `ctx` is invalid or the CSPRNG fails.
pub fn generate_mode_s_challenge(ctx: &ModeSContext) -> Result<ModeSChallenge, CrCryptoError> {
    let digest = compute_context_digest(ctx)?;
    let nonce = random_5_digit_nonce()?;
    Ok(ModeSChallenge::from_parts(digest, nonce)?)
}

/// Deterministically builds a Mode S challenge with an explicit 5-digit `nonce`
/// (for test vectors).
///
/// # Errors
///
/// Returns [`CrCryptoError`] if `ctx` is invalid or `nonce >= 100_000`.
pub fn generate_mode_s_challenge_with_nonce(
    ctx: &ModeSContext,
    nonce: u32,
) -> Result<ModeSChallenge, CrCryptoError> {
    let digest = compute_context_digest(ctx)?;
    Ok(ModeSChallenge::from_parts(digest, nonce)?)
}

/// Computes the 3-digit context digest (`000..=999`) for `ctx`.
///
/// # Errors
///
/// Returns [`CrCryptoError`] if `ctx` contains empty required fields.
pub fn compute_context_digest(ctx: &ModeSContext) -> Result<u16, CrCryptoError> {
    let input = canonical_context_digest_input(ctx)?;
    let hash = prim::sha256(&input);
    Ok(context_digest_from_sha256(&hash))
}

fn random_5_digit_nonce() -> Result<u32, CrCryptoError> {
    // Rejection-sample from u32 to avoid modulo bias on 100_000.
    const LIMIT: u32 = u32::MAX - (u32::MAX % 100_000);
    let mut buf = [0u8; 4];
    loop {
        prim::fill_random(&mut buf)?;
        let v = u32::from_be_bytes(buf);
        if v < LIMIT {
            return Ok(v % 100_000);
        }
    }
}

/// Computes the 8-digit Mode S response:
/// `truncate(HMAC-SHA256(K_device, challenge || user_sid || target_digest || profile_id || period || issued_window))`.
///
/// # Errors
///
/// Returns [`CrCryptoError`] if `ctx` is invalid.
pub fn compute_mode_s_response(
    key: &DeviceCrKey,
    challenge: ModeSChallenge,
    ctx: &ModeSContext,
    period: ModeSPeriodSpec,
    issued_window: i64,
) -> Result<ModeSResponse, CrCryptoError> {
    let input = canonical_response_input(challenge, ctx, period, issued_window)?;
    let tag = prim::hmac_sha256(key.as_bytes(), &input);
    Ok(ModeSResponse::from_hmac_tag(&tag))
}

/// Verifies a Mode S `candidate` response against `keyring` (supporting 2-key
/// rotation overlap), all candidate periods (`once`, `session`, `until`, or
/// the 4-value `helpdesk_defined` enum), and all `issued_window` buckets
/// within `±skew_secs` in constant time (#159).
///
/// # Errors
///
/// Returns [`CrCryptoError::ContextDigestMismatch`] if `challenge`'s 3-digit
/// prefix does not match `ctx`, or [`CrCryptoError::InvalidModeSResponse`] if
/// no candidate matched.
pub fn verify_mode_s_response(
    keyring: &DeviceCrKeyRing,
    challenge: ModeSChallenge,
    candidate: ModeSResponse,
    ctx: &ModeSContext,
    expected_period: ModeSExpectedPeriod,
    effective_now_unix_secs: i64,
    skew_secs: i64,
) -> Result<VerifiedModeS, CrCryptoError> {
    let expected_digest = compute_context_digest(ctx)?;
    if challenge.context_digest() != expected_digest {
        return Err(CrCryptoError::ContextDigestMismatch);
    }

    let periods = expected_period.candidates();
    let windows = candidate_windows(effective_now_unix_secs, skew_secs);
    let candidate_digits = candidate.as_digits();

    let mut matched: Option<VerifiedModeS> = None;
    let slots: [(MatchedKeySlot, Option<&DeviceCrKey>); 2] = [
        (MatchedKeySlot::Active, Some(&keyring.active)),
        (MatchedKeySlot::Previous, keyring.previous.as_ref()),
    ];

    // Evaluate every (slot, period, window) without early return to keep
    // comparison timing uniform across candidates.
    for (slot, key_opt) in slots {
        let Some(key) = key_opt else {
            continue;
        };
        for &period in &periods {
            for &window in &windows {
                let expected = compute_mode_s_response(key, challenge, ctx, period, window)?;
                let expected_digits = expected.as_digits();
                if prim::constant_time_eq(candidate_digits.as_bytes(), expected_digits.as_bytes())
                    && matched.is_none()
                {
                    matched = Some(VerifiedModeS {
                        period,
                        issued_window: window,
                        key_slot: slot,
                    });
                }
            }
        }
    }

    matched.ok_or(CrCryptoError::InvalidModeSResponse)
}

/// Pinned tenant X25519 public key used by the agent to encrypt Mode L request
/// blobs so device, user, and file identifiers do not leak (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantEncryptionPublicKey {
    /// 4-byte key identifier hint included in [`SealedModeLRequest::key_id`].
    pub key_id: [u8; 4],
    /// Raw 32-byte X25519 public key.
    pub public_key: [u8; 32],
}

impl TenantEncryptionPublicKey {
    /// Derives a deterministic 4-byte `key_id` from a raw 32-byte X25519 public
    /// key (`SHA-256(public_key)[0..4]`).
    #[must_use]
    pub fn from_public_bytes(public_key: [u8; 32]) -> Self {
        let h = prim::sha256(&public_key);
        Self {
            key_id: [h[0], h[1], h[2], h[3]],
            public_key,
        }
    }
}

/// Static tenant X25519 key pair for decrypting Mode L request blobs (#159).
#[derive(Clone)]
pub struct TenantEncryptionKeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: TenantEncryptionPublicKey,
}

impl TenantEncryptionKeyPair {
    /// Generates a fresh X25519 key pair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError::Primitive`] if the CSPRNG fails.
    pub fn generate() -> Result<Self, CrCryptoError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        prim::fill_random(&mut *secret)?;
        Ok(Self::from_secret_bytes(*secret))
    }

    /// Constructs a deterministic key pair from 32-byte X25519 scalar bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let pub_bytes = prim::x25519_public_from_secret(&secret);
        Self {
            secret: Zeroizing::new(secret),
            public: TenantEncryptionPublicKey::from_public_bytes(pub_bytes),
        }
    }

    /// Public key pinned in the agent policy bundle.
    #[must_use]
    pub const fn public_key(&self) -> TenantEncryptionPublicKey {
        self.public
    }

    /// Decrypts and authenticates a [`SealedModeLRequest`] encrypted to this
    /// tenant key pair.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError`] if key agreement, AES-256-GCM authentication,
    /// or canonical payload decoding fails.
    pub fn open_request(
        &self,
        sealed: &SealedModeLRequest,
    ) -> Result<ModeLRequestPayload, CrCryptoError> {
        let shared = prim::x25519_static_agree(&self.secret, &sealed.ephemeral_public)?;
        let aad = SealedModeLRequest::build_aad(
            sealed.version,
            &sealed.key_id,
            &sealed.ephemeral_public,
            &self.public.public_key,
        );
        let aead_key = prim::hkdf_sha256(MODE_L_KDF_SALT, &*shared, &aad)?;
        let plaintext = prim::aes_256_gcm_open(&aead_key, &sealed.nonce, &aad, &sealed.ciphertext)?;
        Ok(ModeLRequestPayload::decode_canonical(&plaintext)?)
    }
}

impl fmt::Debug for TenantEncryptionKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantEncryptionKeyPair")
            .field("key_id", &self.public.key_id)
            .finish_non_exhaustive()
    }
}

/// Encrypts `payload` to `tenant_pub` using ephemeral X25519 + HKDF-SHA256 +
/// AES-256-GCM AEAD (#159).
///
/// # Errors
///
/// Returns [`CrCryptoError`] on payload validation, key agreement, RNG, or
/// AEAD failure.
pub fn seal_mode_l_request(
    payload: &ModeLRequestPayload,
    tenant_pub: &TenantEncryptionPublicKey,
) -> Result<SealedModeLRequest, CrCryptoError> {
    let plaintext = payload.encode_canonical()?;
    let (ephemeral_public, shared) = prim::x25519_ephemeral_agree(&tenant_pub.public_key)?;
    let aad = SealedModeLRequest::build_aad(
        MODE_L_WIRE_VERSION,
        &tenant_pub.key_id,
        &ephemeral_public,
        &tenant_pub.public_key,
    );
    let aead_key = prim::hkdf_sha256(MODE_L_KDF_SALT, &*shared, &aad)?;
    let mut nonce = [0u8; 12];
    prim::fill_random(&mut nonce)?;
    let ciphertext = prim::aes_256_gcm_seal(&aead_key, &nonce, &aad, &plaintext)?;
    Ok(SealedModeLRequest {
        version: MODE_L_WIRE_VERSION,
        key_id: tenant_pub.key_id,
        ephemeral_public,
        nonce,
        ciphertext,
    })
}

/// Pinned tenant Ed25519 public key used by the agent to verify Mode L, Mode P,
/// and Mode T authorisations (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedSigningKey {
    /// 8-byte key ID (`SHA-256(public_key)[0..8]`).
    pub key_id: [u8; 8],
    /// Raw 32-byte Ed25519 public key.
    pub public_key: [u8; 32],
    /// Optional start of validity (Unix seconds UTC).
    pub not_before_unix_secs: Option<i64>,
    /// Optional end of validity (Unix seconds UTC).
    pub not_after_unix_secs: Option<i64>,
}

impl PinnedSigningKey {
    /// Derives `key_id` from raw 32-byte Ed25519 public key material with
    /// unbounded validity.
    #[must_use]
    pub fn from_public_bytes(public_key: [u8; 32]) -> Self {
        let h = prim::sha256(&public_key);
        Self {
            key_id: [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]],
            public_key,
            not_before_unix_secs: None,
            not_after_unix_secs: None,
        }
    }

    /// Sets an explicit validity window `[not_before, not_after)` for key
    /// rotation overlap.
    #[must_use]
    pub const fn with_validity(
        mut self,
        not_before_unix_secs: Option<i64>,
        not_after_unix_secs: Option<i64>,
    ) -> Self {
        self.not_before_unix_secs = not_before_unix_secs;
        self.not_after_unix_secs = not_after_unix_secs;
        self
    }

    /// Returns `true` if this pinned key is valid at `effective_now_unix_secs`
    /// allowing `skew_secs` on `not_before` (never extending `not_after`).
    #[must_use]
    pub fn is_valid_at(&self, effective_now_unix_secs: i64, skew_secs: i64) -> bool {
        let skew = skew_secs.max(0);
        if let Some(nb) = self.not_before_unix_secs
            && effective_now_unix_secs < nb.saturating_sub(skew)
        {
            return false;
        }
        if let Some(na) = self.not_after_unix_secs
            && effective_now_unix_secs >= na
        {
            return false;
        }
        true
    }
}

/// Set of pinned tenant Ed25519 public keys supporting overlapping rotation
/// validity (#159).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinnedSigningKeySet {
    keys: Vec<PinnedSigningKey>,
}

impl PinnedSigningKeySet {
    /// Creates a pinned key set from a list of keys.
    #[must_use]
    pub fn new(keys: Vec<PinnedSigningKey>) -> Self {
        Self { keys }
    }

    /// Adds a pinned key (for example a newly rotated successor key during the
    /// overlap window).
    pub fn add(&mut self, key: PinnedSigningKey) {
        if !self.keys.iter().any(|k| k.key_id == key.key_id) {
            self.keys.push(key);
        }
    }

    /// Retires a key by its 8-byte `key_id`.
    pub fn remove(&mut self, key_id: &[u8; 8]) {
        self.keys.retain(|k| &k.key_id != key_id);
    }

    /// Finds a pinned key matching `key_id` that is valid at
    /// `effective_now_unix_secs`.
    #[must_use]
    pub fn find_valid(
        &self,
        key_id: &[u8; 8],
        effective_now_unix_secs: i64,
        skew_secs: i64,
    ) -> Option<&PinnedSigningKey> {
        self.keys
            .iter()
            .find(|k| &k.key_id == key_id && k.is_valid_at(effective_now_unix_secs, skew_secs))
    }

    /// Returns all currently pinned keys.
    #[must_use]
    pub fn keys(&self) -> &[PinnedSigningKey] {
        &self.keys
    }
}

/// Tenant Ed25519 signing key pair for Mode L, Mode P, and Mode T
/// authorisations (#159).
#[derive(Clone)]
pub struct TenantSigningKeyPair {
    pkcs8_der: Zeroizing<Vec<u8>>,
    pinned: PinnedSigningKey,
}

impl TenantSigningKeyPair {
    /// Generates a fresh Ed25519 signing key pair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError::Primitive`] if key generation fails.
    pub fn generate() -> Result<Self, CrCryptoError> {
        let pkcs8 = prim::ed25519_generate_pkcs8()?;
        let pub_bytes = prim::ed25519_public_key_from_pkcs8(&pkcs8)?;
        Ok(Self {
            pkcs8_der: pkcs8,
            pinned: PinnedSigningKey::from_public_bytes(pub_bytes),
        })
    }

    /// Loads an Ed25519 signing key pair from unencrypted PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError::Primitive`] if `pkcs8_der` is invalid.
    pub fn from_pkcs8(pkcs8_der: Vec<u8>) -> Result<Self, CrCryptoError> {
        let pub_bytes = prim::ed25519_public_key_from_pkcs8(&pkcs8_der)?;
        Ok(Self {
            pkcs8_der: Zeroizing::new(pkcs8_der),
            pinned: PinnedSigningKey::from_public_bytes(pub_bytes),
        })
    }

    /// Returns the corresponding [`PinnedSigningKey`] for agent trust pinning.
    #[must_use]
    pub const fn pinned_public_key(&self) -> PinnedSigningKey {
        self.pinned
    }

    /// Signs `claims` with Ed25519, producing a [`SignedAuthorisationEnvelope`].
    ///
    /// # Errors
    ///
    /// Returns [`CrCryptoError`] if `claims` fails bounds validation or signing
    /// fails.
    pub fn sign_claims(
        &self,
        claims: &SignedAuthorisationClaims,
    ) -> Result<SignedAuthorisationEnvelope, CrCryptoError> {
        let claims_bytes = claims.encode_canonical()?;
        let msg = SignedAuthorisationClaims::signing_message_for_bytes(
            &self.pinned.key_id,
            &claims_bytes,
        );
        let sig = prim::ed25519_sign(&self.pkcs8_der, &msg)?;
        Ok(SignedAuthorisationEnvelope::new(
            self.pinned.key_id,
            claims_bytes,
            sig,
        ))
    }
}

impl fmt::Debug for TenantSigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSigningKeyPair")
            .field("key_id", &self.pinned.key_id)
            .finish_non_exhaustive()
    }
}

/// Expected endpoint context when verifying a signed Mode L / P / T
/// authorisation (#159).
#[derive(Clone, Copy, Debug)]
pub struct VerificationContext<'a> {
    /// This device's canonical identifier.
    pub device_id: &'a str,
    /// Requesting user's canonical SID.
    pub user_sid: &'a str,
    /// SHA-256 digest of the target file being launched.
    pub target_sha256: &'a [u8; 32],
    /// Expected Mode L/T request nonce, if verifying in response to an active
    /// prompt challenge.
    pub expected_request_nonce: Option<&'a [u8; 16]>,
    /// Effective current time (Unix seconds UTC) AFTER monotonic rollback
    /// floor enforcement (`max(wall, high_water, mono_projected)`).
    pub effective_now_unix_secs: i64,
    /// Allowed clock skew in seconds for `issued_at` / `not_before` (default
    /// 600s = ±10m). Never extends `not_after` past the monotonic floor.
    pub skew_secs: i64,
}

/// Verifies an Ed25519-signed Mode L, Mode P, or Mode T authorisation against
/// `pinned_keys` and `ctx` (#159).
///
/// # Errors
///
/// Returns [`CrCryptoError`] if the signing key is not pinned, the Ed25519
/// signature is invalid, the claims are malformed, the context tuple does not
/// match, or the authorisation is expired / not yet valid.
pub fn verify_signed_authorisation(
    envelope: &SignedAuthorisationEnvelope,
    pinned_keys: &PinnedSigningKeySet,
    ctx: &VerificationContext<'_>,
) -> Result<SignedAuthorisationClaims, CrCryptoError> {
    let sig = envelope.signature_bytes()?;
    let pinned = pinned_keys
        .find_valid(&envelope.key_id, ctx.effective_now_unix_secs, ctx.skew_secs)
        .ok_or(CrCryptoError::KeyNotPinned)?;

    let signing_msg = SignedAuthorisationClaims::signing_message_for_bytes(
        &envelope.key_id,
        &envelope.claims_bytes,
    );
    if !prim::ed25519_verify(&pinned.public_key, &signing_msg, &sig) {
        return Err(CrCryptoError::InvalidSignature);
    }

    let claims = envelope.decode_claims()?;
    if claims.device_id != ctx.device_id {
        return Err(CrCryptoError::ContextMismatch("device_id mismatch"));
    }
    if let Some(bound_user) = &claims.user_sid {
        if !bound_user.eq_ignore_ascii_case(ctx.user_sid) {
            return Err(CrCryptoError::ContextMismatch("user_sid mismatch"));
        }
    } else if claims.mode != ElevationCrMode::ModeP {
        return Err(CrCryptoError::ContextMismatch(
            "wildcard user allowed only in Mode P",
        ));
    }

    if let Some(bound_hash) = &claims.target_sha256 {
        if !prim::constant_time_eq(bound_hash, ctx.target_sha256) {
            return Err(CrCryptoError::ContextMismatch("target_sha256 mismatch"));
        }
    } else if claims.mode != ElevationCrMode::ModeP {
        return Err(CrCryptoError::ContextMismatch(
            "wildcard target allowed only in Mode P",
        ));
    }

    if let Some(expected_nonce) = ctx.expected_request_nonce
        && matches!(claims.mode, ElevationCrMode::ModeL | ElevationCrMode::ModeT)
    {
        match &claims.request_nonce {
            Some(actual) if prim::constant_time_eq(actual, expected_nonce) => {}
            _ => {
                return Err(CrCryptoError::ContextMismatch("request_nonce mismatch"));
            }
        }
    }

    let skew = ctx.skew_secs.max(0);
    if ctx.effective_now_unix_secs < claims.issued_at_unix_secs.saturating_sub(skew) {
        return Err(CrCryptoError::OutsideValidityWindow(
            "authorisation issued_at is in the future beyond clock skew",
        ));
    }
    if ctx.effective_now_unix_secs >= claims.not_after_unix_secs {
        return Err(CrCryptoError::OutsideValidityWindow(
            "authorisation not_after has elapsed",
        ));
    }
    if let AuthorisationPeriod::Until {
        expires_at_unix_secs,
    } = claims.period
        && ctx.effective_now_unix_secs >= expires_at_unix_secs
    {
        return Err(CrCryptoError::OutsideValidityWindow(
            "authorisation until deadline has elapsed",
        ));
    }

    Ok(claims)
}
