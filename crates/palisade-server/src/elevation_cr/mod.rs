//! Server-side offline challenge/response elevation generator, tenant key
//! management (with 2-key rotation overlap), profile allowlist enforcement,
//! issuance audit log, and offline reconnect reconciliation (#159).
//!
//! - **Mode S**: derives per-device keys `K_device = HKDF-SHA256(master,
//!   device_id)` and computes 8-digit HMAC-SHA256 responses for `once`,
//!   `session`, `until`, or `helpdesk_defined`.
//! - **Mode L**: decrypts `PLR1-...` base32+checksum request blobs under the
//!   tenant's X25519 key (with rotation overlap) and returns an Ed25519-signed
//!   `PLA1-...` authorisation blob.
//! - **Mode P**: issues proactive signed authorisations (`<= 120` days,
//!   default `7` days), enforcing break-glass approval for wildcard ("any app")
//!   authorisations.
//! - **Mode T**: issues short-lived (1–5 minutes) signed approver codes.
//! - **Reconciliation**: correlates offline elevation uses uploaded by
//!   reconnected endpoints against server issuance records so grants history
//!   shows generator identity and use time (#162).

#![forbid(unsafe_code)]

pub mod routes;

#[cfg(test)]
mod tests;

use crate::mgmt::tracked::{Part, StoredKey, Tracked, part, part_value, secret_bytes};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::elevation_cr::{
    AllowedProfilesPolicy, AuthorisationPeriod, ChildrenPolicy, DEFAULT_UNTIL_MAX_DAYS,
    ElevationAction, ElevationCrError, ElevationCrMode, ElevationProfileId, MODE_L_KDF_SALT,
    MODE_S_HKDF_INFO_PREFIX, MODE_T_MAX_SECS, MODE_T_MIN_SECS, ModeLRequestPayload, ModeSChallenge,
    ModeSContext, ModeSPeriodSpec, ModeSResponse, PROACTIVE_DEFAULT_DAYS, PROACTIVE_MAX_DAYS,
    SealedModeLRequest, SignedAuthorisationClaims, SignedAuthorisationEnvelope,
    canonical_hkdf_info, canonical_response_input, issued_window_for_unix_secs,
};
use palisade_proto::approvals::elevation_cr_crypto as prim;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Maximum number of offline use records accepted in a single reconciliation
/// request (#159).
pub const MAX_RECONCILE_BATCH: usize = 500;
/// Maximum number of non-secret issuance records retained per tenant in
/// persisted state.
pub const MAX_ISSUANCES_HISTORY: usize = 10_000;
/// Maximum number of reconciled offline elevation grants (and matching
/// deduplication IDs) retained per tenant in persisted state.
pub const MAX_RECONCILED_HISTORY: usize = 10_000;

/// Errors raised by [`ElevationCrStore`] during code generation, request
/// decryption, key management, or reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationCrServerError {
    /// Cryptographic primitive failure.
    Crypto(&'static str),
    /// Validation or canonical encoding error.
    Validation(String),
    /// Requested profile is disallowed by tenant `allowed_profiles` policy.
    ProfileNotAllowed(String),
    /// Wildcard Mode P ("any app") requested without break-glass role.
    WildcardRequiresBreakGlass,
    /// Period or lifetime exceeds allowed bounds.
    LifetimeOutOfBounds(String),
}

impl fmt::Display for ElevationCrServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(msg) => write!(f, "elevation C/R crypto failure: {msg}"),
            Self::Validation(msg) => write!(f, "validation failed: {msg}"),
            Self::ProfileNotAllowed(p) => write!(
                f,
                "elevation profile `{p}` is not allowed; only explicitly opted-in profiles may be issued"
            ),
            Self::WildcardRequiresBreakGlass => f.write_str(
                "proactive wildcard ('any app') authorisation requires break-glass role",
            ),
            Self::LifetimeOutOfBounds(msg) => write!(f, "lifetime out of bounds: {msg}"),
        }
    }
}

impl std::error::Error for ElevationCrServerError {}

impl From<prim::CryptoError> for ElevationCrServerError {
    fn from(value: prim::CryptoError) -> Self {
        Self::Crypto(value.0)
    }
}

impl From<ElevationCrError> for ElevationCrServerError {
    fn from(value: ElevationCrError) -> Self {
        match value {
            ElevationCrError::ProfileNotAllowed(p) => Self::ProfileNotAllowed(p),
            ElevationCrError::WildcardRequiresBreakGlass => Self::WildcardRequiresBreakGlass,
            ElevationCrError::LifetimeOutOfBounds(msg) => Self::LifetimeOutOfBounds(msg.to_owned()),
            other => Self::Validation(other.to_string()),
        }
    }
}

/// Static tenant X25519 key pair for decrypting Mode L request blobs.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ServerEncryptionKeyPair {
    #[serde(with = "secret_bytes")]
    secret: Zeroizing<[u8; 32]>,
    key_id: [u8; 4],
    public_key: [u8; 32],
}

impl ServerEncryptionKeyPair {
    /// Generates a fresh X25519 key pair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if the CSPRNG fails.
    pub fn generate() -> Result<Self, ElevationCrServerError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        prim::fill_random(&mut *secret)?;
        Ok(Self::from_secret_bytes(*secret))
    }

    /// Constructs a deterministic key pair from 32-byte scalar bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let public_key = prim::x25519_public_from_secret(&secret);
        let h = prim::sha256(&public_key);
        Self {
            secret: Zeroizing::new(secret),
            key_id: [h[0], h[1], h[2], h[3]],
            public_key,
        }
    }

    /// 4-byte key ID pinned alongside the public key.
    #[must_use]
    pub const fn key_id(&self) -> [u8; 4] {
        self.key_id
    }

    /// 32-byte X25519 public key distributed to agents.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Decrypts a [`SealedModeLRequest`] encrypted to this key pair.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if decryption or decoding fails.
    pub fn open_request(
        &self,
        sealed: &SealedModeLRequest,
    ) -> Result<ModeLRequestPayload, ElevationCrServerError> {
        let shared = prim::x25519_static_agree(&self.secret, &sealed.ephemeral_public)?;
        let aad = SealedModeLRequest::build_aad(
            sealed.version,
            &sealed.key_id,
            &sealed.ephemeral_public,
            &self.public_key,
        );
        let aead_key = prim::hkdf_sha256(MODE_L_KDF_SALT, &*shared, &aad)?;
        let plaintext = prim::aes_256_gcm_open(&aead_key, &sealed.nonce, &aad, &sealed.ciphertext)?;
        Ok(ModeLRequestPayload::decode_canonical(&plaintext)?)
    }
}

impl fmt::Debug for ServerEncryptionKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEncryptionKeyPair")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Static tenant Ed25519 signing key pair for Mode L / Mode P / Mode T
/// authorisations.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ServerSigningKeyPair {
    #[serde(with = "secret_bytes")]
    pkcs8_der: Zeroizing<Vec<u8>>,
    key_id: [u8; 8],
    public_key: [u8; 32],
}

impl ServerSigningKeyPair {
    /// Generates a fresh Ed25519 key pair.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if key generation fails.
    pub fn generate() -> Result<Self, ElevationCrServerError> {
        let pkcs8 = prim::ed25519_generate_pkcs8()?;
        let public_key = prim::ed25519_public_key_from_pkcs8(&pkcs8)?;
        let h = prim::sha256(&public_key);
        Ok(Self {
            pkcs8_der: pkcs8,
            key_id: [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]],
            public_key,
        })
    }

    /// 8-byte key ID pinned by endpoint agents.
    #[must_use]
    pub const fn key_id(&self) -> [u8; 8] {
        self.key_id
    }

    /// 32-byte Ed25519 public key pinned by endpoint agents.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Signs canonical [`SignedAuthorisationClaims`] into a
    /// [`SignedAuthorisationEnvelope`].
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if claims validation or signing fails.
    pub fn sign_claims(
        &self,
        claims: &SignedAuthorisationClaims,
    ) -> Result<SignedAuthorisationEnvelope, ElevationCrServerError> {
        let claims_bytes = claims.encode_canonical()?;
        let msg = SignedAuthorisationClaims::signing_message_for_bytes(&self.key_id, &claims_bytes);
        let sig = prim::ed25519_sign(&self.pkcs8_der, &msg)?;
        Ok(SignedAuthorisationEnvelope::new(
            self.key_id,
            claims_bytes,
            sig,
        ))
    }
}

impl fmt::Debug for ServerSigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerSigningKeyPair")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct TenantElevationState {
    #[serde(with = "secret_bytes")]
    mode_s_active: Zeroizing<[u8; 32]>,
    mode_s_previous: Option<StoredKey>,
    enc_active: ServerEncryptionKeyPair,
    enc_previous: Option<ServerEncryptionKeyPair>,
    sign_active: ServerSigningKeyPair,
    sign_previous: Option<ServerSigningKeyPair>,
    allowed_profiles: AllowedProfilesPolicy,
    max_until_days: u16,
}

impl TenantElevationState {
    fn generate() -> Result<Self, ElevationCrServerError> {
        let mut master = Zeroizing::new([0u8; 32]);
        prim::fill_random(&mut *master)?;
        Ok(Self {
            mode_s_active: master,
            mode_s_previous: None,
            enc_active: ServerEncryptionKeyPair::generate()?,
            enc_previous: None,
            sign_active: ServerSigningKeyPair::generate()?,
            sign_previous: None,
            allowed_profiles: AllowedProfilesPolicy::default(),
            max_until_days: DEFAULT_UNTIL_MAX_DAYS,
        })
    }
}

/// Non-secret audit record of one issued offline elevation code (#159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedElevationCodeRecord {
    /// Unique issuance record ID.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Protocol mode (`mode_s`, `mode_l`, `mode_p`, `mode_t`).
    pub mode: ElevationCrMode,
    /// Target device ID.
    pub device_id: String,
    /// Bound user SID (`None` for Mode P any-user).
    pub user_sid: Option<String>,
    /// Bound target SHA-256 hex (`None` for Mode P wildcard).
    pub target_sha256_hex: Option<String>,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Granted action (`run` or `elevate`).
    pub action: ElevationAction,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Mode S 8-digit challenge (for correlation on reconnect).
    pub challenge_code: Option<String>,
    /// Mode L/P/T `jti` hex (for correlation on reconnect).
    pub jti_hex: Option<String>,
    /// SHA-256 hex digest of the issued code/blob (plaintext is never stored).
    pub code_sha256_hex: String,
    /// Admin/helpdesk principal ID who generated the code.
    pub generator_id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Issuance timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Expiry timestamp (`not_after`), if time-bounded.
    pub not_after_unix_secs: Option<i64>,
}

/// Offline elevation use uploaded by an endpoint on reconnect (#159, #162).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineUseUpload {
    /// Agent-generated idempotency ID for this elevation use.
    pub record_id: String,
    /// Device identifier.
    pub device_id: String,
    /// User SID that elevated.
    pub user_sid: String,
    /// Lowercase hex SHA-256 of the executed target.
    pub target_sha256_hex: String,
    /// Canonical target file path.
    pub target_path: String,
    /// Protocol mode used.
    pub mode: ElevationCrMode,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Granted action.
    pub action: ElevationAction,
    /// Child-process policy.
    pub children: ChildrenPolicy,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Optional `jti` hex (Mode L/P/T).
    #[serde(default)]
    pub jti_hex: Option<String>,
    /// Optional Mode S 8-digit challenge.
    #[serde(default)]
    pub challenge_code: Option<String>,
    /// Issuer ID embedded in signed claims (Mode L/P/T), if available.
    #[serde(default)]
    pub issuer_id: Option<String>,
    /// Issuance timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Effective UTC timestamp when the elevation occurred on the device.
    pub used_at_unix_secs: i64,
    /// Whether this execution reused a persisted multi-use grant.
    #[serde(default)]
    pub reused_persisted_grant: bool,
}

/// Reconciled offline elevation grant persisted in server grants history (#159, #162).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledElevationGrant {
    /// Agent record ID (unique per tenant for idempotent reconciliation).
    pub record_id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Matched server issuance record ID, if found in issuance log.
    pub matched_issuance_id: Option<String>,
    /// Authoritative generator/helpdesk identity (resolved from issuance log or
    /// verified signed claims).
    pub generator_id: String,
    /// Device where the offline elevation occurred.
    pub device_id: String,
    /// User SID that elevated.
    pub user_sid: String,
    /// Target executable SHA-256 hex.
    pub target_sha256_hex: String,
    /// Target executable path.
    pub target_path: String,
    /// Protocol mode.
    pub mode: ElevationCrMode,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Granted action.
    pub action: ElevationAction,
    /// Child-process policy.
    pub children: ChildrenPolicy,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Optional `jti` hex.
    pub jti_hex: Option<String>,
    /// Optional Mode S challenge code.
    pub challenge_code: Option<String>,
    /// Issuance timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Effective UTC timestamp when used on the endpoint.
    pub used_at_unix_secs: i64,
    /// Server UTC timestamp when reconciled on reconnect.
    pub reconciled_at_unix_secs: i64,
    /// Whether this execution reused a persisted multi-use grant.
    pub reused_persisted_grant: bool,
}

/// Parameters for generating a Mode S 8-digit response code.
#[derive(Clone, Debug)]
pub struct GenerateModeSParams {
    /// Issuance record ID.
    pub record_id: String,
    /// Target device ID.
    pub device_id: String,
    /// Requesting user SID.
    pub user_sid: String,
    /// Target executable SHA-256 digest.
    pub target_sha256: [u8; 32],
    /// 8-digit Mode S challenge from the endpoint prompt.
    pub challenge: ModeSChallenge,
    /// Requested token profile (`reduced_admin` by default).
    pub profile_id: ElevationProfileId,
    /// Authorisation period (`once`, `session`, `until`, or `helpdesk_defined`).
    pub period: ModeSPeriodSpec,
    /// Admin/helpdesk principal ID.
    pub generator_id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
}

/// Result of generating a Mode S response code.
#[derive(Clone, Debug)]
pub struct GeneratedModeS {
    /// 8-digit response code (`NNNN-NNNN`).
    pub response_code: ModeSResponse,
    /// Issued window index used in the HMAC calculation.
    pub issued_window: i64,
    /// Recorded non-secret issuance audit entry.
    pub record: IssuedElevationCodeRecord,
}

/// Parameters for generating a signed Mode L or Mode T authorisation from a
/// sealed request blob (`PLR1-...`).
#[derive(Clone, Debug)]
pub struct GenerateSignedFromRequestParams {
    /// Issuance record ID.
    pub record_id: String,
    /// Protocol mode (`ModeL` or `ModeT`).
    pub mode: ElevationCrMode,
    /// Encrypted `PLR1-...` base32+checksum request blob from the endpoint.
    pub request_blob: String,
    /// Granted action (`None` = honour requested action from decrypted blob).
    pub action_override: Option<ElevationAction>,
    /// Granted profile (`None` = honour requested profile from decrypted blob).
    pub profile_override: Option<ElevationProfileId>,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Explicit lifetime in seconds (`not_after = now + lifetime_secs`).
    /// For Mode T, must be `60..=300` (1–5 minutes).
    pub lifetime_secs: u64,
    /// Admin/helpdesk principal ID.
    pub generator_id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
}

/// Parameters for generating a proactive Mode P signed authorisation.
#[derive(Clone, Debug)]
pub struct GenerateModePParams {
    /// Issuance record ID.
    pub record_id: String,
    /// Target device ID.
    pub device_id: String,
    /// Optional bound user SID (`None` = any user on device).
    pub user_sid: Option<String>,
    /// Optional target SHA-256 (`None` = any app; requires break-glass role!).
    pub target_sha256: Option<[u8; 32]>,
    /// Granted action.
    pub action: ElevationAction,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Validity horizon in days (`None` = default 7 days; must be `1..=120`).
    pub valid_days: Option<u16>,
    /// Whether the issuing principal holds break-glass approval for wildcards.
    pub caller_is_break_glass: bool,
    /// Admin/helpdesk principal ID.
    pub generator_id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
}

/// Result of generating a signed Mode L, Mode P, or Mode T authorisation.
#[derive(Clone, Debug)]
pub struct GeneratedSignedAuth {
    /// Signed `PLA1-...` RFC 4648 base32+checksum authorisation blob.
    pub authorisation_blob: String,
    /// Decrypted Mode L request details (present for Mode L / Mode T).
    pub decoded_request: Option<ModeLRequestPayload>,
    /// Signed claims embedded in the envelope.
    pub claims: SignedAuthorisationClaims,
    /// Recorded non-secret issuance audit entry.
    pub record: IssuedElevationCodeRecord,
}

/// Derived active and optional overlapping previous per-device Mode S keys.
pub type DerivedDeviceModeSKeys = (Zeroizing<[u8; 32]>, Option<Zeroizing<[u8; 32]>>);

/// Pinned tenant Ed25519 signing key material (`(key_id, public_key)`).
pub type PinnedSigningKeyMaterial = ([u8; 8], [u8; 32]);

/// Tenant-scoped server store for offline challenge/response elevation (#159).
#[derive(Debug, Default)]
pub struct ElevationCrStore {
    tenants: Tracked<BTreeMap<String, TenantElevationState>>,
    issuances: Tracked<Vec<IssuedElevationCodeRecord>>,
    reconciled: Tracked<Vec<ReconciledElevationGrant>>,
    reconciled_ids: Tracked<BTreeSet<(String, String)>>,
}

impl ElevationCrStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.tenants, "elevation_keys", self, |k, _| Some(k.clone())),
            part_value!(self.issuances, "elevation_codes", self),
            part_value!(self.reconciled, "elevation_reconciled", self),
            part_value!(self.reconciled_ids, "elevation_reconciled_ids", self),
        ]
    }

    fn push_issuance(&self, record: IssuedElevationCodeRecord) {
        let tenant_id = record.tenant_id.clone();
        let mut guard = self.issuances.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(record);
        let tenant_count = guard.iter().filter(|r| r.tenant_id == tenant_id).count();
        if tenant_count > MAX_ISSUANCES_HISTORY {
            let mut to_drop = tenant_count - MAX_ISSUANCES_HISTORY;
            guard.retain(|r| {
                if r.tenant_id == tenant_id && to_drop > 0 {
                    to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    fn with_tenant_mut<T>(
        &self,
        tenant_id: &str,
        f: impl FnOnce(&mut TenantElevationState) -> Result<T, ElevationCrServerError>,
    ) -> Result<T, ElevationCrServerError> {
        let mut guard = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(tenant_id) {
            let fresh = TenantElevationState::generate()?;
            guard.insert(tenant_id.to_owned(), fresh);
        }
        let state = guard
            .get_mut(tenant_id)
            .ok_or(ElevationCrServerError::Crypto("tenant state missing"))?;
        f(state)
    }

    /// Configures a tenant's allowed elevation profiles policy (default:
    /// `reduced_admin` only; `full_admin` and `support` require explicit opt-in).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if tenant key initialization fails.
    pub fn set_allowed_profiles(
        &self,
        tenant_id: &str,
        policy: AllowedProfilesPolicy,
    ) -> Result<(), ElevationCrServerError> {
        self.with_tenant_mut(tenant_id, |st| {
            st.allowed_profiles = policy;
            Ok(())
        })
    }

    /// Returns the tenant's current [`AllowedProfilesPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if tenant key initialization fails.
    pub fn allowed_profiles(
        &self,
        tenant_id: &str,
    ) -> Result<AllowedProfilesPolicy, ElevationCrServerError> {
        self.with_tenant_mut(tenant_id, |st| Ok(st.allowed_profiles.clone()))
    }

    /// Derives the active and optional previous per-device Mode S keys
    /// `K_device = HKDF-SHA256(master_key, device_id)` for agent provisioning.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if `device_id` is empty or HKDF fails.
    pub fn derive_device_mode_s_keys(
        &self,
        tenant_id: &str,
        device_id: &str,
    ) -> Result<DerivedDeviceModeSKeys, ElevationCrServerError> {
        let info = canonical_hkdf_info(device_id)?;
        self.with_tenant_mut(tenant_id, |st| {
            let active = prim::hkdf_sha256(MODE_S_HKDF_INFO_PREFIX, &*st.mode_s_active, &info)?;
            let prev = match &st.mode_s_previous {
                Some(p) => Some(prim::hkdf_sha256(MODE_S_HKDF_INFO_PREFIX, &*p.0, &info)?),
                None => None,
            };
            Ok((active, prev))
        })
    }

    /// Rotates the tenant's Mode S master key, keeping the previous key in the
    /// 2-key rotation overlap slot.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if RNG fails.
    pub fn rotate_mode_s_master_key(&self, tenant_id: &str) -> Result<(), ElevationCrServerError> {
        let mut next = Zeroizing::new([0u8; 32]);
        prim::fill_random(&mut *next)?;
        self.with_tenant_mut(tenant_id, |st| {
            let old = std::mem::replace(&mut st.mode_s_active, next);
            st.mode_s_previous = Some(StoredKey(old));
            Ok(())
        })
    }

    /// Rotates the tenant's Ed25519 signing key, retaining the previous key for
    /// overlapping agent pinning validity.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if key generation fails.
    pub fn rotate_signing_key(&self, tenant_id: &str) -> Result<[u8; 8], ElevationCrServerError> {
        let next = ServerSigningKeyPair::generate()?;
        let new_kid = next.key_id();
        self.with_tenant_mut(tenant_id, |st| {
            let old = std::mem::replace(&mut st.sign_active, next);
            st.sign_previous = Some(old);
            Ok(new_kid)
        })
    }

    /// Returns the tenant's active X25519 encryption `(key_id, public_key)` to
    /// pin in endpoint policy bundles for Mode L request encryption.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if tenant initialization fails.
    pub fn encryption_public_key(
        &self,
        tenant_id: &str,
    ) -> Result<([u8; 4], [u8; 32]), ElevationCrServerError> {
        self.with_tenant_mut(tenant_id, |st| {
            Ok((st.enc_active.key_id(), st.enc_active.public_key()))
        })
    }

    /// Returns all currently valid Ed25519 signing `(key_id, public_key)` pairs
    /// (active + optional overlapping previous) for agent trust pinning.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Crypto`] if tenant initialization fails.
    pub fn pinned_signing_keys(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<PinnedSigningKeyMaterial>, ElevationCrServerError> {
        self.with_tenant_mut(tenant_id, |st| {
            let mut out = vec![(st.sign_active.key_id(), st.sign_active.public_key())];
            if let Some(prev) = &st.sign_previous {
                out.push((prev.key_id(), prev.public_key()));
            }
            Ok(out)
        })
    }

    /// Generates an 8-digit Mode S response code and logs a non-secret issuance
    /// record.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if the profile is disallowed, the
    /// `until` horizon exceeds tenant policy, or crypto derivation fails.
    pub fn generate_mode_s(
        &self,
        tenant_id: &str,
        params: GenerateModeSParams,
        now_secs: i64,
    ) -> Result<GeneratedModeS, ElevationCrServerError> {
        let info = canonical_hkdf_info(&params.device_id)?;
        let (device_key, max_until_days) = self.with_tenant_mut(tenant_id, |st| {
            st.allowed_profiles.check(&params.profile_id)?;
            let dk = prim::hkdf_sha256(MODE_S_HKDF_INFO_PREFIX, &*st.mode_s_active, &info)?;
            Ok((dk, st.max_until_days))
        })?;

        let not_after = match params.period {
            ModeSPeriodSpec::Until {
                expires_at_unix_secs,
            } => {
                let max_secs = i64::from(max_until_days.max(1)) * 86_400;
                if expires_at_unix_secs <= now_secs {
                    return Err(ElevationCrServerError::LifetimeOutOfBounds(
                        "until timestamp must be in the future".to_owned(),
                    ));
                }
                if expires_at_unix_secs.saturating_sub(now_secs) > max_secs {
                    return Err(ElevationCrServerError::LifetimeOutOfBounds(format!(
                        "until exceeds tenant maximum of {max_until_days} days"
                    )));
                }
                Some(expires_at_unix_secs)
            }
            ModeSPeriodSpec::HelpdeskDefined { selected } => {
                selected.duration_secs().map(|d| now_secs.saturating_add(d))
            }
            ModeSPeriodSpec::Once | ModeSPeriodSpec::Session => None,
        };

        let ctx = ModeSContext {
            device_id: params.device_id.clone(),
            user_sid: params.user_sid.clone(),
            target_digest: params.target_sha256,
            profile_id: params.profile_id.clone(),
        };
        let issued_window = issued_window_for_unix_secs(now_secs);
        let msg = canonical_response_input(params.challenge, &ctx, params.period, issued_window)?;
        let tag = prim::hmac_sha256(&device_key, &msg);
        let response_code = ModeSResponse::from_hmac_tag(&tag);

        let record = IssuedElevationCodeRecord {
            id: params.record_id,
            tenant_id: tenant_id.to_owned(),
            mode: ElevationCrMode::ModeS,
            device_id: params.device_id,
            user_sid: Some(params.user_sid),
            target_sha256_hex: Some(encode_hex(&params.target_sha256)),
            profile_id: params.profile_id,
            action: ElevationAction::Elevate,
            children: ChildrenPolicy::None,
            period: params.period.to_authorisation_period(),
            challenge_code: Some(params.challenge.formatted()),
            jti_hex: None,
            code_sha256_hex: encode_hex(&prim::sha256(response_code.as_digits().as_bytes())),
            generator_id: params.generator_id,
            reason: params.reason,
            ticket_ref: params.ticket_ref,
            issued_at_unix_secs: now_secs,
            not_after_unix_secs: not_after,
        };
        self.push_issuance(record.clone());

        Ok(GeneratedModeS {
            response_code,
            issued_window,
            record,
        })
    }

    /// Decrypts a `PLR1-...` Mode L request blob using the tenant's active or
    /// overlapping previous X25519 private key.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if base32/CRC-32 decoding or AEAD
    /// authentication fails.
    pub fn decrypt_mode_l_request(
        &self,
        tenant_id: &str,
        request_blob: &str,
    ) -> Result<ModeLRequestPayload, ElevationCrServerError> {
        let sealed = SealedModeLRequest::from_base32_blob(request_blob)?;
        self.with_tenant_mut(tenant_id, |st| {
            if let Ok(opened) = st.enc_active.open_request(&sealed) {
                return Ok(opened);
            }
            if let Some(prev) = &st.enc_previous
                && let Ok(opened) = prev.open_request(&sealed)
            {
                return Ok(opened);
            }
            Err(ElevationCrServerError::Validation(
                "failed to decrypt or authenticate Mode L request blob for this tenant".to_owned(),
            ))
        })
    }

    /// Decrypts a Mode L request blob and signs an Ed25519 Mode L or Mode T
    /// authorisation (`PLA1-...`).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] on request decryption failure,
    /// disallowed profile, Mode T lifetime outside 1–5 minutes, or signing
    /// failure.
    pub fn generate_signed_from_request(
        &self,
        tenant_id: &str,
        params: GenerateSignedFromRequestParams,
        now_secs: i64,
    ) -> Result<GeneratedSignedAuth, ElevationCrServerError> {
        if !matches!(params.mode, ElevationCrMode::ModeL | ElevationCrMode::ModeT) {
            return Err(ElevationCrServerError::Validation(
                "expected mode_l or mode_t when signing from a request blob".to_owned(),
            ));
        }
        let decoded = self.decrypt_mode_l_request(tenant_id, &params.request_blob)?;
        let profile = params
            .profile_override
            .unwrap_or_else(|| decoded.requested_profile.clone());
        let action = params.action_override.unwrap_or(decoded.requested_action);

        let (signer, max_until_days) = self.with_tenant_mut(tenant_id, |st| {
            st.allowed_profiles.check(&profile)?;
            Ok((st.sign_active.clone(), st.max_until_days))
        })?;

        match params.mode {
            ElevationCrMode::ModeT => {
                if !(MODE_T_MIN_SECS..=MODE_T_MAX_SECS).contains(&params.lifetime_secs) {
                    return Err(ElevationCrServerError::LifetimeOutOfBounds(
                        "mode_t lifetime must be between 60 and 300 seconds (1-5 minutes)"
                            .to_owned(),
                    ));
                }
            }
            ElevationCrMode::ModeL => {
                let max_secs = u64::from(max_until_days.max(1)) * 86_400;
                if params.lifetime_secs == 0 || params.lifetime_secs > max_secs {
                    return Err(ElevationCrServerError::LifetimeOutOfBounds(format!(
                        "mode_l lifetime must be 1..={max_secs} seconds"
                    )));
                }
            }
            ElevationCrMode::ModeS | ElevationCrMode::ModeP => unreachable!(),
        }

        let lifetime_i64 = i64::try_from(params.lifetime_secs).map_err(|_| {
            ElevationCrServerError::LifetimeOutOfBounds("lifetime overflow".to_owned())
        })?;
        let not_after = now_secs.saturating_add(lifetime_i64);

        let mut jti = [0u8; 16];
        prim::fill_random(&mut jti)?;

        let claims = SignedAuthorisationClaims {
            mode: params.mode,
            jti,
            device_id: decoded.device_id.clone(),
            user_sid: Some(decoded.user_sid.clone()),
            target_sha256: Some(decoded.target_sha256),
            action,
            profile_id: profile.clone(),
            period: params.period,
            children: params.children,
            request_nonce: Some(decoded.nonce),
            issued_at_unix_secs: now_secs,
            not_after_unix_secs: not_after,
            issuer_id: params.generator_id.clone(),
        };
        let env = signer.sign_claims(&claims)?;
        let blob = env.to_base32_blob()?;

        let record = IssuedElevationCodeRecord {
            id: params.record_id,
            tenant_id: tenant_id.to_owned(),
            mode: params.mode,
            device_id: decoded.device_id.clone(),
            user_sid: Some(decoded.user_sid.clone()),
            target_sha256_hex: Some(encode_hex(&decoded.target_sha256)),
            profile_id: profile,
            action,
            children: params.children,
            period: params.period,
            challenge_code: None,
            jti_hex: Some(encode_hex(&jti)),
            code_sha256_hex: encode_hex(&prim::sha256(blob.as_bytes())),
            generator_id: params.generator_id,
            reason: params.reason,
            ticket_ref: params.ticket_ref,
            issued_at_unix_secs: now_secs,
            not_after_unix_secs: Some(not_after),
        };
        self.push_issuance(record.clone());

        Ok(GeneratedSignedAuth {
            authorisation_blob: blob,
            decoded_request: Some(decoded),
            claims,
            record,
        })
    }

    /// Generates a proactive Mode P Ed25519-signed authorisation (`<= 120` days,
    /// default `7` days).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError`] if the profile is disallowed, days
    /// are outside `1..=120`, a wildcard ("any app") is requested without
    /// break-glass role, or signing fails.
    pub fn generate_mode_p(
        &self,
        tenant_id: &str,
        params: GenerateModePParams,
        now_secs: i64,
    ) -> Result<GeneratedSignedAuth, ElevationCrServerError> {
        if params.device_id.trim().is_empty() {
            return Err(ElevationCrServerError::Validation(
                "device_id is required".to_owned(),
            ));
        }
        let days = params.valid_days.unwrap_or(PROACTIVE_DEFAULT_DAYS);
        if days == 0 || days > PROACTIVE_MAX_DAYS {
            return Err(ElevationCrServerError::LifetimeOutOfBounds(format!(
                "mode_p validity must be 1..={PROACTIVE_MAX_DAYS} days"
            )));
        }

        let signer = self.with_tenant_mut(tenant_id, |st| {
            st.allowed_profiles.check(&params.profile_id)?;
            Ok(st.sign_active.clone())
        })?;

        let not_after = now_secs.saturating_add(i64::from(days) * 86_400);
        let mut jti = [0u8; 16];
        prim::fill_random(&mut jti)?;

        let claims = SignedAuthorisationClaims {
            mode: ElevationCrMode::ModeP,
            jti,
            device_id: params.device_id.clone(),
            user_sid: params.user_sid.clone(),
            target_sha256: params.target_sha256,
            action: params.action,
            profile_id: params.profile_id.clone(),
            period: params.period,
            children: params.children,
            request_nonce: None,
            issued_at_unix_secs: now_secs,
            not_after_unix_secs: not_after,
            issuer_id: params.generator_id.clone(),
        };
        claims.check_proactive_wildcard(params.caller_is_break_glass)?;

        let env = signer.sign_claims(&claims)?;
        let blob = env.to_base32_blob()?;

        let record = IssuedElevationCodeRecord {
            id: params.record_id,
            tenant_id: tenant_id.to_owned(),
            mode: ElevationCrMode::ModeP,
            device_id: params.device_id,
            user_sid: params.user_sid,
            target_sha256_hex: params.target_sha256.map(|h| encode_hex(&h)),
            profile_id: params.profile_id,
            action: params.action,
            children: params.children,
            period: params.period,
            challenge_code: None,
            jti_hex: Some(encode_hex(&jti)),
            code_sha256_hex: encode_hex(&prim::sha256(blob.as_bytes())),
            generator_id: params.generator_id,
            reason: params.reason,
            ticket_ref: params.ticket_ref,
            issued_at_unix_secs: now_secs,
            not_after_unix_secs: Some(not_after),
        };
        self.push_issuance(record.clone());

        Ok(GeneratedSignedAuth {
            authorisation_blob: blob,
            decoded_request: None,
            claims,
            record,
        })
    }

    /// Reconciles offline elevation uses uploaded by an endpoint on reconnect
    /// into the tenant's grants history (#159, #162).
    ///
    /// Matches each use against the issuance log by `jti_hex` (Mode L/P/T) or
    /// `(device_id, challenge_code)` (Mode S) to record the authoritative
    /// generator identity and use time. Duplicate `record_id` uploads are
    /// idempotently acknowledged without duplicating history rows. Persisted
    /// history (`reconciled` and `reconciled_ids`) is bounded to
    /// [`MAX_RECONCILED_HISTORY`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrServerError::Validation`] if `uploads.len()`
    /// exceeds [`MAX_RECONCILE_BATCH`].
    pub fn reconcile_offline_uses(
        &self,
        tenant_id: &str,
        uploads: Vec<OfflineUseUpload>,
        reconciled_at_unix_secs: i64,
    ) -> Result<(Vec<ReconciledElevationGrant>, Vec<String>), ElevationCrServerError> {
        if uploads.len() > MAX_RECONCILE_BATCH {
            return Err(ElevationCrServerError::Validation(format!(
                "reconcile batch size {} exceeds maximum of {MAX_RECONCILE_BATCH} records",
                uploads.len()
            )));
        }
        if uploads.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        let issuances = self.issuances.lock().unwrap_or_else(|e| e.into_inner());
        let mut reconciled_guard = self.reconciled.lock().unwrap_or_else(|e| e.into_inner());
        let mut seen = self
            .reconciled_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut newly_reconciled = Vec::new();
        let mut ack_ids = Vec::with_capacity(uploads.len());

        for upload in uploads {
            ack_ids.push(upload.record_id.clone());
            let dedup_key = (tenant_id.to_owned(), upload.record_id.clone());
            if !seen.insert(dedup_key) {
                continue;
            }

            let matched = issuances.iter().find(|iss| {
                iss.tenant_id == tenant_id
                    && iss.device_id == upload.device_id
                    && (upload
                        .jti_hex
                        .as_deref()
                        .is_some_and(|j| iss.jti_hex.as_deref() == Some(j))
                        || upload
                            .challenge_code
                            .as_deref()
                            .is_some_and(|c| iss.challenge_code.as_deref() == Some(c)))
            });

            let generator_id = matched
                .map(|m| m.generator_id.clone())
                .or_else(|| upload.issuer_id.clone())
                .unwrap_or_else(|| "unknown-offline-generator".to_owned());

            let grant = ReconciledElevationGrant {
                record_id: upload.record_id,
                tenant_id: tenant_id.to_owned(),
                matched_issuance_id: matched.map(|m| m.id.clone()),
                generator_id,
                device_id: upload.device_id,
                user_sid: upload.user_sid,
                target_sha256_hex: upload.target_sha256_hex,
                target_path: upload.target_path,
                mode: upload.mode,
                profile_id: upload.profile_id,
                action: upload.action,
                children: upload.children,
                period: upload.period,
                jti_hex: upload.jti_hex,
                challenge_code: upload.challenge_code,
                issued_at_unix_secs: matched
                    .map_or(upload.issued_at_unix_secs, |m| m.issued_at_unix_secs),
                used_at_unix_secs: upload.used_at_unix_secs,
                reconciled_at_unix_secs,
                reused_persisted_grant: upload.reused_persisted_grant,
            };
            reconciled_guard.push(grant.clone());
            newly_reconciled.push(grant);
        }

        let tenant_count = reconciled_guard
            .iter()
            .filter(|g| g.tenant_id == tenant_id)
            .count();
        if tenant_count > MAX_RECONCILED_HISTORY {
            let mut to_drop = tenant_count - MAX_RECONCILED_HISTORY;
            reconciled_guard.retain(|g| {
                if g.tenant_id == tenant_id && to_drop > 0 {
                    to_drop -= 1;
                    seen.remove(&(g.tenant_id.clone(), g.record_id.clone()));
                    false
                } else {
                    true
                }
            });
        }
        // Defensive per-tenant bound in case persisted `reconciled_ids`
        // contained orphan keys beyond this tenant's retained grant window.
        let tenant_seen_count = seen
            .range((tenant_id.to_owned(), String::new())..)
            .take_while(|(t, _)| t == tenant_id)
            .count();
        if tenant_seen_count > MAX_RECONCILED_HISTORY {
            let active_ids: BTreeSet<String> = reconciled_guard
                .iter()
                .filter(|g| g.tenant_id == tenant_id)
                .map(|g| g.record_id.clone())
                .collect();
            seen.retain(|(t, id)| t != tenant_id || active_ids.contains(id));
        }

        Ok((newly_reconciled, ack_ids))
    }

    /// Lists all recorded issuance audit entries for `tenant_id`.
    #[must_use]
    pub fn list_issuances(&self, tenant_id: &str) -> Vec<IssuedElevationCodeRecord> {
        self.issuances
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Lists all reconciled offline elevation grants for `tenant_id`.
    #[must_use]
    pub fn list_reconciled_grants(&self, tenant_id: &str) -> Vec<ReconciledElevationGrant> {
        self.reconciled
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

pub(crate) fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = trimmed.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}
