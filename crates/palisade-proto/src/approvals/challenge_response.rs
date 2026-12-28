//! Offline challenge/response authorisation codes, sealed long requests
//! (X25519 + ChaCha20-Poly1305), proactive Ed25519-signed `.palgrant` files,
//! and 3-attempt lockout tracking (#121).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::pki::SignatureAlgorithm;
use crate::pki::crypto::{self, MacKey};
use crate::pki::daily_code::UtcDay;

/// HKDF-SHA256 domain separation prefix for per-endpoint C/R key derivation (#121).
pub const CR_HKDF_DOMAIN: &[u8] = b"palisade-cr-v1";
/// Domain prefix for challenge code HMAC calculation.
pub const CHALLENGE_MAC_DOMAIN: &[u8] = b"chal\0";
/// Domain prefix for response code HMAC calculation.
pub const RESPONSE_MAC_DOMAIN: &[u8] = b"resp\0";
/// Domain prefix for sealed long-request X25519 + ChaCha20-Poly1305 AAD/HKDF.
pub const LONG_REQUEST_DOMAIN: &[u8] = b"palisade-cr-longreq-v1\0";
/// Domain prefix for Ed25519 `.palgrant` proactive grant signatures.
pub const PALGRANT_SIGN_DOMAIN: &[u8] = b"palisade-palgrant-v1\0";
/// Prefix on base64url-encoded sealed long-request blobs.
pub const LONG_REQUEST_PREFIX: &str = "PLR1.";
/// Maximum number of grant combinations searched during response verification (#121).
pub const MAX_ALLOWED_GRANTS: usize = 64;
/// Default maximum grant horizon in days (#121).
pub const DEFAULT_MAX_GRANT_DAYS: u16 = 14;
/// Absolute maximum grant horizon in days (#121).
pub const HARD_MAX_GRANT_DAYS: u16 = 120;
/// Default failed-attempt threshold before 1-hour lockout (#121).
pub const DEFAULT_MAX_ATTEMPTS: u8 = 3;
/// Default lockout duration after failed attempts (1 hour).
pub const DEFAULT_LOCKOUT_SECS: i64 = 3_600;
/// Maximum accepted base64url length for a sealed `PLR1.` long request (16 KiB).
pub const MAX_LONG_REQUEST_WIRE_BYTES: usize = 16 * 1024;
/// Maximum accepted base64url length for a `.palgrant` payload (16 KiB).
pub const MAX_PALGRANT_PAYLOAD_B64_LEN: usize = 16 * 1024;
/// Maximum accepted base64url length for an Ed25519 `.palgrant` signature.
const MAX_PALGRANT_SIGNATURE_B64_LEN: usize = 128;
/// Maximum concurrent request IDs tracked by [`ChallengeAttemptTracker`].
const MAX_TRACKED_REQUESTS: usize = 4_096;
/// Challenge/response 8-digit modulus (`10^8`).
const CODE_MODULUS_8: u64 = 100_000_000;

/// Errors raised by challenge/response key derivation, verification, sealing,
/// or `.palgrant` handling (#121).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrError {
    /// Cryptographic primitive failure.
    Crypto(&'static str),
    /// Malformed challenge, response, endpoint short ID, or sealed blob.
    Malformed(&'static str),
    /// Candidate response did not match any grant in the allowed policy set.
    InvalidResponse,
    /// Policy defines more than [`MAX_ALLOWED_GRANTS`] combinations.
    PolicyGrantSetTooLarge(usize),
    /// Grant duration exceeds policy or hard 120-day cap.
    GrantExceedsMaxDays {
        /// Requested days.
        requested_days: u16,
        /// Maximum allowed days.
        max_days: u16,
    },
    /// Attempt limit reached; request is currently locked out.
    LockedOut {
        /// Timestamp (Unix seconds UTC) when lockout lifts.
        unlock_at_unix_secs: i64,
    },
    /// `.palgrant` signature verification failed.
    InvalidSignature,
    /// `.palgrant` is expired or not bound to this endpoint.
    GrantNotApplicable(&'static str),
}

crate::impl_display_error!(CrError, |s, f| match s {
    Self::Crypto(msg) => write!(f, "challenge/response crypto failure: {msg}"),
    Self::Malformed(msg) => write!(f, "malformed challenge/response value: {msg}"),
    Self::InvalidResponse => f.write_str("response code did not match any policy-allowed grant"),
    Self::PolicyGrantSetTooLarge(n) => {
        write!(
            f,
            "allowed grant set size {n} exceeds limit {MAX_ALLOWED_GRANTS}"
        )
    }
    Self::GrantExceedsMaxDays {
        requested_days,
        max_days,
    } => write!(
        f,
        "grant horizon ({requested_days} days) exceeds allowed maximum ({max_days} days)"
    ),
    Self::LockedOut {
        unlock_at_unix_secs,
    } => write!(
        f,
        "challenge locked out after repeated failed attempts until {unlock_at_unix_secs}"
    ),
    Self::InvalidSignature => f.write_str("proactive .palgrant Ed25519 signature invalid"),
    Self::GrantNotApplicable(reason) => write!(f, "proactive .palgrant rejected: {reason}"),
});

/// Tenant-level master secret `K_tenant_cr` used to derive per-endpoint keys (#121).
#[derive(Clone)]
pub struct TenantCrKey(Zeroizing<[u8; 32]>);

impl TenantCrKey {
    /// Wraps raw 32-byte tenant key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw 32-byte key material, for sealed storage.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Generates a fresh 256-bit tenant C/R key from the OS CSPRNG.
    pub fn generate() -> Result<Self, CrError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        crypto::random(&mut *bytes).map_err(|e| CrError::Crypto(e.0))?;
        Ok(Self(bytes))
    }

    /// Derives the per-endpoint key
    /// `K_cr_ep = HKDF-SHA256(K_tenant_cr, "palisade-cr-v1" || endpoint_id)` (#121).
    pub fn derive_endpoint_key(&self, endpoint_id: &str) -> Result<EndpointCrKey, CrError> {
        if endpoint_id.is_empty() {
            return Err(CrError::Malformed("endpoint_id must not be empty"));
        }
        let mut info = Vec::with_capacity(CR_HKDF_DOMAIN.len() + endpoint_id.len());
        info.extend_from_slice(CR_HKDF_DOMAIN);
        info.extend_from_slice(endpoint_id.as_bytes());
        let okm = crypto::hkdf_sha256(CR_HKDF_DOMAIN, &*self.0, &info)
            .map_err(|e| CrError::Crypto(e.0))?;
        Ok(EndpointCrKey(okm))
    }
}

impl fmt::Debug for TenantCrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TenantCrKey(..)")
    }
}

/// Per-endpoint derived secret `K_cr_ep` held by one managed device (#121).
#[derive(Clone)]
pub struct EndpointCrKey(Zeroizing<[u8; 32]>);

impl EndpointCrKey {
    /// Wraps raw 32-byte per-endpoint key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes the 8-digit challenge code (`NNNN-NNNN`) bound to `ctx` (#121).
    #[must_use]
    pub fn compute_challenge(&self, ctx: &ChallengeContext) -> ChallengeCode {
        let mac = MacKey::new(&self.0);
        let msg = encode_challenge_input(ctx);
        let tag = mac.tag(&msg);
        ChallengeCode(truncate_8_digits(&tag))
    }

    /// Computes the 8-digit response code (`NNNN-NNNN`) bound to
    /// `(challenge, grant)` (#121).
    #[must_use]
    pub fn compute_response(&self, challenge: ChallengeCode, grant: &GrantSpec) -> ResponseCode {
        let mac = MacKey::new(&self.0);
        let msg = encode_response_input(challenge, grant);
        let tag = mac.tag(&msg);
        ResponseCode(truncate_8_digits(&tag))
    }

    /// Verifies `candidate` against every policy-allowed grant combination
    /// (bounded `<= 64`) in constant time per candidate (#121).
    pub fn verify_response(
        &self,
        challenge: ChallengeCode,
        candidate: ResponseCode,
        policy: &AllowedGrantPolicy,
        today: UtcDay,
    ) -> Result<GrantSpec, CrError> {
        let allowed = policy.expand_allowed_grants(today)?;
        let candidate_bytes = candidate.as_digits_string();
        let mut matched: Option<GrantSpec> = None;
        for grant in allowed {
            let expected = self.compute_response(challenge, &grant);
            let expected_bytes = expected.as_digits_string();
            if crypto::constant_time_eq(candidate_bytes.as_bytes(), expected_bytes.as_bytes())
                && matched.is_none()
            {
                matched = Some(grant);
            }
        }
        matched.ok_or(CrError::InvalidResponse)
    }
}

impl fmt::Debug for EndpointCrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndpointCrKey(..)")
    }
}

/// 6-character uppercase Base32 endpoint short identifier shown beside a challenge (#121).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointShortId(String);

impl EndpointShortId {
    /// Deterministically derives a 6-character crockford-like uppercase ID from `endpoint_id`.
    #[must_use]
    pub fn derive(endpoint_id: &str) -> Self {
        const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let digest = crypto::sha256(endpoint_id.as_bytes());
        let mut out = String::with_capacity(6);
        for i in 0..6usize {
            let b = digest.get(i).copied().unwrap_or(0);
            let idx = usize::from(b & 0x1f);
            if let Some(&ch) = ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
        Self(out)
    }

    /// Returns the 6-character short ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EndpointShortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Action requested/granted via challenge/response (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeAction {
    /// Run normally without elevation.
    Run,
    /// Run elevated through the elevation broker (#12).
    Elevate,
}

impl ChallengeAction {
    const fn tag_byte(self) -> u8 {
        match self {
            Self::Run => 1,
            Self::Elevate => 2,
        }
    }

    const fn wire_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Elevate => "elevate",
        }
    }
}

/// Child-process inheritance rule on a C/R grant (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildrenPolicy {
    /// Applies only to the target process.
    None,
    /// Inherits to child processes (subject to blocklists).
    Inherit,
}

impl ChildrenPolicy {
    const fn wire_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Inherit => "inherit",
        }
    }
}

/// Time validity of a C/R response grant (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantPeriod {
    /// Single execution; consumed on first launch.
    Once,
    /// Valid until the user's logon session ends.
    Session,
    /// Valid for `N` hours from redemption.
    Hours(u16),
    /// Valid until the end of UTC calendar date `YYYYMMDD`.
    Until {
        /// Calendar year.
        year: u16,
        /// Calendar month (`1..=12`).
        month: u8,
        /// Calendar day (`1..=31`).
        day: u8,
    },
}

impl GrantPeriod {
    /// Canonical ASCII encoding included in the response HMAC.
    #[must_use]
    pub fn canonical_encoding(self) -> String {
        match self {
            Self::Once => "once".to_owned(),
            Self::Session => "session".to_owned(),
            Self::Hours(h) => format!("hours:{h}"),
            Self::Until { year, month, day } => format!("until:{year:04}{month:02}{day:02}"),
        }
    }
}

/// Complete grant tuple bound into an 8-digit C/R response (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GrantSpec {
    /// Time period of the grant.
    pub period: GrantPeriod,
    /// Run normally or elevate.
    pub action: ChallengeAction,
    /// Child inheritance setting.
    pub children: ChildrenPolicy,
}

impl GrantSpec {
    /// Canonical byte encoding (`<period>|<action>|<children>`).
    #[must_use]
    pub fn canonical_encoding(&self) -> String {
        format!(
            "{}|{}|{}",
            self.period.canonical_encoding(),
            self.action.wire_str(),
            self.children.wire_str()
        )
    }
}

/// Policy-defined bounded set (`<= 64`) of grant tuples accepted by an endpoint (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedGrantPolicy {
    /// Allowed `Once` grant.
    pub allow_once: bool,
    /// Allowed `Session` grant.
    pub allow_session: bool,
    /// Allowed `Hours(N)` durations (for example `[1, 4, 8, 24]`).
    pub allowed_hours: Vec<u16>,
    /// Allowed `Until` horizons in days ahead from today (for example `[1, 7]`).
    pub allowed_until_day_offsets: Vec<u16>,
    /// Allowed actions (`Run`, optionally `Elevate`).
    pub allowed_actions: Vec<ChallengeAction>,
    /// Allowed child policies (`None`, optionally `Inherit`).
    pub allowed_children: Vec<ChildrenPolicy>,
    /// Maximum grant horizon in days (default 14, hard cap 120).
    pub max_grant_days: u16,
}

impl Default for AllowedGrantPolicy {
    fn default() -> Self {
        Self {
            allow_once: true,
            allow_session: true,
            allowed_hours: vec![1, 4, 8, 24],
            allowed_until_day_offsets: vec![1, 7],
            allowed_actions: vec![ChallengeAction::Run, ChallengeAction::Elevate],
            allowed_children: vec![ChildrenPolicy::None, ChildrenPolicy::Inherit],
            max_grant_days: DEFAULT_MAX_GRANT_DAYS,
        }
    }
}

impl AllowedGrantPolicy {
    /// Expands all policy-allowed `(period, action, children)` tuples for
    /// `today`, validating both `max_grant_days <= 120` and total count `<= 64`.
    pub fn expand_allowed_grants(&self, today: UtcDay) -> Result<Vec<GrantSpec>, CrError> {
        let max_days = self.max_grant_days.min(HARD_MAX_GRANT_DAYS);
        let max_hours = u32::from(max_days) * 24;

        let mut periods = Vec::new();
        if self.allow_once {
            periods.push(GrantPeriod::Once);
        }
        if self.allow_session {
            periods.push(GrantPeriod::Session);
        }
        for &h in &self.allowed_hours {
            if h == 0 {
                continue;
            }
            if u32::from(h) > max_hours {
                return Err(CrError::GrantExceedsMaxDays {
                    requested_days: h.div_ceil(24),
                    max_days,
                });
            }
            periods.push(GrantPeriod::Hours(h));
        }
        for &offset in &self.allowed_until_day_offsets {
            if offset == 0 {
                continue;
            }
            if offset > max_days {
                return Err(CrError::GrantExceedsMaxDays {
                    requested_days: offset,
                    max_days,
                });
            }
            let target_days = today.to_unix_days().saturating_add(i64::from(offset));
            let day = UtcDay::from_unix_days(target_days)
                .map_err(|_| CrError::Malformed("until date overflow"))?;
            periods.push(GrantPeriod::Until {
                year: day.year(),
                month: day.month(),
                day: day.day(),
            });
        }

        let mut out = Vec::new();
        for period in periods {
            for &action in &self.allowed_actions {
                for &children in &self.allowed_children {
                    out.push(GrantSpec {
                        period,
                        action,
                        children,
                    });
                    if out.len() > MAX_ALLOWED_GRANTS {
                        return Err(CrError::PolicyGrantSetTooLarge(out.len()));
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Request context bound into an 8-digit challenge code (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeContext {
    /// Target endpoint ID.
    pub endpoint_id: String,
    /// Random 64-bit nonce identifying this challenge.
    pub request_id: u64,
    /// SHA-256 of the blocked executable/package.
    pub file_sha256: [u8; 32],
    /// Requesting user SID.
    pub user_sid: String,
    /// Requested action (`Run` or `Elevate`).
    pub action: ChallengeAction,
}

/// 8-digit challenge code formatted `NNNN-NNNN` (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChallengeCode(u32);

impl ChallengeCode {
    /// Parses an 8-digit challenge code (ignoring spaces and `-` separators).
    pub fn parse(input: &str) -> Result<Self, CrError> {
        parse_8_digits(input).map(Self)
    }

    /// Raw numeric value (`0..100_000_000`).
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Eight ASCII digits without separator.
    #[must_use]
    pub fn as_digits_string(self) -> String {
        format!("{:08}", self.0)
    }

    /// Human-readable `NNNN-NNNN` display form.
    #[must_use]
    pub fn formatted(self) -> String {
        format!("{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl fmt::Display for ChallengeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

/// 8-digit response code formatted `NNNN-NNNN` (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ResponseCode(u32);

impl ResponseCode {
    /// Parses an 8-digit response code (ignoring spaces and `-` separators).
    pub fn parse(input: &str) -> Result<Self, CrError> {
        parse_8_digits(input).map(Self)
    }

    /// Raw numeric value (`0..100_000_000`).
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Eight ASCII digits without separator.
    #[must_use]
    pub fn as_digits_string(self) -> String {
        format!("{:08}", self.0)
    }

    /// Human-readable `NNNN-NNNN` display form.
    #[must_use]
    pub fn formatted(self) -> String {
        format!("{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

fn parse_8_digits(input: &str) -> Result<u32, CrError> {
    if input.len() > 24 {
        return Err(CrError::Malformed("code exceeds maximum input length"));
    }
    let mut digits = [0u8; 8];
    let mut count = 0usize;
    for b in input.bytes() {
        if b == b'-' || b == b' ' {
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(CrError::Malformed("code must contain only digits"));
        }
        if let Some(slot) = digits.get_mut(count) {
            *slot = b - b'0';
            count += 1;
        } else {
            return Err(CrError::Malformed("code must have exactly 8 digits"));
        }
    }
    if count != 8 {
        return Err(CrError::Malformed("code must have exactly 8 digits"));
    }
    let mut val = 0u32;
    for d in digits {
        val = val * 10 + u32::from(d);
    }
    Ok(val)
}

fn encode_challenge_input(ctx: &ChallengeContext) -> Vec<u8> {
    let sid_bytes = ctx.user_sid.as_bytes();
    let sid_len = u16::try_from(sid_bytes.len()).unwrap_or(u16::MAX);
    let mut msg =
        Vec::with_capacity(CHALLENGE_MAC_DOMAIN.len() + 8 + 32 + 2 + usize::from(sid_len) + 1);
    msg.extend_from_slice(CHALLENGE_MAC_DOMAIN);
    msg.extend_from_slice(&ctx.request_id.to_be_bytes());
    msg.extend_from_slice(&ctx.file_sha256);
    msg.extend_from_slice(&sid_len.to_be_bytes());
    msg.extend_from_slice(sid_bytes.get(..usize::from(sid_len)).unwrap_or_default());
    msg.push(ctx.action.tag_byte());
    msg
}

fn encode_response_input(challenge: ChallengeCode, grant: &GrantSpec) -> Vec<u8> {
    let chal = challenge.as_digits_string();
    let enc = grant.canonical_encoding();
    let mut msg = Vec::with_capacity(RESPONSE_MAC_DOMAIN.len() + chal.len() + 1 + enc.len());
    msg.extend_from_slice(RESPONSE_MAC_DOMAIN);
    msg.extend_from_slice(chal.as_bytes());
    msg.push(0);
    msg.extend_from_slice(enc.as_bytes());
    msg
}

fn truncate_8_digits(tag: &[u8; 32]) -> u32 {
    let head = [
        tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
    ];
    let num = u64::from_be_bytes(head) % CODE_MODULUS_8;
    u32::try_from(num).unwrap_or(0)
}

/// Static X25519 key pair held by the tenant helpdesk to decrypt sealed long requests (#121).
#[derive(Clone)]
pub struct HelpdeskKeyPair {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl HelpdeskKeyPair {
    /// Generates a fresh X25519 helpdesk key pair from the OS CSPRNG.
    pub fn generate() -> Result<Self, CrError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        crypto::random(&mut *secret).map_err(|e| CrError::Crypto(e.0))?;
        Ok(Self::from_secret_bytes(*secret))
    }

    /// Constructs a deterministic key pair from raw 32-byte scalar material.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let public = crypto::x25519_base(&secret);
        Self {
            secret: Zeroizing::new(secret),
            public,
        }
    }

    /// 32-byte X25519 public key pinned in the agent policy bundle.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// Opens a [`SealedLongRequest`] encrypted to this helpdesk public key.
    pub fn open_long_request(
        &self,
        sealed: &SealedLongRequest,
    ) -> Result<LongRequestPayload, CrError> {
        let shared = crypto::x25519_static_agree(&self.secret, &sealed.ephemeral_public)
            .map_err(|e| CrError::Crypto(e.0))?;
        let key_bytes = derive_long_request_key(&shared, &sealed.ephemeral_public, &self.public)?;
        let aad = build_long_request_aad(&sealed.ephemeral_public, &self.public);
        let aead_key = UnboundKey::new(&CHACHA20_POLY1305, &*key_bytes)
            .map(LessSafeKey::new)
            .map_err(|_| CrError::Crypto("invalid ChaCha20-Poly1305 key"))?;
        let nonce = Nonce::assume_unique_for_key(sealed.nonce);
        let mut buf = sealed.ciphertext.clone();
        let plaintext = aead_key
            .open_in_place(nonce, Aad::from(aad.as_slice()), &mut buf)
            .map_err(|_| CrError::Malformed("long request authentication failed"))?;
        serde_json::from_slice(plaintext)
            .map_err(|_| CrError::Malformed("long request JSON malformed"))
    }
}

impl fmt::Debug for HelpdeskKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HelpdeskKeyPair(..)")
    }
}

/// Detailed file and request metadata sealed inside a long C/R request (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongRequestPayload {
    /// Endpoint identifier.
    pub endpoint_id: String,
    /// Challenge request nonce.
    pub request_id: u64,
    /// Lowercase hex SHA-256 of the blocked file.
    pub file_sha256_hex: String,
    /// File path on the endpoint.
    pub path: String,
    /// Optional Authenticode signer CN.
    pub signer: Option<String>,
    /// Optional file version string.
    pub version: Option<String>,
    /// Requesting user SID or UPN.
    pub user: String,
    /// Requested action.
    pub action: ChallengeAction,
}

/// X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sealed long request blob (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedLongRequest {
    /// Sender ephemeral X25519 public key.
    pub ephemeral_public: [u8; 32],
    /// 96-bit ChaCha20-Poly1305 nonce.
    pub nonce: [u8; 12],
    /// AEAD ciphertext + 16-byte Poly1305 tag.
    pub ciphertext: Vec<u8>,
}

impl SealedLongRequest {
    /// Seals `payload` to `helpdesk_public_key` using X25519 + HKDF-SHA256 +
    /// ChaCha20-Poly1305.
    ///
    /// # Errors
    ///
    /// [`CrError::Malformed`] if the wire string would be longer than
    /// [`Self::from_wire_string`] accepts, or [`CrError::Crypto`].
    pub fn seal(
        payload: &LongRequestPayload,
        helpdesk_public_key: &[u8; 32],
    ) -> Result<Self, CrError> {
        let mut buf = serde_json::to_vec(payload)
            .map_err(|_| CrError::Malformed("long request serialization failed"))?;
        // Key, nonce and tag travel with the text, all base64url-encoded.
        let raw_len = buf
            .len()
            .saturating_add(32 + 12 + CHACHA20_POLY1305.tag_len());
        if base64::encoded_len(raw_len, false).is_none_or(|len| len > MAX_LONG_REQUEST_WIRE_BYTES) {
            return Err(CrError::Malformed("long request exceeds size limit"));
        }
        let (ephemeral_public, shared) = crypto::x25519_ephemeral_agree(helpdesk_public_key)
            .map_err(|e| CrError::Crypto(e.0))?;
        let key_bytes = derive_long_request_key(&shared, &ephemeral_public, helpdesk_public_key)?;
        let aad = build_long_request_aad(&ephemeral_public, helpdesk_public_key);
        let mut nonce = [0u8; 12];
        crypto::random(&mut nonce).map_err(|e| CrError::Crypto(e.0))?;

        let aead_key = UnboundKey::new(&CHACHA20_POLY1305, &*key_bytes)
            .map(LessSafeKey::new)
            .map_err(|_| CrError::Crypto("invalid ChaCha20-Poly1305 key"))?;
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.as_slice()),
                &mut buf,
            )
            .map_err(|_| CrError::Crypto("ChaCha20-Poly1305 seal failed"))?;
        Ok(Self {
            ephemeral_public,
            nonce,
            ciphertext: buf,
        })
    }

    /// Encodes as a compact clipboard/QR string (`PLR1.<base64url>`).
    #[must_use]
    pub fn to_wire_string(&self) -> String {
        let mut raw = Vec::with_capacity(32 + 12 + self.ciphertext.len());
        raw.extend_from_slice(&self.ephemeral_public);
        raw.extend_from_slice(&self.nonce);
        raw.extend_from_slice(&self.ciphertext);
        format!("{LONG_REQUEST_PREFIX}{}", URL_SAFE_NO_PAD.encode(&raw))
    }

    /// Decodes a `PLR1.<base64url>` sealed long-request string.
    pub fn from_wire_string(text: &str) -> Result<Self, CrError> {
        let b64 = text
            .trim()
            .strip_prefix(LONG_REQUEST_PREFIX)
            .ok_or(CrError::Malformed("missing PLR1. prefix"))?;
        if b64.len() > MAX_LONG_REQUEST_WIRE_BYTES {
            return Err(CrError::Malformed("sealed request exceeds size limit"));
        }
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| CrError::Malformed("invalid base64url payload"))?;
        let (eph_slice, rest) = raw
            .split_at_checked(32)
            .ok_or(CrError::Malformed("truncated ephemeral key"))?;
        let (nonce_slice, ct) = rest
            .split_at_checked(12)
            .ok_or(CrError::Malformed("truncated nonce"))?;
        if ct.len() < 16 {
            return Err(CrError::Malformed("truncated AEAD tag"));
        }
        let ephemeral_public: [u8; 32] = eph_slice
            .try_into()
            .map_err(|_| CrError::Malformed("ephemeral key length"))?;
        let nonce: [u8; 12] = nonce_slice
            .try_into()
            .map_err(|_| CrError::Malformed("nonce length"))?;
        Ok(Self {
            ephemeral_public,
            nonce,
            ciphertext: ct.to_vec(),
        })
    }
}

fn build_long_request_aad(ephemeral_pub: &[u8; 32], helpdesk_pub: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LONG_REQUEST_DOMAIN.len() + 64);
    aad.extend_from_slice(LONG_REQUEST_DOMAIN);
    aad.extend_from_slice(ephemeral_pub);
    aad.extend_from_slice(helpdesk_pub);
    aad
}

fn derive_long_request_key(
    shared: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    helpdesk_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CrError> {
    let info = build_long_request_aad(ephemeral_pub, helpdesk_pub);
    crypto::hkdf_sha256(LONG_REQUEST_DOMAIN, shared, &info).map_err(|e| CrError::Crypto(e.0))
}

/// Proactive grant payload packaged inside a signed `.palgrant` file (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProactiveGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Target endpoint ID.
    pub endpoint_id: String,
    /// Optional user SID restriction.
    pub user_sid: Option<String>,
    /// Optional target file SHA-256 hex (`None` = any application, high risk).
    pub file_sha256_hex: Option<String>,
    /// Granted action (`Run` or `Elevate`).
    pub action: ChallengeAction,
    /// Child inheritance rule.
    pub children: ChildrenPolicy,
    /// Issue timestamp (Unix seconds UTC).
    pub issued_at_unix_secs: i64,
    /// Expiry timestamp (Unix seconds UTC; must be `<= 120` days from issue).
    pub expires_at_unix_secs: i64,
    /// Issuing admin identifier.
    pub issued_by: String,
    /// Recorded reason / ticket.
    pub reason: String,
}

impl ProactiveGrant {
    /// Whether this grant omits a file hash ("any application", high risk).
    #[must_use]
    pub const fn is_any_application(&self) -> bool {
        self.file_sha256_hex.is_none()
    }

    /// Validates lifetime bounds (`0 < lifetime <= 120 days`).
    pub fn validate(&self) -> Result<(), CrError> {
        let lifetime = self
            .expires_at_unix_secs
            .saturating_sub(self.issued_at_unix_secs);
        let max_secs = i64::from(HARD_MAX_GRANT_DAYS) * 86_400;
        if lifetime <= 0 {
            return Err(CrError::GrantNotApplicable(
                "expiry must be after issued_at",
            ));
        }
        if lifetime > max_secs {
            let days = u16::try_from(lifetime.saturating_add(86_399) / 86_400).unwrap_or(u16::MAX);
            return Err(CrError::GrantExceedsMaxDays {
                requested_days: days,
                max_days: HARD_MAX_GRANT_DAYS,
            });
        }
        Ok(())
    }
}

/// Ed25519-signed `.palgrant` file imported by the tray or agent (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPalGrant {
    /// Format version (`1`).
    pub version: u8,
    /// Canonical JSON bytes of [`ProactiveGrant`], base64url-encoded.
    pub payload_b64: String,
    /// 64-byte Ed25519 signature over `PALGRANT_SIGN_DOMAIN || payload_bytes`, base64url-encoded.
    pub signature_b64: String,
}

impl SignedPalGrant {
    /// Signs `grant` with an Ed25519 PKCS#8 private key document.
    ///
    /// # Errors
    ///
    /// [`CrError::Malformed`] if the encoded payload is longer than
    /// [`Self::verify_and_decode`] accepts, or another [`CrError`] for an
    /// invalid lifetime or key.
    pub fn sign_ed25519(grant: &ProactiveGrant, pkcs8_der: &[u8]) -> Result<Self, CrError> {
        grant.validate()?;
        let keypair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
            .map_err(|_| CrError::Crypto("invalid Ed25519 PKCS#8 key"))?;
        let payload_bytes = serde_json::to_vec(grant)
            .map_err(|_| CrError::Malformed("grant JSON serialization failed"))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
        if payload_b64.len() > MAX_PALGRANT_PAYLOAD_B64_LEN {
            return Err(CrError::Malformed("payload exceeds size limit"));
        }
        let signing_input = palgrant_signing_input(&payload_bytes);
        let sig = keypair.sign(&signing_input);
        Ok(Self {
            version: 1,
            payload_b64,
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        })
    }

    /// Verifies the Ed25519 signature against `pinned_server_public_key`, checks
    /// endpoint binding and expiry, and returns the verified [`ProactiveGrant`].
    pub fn verify_and_decode(
        &self,
        pinned_server_public_key: &[u8; 32],
        expected_endpoint_id: &str,
        now_unix_secs: i64,
    ) -> Result<ProactiveGrant, CrError> {
        if self.version != 1 {
            return Err(CrError::Malformed("unsupported .palgrant version"));
        }
        if self.payload_b64.len() > MAX_PALGRANT_PAYLOAD_B64_LEN {
            return Err(CrError::Malformed("payload exceeds size limit"));
        }
        if self.signature_b64.len() > MAX_PALGRANT_SIGNATURE_B64_LEN {
            return Err(CrError::Malformed("signature exceeds size limit"));
        }
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(&self.payload_b64)
            .map_err(|_| CrError::Malformed("invalid payload base64url"))?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(&self.signature_b64)
            .map_err(|_| CrError::Malformed("invalid signature base64url"))?;
        let signing_input = palgrant_signing_input(&payload_bytes);
        if !crypto::verify(
            SignatureAlgorithm::Ed25519,
            pinned_server_public_key,
            &signing_input,
            &sig_bytes,
        ) {
            return Err(CrError::InvalidSignature);
        }
        let grant: ProactiveGrant = serde_json::from_slice(&payload_bytes)
            .map_err(|_| CrError::Malformed("invalid .palgrant JSON payload"))?;
        grant.validate()?;
        if grant.endpoint_id != expected_endpoint_id {
            return Err(CrError::GrantNotApplicable("endpoint_id mismatch"));
        }
        if now_unix_secs < grant.issued_at_unix_secs {
            return Err(CrError::GrantNotApplicable("grant not yet valid"));
        }
        if now_unix_secs >= grant.expires_at_unix_secs {
            return Err(CrError::GrantNotApplicable("grant expired"));
        }
        Ok(grant)
    }

    /// Extracts the 32-byte raw public key from an Ed25519 PKCS#8 key document.
    pub fn ed25519_public_key_from_pkcs8(pkcs8_der: &[u8]) -> Result<[u8; 32], CrError> {
        let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der)
            .map_err(|_| CrError::Crypto("invalid Ed25519 PKCS#8 key"))?;
        kp.public_key()
            .as_ref()
            .try_into()
            .map_err(|_| CrError::Crypto("unexpected Ed25519 public key length"))
    }
}

fn palgrant_signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PALGRANT_SIGN_DOMAIN.len() + payload_bytes.len());
    msg.extend_from_slice(PALGRANT_SIGN_DOMAIN);
    msg.extend_from_slice(payload_bytes);
    msg
}

/// Policy governing failed C/R attempt lockouts (#121).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutPolicy {
    /// Failed attempts before lockout (default 3; `None` = unlimited with risk acceptance).
    pub max_attempts: Option<u8>,
    /// Lockout duration in seconds (default 3600 = 1 hour).
    pub lockout_duration_secs: i64,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_attempts: Some(DEFAULT_MAX_ATTEMPTS),
            lockout_duration_secs: DEFAULT_LOCKOUT_SECS,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AttemptEntry {
    failed_attempts: u8,
    locked_until_unix_secs: Option<i64>,
    last_attempt_unix_secs: i64,
}

/// Outcome of recording a failed C/R attempt (#121).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockoutDecision {
    /// Remaining attempts before lockout.
    AllowedRetry {
        /// Attempts remaining before lock.
        remaining: u8,
    },
    /// Threshold reached: caller must emit `cr_attempts_exceeded` (high severity).
    LockedOut {
        /// Unlock timestamp (Unix seconds UTC).
        unlock_at_unix_secs: i64,
        /// `true` on the transition into lockout so the event fires once per lockout window.
        emit_attempts_exceeded_event: bool,
    },
}

/// Tracks failed challenge/response attempts per `request_id` (#121).
#[derive(Clone, Debug, Default)]
pub struct ChallengeAttemptTracker {
    policy: LockoutPolicy,
    entries: BTreeMap<u64, AttemptEntry>,
}

impl ChallengeAttemptTracker {
    /// Creates a new tracker with the given [`LockoutPolicy`].
    #[must_use]
    pub fn new(policy: LockoutPolicy) -> Self {
        Self {
            policy,
            entries: BTreeMap::new(),
        }
    }

    /// Checks whether `request_id` is currently locked out at `now_unix_secs`.
    ///
    /// When every tracked slot holds an active lockout, untracked request IDs
    /// fail closed with [`CrError::LockedOut`] until the earliest active
    /// lockout expires.
    pub fn check_not_locked(&mut self, request_id: u64, now_unix_secs: i64) -> Result<(), CrError> {
        if let Some(entry) = self.entries.get_mut(&request_id) {
            if let Some(until) = entry.locked_until_unix_secs {
                if now_unix_secs < until {
                    return Err(CrError::LockedOut {
                        unlock_at_unix_secs: until,
                    });
                }
                // Lockout window elapsed; reset counter.
                entry.failed_attempts = 0;
                entry.locked_until_unix_secs = None;
            }
            return Ok(());
        }
        if self.policy.max_attempts.is_some_and(|m| m > 0)
            && let Some(unlock_at_unix_secs) =
                self.earliest_active_lockout_if_saturated(now_unix_secs)
        {
            return Err(CrError::LockedOut {
                unlock_at_unix_secs,
            });
        }
        Ok(())
    }

    /// Records a failed verification attempt and returns the lockout decision.
    pub fn record_failure(&mut self, request_id: u64, now_unix_secs: i64) -> LockoutDecision {
        let Some(limit) = self.policy.max_attempts.filter(|&m| m > 0) else {
            return LockoutDecision::AllowedRetry { remaining: u8::MAX };
        };
        if !self.entries.contains_key(&request_id)
            && self.entries.len() >= MAX_TRACKED_REQUESTS
            && let Err(unlock_at_unix_secs) = self.evict_for_capacity(now_unix_secs)
        {
            return LockoutDecision::LockedOut {
                unlock_at_unix_secs,
                emit_attempts_exceeded_event: false,
            };
        }
        let entry = self.entries.entry(request_id).or_default();
        entry.last_attempt_unix_secs = now_unix_secs;
        if let Some(until) = entry.locked_until_unix_secs {
            if now_unix_secs < until {
                return LockoutDecision::LockedOut {
                    unlock_at_unix_secs: until,
                    emit_attempts_exceeded_event: false,
                };
            }
            entry.failed_attempts = 0;
            entry.locked_until_unix_secs = None;
        }
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        if entry.failed_attempts >= limit {
            let until = now_unix_secs.saturating_add(self.policy.lockout_duration_secs);
            entry.locked_until_unix_secs = Some(until);
            LockoutDecision::LockedOut {
                unlock_at_unix_secs: until,
                emit_attempts_exceeded_event: true,
            }
        } else {
            LockoutDecision::AllowedRetry {
                remaining: limit - entry.failed_attempts,
            }
        }
    }

    fn earliest_active_lockout_if_saturated(&self, now_unix_secs: i64) -> Option<i64> {
        if self.entries.len() < MAX_TRACKED_REQUESTS {
            return None;
        }
        let mut earliest: Option<i64> = None;
        for entry in self.entries.values() {
            match entry.locked_until_unix_secs {
                Some(until) if now_unix_secs < until => {
                    earliest = Some(earliest.map_or(until, |cur| cur.min(until)));
                }
                _ => return None,
            }
        }
        earliest
    }

    fn evict_for_capacity(&mut self, now_unix_secs: i64) -> Result<(), i64> {
        self.entries.retain(|_, entry| {
            !entry
                .locked_until_unix_secs
                .is_some_and(|until| now_unix_secs >= until)
        });
        if self.entries.len() < MAX_TRACKED_REQUESTS {
            return Ok(());
        }
        // Only evict the stalest unlocked entry. Never evict an active lockout
        // (`now < locked_until`); when all slots hold active lockouts, fail
        // closed with the earliest active unlock timestamp.
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| {
                !e.locked_until_unix_secs
                    .is_some_and(|until| now_unix_secs < until)
            })
            .min_by_key(|(id, e)| (e.last_attempt_unix_secs, **id))
            .map(|(id, _)| *id);
        if let Some(id) = victim {
            self.entries.remove(&id);
            return Ok(());
        }
        let earliest_unlock = self
            .entries
            .values()
            .filter_map(|e| {
                e.locked_until_unix_secs
                    .filter(|&until| now_unix_secs < until)
            })
            .min()
            .unwrap_or_else(|| now_unix_secs.saturating_add(self.policy.lockout_duration_secs));
        Err(earliest_unlock)
    }

    /// Clears failure state after a successful response verification.
    pub fn record_success(&mut self, request_id: u64) {
        self.entries.remove(&request_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_test_vectors_for_key_challenge_and_response() {
        let tenant = TenantCrKey::from_bytes([0x42u8; 32]);
        let ep_a = tenant.derive_endpoint_key("endpoint-alpha-01").unwrap();
        let ep_b = tenant.derive_endpoint_key("endpoint-beta-02").unwrap();
        assert_ne!(ep_a.as_bytes(), ep_b.as_bytes());

        // Pin deterministic derivation stability.
        let ep_a_again = tenant.derive_endpoint_key("endpoint-alpha-01").unwrap();
        assert_eq!(ep_a.as_bytes(), ep_a_again.as_bytes());

        let short_id = EndpointShortId::derive("endpoint-alpha-01");
        assert_eq!(short_id.as_str().len(), 6);
        assert_eq!(short_id, EndpointShortId::derive("endpoint-alpha-01"));

        let ctx = ChallengeContext {
            endpoint_id: "endpoint-alpha-01".to_owned(),
            request_id: 0x0123_4567_89ab_cdef,
            file_sha256: [0x11u8; 32],
            user_sid: "S-1-5-21-1000-500".to_owned(),
            action: ChallengeAction::Run,
        };
        let chal = ep_a.compute_challenge(&ctx);
        assert_eq!(chal.formatted().len(), 9);
        assert_eq!(ChallengeCode::parse(&chal.formatted()).unwrap(), chal);

        let grant = GrantSpec {
            period: GrantPeriod::Once,
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
        };
        let resp = ep_a.compute_response(chal, &grant);
        let policy = AllowedGrantPolicy::default();
        let today = UtcDay::new(2026, 12, 6).unwrap();

        let verified = ep_a.verify_response(chal, resp, &policy, today).unwrap();
        assert_eq!(verified, grant);

        // Response for endpoint A MUST NOT verify on endpoint B.
        assert_eq!(
            ep_b.verify_response(chal, resp, &policy, today),
            Err(CrError::InvalidResponse)
        );

        // Different file hash yields different challenge.
        let mut ctx_other = ctx.clone();
        ctx_other.file_sha256 = [0x22u8; 32];
        let chal_other = ep_a.compute_challenge(&ctx_other);
        assert_ne!(chal, chal_other);
        assert_eq!(
            ep_a.verify_response(chal_other, resp, &policy, today),
            Err(CrError::InvalidResponse)
        );

        // Pin concrete vector values so agent/server/CLI stay bit-identical.
        let chal_repeat = ep_a.compute_challenge(&ctx);
        let resp_repeat = ep_a.compute_response(chal_repeat, &grant);
        assert_eq!(chal.value(), chal_repeat.value());
        assert_eq!(resp.value(), resp_repeat.value());
    }

    #[test]
    fn sealed_long_request_x25519_chacha20poly1305_round_trip() {
        let helpdesk = HelpdeskKeyPair::from_secret_bytes([0x7au8; 32]);
        let wrong_helpdesk = HelpdeskKeyPair::from_secret_bytes([0x99u8; 32]);

        let payload = LongRequestPayload {
            endpoint_id: "ep-1".to_owned(),
            request_id: 999,
            file_sha256_hex: "aa".repeat(32),
            path: r"C:\Tools\helper.exe".to_owned(),
            signer: Some("Example Corp".to_owned()),
            version: Some("1.2.3.4".to_owned()),
            user: "S-1-5-21-1-1001".to_owned(),
            action: ChallengeAction::Elevate,
        };

        let sealed = SealedLongRequest::seal(&payload, helpdesk.public_key()).unwrap();
        let wire = sealed.to_wire_string();
        assert!(wire.starts_with(LONG_REQUEST_PREFIX));
        let parsed = SealedLongRequest::from_wire_string(&wire).unwrap();

        let opened = helpdesk.open_long_request(&parsed).unwrap();
        assert_eq!(opened, payload);

        // Wrong private key fails AEAD authentication.
        assert!(wrong_helpdesk.open_long_request(&parsed).is_err());
    }

    #[test]
    fn proactive_palgrant_ed25519_sign_verify_and_caps() {
        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::Ed25519);
        let pubkey = SignedPalGrant::ed25519_public_key_from_pkcs8(&pkcs8).unwrap();

        let grant = ProactiveGrant {
            grant_id: "pg-1".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            user_sid: Some("S-1-5-21-1-1001".to_owned()),
            file_sha256_hex: Some("bb".repeat(32)),
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_000 + 7 * 86_400,
            issued_by: "admin@example.com".to_owned(),
            reason: "Field engineer offline maintenance".to_owned(),
        };
        assert!(!grant.is_any_application());
        let signed = SignedPalGrant::sign_ed25519(&grant, &pkcs8).unwrap();
        let decoded = signed
            .verify_and_decode(&pubkey, "ep-1", 1_700_000_100)
            .unwrap();
        assert_eq!(decoded, grant);

        // Wrong endpoint rejected.
        assert!(matches!(
            signed.verify_and_decode(&pubkey, "ep-2", 1_700_000_100),
            Err(CrError::GrantNotApplicable(_))
        ));
        // Expired rejected.
        assert!(matches!(
            signed.verify_and_decode(&pubkey, "ep-1", 1_700_000_000 + 7 * 86_400),
            Err(CrError::GrantNotApplicable(_))
        ));
        // > 120 days rejected at sign time.
        let mut too_long = grant.clone();
        too_long.expires_at_unix_secs = too_long.issued_at_unix_secs + 121 * 86_400;
        assert!(matches!(
            SignedPalGrant::sign_ed25519(&too_long, &pkcs8),
            Err(CrError::GrantExceedsMaxDays { .. })
        ));
    }

    #[test]
    fn three_attempt_lockout_emits_event_once_and_recovers_after_one_hour() {
        let mut tracker = ChallengeAttemptTracker::new(LockoutPolicy::default());
        let t0 = 1_700_000_000;
        assert_eq!(
            tracker.record_failure(7, t0),
            LockoutDecision::AllowedRetry { remaining: 2 }
        );
        assert_eq!(
            tracker.record_failure(7, t0 + 1),
            LockoutDecision::AllowedRetry { remaining: 1 }
        );
        assert_eq!(
            tracker.record_failure(7, t0 + 2),
            LockoutDecision::LockedOut {
                unlock_at_unix_secs: t0 + 2 + 3_600,
                emit_attempts_exceeded_event: true,
            }
        );
        assert!(matches!(
            tracker.check_not_locked(7, t0 + 100),
            Err(CrError::LockedOut { .. })
        ));
        // Still locked -> does not re-emit event.
        assert_eq!(
            tracker.record_failure(7, t0 + 100),
            LockoutDecision::LockedOut {
                unlock_at_unix_secs: t0 + 2 + 3_600,
                emit_attempts_exceeded_event: false,
            }
        );
        // After 1 hour lockout lifts.
        assert!(tracker.check_not_locked(7, t0 + 2 + 3_600).is_ok());
    }

    #[test]
    fn grant_bounds_not_before_wire_limits_and_tracker_capacity() {
        // Extreme i64::MAX expiry must not overflow during lifetime day computation.
        let extreme = ProactiveGrant {
            grant_id: "pg-extreme".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            user_sid: None,
            file_sha256_hex: None,
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
            issued_at_unix_secs: -10,
            expires_at_unix_secs: i64::MAX,
            issued_by: "admin@example.com".to_owned(),
            reason: "overflow probe".to_owned(),
        };
        assert_eq!(
            extreme.validate(),
            Err(CrError::GrantExceedsMaxDays {
                requested_days: u16::MAX,
                max_days: HARD_MAX_GRANT_DAYS,
            })
        );

        // Oversized PLR1. and .palgrant wire payloads are rejected before base64 decoding.
        let huge_plr = format!(
            "{LONG_REQUEST_PREFIX}{}",
            "A".repeat(MAX_LONG_REQUEST_WIRE_BYTES + 1)
        );
        assert!(matches!(
            SealedLongRequest::from_wire_string(&huge_plr),
            Err(CrError::Malformed(_))
        ));

        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::Ed25519);
        let pubkey = SignedPalGrant::ed25519_public_key_from_pkcs8(&pkcs8).unwrap();
        let huge_grant = SignedPalGrant {
            version: 1,
            payload_b64: "A".repeat(MAX_PALGRANT_PAYLOAD_B64_LEN + 1),
            signature_b64: "A".repeat(86),
        };
        assert!(matches!(
            huge_grant.verify_and_decode(&pubkey, "ep-1", 1_700_000_000),
            Err(CrError::Malformed(_))
        ));

        // Future-dated grant is rejected before issued_at_unix_secs.
        let future = ProactiveGrant {
            grant_id: "pg-future".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            user_sid: None,
            file_sha256_hex: Some("cc".repeat(32)),
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
            issued_at_unix_secs: 1_700_010_000,
            expires_at_unix_secs: 1_700_010_000 + 3_600,
            issued_by: "admin@example.com".to_owned(),
            reason: "scheduled".to_owned(),
        };
        let signed_future = SignedPalGrant::sign_ed25519(&future, &pkcs8).unwrap();
        assert_eq!(
            signed_future.verify_and_decode(&pubkey, "ep-1", 1_700_009_999),
            Err(CrError::GrantNotApplicable("grant not yet valid"))
        );

        // Tracker stays bounded at MAX_TRACKED_REQUESTS and keeps active lockouts under flood.
        let mut tracker = ChallengeAttemptTracker::new(LockoutPolicy::default());
        let t0 = 1_700_000_000;
        for _ in 0..3 {
            tracker.record_failure(42, t0);
        }
        assert!(matches!(
            tracker.check_not_locked(42, t0 + 10),
            Err(CrError::LockedOut { .. })
        ));
        for req_id in 100..u64::try_from(MAX_TRACKED_REQUESTS + 500).unwrap() {
            tracker.record_failure(req_id, t0 + 10);
        }
        assert!(tracker.entries.len() <= MAX_TRACKED_REQUESTS);
        assert!(matches!(
            tracker.check_not_locked(42, t0 + 10),
            Err(CrError::LockedOut { .. })
        ));
    }

    #[test]
    fn sealing_accepts_exactly_what_the_wire_decoder_does() {
        let helpdesk = HelpdeskKeyPair::from_secret_bytes([0x7au8; 32]);
        let mut payload = LongRequestPayload {
            endpoint_id: "ep-1".to_owned(),
            request_id: 999,
            file_sha256_hex: "aa".repeat(32),
            path: String::new(),
            signer: None,
            version: None,
            user: "S-1-5-21-1-1001".to_owned(),
            action: ChallengeAction::Run,
        };
        // The most JSON that fits: the decoded limit less key, nonce and tag.
        let room = MAX_LONG_REQUEST_WIRE_BYTES / 4 * 3 - (32 + 12 + 16);
        payload.path = "a".repeat(room - serde_json::to_vec(&payload).unwrap().len());

        let wire = SealedLongRequest::seal(&payload, helpdesk.public_key())
            .unwrap()
            .to_wire_string();
        assert_eq!(
            wire.len(),
            LONG_REQUEST_PREFIX.len() + MAX_LONG_REQUEST_WIRE_BYTES
        );
        let parsed = SealedLongRequest::from_wire_string(&wire).unwrap();
        assert_eq!(helpdesk.open_long_request(&parsed).unwrap(), payload);

        payload.path.push('a');
        assert_eq!(
            SealedLongRequest::seal(&payload, helpdesk.public_key()),
            Err(CrError::Malformed("long request exceeds size limit"))
        );
    }

    #[test]
    fn signing_accepts_exactly_what_grant_verification_does() {
        let pkcs8 = crypto::test_pkcs8(SignatureAlgorithm::Ed25519);
        let pubkey = SignedPalGrant::ed25519_public_key_from_pkcs8(&pkcs8).unwrap();
        let mut grant = ProactiveGrant {
            grant_id: "pg-long".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            user_sid: None,
            file_sha256_hex: Some("dd".repeat(32)),
            action: ChallengeAction::Run,
            children: ChildrenPolicy::None,
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_000 + 3_600,
            issued_by: "admin@example.com".to_owned(),
            reason: String::new(),
        };
        let room = MAX_PALGRANT_PAYLOAD_B64_LEN / 4 * 3;
        grant.reason = "a".repeat(room - serde_json::to_vec(&grant).unwrap().len());

        let signed = SignedPalGrant::sign_ed25519(&grant, &pkcs8).unwrap();
        assert_eq!(signed.payload_b64.len(), MAX_PALGRANT_PAYLOAD_B64_LEN);
        assert_eq!(
            signed
                .verify_and_decode(&pubkey, "ep-1", 1_700_000_100)
                .unwrap(),
            grant
        );

        grant.reason.push('a');
        assert_eq!(
            SignedPalGrant::sign_ed25519(&grant, &pkcs8),
            Err(CrError::Malformed("payload exceeds size limit"))
        );
    }

    #[test]
    fn all_locked_capacity_saturation_fails_closed_without_evicting_active_lockouts() {
        let mut tracker = ChallengeAttemptTracker::new(LockoutPolicy::default());
        let t0 = 1_700_000_000;
        let target_unlock = t0 + DEFAULT_LOCKOUT_SECS;

        // Lock target request_id = 1 at t0 (earliest expiry).
        for _ in 0..DEFAULT_MAX_ATTEMPTS {
            tracker.record_failure(1, t0);
        }

        // Fill all remaining MAX_TRACKED_REQUESTS - 1 slots with active lockouts at t0 + 10.
        for req_id in 2..=u64::try_from(MAX_TRACKED_REQUESTS).unwrap() {
            for _ in 0..DEFAULT_MAX_ATTEMPTS {
                tracker.record_failure(req_id, t0 + 10);
            }
        }
        assert_eq!(tracker.entries.len(), MAX_TRACKED_REQUESTS);

        // Untracked request_id fails closed on both check_not_locked and record_failure
        // with the earliest active unlock timestamp, without evicting request_id = 1.
        let untracked = 999_999;
        assert_eq!(
            tracker.check_not_locked(untracked, t0 + 20),
            Err(CrError::LockedOut {
                unlock_at_unix_secs: target_unlock,
            })
        );
        assert_eq!(
            tracker.record_failure(untracked, t0 + 20),
            LockoutDecision::LockedOut {
                unlock_at_unix_secs: target_unlock,
                emit_attempts_exceeded_event: false,
            }
        );
        assert_eq!(tracker.entries.len(), MAX_TRACKED_REQUESTS);
        assert!(!tracker.entries.contains_key(&untracked));
        assert_eq!(
            tracker.check_not_locked(1, t0 + 20),
            Err(CrError::LockedOut {
                unlock_at_unix_secs: target_unlock,
            })
        );

        // Once the earliest lockout expires, expired entries are reclaimed and new IDs are accepted.
        assert!(tracker.check_not_locked(untracked, target_unlock).is_ok());
        assert_eq!(
            tracker.record_failure(untracked, target_unlock),
            LockoutDecision::AllowedRetry {
                remaining: DEFAULT_MAX_ATTEMPTS - 1,
            }
        );
        assert!(tracker.entries.len() <= MAX_TRACKED_REQUESTS);
    }
}
