//! Offline challenge/response elevation data types and canonical encodings (#159).
//!
//! This module is `no_std` + `alloc` compatible and defines the wire formats,
//! canonical byte layouts, policy controls, and validation rules shared across
//! the endpoint agent and central server for offline elevation codes:
//!
//! - **Mode S ([`mode_s`])**: short symmetric 8-digit challenge (`3-digit context
//!   digest + 5-digit random nonce`) and 8-digit response
//!   `truncate(HMAC-SHA256(K_device, challenge || user_sid || target_digest || profile_id || period || issued_window))`
//!   where `K_device = HKDF-SHA256(master_key, device_id)` with 2-key rotation
//!   overlap.
//!   **Brute-force bound:** the 8-digit code space (`10^8`) combined with the
//!   default attempt limit (`3` attempts per 60-minute lockout window) yields a
//!   brute-force success probability of `3 / 10^8 = 3e-8` (`~3e-8`) per lockout
//!   window.
//! - **Mode L ([`mode_l`])**: long asymmetric signed flow. The agent emits a
//!   compact RFC 4648 base32 + CRC-32 checksum request blob encrypted to the
//!   tenant's X25519 public key (AES-256-GCM AEAD) so device/user/file
//!   identifiers do not leak over untrusted channels. The server/helpdesk
//!   returns an Ed25519-signed authorisation binding device, user, target
//!   SHA-256, profile, period, child-process policy, and `jti`, verified
//!   against pinned tenant public keys with overlapping rotation validity.
//! - **Mode P ([`mode_l`])**: proactive pre-issued Ed25519-signed authorisation
//!   valid for at most 120 days (default 7 days), scoped to a user or any user
//!   on the device, and a target SHA-256 or (with break-glass lint allowance
//!   only) any application.
//! - **Mode T ([`mode_l`])**: short-lived time-limited approver code valid for
//!   1–5 minutes, encoded as Mode L with a short `not_after`.

pub mod mode_l;
pub mod mode_s;

#[cfg(test)]
mod tests;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

pub use mode_l::{
    AUTH_BLOB_PREFIX, AUTH_SIGN_DOMAIN, MODE_L_AAD_DOMAIN, MODE_L_KDF_SALT, MODE_L_MAX_BLOB_BYTES,
    MODE_L_WIRE_VERSION, ModeLRequestPayload, REQUEST_BLOB_PREFIX, SealedModeLRequest,
    SignedAuthorisationClaims, SignedAuthorisationEnvelope, base32_decode, base32_encode,
};
pub use mode_s::{
    HelpdeskDefinedPeriod, MODE_S_CHALLENGE_DIGITS, MODE_S_CONTEXT_DOMAIN, MODE_S_HKDF_INFO_PREFIX,
    MODE_S_RESPONSE_DOMAIN, MODE_S_WINDOW_SECS, ModeSChallenge, ModeSContext, ModeSExpectedPeriod,
    ModeSPeriodSpec, ModeSResponse, candidate_windows, canonical_context_digest_input,
    canonical_hkdf_info, canonical_response_input, context_digest_from_sha256,
    issued_window_for_unix_secs,
};

/// Default challenge lifetime in seconds (30 minutes).
///
/// Cancelling the prompt keeps the same challenge alive for this duration so
/// the user can call the helpdesk and retry.
pub const DEFAULT_CHALLENGE_TTL_SECS: u64 = 30 * 60;

/// Default maximum failed verification attempts before lockout.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;

/// Default lockout duration in minutes after exceeding [`DEFAULT_MAX_ATTEMPTS`].
pub const DEFAULT_LOCKOUT_MINUTES: u32 = 60;

/// Default clock-skew tolerance in seconds (±10 minutes).
pub const DEFAULT_CLOCK_SKEW_SECS: i64 = 10 * 60;

/// Default maximum horizon in days for an `until` authorisation period (14 days).
pub const DEFAULT_UNTIL_MAX_DAYS: u16 = 14;

/// Default validity horizon in days for a proactive Mode P authorisation (7 days).
pub const PROACTIVE_DEFAULT_DAYS: u16 = 7;

/// Hard maximum validity horizon in days for a proactive Mode P authorisation (120 days).
pub const PROACTIVE_MAX_DAYS: u16 = 120;

/// Minimum lifetime in seconds for a Mode T short-lived approver code (1 minute).
pub const MODE_T_MIN_SECS: u64 = 60;

/// Maximum lifetime in seconds for a Mode T short-lived approver code (5 minutes).
pub const MODE_T_MAX_SECS: u64 = 5 * 60;

/// Brute-force success probability for Mode S per lockout window (`3 / 10^8 = 3e-8`).
///
/// With an 8-digit numeric response space (`100_000_000` codes) and the default
/// 3 attempts before a 60-minute lockout, an offline attacker's success
/// probability per lockout window is `~3e-8`.
pub const MODE_S_BRUTE_FORCE_PROBABILITY_PER_LOCKOUT: f64 = 3e-8;

/// Minimum character length for any user-supplied shared secret (discouraged;
/// generated 256-bit keys should be used instead).
pub const MIN_USER_SHARED_SECRET_CHARS: usize = 20;

/// Offline challenge/response elevation protocol mode (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ElevationCrMode {
    /// Short symmetric 8-digit challenge/response (HKDF + HMAC-SHA256).
    ModeS,
    /// Long asymmetric signed challenge/response (X25519 + AES-256-GCM + Ed25519).
    ModeL,
    /// Proactive pre-issued Ed25519-signed authorisation (<= 120 days, default 7 days).
    ModeP,
    /// Time-limited short-lived approver code (1–5 minutes, signed like Mode L).
    ModeT,
}

impl ElevationCrMode {
    /// Canonical one-byte wire tag.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::ModeS => 1,
            Self::ModeL => 2,
            Self::ModeP => 3,
            Self::ModeT => 4,
        }
    }

    /// Parses a canonical one-byte wire tag.
    #[must_use]
    pub const fn from_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::ModeS),
            2 => Some(Self::ModeL),
            3 => Some(Self::ModeP),
            4 => Some(Self::ModeT),
            _ => None,
        }
    }

    /// Canonical snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModeS => "mode_s",
            Self::ModeL => "mode_l",
            Self::ModeP => "mode_p",
            Self::ModeT => "mode_t",
        }
    }
}

impl fmt::Display for ElevationCrMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Elevation token profile identifier bound into challenge/response codes (#159).
///
/// By default only [`Self::ReducedAdmin`] is allowed for offline
/// challenge/response; [`Self::FullAdmin`] and [`Self::Support`] require
/// explicit opt-in in [`AllowedProfilesPolicy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ElevationProfileId {
    /// Reduced administrator token profile (default allowed for C/R).
    #[default]
    ReducedAdmin,
    /// Full administrator token profile (requires explicit opt-in).
    FullAdmin,
    /// Support elevation profile (requires explicit opt-in).
    Support,
    /// Named custom token profile.
    Custom(String),
}

impl ElevationProfileId {
    /// Canonical wire string for this profile.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::ReducedAdmin => "reduced_admin",
            Self::FullAdmin => "full_admin",
            Self::Support => "support",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// Validates that this profile identifier is canonical and safe for wire encoding.
    ///
    /// Built-in variants are always valid. [`Self::Custom`] names must be 1..=64
    /// ASCII characters in `[A-Za-z0-9._-]` and must not shadow a built-in name
    /// (`reduced_admin`, `full_admin`, `support`).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::InvalidProfile`] if a custom name is empty,
    /// too long, contains disallowed characters, or shadows a built-in profile.
    pub fn validate(&self) -> Result<(), ElevationCrError> {
        match self {
            Self::ReducedAdmin | Self::FullAdmin | Self::Support => Ok(()),
            Self::Custom(name) => {
                if name.is_empty()
                    || name.len() > 64
                    || matches!(name.as_str(), "reduced_admin" | "full_admin" | "support")
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err(ElevationCrError::InvalidProfile);
                }
                Ok(())
            }
        }
    }

    /// Parses a profile name, validating that custom names are non-empty ASCII
    /// identifiers (`[A-Za-z0-9._-]`, at most 64 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::InvalidProfile`] if `raw` is empty, too
    /// long, or contains disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, ElevationCrError> {
        let trimmed = raw.trim();
        match trimmed {
            "reduced_admin" => Ok(Self::ReducedAdmin),
            "full_admin" => Ok(Self::FullAdmin),
            "support" => Ok(Self::Support),
            other => {
                let custom = Self::Custom(other.to_string());
                custom.validate()?;
                Ok(custom)
            }
        }
    }
}

impl fmt::Display for ElevationProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ElevationProfileId {
    type Err = ElevationCrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Policy allowlist controlling which token profiles may be issued via offline
/// challenge/response (`challenge.allowed_profiles`, #159).
///
/// Default allows [`ElevationProfileId::ReducedAdmin`] only;
/// [`ElevationProfileId::FullAdmin`] and [`ElevationProfileId::Support`] require
/// explicit opt-in.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AllowedProfilesPolicy {
    /// Whether `reduced_admin` is allowed (default `true`).
    pub allow_reduced_admin: bool,
    /// Whether `full_admin` is allowed (default `false`; requires explicit opt-in).
    pub allow_full_admin: bool,
    /// Whether `support` is allowed (default `false`; requires explicit opt-in).
    pub allow_support: bool,
    /// Explicit allowlist of custom profile names.
    pub allowed_custom: Vec<String>,
}

impl Default for AllowedProfilesPolicy {
    fn default() -> Self {
        Self {
            allow_reduced_admin: true,
            allow_full_admin: false,
            allow_support: false,
            allowed_custom: Vec::new(),
        }
    }
}

impl AllowedProfilesPolicy {
    /// Returns `true` iff `profile` is permitted by this allowlist.
    #[must_use]
    pub fn is_allowed(&self, profile: &ElevationProfileId) -> bool {
        match profile {
            ElevationProfileId::ReducedAdmin => self.allow_reduced_admin,
            ElevationProfileId::FullAdmin => self.allow_full_admin,
            ElevationProfileId::Support => self.allow_support,
            ElevationProfileId::Custom(name) => {
                profile.validate().is_ok() && self.allowed_custom.iter().any(|p| p == name)
            }
        }
    }

    /// Validates that `profile` is allowed, returning
    /// [`ElevationCrError::ProfileNotAllowed`] otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::ProfileNotAllowed`] if `profile` is not
    /// explicitly enabled in this policy.
    pub fn check(&self, profile: &ElevationProfileId) -> Result<(), ElevationCrError> {
        if self.is_allowed(profile) {
            Ok(())
        } else {
            Err(ElevationCrError::ProfileNotAllowed(profile.to_string()))
        }
    }
}

/// Requested or granted execution action (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ElevationAction {
    /// Run normally without elevation.
    Run,
    /// Run elevated under the bound token profile.
    Elevate,
}

impl ElevationAction {
    /// Canonical one-byte wire tag.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Run => 1,
            Self::Elevate => 2,
        }
    }

    /// Parses a canonical one-byte wire tag.
    #[must_use]
    pub const fn from_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Run),
            2 => Some(Self::Elevate),
            _ => None,
        }
    }

    /// Canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Elevate => "elevate",
        }
    }
}

impl fmt::Display for ElevationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Child-process inheritance policy bound into a signed authorisation (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChildrenPolicy {
    /// Only the target process is authorised.
    None,
    /// Child processes inherit the authorisation (subject to mandatory blocklists).
    Inherit,
}

impl ChildrenPolicy {
    /// Canonical one-byte wire tag.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Inherit => 1,
        }
    }

    /// Parses a canonical one-byte wire tag.
    #[must_use]
    pub const fn from_wire_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::None),
            1 => Some(Self::Inherit),
            _ => None,
        }
    }

    /// Canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Inherit => "inherit",
        }
    }
}

impl fmt::Display for ChildrenPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// When a `session`-scoped authorisation expires (#159).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SessionEndMode {
    /// Expires when the user logs off.
    #[default]
    Logoff,
    /// Expires when the workstation locks or the user logs off.
    LockOrLogoff,
}

/// Authorisation validity period (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AuthorisationPeriod {
    /// Single execution; consumed immediately on use.
    Once,
    /// Valid for the current user session (until logoff or lock).
    Session,
    /// Valid until the specified Unix timestamp (seconds UTC), bounded by the
    /// tenant maximum (default 14 days for Mode S/L; up to 120 days for Mode P).
    Until {
        /// Expiry timestamp in Unix seconds UTC.
        expires_at_unix_secs: i64,
    },
    /// Period chosen by the helpdesk and embedded in the response code (one of
    /// the 4 [`HelpdeskDefinedPeriod`] values).
    HelpdeskDefined {
        /// Selected discrete period.
        selected: HelpdeskDefinedPeriod,
    },
}

impl AuthorisationPeriod {
    /// Returns `true` if this period allows repeated executions (persisted in
    /// the sealed agent store, never in NTFS extended attributes).
    #[must_use]
    pub const fn is_multi_use(self) -> bool {
        match self {
            Self::Once => false,
            Self::Session | Self::Until { .. } => true,
            Self::HelpdeskDefined { selected } => !matches!(selected, HelpdeskDefinedPeriod::Once),
        }
    }

    /// Canonical one-byte wire discriminant.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Once => 1,
            Self::Session => 2,
            Self::Until { .. } => 3,
            Self::HelpdeskDefined { .. } => 4,
        }
    }
}

/// Configurable attempt limit for offline challenge/response (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AttemptLimit {
    /// Finite limit before lockout (default `3`).
    Max(u32),
    /// Unlimited attempts (allowed only with an explicit lint warning).
    Unlimited,
}

impl Default for AttemptLimit {
    fn default() -> Self {
        Self::Max(DEFAULT_MAX_ATTEMPTS)
    }
}

impl AttemptLimit {
    /// Returns a policy lint warning if unlimited attempts are configured.
    #[must_use]
    pub const fn lint_warning(self) -> Option<&'static str> {
        match self {
            Self::Max(0) => Some("max_attempts must be >= 1; treated as 1"),
            Self::Max(_) => None,
            Self::Unlimited => Some(
                "unlimited challenge/response attempts weaken brute-force protection; prefer max_attempts = 3",
            ),
        }
    }
}

/// How an offline challenge/response prompt was triggered on the endpoint (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PromptTrigger {
    /// Rule action or unmatched behaviour requested challenge/response.
    ElevationPrompt,
    /// Explorer context-menu verb (for example "Run with authorisation code").
    ContextMenu {
        /// Configurable menu verb label.
        label: String,
    },
    /// Tray icon "Enter authorisation code" entry point.
    TrayEntry,
}

/// Policy configuration governing offline challenge/response elevation (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ElevationCrPolicy {
    /// Allowed token profiles (`reduced_admin` only by default).
    pub allowed_profiles: AllowedProfilesPolicy,
    /// Challenge validity across cancel/retry in seconds (default 30 minutes).
    pub challenge_ttl_secs: u64,
    /// Failed-attempt limit before lockout (default 3).
    pub attempt_limit: AttemptLimit,
    /// Lockout duration in minutes after exceeding `attempt_limit` (default 60).
    pub lockout_minutes: u32,
    /// Maximum horizon in days for `until` periods (default 14).
    pub max_until_days: u16,
    /// Whether `session` authorisations end on logoff or also on screen lock.
    pub session_end_mode: SessionEndMode,
    /// Optional flag to suppress subsequent prompts once authorised.
    pub suppress_messages_after_authorisation: bool,
    /// Clock-skew tolerance in seconds (default ±600s = ±10 minutes).
    pub clock_skew_secs: i64,
}

impl Default for ElevationCrPolicy {
    fn default() -> Self {
        Self {
            allowed_profiles: AllowedProfilesPolicy::default(),
            challenge_ttl_secs: DEFAULT_CHALLENGE_TTL_SECS,
            attempt_limit: AttemptLimit::default(),
            lockout_minutes: DEFAULT_LOCKOUT_MINUTES,
            max_until_days: DEFAULT_UNTIL_MAX_DAYS,
            session_end_mode: SessionEndMode::default(),
            suppress_messages_after_authorisation: false,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
        }
    }
}

/// Validates a user-provided shared secret against the minimum length rule (#159).
///
/// Generated 256-bit random keys are strongly preferred; any user-provided
/// secret MUST be at least [`MIN_USER_SHARED_SECRET_CHARS`] (20) characters.
///
/// # Errors
///
/// Returns [`ElevationCrError::SecretTooShort`] if `secret` has fewer than 20
/// Unicode scalar values.
pub fn validate_user_shared_secret(secret: &str) -> Result<(), ElevationCrError> {
    if secret.chars().count() < MIN_USER_SHARED_SECRET_CHARS {
        return Err(ElevationCrError::SecretTooShort {
            minimum: MIN_USER_SHARED_SECRET_CHARS,
        });
    }
    Ok(())
}

/// Errors produced by offline elevation challenge/response encoding, decoding,
/// or policy validation (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationCrError {
    /// Input exceeds bounds or has an invalid format.
    Malformed(&'static str),
    /// Base32 text contains invalid characters or invalid trailing bits.
    InvalidBase32(&'static str),
    /// Checksum embedded in a base32 request or authorisation blob did not match.
    ChecksumMismatch,
    /// Profile identifier is syntactically invalid.
    InvalidProfile,
    /// Requested token profile is disallowed by [`AllowedProfilesPolicy`].
    ProfileNotAllowed(String),
    /// Lifetime violates mode or policy bounds (for example Mode P > 120d or
    /// Mode T outside 1–5m).
    LifetimeOutOfBounds(&'static str),
    /// A Mode P wildcard ("any app") authorisation requires break-glass approval.
    WildcardRequiresBreakGlass,
    /// A user-provided shared secret is shorter than the 20-character minimum.
    SecretTooShort {
        /// Minimum required character count.
        minimum: usize,
    },
}

impl fmt::Display for ElevationCrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(msg) => write!(f, "malformed elevation challenge/response: {msg}"),
            Self::InvalidBase32(msg) => write!(f, "invalid RFC 4648 base32 encoding: {msg}"),
            Self::ChecksumMismatch => f.write_str("blob CRC-32 checksum mismatch"),
            Self::InvalidProfile => {
                f.write_str("invalid elevation profile identifier (expected 1..=64 ASCII chars)")
            }
            Self::ProfileNotAllowed(profile) => {
                write!(
                    f,
                    "elevation profile `{profile}` is not enabled for challenge/response"
                )
            }
            Self::LifetimeOutOfBounds(msg) => {
                write!(f, "authorisation lifetime out of bounds: {msg}")
            }
            Self::WildcardRequiresBreakGlass => f.write_str(
                "proactive wildcard ('any app') authorisation requires break-glass role",
            ),
            Self::SecretTooShort { minimum } => {
                write!(f, "shared secret must be at least {minimum} characters")
            }
        }
    }
}

impl core::error::Error for ElevationCrError {}

/// Writes a `u16`-length-prefixed byte slice into `out`.
pub(crate) fn push_len_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ElevationCrError> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| ElevationCrError::Malformed("field exceeds u16 length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Writes an optional `u16`-length-prefixed string (`0` = `None`, `1` + len + bytes = `Some`).
pub(crate) fn push_opt_str(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), ElevationCrError> {
    match value {
        None => {
            out.push(0);
            Ok(())
        }
        Some(s) => {
            out.push(1);
            push_len_u16(out, s.as_bytes())
        }
    }
}

/// Bounds-checked cursor for canonical decoding without panics.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], ElevationCrError> {
        let (head, rest) = self
            .buf
            .split_at_checked(n)
            .ok_or(ElevationCrError::Malformed("unexpected end of input"))?;
        self.buf = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], ElevationCrError> {
        let slice = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, ElevationCrError> {
        let [b] = self.array()?;
        Ok(b)
    }

    pub(crate) fn u16_be(&mut self) -> Result<u16, ElevationCrError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(crate) fn i64_be(&mut self) -> Result<i64, ElevationCrError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    pub(crate) fn string_u16(&mut self, max_len: usize) -> Result<String, ElevationCrError> {
        let len = usize::from(self.u16_be()?);
        if len > max_len {
            return Err(ElevationCrError::Malformed("string field exceeds limit"));
        }
        let raw = self.take(len)?;
        let s = core::str::from_utf8(raw)
            .map_err(|_| ElevationCrError::Malformed("invalid UTF-8 string"))?;
        Ok(s.to_string())
    }

    pub(crate) fn opt_string_u16(
        &mut self,
        max_len: usize,
    ) -> Result<Option<String>, ElevationCrError> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.string_u16(max_len).map(Some),
            _ => Err(ElevationCrError::Malformed("invalid Option tag byte")),
        }
    }

    pub(crate) fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub(crate) fn finish(self) -> Result<(), ElevationCrError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(ElevationCrError::Malformed("trailing bytes after payload"))
        }
    }
}
