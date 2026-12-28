//! Mode S (short symmetric 8-digit) offline elevation challenge/response types
//! and canonical byte encodings (#159).
//!
//! # Construction
//!
//! - **Per-device key**: `K_device = HKDF-SHA256(salt = MODE_S_HKDF_INFO_PREFIX,
//!   ikm = master_key, info = canonical_hkdf_info(device_id))`. Two overlapping
//!   keys (active + previous) are supported for yearly master-key rotation.
//! - **Challenge (8 digits)**: `DDD-NNNNN` (also formatted `DDDD-NNNN`),
//!   composed of a 3-digit context digest (`000..=999`, derived from
//!   `SHA-256(canonical_context_digest_input(ctx))`) plus a 5-digit random
//!   nonce (`00000..=99999`).
//! - **Response (8 digits)**: `truncate_8_digits(HMAC-SHA256(K_device,
//!   canonical_response_input(challenge, ctx, period, issued_window)))`.
//! - **Security bound**: With `10^8` possible responses and `3` attempts before
//!   a 60-minute lockout, the brute-force success probability is `~3e-8` per
//!   lockout window ([`super::MODE_S_BRUTE_FORCE_PROBABILITY_PER_LOCKOUT`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use super::{AuthorisationPeriod, ElevationCrError, ElevationProfileId, push_len_u16};

/// HKDF-SHA256 salt and info prefix for deriving `K_device` from the tenant
/// Mode S master key.
pub const MODE_S_HKDF_INFO_PREFIX: &[u8] = b"palisade-elevation-cr-mode-s-v1\0";

/// Domain prefix for the 3-digit Mode S challenge context digest.
pub const MODE_S_CONTEXT_DOMAIN: &[u8] = b"palisade-elevation-cr-ctx-v1\0";

/// Domain prefix for Mode S response HMAC-SHA256 input.
pub const MODE_S_RESPONSE_DOMAIN: &[u8] = b"palisade-elevation-cr-resp-v1\0";

/// Width of each Mode S `issued_window` bucket in seconds (15 minutes).
///
/// With ±10 minutes of clock-skew tolerance, the agent checks all windows
/// intersecting `[now - skew, now + skew]` (typically 2–3 adjacent windows).
pub const MODE_S_WINDOW_SECS: i64 = 15 * 60;

/// Number of decimal digits in a Mode S challenge or response code.
pub const MODE_S_CHALLENGE_DIGITS: usize = 8;

/// Modulus for 8-digit decimal codes (`10^8`).
const CODE_MODULUS_8: u64 = 100_000_000;

/// Maximum 3-digit context digest value (exclusive).
const CONTEXT_DIGEST_MODULUS: u16 = 1_000;

/// Maximum 5-digit nonce value (exclusive).
const NONCE_MODULUS: u32 = 100_000;

/// Four discrete periods embedded into a Mode S HMAC input when the policy
/// uses `helpdesk_defined` (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum HelpdeskDefinedPeriod {
    /// Single execution (`once`).
    Once,
    /// Current logon session (`session`).
    Session,
    /// Valid for 4 hours from issuance.
    Hours4,
    /// Valid for 24 hours from issuance.
    Hours24,
}

impl HelpdeskDefinedPeriod {
    /// All four enum variants in canonical order.
    pub const ALL: [Self; 4] = [Self::Once, Self::Session, Self::Hours4, Self::Hours24];

    /// Canonical one-byte tag (`0..=3`).
    #[must_use]
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Once => 0,
            Self::Session => 1,
            Self::Hours4 => 2,
            Self::Hours24 => 3,
        }
    }

    /// Parses a one-byte tag (`0..=3`).
    #[must_use]
    pub const fn from_tag_byte(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Once),
            1 => Some(Self::Session),
            2 => Some(Self::Hours4),
            3 => Some(Self::Hours24),
            _ => None,
        }
    }

    /// Duration in seconds for time-bounded helpdesk-defined periods (`None`
    /// for `Once` and `Session`).
    #[must_use]
    pub const fn duration_secs(self) -> Option<i64> {
        match self {
            Self::Once | Self::Session => None,
            Self::Hours4 => Some(4 * 3_600),
            Self::Hours24 => Some(24 * 3_600),
        }
    }

    /// Canonical ASCII label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "hd_once",
            Self::Session => "hd_session",
            Self::Hours4 => "hd_4h",
            Self::Hours24 => "hd_24h",
        }
    }
}

impl fmt::Display for HelpdeskDefinedPeriod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete period encoded into a Mode S HMAC input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ModeSPeriodSpec {
    /// Single execution (`once`).
    Once,
    /// Current logon session (`session`).
    Session,
    /// Explicit expiry timestamp (`until`, Unix seconds UTC).
    Until {
        /// Expiry timestamp in Unix seconds UTC.
        expires_at_unix_secs: i64,
    },
    /// Helpdesk-selected period from the 4-value [`HelpdeskDefinedPeriod`] enum.
    HelpdeskDefined {
        /// Selected variant (`0..=3`).
        selected: HelpdeskDefinedPeriod,
    },
}

impl ModeSPeriodSpec {
    /// Converts this Mode S period specification into an [`AuthorisationPeriod`].
    #[must_use]
    pub const fn to_authorisation_period(self) -> AuthorisationPeriod {
        match self {
            Self::Once => AuthorisationPeriod::Once,
            Self::Session => AuthorisationPeriod::Session,
            Self::Until {
                expires_at_unix_secs,
            } => AuthorisationPeriod::Until {
                expires_at_unix_secs,
            },
            Self::HelpdeskDefined { selected } => AuthorisationPeriod::HelpdeskDefined { selected },
        }
    }

    /// Canonical byte representation included in the response HMAC.
    pub(crate) fn append_canonical(&self, out: &mut Vec<u8>) {
        match *self {
            Self::Once => out.push(0x01),
            Self::Session => out.push(0x02),
            Self::Until {
                expires_at_unix_secs,
            } => {
                out.push(0x03);
                out.extend_from_slice(&expires_at_unix_secs.to_be_bytes());
            }
            Self::HelpdeskDefined { selected } => {
                out.push(0x04);
                out.push(selected.tag_byte());
            }
        }
    }
}

impl From<AuthorisationPeriod> for ModeSPeriodSpec {
    fn from(period: AuthorisationPeriod) -> Self {
        match period {
            AuthorisationPeriod::Once => Self::Once,
            AuthorisationPeriod::Session => Self::Session,
            AuthorisationPeriod::Until {
                expires_at_unix_secs,
            } => Self::Until {
                expires_at_unix_secs,
            },
            AuthorisationPeriod::HelpdeskDefined { selected } => Self::HelpdeskDefined { selected },
        }
    }
}

/// Expected period policy supplied by the agent when verifying a Mode S response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeSExpectedPeriod {
    /// Require an exact [`ModeSPeriodSpec`] (`once`, `session`, or exact `until`).
    Fixed(ModeSPeriodSpec),
    /// Accept any of the 4 [`HelpdeskDefinedPeriod`] enum values encoded in the
    /// response HMAC, returning the matched period to the caller.
    HelpdeskDefined,
}

impl ModeSExpectedPeriod {
    /// Expands the candidate [`ModeSPeriodSpec`] values to test in constant time.
    #[must_use]
    pub fn candidates(self) -> Vec<ModeSPeriodSpec> {
        match self {
            Self::Fixed(spec) => alloc::vec![spec],
            Self::HelpdeskDefined => HelpdeskDefinedPeriod::ALL
                .into_iter()
                .map(|selected| ModeSPeriodSpec::HelpdeskDefined { selected })
                .collect(),
        }
    }
}

/// Context tuple bound into every Mode S challenge and response (#159).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ModeSContext {
    /// Managed device identifier (used to derive `K_device`).
    pub device_id: String,
    /// Requesting user's canonical SID.
    pub user_sid: String,
    /// SHA-256 digest of the target executable or package.
    pub target_digest: [u8; 32],
    /// Requested token profile (`reduced_admin` by default).
    pub profile_id: ElevationProfileId,
}

/// 8-digit Mode S challenge: 3-digit context digest + 5-digit random nonce (#159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModeSChallenge {
    context_digest: u16,
    nonce: u32,
}

impl ModeSChallenge {
    /// Builds a challenge from its 3-digit context digest (`0..1000`) and
    /// 5-digit random nonce (`0..100_000`).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if either component is out of
    /// range.
    pub const fn from_parts(context_digest: u16, nonce: u32) -> Result<Self, ElevationCrError> {
        if context_digest >= CONTEXT_DIGEST_MODULUS {
            return Err(ElevationCrError::Malformed(
                "context digest must be 0..=999",
            ));
        }
        if nonce >= NONCE_MODULUS {
            return Err(ElevationCrError::Malformed("nonce must be 0..=99999"));
        }
        Ok(Self {
            context_digest,
            nonce,
        })
    }

    /// Parses an 8-digit challenge code, ignoring `-` and ASCII whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if the input does not contain
    /// exactly 8 ASCII decimal digits.
    pub fn parse(input: &str) -> Result<Self, ElevationCrError> {
        let val = parse_8_digits(input)?;
        let context_digest = u16::try_from(val / NONCE_MODULUS)
            .map_err(|_| ElevationCrError::Malformed("context digest overflow"))?;
        let nonce = val % NONCE_MODULUS;
        Self::from_parts(context_digest, nonce)
    }

    /// The 3-digit context digest prefix (`0..1000`).
    #[must_use]
    pub const fn context_digest(self) -> u16 {
        self.context_digest
    }

    /// The 5-digit random nonce suffix (`0..100_000`).
    #[must_use]
    pub const fn nonce(self) -> u32 {
        self.nonce
    }

    /// Combined 8-digit integer (`0..100_000_000`).
    #[must_use]
    pub const fn value(self) -> u32 {
        (self.context_digest as u32) * NONCE_MODULUS + self.nonce
    }

    /// Eight ASCII decimal digits with leading zeroes (`"DDDDDDDD"`).
    #[must_use]
    pub fn as_digits(self) -> String {
        format!("{:08}", self.value())
    }

    /// Human-readable `NNNN-NNNN` display form for reading over the phone.
    #[must_use]
    pub fn formatted(self) -> String {
        let v = self.value();
        format!("{:04}-{:04}", v / 10_000, v % 10_000)
    }
}

impl fmt::Display for ModeSChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.value();
        write!(f, "{:04}-{:04}", v / 10_000, v % 10_000)
    }
}

impl FromStr for ModeSChallenge {
    type Err = ElevationCrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// 8-digit Mode S response code (`0000-0000` .. `9999-9999`, #159).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModeSResponse(u32);

impl ModeSResponse {
    /// Truncates a 32-byte HMAC-SHA256 tag into an 8-digit response code.
    #[must_use]
    pub fn from_hmac_tag(tag: &[u8; 32]) -> Self {
        let head = [
            tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
        ];
        let num = u64::from_be_bytes(head) % CODE_MODULUS_8;
        Self(u32::try_from(num).unwrap_or(0))
    }

    /// Parses an 8-digit response code, ignoring `-` and ASCII whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if the input does not contain
    /// exactly 8 ASCII decimal digits.
    pub fn parse(input: &str) -> Result<Self, ElevationCrError> {
        parse_8_digits(input).map(Self)
    }

    /// Raw numeric value (`0..100_000_000`).
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Eight ASCII decimal digits without separator (`"DDDDDDDD"`).
    #[must_use]
    pub fn as_digits(self) -> String {
        format!("{:08}", self.0)
    }

    /// Human-readable `NNNN-NNNN` display form.
    #[must_use]
    pub fn formatted(self) -> String {
        format!("{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl fmt::Display for ModeSResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:04}", self.0 / 10_000, self.0 % 10_000)
    }
}

impl FromStr for ModeSResponse {
    type Err = ElevationCrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Builds the canonical HKDF `info` bytes for deriving `K_device` from the
/// tenant Mode S master key.
///
/// # Errors
///
/// Returns [`ElevationCrError::Malformed`] if `device_id` is empty or exceeds
/// `u16::MAX` bytes.
pub fn canonical_hkdf_info(device_id: &str) -> Result<Vec<u8>, ElevationCrError> {
    if device_id.is_empty() {
        return Err(ElevationCrError::Malformed("device_id must not be empty"));
    }
    let mut info = Vec::with_capacity(MODE_S_HKDF_INFO_PREFIX.len() + 2 + device_id.len());
    info.extend_from_slice(MODE_S_HKDF_INFO_PREFIX);
    push_len_u16(&mut info, device_id.as_bytes())?;
    Ok(info)
}

/// Builds the canonical byte message hashed with SHA-256 to derive the 3-digit
/// Mode S challenge context digest.
///
/// # Errors
///
/// Returns [`ElevationCrError::Malformed`] if any string field is empty or
/// exceeds `u16::MAX` bytes.
pub fn canonical_context_digest_input(ctx: &ModeSContext) -> Result<Vec<u8>, ElevationCrError> {
    if ctx.device_id.is_empty() || ctx.user_sid.is_empty() {
        return Err(ElevationCrError::Malformed(
            "device_id and user_sid must not be empty",
        ));
    }
    ctx.profile_id.validate()?;
    let profile = ctx.profile_id.as_str();
    let mut out = Vec::with_capacity(
        MODE_S_CONTEXT_DOMAIN.len()
            + 2
            + ctx.device_id.len()
            + 2
            + ctx.user_sid.len()
            + 32
            + 2
            + profile.len(),
    );
    out.extend_from_slice(MODE_S_CONTEXT_DOMAIN);
    push_len_u16(&mut out, ctx.device_id.as_bytes())?;
    push_len_u16(&mut out, ctx.user_sid.as_bytes())?;
    out.extend_from_slice(&ctx.target_digest);
    push_len_u16(&mut out, profile.as_bytes())?;
    Ok(out)
}

/// Maps a 32-byte SHA-256 context hash to the 3-digit challenge prefix
/// (`000..=999`).
#[must_use]
pub fn context_digest_from_sha256(digest: &[u8; 32]) -> u16 {
    let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    u16::try_from(head % u32::from(CONTEXT_DIGEST_MODULUS)).unwrap_or(0)
}

/// Builds the canonical HMAC-SHA256 input for a Mode S response:
/// `MODE_S_RESPONSE_DOMAIN || challenge || user_sid || target_digest || profile_id || period || issued_window`.
///
/// Every variable-length component is `u16` length-prefixed so distinct tuples
/// can never collide.
///
/// # Errors
///
/// Returns [`ElevationCrError::Malformed`] if `user_sid` is empty or a field
/// exceeds `u16::MAX` bytes.
pub fn canonical_response_input(
    challenge: ModeSChallenge,
    ctx: &ModeSContext,
    period: ModeSPeriodSpec,
    issued_window: i64,
) -> Result<Vec<u8>, ElevationCrError> {
    if ctx.user_sid.is_empty() {
        return Err(ElevationCrError::Malformed("user_sid must not be empty"));
    }
    ctx.profile_id.validate()?;
    let chal = challenge.as_digits();
    let profile = ctx.profile_id.as_str();
    let mut out = Vec::with_capacity(
        MODE_S_RESPONSE_DOMAIN.len()
            + chal.len()
            + 2
            + ctx.user_sid.len()
            + 32
            + 2
            + profile.len()
            + 10
            + 8,
    );
    out.extend_from_slice(MODE_S_RESPONSE_DOMAIN);
    out.extend_from_slice(chal.as_bytes());
    push_len_u16(&mut out, ctx.user_sid.as_bytes())?;
    out.extend_from_slice(&ctx.target_digest);
    push_len_u16(&mut out, profile.as_bytes())?;
    period.append_canonical(&mut out);
    out.extend_from_slice(&issued_window.to_be_bytes());
    Ok(out)
}

/// Computes the Mode S `issued_window` index for a Unix timestamp in seconds.
#[must_use]
pub const fn issued_window_for_unix_secs(unix_secs: i64) -> i64 {
    unix_secs.div_euclid(MODE_S_WINDOW_SECS)
}

/// Returns every `issued_window` index overlapping `[now - skew, now + skew]`,
/// ordered from oldest to newest.
#[must_use]
pub fn candidate_windows(now_unix_secs: i64, skew_secs: i64) -> Vec<i64> {
    let skew = skew_secs.max(0);
    let min_w = issued_window_for_unix_secs(now_unix_secs.saturating_sub(skew));
    let max_w = issued_window_for_unix_secs(now_unix_secs.saturating_add(skew));
    let count = max_w.saturating_sub(min_w).clamp(0, 64);
    let mut out = Vec::with_capacity(usize::try_from(count + 1).unwrap_or(1));
    let mut w = min_w;
    while w <= max_w && out.len() <= 64 {
        out.push(w);
        if w == i64::MAX {
            break;
        }
        w += 1;
    }
    out
}

fn parse_8_digits(input: &str) -> Result<u32, ElevationCrError> {
    if input.len() > 24 {
        return Err(ElevationCrError::Malformed(
            "8-digit code exceeds maximum input length",
        ));
    }
    let mut digits = [0u8; MODE_S_CHALLENGE_DIGITS];
    let mut count = 0usize;
    for b in input.bytes() {
        if b == b'-' || b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            continue;
        }
        if !b.is_ascii_digit() {
            return Err(ElevationCrError::Malformed(
                "code must contain only ASCII digits",
            ));
        }
        if let Some(slot) = digits.get_mut(count) {
            *slot = b - b'0';
            count += 1;
        } else {
            return Err(ElevationCrError::Malformed(
                "code must have exactly 8 digits",
            ));
        }
    }
    if count != MODE_S_CHALLENGE_DIGITS {
        return Err(ElevationCrError::Malformed(
            "code must have exactly 8 digits",
        ));
    }
    let mut val = 0u32;
    for d in digits {
        val = val * 10 + u32::from(d);
    }
    Ok(val)
}
