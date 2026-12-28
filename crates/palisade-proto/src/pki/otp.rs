//! Offline single-use override OTP codes (#120).
//!
//! Derives per-endpoint secrets via HKDF-SHA256 and binds 10-digit
//! (`NNN-NNN-NNNN`, with optional 8-digit `NNNN-NNNN`) RFC 4226 HOTP codes to
//! `(mode, duration_minutes)` and a monotonically increasing per-endpoint
//! issue counter:
//!
//! ```text
//! K_ep               = HKDF-SHA256(salt = "", ikm = K_tenant_override,
//!                                  info = "palisade-otp-v1\0" || endpoint_id)
//! K_ep_mode_duration = HKDF-SHA256(salt = "", ikm = K_ep,
//!                                  info = "palisade-otp-slot-v1\0" || mode_tag || duration_be32)
//! mac                = HMAC-SHA256(K_ep_mode_duration, counter_be64)
//! offset             = mac[31] & 0x0F
//! code_10            = (u64_be(mac[offset..offset+8]) & 0x7FFF_FFFF_FFFF_FFFF) % 10_000_000_000
//! code_8             = (u32_be(mac[offset..offset+4]) & 0x7FFF_FFFF) % 100_000_000
//! ```
//!
//! Because `10^10 > 2^31 - 1`, 10-digit codes use a 63-bit dynamic truncation
//! from the 32-byte HMAC-SHA256 digest (`offset <= 15`, `offset + 8 <= 23 < 32`),
//! yielding uniform coverage of `000-000-0000..=999-999-9999`.
//!
//! **Offline validity note (#120):** Codes carry no embedded timestamp. While an
//! endpoint is offline, code expiry is bounded strictly by the counter
//! look-ahead window `(last_used, last_used + look_ahead]`; server-side expiry
//! burns unused counters on the next check-in.

#![forbid(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::crypto::{self, MacKey};

/// Domain-separation prefix for per-endpoint HKDF-SHA256 derivation (includes NUL).
pub const OTP_ENDPOINT_INFO_PREFIX: &[u8] = b"palisade-otp-v1\0";

/// Domain-separation prefix for per-(mode, duration) HKDF-SHA256 derivation (includes NUL).
pub const OTP_SLOT_INFO_PREFIX: &[u8] = b"palisade-otp-slot-v1\0";

/// Key length in bytes (256 bits).
pub const OTP_KEY_LEN: usize = 32;

/// Number of configurable duration slots per policy (#120).
pub const DURATION_SLOT_COUNT: usize = 5;

/// Default duration slots in minutes: 15m, 1h, 4h, 24h, disabled (#120).
pub const DEFAULT_DURATION_SLOTS: [u32; DURATION_SLOT_COUNT] = [15, 60, 240, 1_440, 0];

/// Maximum duration in minutes for any override slot: 7 days (10,080 minutes) (#120).
pub const MAX_DURATION_MINUTES: u32 = 10_080;

/// Default HOTP counter look-ahead window (#120).
pub const DEFAULT_LOOK_AHEAD: u64 = 20;

/// Minimum allowed HOTP counter look-ahead (#120).
pub const MIN_LOOK_AHEAD: u64 = 1;

/// Maximum allowed HOTP counter look-ahead (#120).
pub const MAX_LOOK_AHEAD: u64 = 100;

/// Maximum input text length accepted by [`OtpCode::parse`].
pub const MAX_CODE_INPUT_LEN: usize = 32;

const TEN_DIGIT_MODULUS: u64 = 10_000_000_000;
const EIGHT_DIGIT_MODULUS: u32 = 100_000_000;

/// Override session mode bound cryptographically into the HOTP slot key (#120).
///
/// A mode that disables enforcement entirely intentionally does not exist;
/// mandatory blocklists always remain enforced (#125).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideMode {
    /// Default & recommended: untrusted executions run as `would_block` and are logged.
    Audit,
    /// Audit plus every observed execution feeds E05 learning.
    Learning,
    /// Arms a trusted install session; written files are tagged `source_kind=otp_session`.
    Install,
}

impl OverrideMode {
    /// All override modes in canonical order.
    pub const ALL: &'static [Self] = &[Self::Audit, Self::Learning, Self::Install];

    /// Stable wire/KDF discriminant byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Audit => 1,
            Self::Learning => 2,
            Self::Install => 3,
        }
    }

    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Learning => "learning",
            Self::Install => "install",
        }
    }
}

impl fmt::Display for OverrideMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Code display/parse digit length (#120).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeFormat {
    /// Default 10 decimal digits grouped as `NNN-NNN-NNNN`.
    #[default]
    TenDigit,
    /// Optional 8 decimal digits grouped as `NNNN-NNNN` (for attempt limits `<= 3`).
    EightDigit,
}

impl CodeFormat {
    /// Number of decimal digits in this format.
    #[must_use]
    pub const fn digits(self) -> usize {
        match self {
            Self::TenDigit => 10,
            Self::EightDigit => 8,
        }
    }
}

/// Exactly 5 configurable override duration slots in minutes (`0` = disabled) (#120).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DurationSlots(pub [u32; DURATION_SLOT_COUNT]);

impl Default for DurationSlots {
    fn default() -> Self {
        Self(DEFAULT_DURATION_SLOTS)
    }
}

impl DurationSlots {
    /// Constructs and validates 5 duration slots (each `0` or `1..=10_080`).
    ///
    /// # Errors
    ///
    /// Returns [`OtpError::InvalidDurationSlot`] if any slot exceeds [`MAX_DURATION_MINUTES`].
    pub const fn new(slots: [u32; DURATION_SLOT_COUNT]) -> Result<Self, OtpError> {
        let [s0, s1, s2, s3, s4] = slots;
        if s0 > MAX_DURATION_MINUTES {
            return Err(OtpError::InvalidDurationSlot(s0));
        }
        if s1 > MAX_DURATION_MINUTES {
            return Err(OtpError::InvalidDurationSlot(s1));
        }
        if s2 > MAX_DURATION_MINUTES {
            return Err(OtpError::InvalidDurationSlot(s2));
        }
        if s3 > MAX_DURATION_MINUTES {
            return Err(OtpError::InvalidDurationSlot(s3));
        }
        if s4 > MAX_DURATION_MINUTES {
            return Err(OtpError::InvalidDurationSlot(s4));
        }
        Ok(Self(slots))
    }

    /// Validates all slots.
    ///
    /// # Errors
    ///
    /// Returns [`OtpError::InvalidDurationSlot`] if any slot exceeds [`MAX_DURATION_MINUTES`].
    pub const fn validate(self) -> Result<(), OtpError> {
        match Self::new(self.0) {
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Returns `true` if `duration_minutes` is a non-zero configured slot.
    #[must_use]
    pub fn contains_enabled(self, duration_minutes: u32) -> bool {
        duration_minutes != 0 && self.0.contains(&duration_minutes)
    }

    /// Iterates over enabled (non-zero) durations in slot order.
    pub fn enabled(self) -> impl Iterator<Item = u32> {
        self.0.into_iter().filter(|&m| m > 0)
    }
}

/// Errors returned during override OTP derivation, issuance, parsing, or verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpError {
    /// Secure random generation failed.
    RandomFailed,
    /// HKDF derivation failed internally.
    DerivationFailed,
    /// Endpoint ID is empty.
    EmptyEndpointId,
    /// Counter must be strictly positive (`>= 1`).
    ZeroCounter,
    /// Duration slot value is outside `0..=10_080`.
    InvalidDurationSlot(u32),
    /// Requested duration is not enabled in the configured slots.
    DurationNotConfigured(u32),
    /// Look-ahead window is outside `1..=100`.
    InvalidLookAhead(u64),
    /// No modes or duration slots were enabled for verification.
    EmptyVerificationSpace,
    /// Candidate text is not a valid formatted OTP code.
    MalformedCode,
    /// Candidate code did not match any counter/mode/duration in the active window.
    Mismatch,
}

crate::impl_display_error!(OtpError, |s, f| match s {
    Self::RandomFailed => f.write_str("secure random generation failed"),
    Self::DerivationFailed => f.write_str("HKDF-SHA256 key derivation failed"),
    Self::EmptyEndpointId => f.write_str("endpoint ID must not be empty"),
    Self::ZeroCounter => f.write_str("override OTP counter must be >= 1"),
    Self::InvalidDurationSlot(m) => {
        write!(
            f,
            "override duration {m}m exceeds maximum {MAX_DURATION_MINUTES}m"
        )
    }
    Self::DurationNotConfigured(m) => {
        write!(
            f,
            "override duration {m}m is not configured in policy duration slots"
        )
    }
    Self::InvalidLookAhead(w) => {
        write!(
            f,
            "OTP look-ahead {w} must be within {MIN_LOOK_AHEAD}..={MAX_LOOK_AHEAD}"
        )
    }
    Self::EmptyVerificationSpace => f.write_str("no enabled override modes or duration slots"),
    Self::MalformedCode => f.write_str("malformed override OTP code"),
    Self::Mismatch => f.write_str("override OTP code did not verify"),
});

/// Server-held 256-bit tenant root secret (`K_tenant_override`) (#120).
#[derive(Clone)]
pub struct TenantOverrideKey(Zeroizing<[u8; OTP_KEY_LEN]>);

impl TenantOverrideKey {
    /// Generates a fresh 256-bit key from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`OtpError::RandomFailed`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, OtpError> {
        let mut bytes = Zeroizing::new([0u8; OTP_KEY_LEN]);
        crypto::random(&mut *bytes).map_err(|_| OtpError::RandomFailed)?;
        Ok(Self(bytes))
    }

    /// Constructs a tenant key from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; OTP_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; OTP_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for TenantOverrideKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TenantOverrideKey(..)")
    }
}

impl PartialEq for TenantOverrideKey {
    fn eq(&self, other: &Self) -> bool {
        crypto::constant_time_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for TenantOverrideKey {}

/// Endpoint-bound 256-bit override secret (`K_ep`) stored on the agent (#120).
#[derive(Clone)]
pub struct EndpointOverrideKey(Zeroizing<[u8; OTP_KEY_LEN]>);

impl EndpointOverrideKey {
    /// Constructs an endpoint key from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; OTP_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; OTP_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for EndpointOverrideKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EndpointOverrideKey(..)")
    }
}

impl PartialEq for EndpointOverrideKey {
    fn eq(&self, other: &Self) -> bool {
        crypto::constant_time_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for EndpointOverrideKey {}

/// Derives the endpoint-specific key `K_ep = HKDF-SHA256(K_tenant_override, info="palisade-otp-v1\0" || endpoint_id)` (#120).
///
/// # Errors
///
/// Returns [`OtpError::EmptyEndpointId`] if `endpoint_id` is empty.
pub fn derive_endpoint_key(
    tenant_key: &TenantOverrideKey,
    endpoint_id: &str,
) -> Result<EndpointOverrideKey, OtpError> {
    if endpoint_id.is_empty() {
        return Err(OtpError::EmptyEndpointId);
    }
    let mut info = Vec::with_capacity(OTP_ENDPOINT_INFO_PREFIX.len() + endpoint_id.len());
    info.extend_from_slice(OTP_ENDPOINT_INFO_PREFIX);
    info.extend_from_slice(endpoint_id.as_bytes());
    let derived = crypto::hkdf_sha256(&[], tenant_key.as_bytes(), &info)
        .map_err(|_| OtpError::DerivationFailed)?;
    Ok(EndpointOverrideKey(derived))
}

/// Derives the per-`(mode, duration_minutes)` subkey `K_ep_mode_duration` via HKDF-SHA256 (#120).
///
/// # Errors
///
/// Returns [`OtpError::InvalidDurationSlot`] if `duration_minutes` is `0` or exceeds [`MAX_DURATION_MINUTES`].
pub fn derive_slot_key(
    endpoint_key: &EndpointOverrideKey,
    mode: OverrideMode,
    duration_minutes: u32,
) -> Result<Zeroizing<[u8; OTP_KEY_LEN]>, OtpError> {
    if duration_minutes == 0 || duration_minutes > MAX_DURATION_MINUTES {
        return Err(OtpError::InvalidDurationSlot(duration_minutes));
    }
    let mut info = Vec::with_capacity(OTP_SLOT_INFO_PREFIX.len() + 5);
    info.extend_from_slice(OTP_SLOT_INFO_PREFIX);
    info.push(mode.tag());
    info.extend_from_slice(&duration_minutes.to_be_bytes());
    crypto::hkdf_sha256(&[], endpoint_key.as_bytes(), &info).map_err(|_| OtpError::DerivationFailed)
}

/// A parsed or generated offline override OTP code (redacted in `Debug`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpCode {
    value: u64,
    format: CodeFormat,
}

impl OtpCode {
    /// Generates an override code for `(mode, duration_minutes, counter)` bound
    /// to `endpoint_key` and validated against `slots` (#120).
    ///
    /// # Errors
    ///
    /// Returns [`OtpError`] if `counter == 0`, `slots` is invalid, or
    /// `duration_minutes` is not enabled in `slots`.
    pub fn generate(
        endpoint_key: &EndpointOverrideKey,
        slots: DurationSlots,
        mode: OverrideMode,
        duration_minutes: u32,
        counter: u64,
        format: CodeFormat,
    ) -> Result<Self, OtpError> {
        slots.validate()?;
        if counter == 0 {
            return Err(OtpError::ZeroCounter);
        }
        if !slots.contains_enabled(duration_minutes) {
            return Err(OtpError::DurationNotConfigured(duration_minutes));
        }
        let slot_key = derive_slot_key(endpoint_key, mode, duration_minutes)?;
        Ok(hotp_from_slot_key(&slot_key, counter, format))
    }

    /// Parses a user-entered code (tolerating hyphens and ASCII whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`OtpError::MalformedCode`] if the input does not contain
    /// exactly `format.digits()` ASCII decimal digits.
    pub fn parse(input: &str, format: CodeFormat) -> Result<Self, OtpError> {
        if input.len() > MAX_CODE_INPUT_LEN {
            return Err(OtpError::MalformedCode);
        }
        let expected_digits = format.digits();
        let (mut digits, mut acc) = (0usize, 0u64);
        for b in input.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if !b.is_ascii_digit() || digits == expected_digits {
                return Err(OtpError::MalformedCode);
            }
            digits += 1;
            acc = acc * 10 + u64::from(b - b'0');
        }
        (digits == expected_digits)
            .then_some(Self { value: acc, format })
            .ok_or(OtpError::MalformedCode)
    }

    /// Formats the code in human-readable grouped form:
    /// - 10 digits: `NNN-NNN-NNNN`
    /// - 8 digits: `NNNN-NNNN`
    #[must_use]
    pub fn format_grouped(self) -> String {
        match self.format {
            CodeFormat::TenDigit => {
                let p1 = self.value / 10_000_000;
                let p2 = (self.value / 10_000) % 1_000;
                let p3 = self.value % 10_000;
                format!("{p1:03}-{p2:03}-{p3:04}")
            }
            CodeFormat::EightDigit => {
                let p1 = self.value / 10_000;
                let p2 = self.value % 10_000;
                format!("{p1:04}-{p2:04}")
            }
        }
    }

    /// Digit format of this code.
    #[must_use]
    pub const fn format(self) -> CodeFormat {
        self.format
    }

    /// Numeric value (for constant-time comparison internally).
    const fn to_be_bytes(self) -> [u8; 8] {
        self.value.to_be_bytes()
    }
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpCode(***redacted***)")
    }
}

/// Computes an RFC 4226 HOTP code from a pre-derived 256-bit slot key.
#[must_use]
pub fn hotp_from_slot_key(
    slot_key: &[u8; OTP_KEY_LEN],
    counter: u64,
    format: CodeFormat,
) -> OtpCode {
    let mac = MacKey::new(slot_key).tag(&counter.to_be_bytes());
    let offset = usize::from(mac[31] & 0x0f);
    let value = match format {
        CodeFormat::TenDigit => {
            let mut slice = [0u8; 8];
            if let Some(window) = mac.get(offset..offset + 8) {
                slice.copy_from_slice(window);
            }
            (u64::from_be_bytes(slice) & 0x7FFF_FFFF_FFFF_FFFF) % TEN_DIGIT_MODULUS
        }
        CodeFormat::EightDigit => {
            let mut slice = [0u8; 4];
            if let Some(window) = mac.get(offset..offset + 4) {
                slice.copy_from_slice(window);
            }
            u64::from((u32::from_be_bytes(slice) & 0x7FFF_FFFF) % EIGHT_DIGIT_MODULUS)
        }
    };
    OtpCode { value, format }
}

/// Configuration for agent-side counter-window OTP verification (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyConfig {
    /// Duration slots in the active policy version.
    pub current_slots: DurationSlots,
    /// Optional duration slots from the previous policy version (graceful policy transition).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_slots: Option<DurationSlots>,
    /// Allowed override modes in this policy.
    pub allowed_modes: Vec<OverrideMode>,
    /// Counter look-ahead window (`1..=100`, default `20`).
    pub look_ahead: u64,
    /// Expected code format (`TenDigit` by default).
    pub format: CodeFormat,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            current_slots: DurationSlots::default(),
            previous_slots: None,
            allowed_modes: OverrideMode::ALL.to_vec(),
            look_ahead: DEFAULT_LOOK_AHEAD,
            format: CodeFormat::TenDigit,
        }
    }
}

/// Verified parameters decoded by matching a single-use override OTP code (#120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedOverrideCode {
    /// Matched monotonic counter (caller MUST durably set `last_used = counter` before starting the session).
    pub counter: u64,
    /// Override mode bound to this code.
    pub mode: OverrideMode,
    /// Session duration in minutes bound to this code.
    pub duration_minutes: u32,
    /// Deterministic non-secret identifier for audit trails (`otp-<counter>-<mode>-<duration>m`).
    pub code_id: String,
}

/// Verifies `candidate` against `endpoint_key` across all enabled `(mode, duration)`
/// combinations in `cfg.current_slots` (and `cfg.previous_slots`) for counters
/// in `(last_used_counter, last_used_counter + cfg.look_ahead]` (#120).
///
/// Uses constant-time equality across every candidate in the window without
/// short-circuiting on the first match, avoiding timing oracles on counter
/// position.
///
/// # Errors
///
/// Returns [`OtpError`] if config is invalid, `candidate` is malformed, or no
/// slot/counter in the look-ahead window matches.
pub fn verify_override_code(
    endpoint_key: &EndpointOverrideKey,
    candidate: &str,
    last_used_counter: u64,
    cfg: &VerifyConfig,
) -> Result<VerifiedOverrideCode, OtpError> {
    if cfg.look_ahead < MIN_LOOK_AHEAD || cfg.look_ahead > MAX_LOOK_AHEAD {
        return Err(OtpError::InvalidLookAhead(cfg.look_ahead));
    }
    cfg.current_slots.validate()?;
    if let Some(prev) = cfg.previous_slots {
        prev.validate()?;
    }

    let parsed = OtpCode::parse(candidate, cfg.format)?;
    let candidate_bytes = parsed.to_be_bytes();

    // Collect deduplicated enabled durations across current and previous policy slots.
    let mut durations: Vec<u32> = Vec::with_capacity(DURATION_SLOT_COUNT * 2);
    for d in cfg.current_slots.enabled() {
        if !durations.contains(&d) {
            durations.push(d);
        }
    }
    if let Some(prev) = cfg.previous_slots {
        for d in prev.enabled() {
            if !durations.contains(&d) {
                durations.push(d);
            }
        }
    }
    if durations.is_empty() || cfg.allowed_modes.is_empty() {
        return Err(OtpError::EmptyVerificationSpace);
    }

    let Some(start_counter) = last_used_counter.checked_add(1) else {
        return Err(OtpError::Mismatch);
    };
    let end_counter = last_used_counter.saturating_add(cfg.look_ahead);
    if start_counter > end_counter {
        return Err(OtpError::Mismatch);
    }

    let mut matched: Option<VerifiedOverrideCode> = None;
    for &mode in &cfg.allowed_modes {
        for &duration_minutes in &durations {
            let slot_key = derive_slot_key(endpoint_key, mode, duration_minutes)?;
            for counter in start_counter..=end_counter {
                let expected = hotp_from_slot_key(&slot_key, counter, cfg.format).to_be_bytes();
                if crypto::constant_time_eq(&candidate_bytes, &expected) && matched.is_none() {
                    matched = Some(VerifiedOverrideCode {
                        counter,
                        mode,
                        duration_minutes,
                        code_id: format!("otp-{counter}-{}-{duration_minutes}m", mode.as_str()),
                    });
                }
            }
        }
    }

    matched.ok_or(OtpError::Mismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_known_answer_vectors_ten_and_eight_digit() {
        let tenant = TenantOverrideKey::from_bytes([0x42; OTP_KEY_LEN]);
        let ep_a = derive_endpoint_key(&tenant, "ep-0001").unwrap();
        let ep_b = derive_endpoint_key(&tenant, "ep-0002").unwrap();
        assert_ne!(ep_a, ep_b);

        // Cross-check exact HKDF + HMAC-SHA256 dynamic truncation independently.
        let expected_ep =
            crypto::hkdf_sha256(&[], &[0x42; 32], b"palisade-otp-v1\0ep-0001").unwrap();
        assert_eq!(ep_a.as_bytes(), &*expected_ep);

        let mut slot_info = b"palisade-otp-slot-v1\0".to_vec();
        slot_info.push(1u8); // OverrideMode::Audit
        slot_info.extend_from_slice(&60u32.to_be_bytes());
        let expected_slot = crypto::hkdf_sha256(&[], &*expected_ep, &slot_info).unwrap();
        assert_eq!(
            &*derive_slot_key(&ep_a, OverrideMode::Audit, 60).unwrap(),
            &*expected_slot
        );

        let mac = MacKey::new(&expected_slot).tag(&1u64.to_be_bytes());
        let offset = usize::from(mac[31] & 0x0f);
        let b8: [u8; 8] = mac.get(offset..offset + 8).unwrap().try_into().unwrap();
        let v10 = (u64::from_be_bytes(b8) & 0x7FFF_FFFF_FFFF_FFFF) % TEN_DIGIT_MODULUS;
        let expected_10 = format!(
            "{:03}-{:03}-{:04}",
            v10 / 10_000_000,
            (v10 / 10_000) % 1_000,
            v10 % 10_000
        );
        let b4: [u8; 4] = mac.get(offset..offset + 4).unwrap().try_into().unwrap();
        let v8 = u64::from((u32::from_be_bytes(b4) & 0x7FFF_FFFF) % EIGHT_DIGIT_MODULUS);
        let expected_8 = format!("{:04}-{:04}", v8 / 10_000, v8 % 10_000);

        let slots = DurationSlots::default();
        let code_10 = OtpCode::generate(
            &ep_a,
            slots,
            OverrideMode::Audit,
            60,
            1,
            CodeFormat::TenDigit,
        )
        .unwrap();
        assert_eq!(code_10.format_grouped(), expected_10);
        assert_eq!(code_10.format_grouped().len(), 12); // NNN-NNN-NNNN
        // Redacted debug output never leaks digits.
        assert!(!format!("{code_10:?}").contains(&expected_10.replace('-', "")));
        assert_eq!(format!("{tenant:?}"), "TenantOverrideKey(..)");
        assert_eq!(format!("{ep_a:?}"), "EndpointOverrideKey(..)");

        let code_8 = OtpCode::generate(
            &ep_a,
            slots,
            OverrideMode::Audit,
            60,
            1,
            CodeFormat::EightDigit,
        )
        .unwrap();
        assert_eq!(code_8.format_grouped(), expected_8);
        assert_eq!(code_8.format_grouped().len(), 9); // NNNN-NNNN
    }

    #[test]
    fn endpoint_isolation_single_use_counter_window_and_previous_policy_slots() {
        let tenant = TenantOverrideKey::generate().unwrap();
        let ep_a = derive_endpoint_key(&tenant, "endpoint-A").unwrap();
        let ep_b = derive_endpoint_key(&tenant, "endpoint-B").unwrap();

        let old_slots = DurationSlots::new([30, 60, 120, 0, 0]).unwrap();
        let new_slots = DurationSlots::new([15, 60, 240, 1440, 0]).unwrap();

        // Issue code for endpoint A with old slot (30m), Install mode, counter 5.
        let code_a = OtpCode::generate(
            &ep_a,
            old_slots,
            OverrideMode::Install,
            30,
            5,
            CodeFormat::TenDigit,
        )
        .unwrap();
        let text_a = code_a.format_grouped();

        let cfg = VerifyConfig {
            current_slots: new_slots,
            previous_slots: Some(old_slots),
            allowed_modes: OverrideMode::ALL.to_vec(),
            look_ahead: 20,
            format: CodeFormat::TenDigit,
        };

        // Fails on endpoint B!
        assert_eq!(
            verify_override_code(&ep_b, &text_a, 0, &cfg),
            Err(OtpError::Mismatch)
        );

        // Succeeds on endpoint A (with whitespace/dashes tolerated).
        let spaced = format!("  {}  ", text_a.replace('-', " "));
        let verified = verify_override_code(&ep_a, &spaced, 0, &cfg).unwrap();
        assert_eq!(verified.counter, 5);
        assert_eq!(verified.mode, OverrideMode::Install);
        assert_eq!(verified.duration_minutes, 30);
        assert_eq!(verified.code_id, "otp-5-install-30m");

        // Re-entering after setting last_used = 5 fails (single-use + lower counters burned).
        assert_eq!(
            verify_override_code(&ep_a, &text_a, 5, &cfg),
            Err(OtpError::Mismatch)
        );

        // Counter beyond look_ahead (5 + 21 = 26) fails; counter at 5 + 20 = 25 succeeds.
        let code_25 = OtpCode::generate(
            &ep_a,
            new_slots,
            OverrideMode::Learning,
            240,
            25,
            CodeFormat::TenDigit,
        )
        .unwrap();
        let code_26 = OtpCode::generate(
            &ep_a,
            new_slots,
            OverrideMode::Learning,
            240,
            26,
            CodeFormat::TenDigit,
        )
        .unwrap();
        let v25 = verify_override_code(&ep_a, &code_25.format_grouped(), 5, &cfg).unwrap();
        assert_eq!(v25.counter, 25);
        assert_eq!(v25.mode, OverrideMode::Learning);
        assert_eq!(v25.duration_minutes, 240);
        assert_eq!(
            verify_override_code(&ep_a, &code_26.format_grouped(), 5, &cfg),
            Err(OtpError::Mismatch)
        );
    }

    #[test]
    fn validation_errors_are_rejected_cleanly() {
        let tenant = TenantOverrideKey::from_bytes([7; OTP_KEY_LEN]);
        assert_eq!(
            derive_endpoint_key(&tenant, ""),
            Err(OtpError::EmptyEndpointId)
        );
        assert_eq!(
            DurationSlots::new([15, 10_081, 0, 0, 0]),
            Err(OtpError::InvalidDurationSlot(10_081))
        );
        let ep = derive_endpoint_key(&tenant, "ep-1").unwrap();
        let slots = DurationSlots::default();
        assert_eq!(
            OtpCode::generate(&ep, slots, OverrideMode::Audit, 60, 0, CodeFormat::TenDigit),
            Err(OtpError::ZeroCounter)
        );
        assert_eq!(
            OtpCode::generate(&ep, slots, OverrideMode::Audit, 45, 1, CodeFormat::TenDigit),
            Err(OtpError::DurationNotConfigured(45))
        );
        for bad in ["", "123-456-789", "123-456-78901", "123-45a-7890"] {
            assert_eq!(
                OtpCode::parse(bad, CodeFormat::TenDigit),
                Err(OtpError::MalformedCode)
            );
        }
        let bad_cfg = VerifyConfig {
            look_ahead: 101,
            ..VerifyConfig::default()
        };
        assert_eq!(
            verify_override_code(&ep, "123-456-7890", 0, &bad_cfg),
            Err(OtpError::InvalidLookAhead(101))
        );
    }

    #[test]
    fn counter_at_u64_max_is_single_use_and_never_replays() {
        let tenant = TenantOverrideKey::from_bytes([0x5a; OTP_KEY_LEN]);
        let ep = derive_endpoint_key(&tenant, "ep-max").unwrap();
        let slots = DurationSlots::default();
        let cfg = VerifyConfig::default();

        let max_code = OtpCode::generate(
            &ep,
            slots,
            OverrideMode::Audit,
            60,
            u64::MAX,
            CodeFormat::TenDigit,
        )
        .unwrap()
        .format_grouped();

        // Consuming u64::MAX from last_used_counter = u64::MAX - 1 succeeds once.
        let verified = verify_override_code(&ep, &max_code, u64::MAX - 1, &cfg).unwrap();
        assert_eq!(verified.counter, u64::MAX);
        assert_eq!(verified.mode, OverrideMode::Audit);
        assert_eq!(verified.duration_minutes, 60);

        // Once last_used_counter reaches u64::MAX, no counter can verify (no saturation replay).
        assert_eq!(
            verify_override_code(&ep, &max_code, u64::MAX, &cfg),
            Err(OtpError::Mismatch)
        );
        let max_window_cfg = VerifyConfig {
            look_ahead: MAX_LOOK_AHEAD,
            ..cfg
        };
        assert_eq!(
            verify_override_code(&ep, &max_code, u64::MAX, &max_window_cfg),
            Err(OtpError::Mismatch)
        );
    }
}
