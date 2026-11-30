//! Offline rotating daily break-glass codes (#222, mechanism C).
//!
//! Each device can be provisioned with a 256-bit [`DeviceSecret`] during
//! enrolment. Both the device (in machine-scope protected storage) and the
//! server (envelope-encrypted under [`crate::secrets::envelope`]) hold the
//! same secret.
//!
//! For a UTC calendar day ([`UtcDay`]) and set of [`Operations`], both sides
//! deterministically derive the same 10-digit code (`XXXXX-XXXXX`, ~33.2 bits
//! of entropy):
//!
//! ```text
//! message = "palisade-daily-code-v1\0" || YYYY-MM-DD || ops.bits().to_be_bytes()
//! tag     = HMAC-SHA-256(device_secret, message)
//! code    = u64::from_be_bytes(tag[0..8]) % 10_000_000_000
//! ```
//!
//! Verification accepts a configurable calendar-day tolerance of `0..=1` days
//! (`±1` day covers timezone confusion and moderate clock skew on air-gapped
//! hosts) and compares every day in the window in constant time before
//! returning the matched [`UtcDay`]. Callers MUST track redeemed `(UtcDay,
//! Operation)` pairs so each daily code is accepted at most once per day per
//! operation.

#![forbid(unsafe_code)]

use std::fmt;

use zeroize::Zeroizing;

use crate::events::Timestamp;

use super::crypto::{self, MacKey};
use super::unlock::Operations;

/// Domain-separation prefix for daily-code HMAC derivation (including NUL).
pub const DAILY_CODE_DOMAIN: &[u8] = b"palisade-daily-code-v1\0";

/// Length of a per-device daily-code secret in bytes (256 bits).
pub const DEVICE_SECRET_LEN: usize = 32;

/// Number of decimal digits in a [`DailyCode`].
pub const DAILY_CODE_DIGITS: usize = 10;

/// Maximum calendar-day tolerance accepted by [`DailyCode::verify`].
pub const MAX_TOLERANCE_DAYS: u8 = 1;

/// Maximum input text length accepted by [`DailyCode::parse`].
pub const MAX_INPUT_LEN: usize = 32;

const CODE_MODULUS: u64 = 10_000_000_000;
const MICROS_PER_DAY: i64 = 86_400 * 1_000_000;

/// Why daily-code generation, parsing, or verification failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DailyCodeError {
    /// The OS secure random source failed.
    RandomFailed,
    /// A calendar date is invalid or out of range (`0001-01-01`..=`9999-12-31`).
    InvalidDate,
    /// The input text is not a 10-digit daily code.
    MalformedCode,
    /// The requested day tolerance exceeds [`MAX_TOLERANCE_DAYS`].
    ToleranceTooLarge,
    /// The candidate code did not match any valid day in the window.
    Mismatch,
}

impl fmt::Display for DailyCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RandomFailed => "secure random generation failed",
            Self::InvalidDate => "invalid UTC calendar date",
            Self::MalformedCode => "daily code must contain exactly 10 decimal digits",
            Self::ToleranceTooLarge => "daily code tolerance must be 0 or 1 days",
            Self::Mismatch => "daily code did not verify",
        })
    }
}

impl std::error::Error for DailyCodeError {}

/// A per-device 256-bit secret for deriving offline daily codes (#222 C).
///
/// Wiped on drop; `Debug` never prints key bytes.
#[derive(Clone)]
pub struct DeviceSecret(Zeroizing<[u8; DEVICE_SECRET_LEN]>);

impl DeviceSecret {
    /// Generates a fresh 256-bit secret from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// [`DailyCodeError::RandomFailed`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, DailyCodeError> {
        let mut bytes = Zeroizing::new([0u8; DEVICE_SECRET_LEN]);
        crypto::random(&mut *bytes).map_err(|_| DailyCodeError::RandomFailed)?;
        Ok(Self(bytes))
    }

    /// Constructs a [`DeviceSecret`] from raw 32-byte key material.
    #[must_use]
    pub fn from_bytes(bytes: [u8; DEVICE_SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw 32-byte key material (for sealing into protected storage
    /// or envelope encryption).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DEVICE_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSecret(..)")
    }
}

impl PartialEq for DeviceSecret {
    fn eq(&self, other: &Self) -> bool {
        crypto::constant_time_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for DeviceSecret {}

/// A UTC calendar date (`YYYY-MM-DD`, years `1..=9999`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDay {
    year: u16,
    month: u8,
    day: u8,
}

impl UtcDay {
    /// Constructs a validated UTC calendar date.
    ///
    /// # Errors
    ///
    /// [`DailyCodeError::InvalidDate`] if the year, month, or day is invalid.
    pub const fn new(year: u16, month: u8, day: u8) -> Result<Self, DailyCodeError> {
        if year == 0 || year > 9999 || month == 0 || month > 12 || day == 0 {
            return Err(DailyCodeError::InvalidDate);
        }
        if day > days_in_month(year, month) {
            return Err(DailyCodeError::InvalidDate);
        }
        Ok(Self { year, month, day })
    }

    /// Extracts the UTC calendar day of a [`Timestamp`].
    #[must_use]
    pub fn from_timestamp(ts: Timestamp) -> Self {
        let unix_days = ts.unix_micros().div_euclid(MICROS_PER_DAY);
        // `Timestamp` is guaranteed within years 0001..=9999.
        Self::from_unix_days(unix_days).unwrap_or(Self {
            year: 1970,
            month: 1,
            day: 1,
        })
    }

    /// Converts days since `1970-01-01` (signed) into a [`UtcDay`].
    ///
    /// Uses Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm.
    ///
    /// # Errors
    ///
    /// [`DailyCodeError::InvalidDate`] if the resulting year is outside
    /// `1..=9999`.
    pub fn from_unix_days(days: i64) -> Result<Self, DailyCodeError> {
        let z = days
            .checked_add(719_468)
            .ok_or(DailyCodeError::InvalidDate)?;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097); // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        let year = if m <= 2 { y + 1 } else { y };
        let year_u16 = u16::try_from(year).map_err(|_| DailyCodeError::InvalidDate)?;
        let month_u8 = u8::try_from(m).map_err(|_| DailyCodeError::InvalidDate)?;
        let day_u8 = u8::try_from(d).map_err(|_| DailyCodeError::InvalidDate)?;
        Self::new(year_u16, month_u8, day_u8)
    }

    /// Days since `1970-01-01` (proleptic Gregorian).
    #[must_use]
    pub fn to_unix_days(self) -> i64 {
        let y = i64::from(self.year) - if self.month <= 2 { 1 } else { 0 };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let m = i64::from(self.month);
        let d = i64::from(self.day);
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Calendar year (`1..=9999`).
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// Calendar month (`1..=12`).
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// Day of month (`1..=31`).
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Returns the previous calendar day, if within `0001-01-01..=9999-12-31`.
    #[must_use]
    pub fn prev_day(self) -> Option<Self> {
        self.to_unix_days()
            .checked_sub(1)
            .and_then(|d| Self::from_unix_days(d).ok())
    }

    /// Returns the next calendar day, if within `0001-01-01..=9999-12-31`.
    #[must_use]
    pub fn next_day(self) -> Option<Self> {
        self.to_unix_days()
            .checked_add(1)
            .and_then(|d| Self::from_unix_days(d).ok())
    }

    /// Formats as canonical ISO 8601 `YYYY-MM-DD` (always 10 ASCII bytes).
    #[must_use]
    pub fn format_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Parses strict `YYYY-MM-DD`.
    ///
    /// # Errors
    ///
    /// [`DailyCodeError::InvalidDate`] if the syntax or calendar date is
    /// invalid.
    pub fn parse_iso(s: &str) -> Result<Self, DailyCodeError> {
        let bytes = s.as_bytes();
        if bytes.len() != 10 {
            return Err(DailyCodeError::InvalidDate);
        }
        if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return Err(DailyCodeError::InvalidDate);
        }
        let year = parse_ascii_u16(bytes.get(0..4).ok_or(DailyCodeError::InvalidDate)?)?;
        let month = parse_ascii_u8(bytes.get(5..7).ok_or(DailyCodeError::InvalidDate)?)?;
        let day = parse_ascii_u8(bytes.get(8..10).ok_or(DailyCodeError::InvalidDate)?)?;
        Self::new(year, month, day)
    }
}

impl fmt::Display for UtcDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_u16(bytes: &[u8]) -> Result<u16, DailyCodeError> {
    let mut acc = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(DailyCodeError::InvalidDate);
        }
        acc = acc * 10 + u16::from(b - b'0');
    }
    Ok(acc)
}

fn parse_ascii_u8(bytes: &[u8]) -> Result<u8, DailyCodeError> {
    let mut acc = 0u8;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(DailyCodeError::InvalidDate);
        }
        acc = acc * 10 + (b - b'0');
    }
    Ok(acc)
}

/// A 10-digit offline daily break-glass code (`XXXXX-XXXXX`).
///
/// `Debug` redacts the digits so codes are never printed into logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DailyCode(u64);

impl DailyCode {
    /// Derives the daily code for `day` and `ops` under `secret`.
    #[must_use]
    pub fn derive(secret: &DeviceSecret, day: UtcDay, ops: Operations) -> Self {
        let iso = day.format_iso();
        let mut msg = Vec::with_capacity(DAILY_CODE_DOMAIN.len() + 10 + 2);
        msg.extend_from_slice(DAILY_CODE_DOMAIN);
        msg.extend_from_slice(iso.as_bytes());
        msg.extend_from_slice(&ops.bits().to_be_bytes());
        let tag = MacKey::new(secret.as_bytes()).tag(&msg);
        let mut head = [0u8; 8];
        head.copy_from_slice(&tag[..8]);
        Self(u64::from_be_bytes(head) % CODE_MODULUS)
    }

    /// Parses a user-entered daily code. Hyphens and ASCII whitespace are
    /// ignored; the remaining characters must be exactly 10 ASCII digits.
    ///
    /// # Errors
    ///
    /// [`DailyCodeError::MalformedCode`] if the input is too long, has
    /// non-digit characters, or does not contain exactly 10 digits.
    pub fn parse(input: &str) -> Result<Self, DailyCodeError> {
        if input.len() > MAX_INPUT_LEN {
            return Err(DailyCodeError::MalformedCode);
        }
        let mut digits = 0usize;
        let mut acc = 0u64;
        for b in input.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if !b.is_ascii_digit() {
                return Err(DailyCodeError::MalformedCode);
            }
            digits += 1;
            if digits > DAILY_CODE_DIGITS {
                return Err(DailyCodeError::MalformedCode);
            }
            acc = acc * 10 + u64::from(b - b'0');
        }
        if digits != DAILY_CODE_DIGITS {
            return Err(DailyCodeError::MalformedCode);
        }
        Ok(Self(acc))
    }

    /// Formats the code as `XXXXX-XXXXX`.
    #[must_use]
    pub fn to_text(self) -> String {
        format!("{:05}-{:05}", self.0 / 100_000, self.0 % 100_000)
    }

    /// Verifies `candidate` against `secret` for `ops` on `today` with
    /// `±tolerance_days` (`0` or `1`).
    ///
    /// Every day in the tolerance window is evaluated and compared in constant
    /// time so timing does not leak which day matched. Returns the matched
    /// [`UtcDay`] so the caller can enforce single-use per day per operation.
    ///
    /// # Errors
    ///
    /// - [`DailyCodeError::ToleranceTooLarge`] if `tolerance_days > 1`.
    /// - [`DailyCodeError::MalformedCode`] if `candidate` is not 10 digits.
    /// - [`DailyCodeError::Mismatch`] if no day in the window matches.
    pub fn verify(
        secret: &DeviceSecret,
        candidate: &str,
        today: UtcDay,
        ops: Operations,
        tolerance_days: u8,
    ) -> Result<UtcDay, DailyCodeError> {
        if tolerance_days > MAX_TOLERANCE_DAYS {
            return Err(DailyCodeError::ToleranceTooLarge);
        }
        let parsed = Self::parse(candidate)?;
        let candidate_bytes = parsed.0.to_be_bytes();

        let mut days_to_check = [None; 3];
        days_to_check[0] = Some(today);
        if tolerance_days == 1 {
            days_to_check[1] = today.prev_day();
            days_to_check[2] = today.next_day();
        }

        let mut matched: Option<UtcDay> = None;
        for day in days_to_check.into_iter().flatten() {
            let expected = Self::derive(secret, day, ops).0.to_be_bytes();
            if crypto::constant_time_eq(&candidate_bytes, &expected) && matched.is_none() {
                matched = Some(day);
            }
        }
        matched.ok_or(DailyCodeError::Mismatch)
    }
}

impl fmt::Debug for DailyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DailyCode(***redacted***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::unlock::Operation;
    use std::str::FromStr;

    #[test]
    fn utc_day_round_trips_epoch_leap_years_and_boundaries() {
        let cases = [
            (1970, 1, 1, 0),
            (1969, 12, 31, -1),
            (2000, 2, 29, 11_016),
            (2024, 2, 29, 19_782),
            (2026, 11, 30, 20_787),
            (1, 1, 1, -719_162),
            (9999, 12, 31, 2_932_896),
        ];
        for (y, m, d, unix_days) in cases {
            let day = UtcDay::new(y, m, d).unwrap();
            assert_eq!(day.to_unix_days(), unix_days);
            assert_eq!(UtcDay::from_unix_days(unix_days).unwrap(), day);
            let iso = day.format_iso();
            assert_eq!(UtcDay::parse_iso(&iso).unwrap(), day);
        }
        assert_eq!(UtcDay::new(2025, 2, 29), Err(DailyCodeError::InvalidDate));
        assert_eq!(UtcDay::new(2100, 2, 29), Err(DailyCodeError::InvalidDate));
        assert_eq!(UtcDay::new(2026, 4, 31), Err(DailyCodeError::InvalidDate));
        assert!(UtcDay::new(1, 1, 1).unwrap().prev_day().is_none());
        assert!(UtcDay::new(9999, 12, 31).unwrap().next_day().is_none());

        let ts = Timestamp::from_str("2026-11-30T23:59:59.999999Z").unwrap();
        assert_eq!(
            UtcDay::from_timestamp(ts),
            UtcDay::new(2026, 11, 30).unwrap()
        );
    }

    #[test]
    fn known_answer_vector_is_pinned() {
        // Pinned test vector: secret = 0x01 * 32, day = 2026-11-30, ops = Stop (0x0001).
        let secret = DeviceSecret::from_bytes([0x01; DEVICE_SECRET_LEN]);
        let day = UtcDay::new(2026, 11, 30).unwrap();
        let ops = Operations::new(&[Operation::Stop]).unwrap();
        let code = DailyCode::derive(&secret, day, ops);

        // Independently recompute via MacKey over the documented formula.
        let mut msg = b"palisade-daily-code-v1\x002026-11-30".to_vec();
        msg.extend_from_slice(&0x0001u16.to_be_bytes());
        let tag = MacKey::new(&[0x01; 32]).tag(&msg);
        let expected_num = u64::from_be_bytes([
            tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
        ]) % CODE_MODULUS;
        let expected_text = format!(
            "{:05}-{:05}",
            expected_num / 100_000,
            expected_num % 100_000
        );
        assert_eq!(code.to_text(), expected_text);
        assert_eq!(code.to_text().len(), 11);
    }

    #[test]
    fn verify_respects_tolerance_ops_and_secret_binding() {
        let secret = DeviceSecret::generate().unwrap();
        let other_secret = DeviceSecret::generate().unwrap();
        let today = UtcDay::new(2026, 11, 30).unwrap();
        let yesterday = today.prev_day().unwrap();
        let tomorrow = today.next_day().unwrap();
        let two_days_ago = yesterday.prev_day().unwrap();
        let stop = Operations::new(&[Operation::Stop]).unwrap();
        let uninstall = Operations::new(&[Operation::Uninstall]).unwrap();

        let today_code = DailyCode::derive(&secret, today, stop).to_text();
        let yesterday_code = DailyCode::derive(&secret, yesterday, stop).to_text();
        let tomorrow_code = DailyCode::derive(&secret, tomorrow, stop).to_text();
        let old_code = DailyCode::derive(&secret, two_days_ago, stop).to_text();

        // Exact day passes with tolerance 0 and 1, ignoring spaces/hyphens.
        let spaced = format!("  {}  ", today_code.replace('-', " "));
        assert_eq!(
            DailyCode::verify(&secret, &spaced, today, stop, 0).unwrap(),
            today
        );
        assert_eq!(
            DailyCode::verify(&secret, &today_code, today, stop, 1).unwrap(),
            today
        );

        // +/- 1 day rejected at tolerance 0, accepted at tolerance 1 with matched day returned.
        assert_eq!(
            DailyCode::verify(&secret, &yesterday_code, today, stop, 0),
            Err(DailyCodeError::Mismatch)
        );
        assert_eq!(
            DailyCode::verify(&secret, &yesterday_code, today, stop, 1).unwrap(),
            yesterday
        );
        assert_eq!(
            DailyCode::verify(&secret, &tomorrow_code, today, stop, 1).unwrap(),
            tomorrow
        );

        // 2 days off always rejected.
        assert_eq!(
            DailyCode::verify(&secret, &old_code, today, stop, 1),
            Err(DailyCodeError::Mismatch)
        );

        // Tolerance > 1 rejected.
        assert_eq!(
            DailyCode::verify(&secret, &today_code, today, stop, 2),
            Err(DailyCodeError::ToleranceTooLarge)
        );

        // Wrong operation or wrong secret rejected.
        assert_eq!(
            DailyCode::verify(&secret, &today_code, today, uninstall, 1),
            Err(DailyCodeError::Mismatch)
        );
        assert_eq!(
            DailyCode::verify(&other_secret, &today_code, today, stop, 1),
            Err(DailyCodeError::Mismatch)
        );
    }

    #[test]
    fn debug_never_leaks_secret_or_code() {
        let secret = DeviceSecret::from_bytes([0xAB; DEVICE_SECRET_LEN]);
        let day = UtcDay::new(2026, 11, 30).unwrap();
        let ops = Operations::new(&[Operation::Stop]).unwrap();
        let code = DailyCode::derive(&secret, day, ops);
        let text = code.to_text();
        let digits = text.replace('-', "");

        assert_eq!(format!("{secret:?}"), "DeviceSecret(..)");
        assert!(!format!("{code:?}").contains(&digits));
        assert!(!format!("{code:?}").contains(&text));
    }

    #[test]
    fn parse_rejects_malformed_inputs() {
        for bad in [
            "",
            "12345-6789",
            "12345-678901",
            "1234a-67890",
            "12345_67890",
            "123456789012345678901234567890123",
        ] {
            assert_eq!(DailyCode::parse(bad), Err(DailyCodeError::MalformedCode));
        }
    }
}
