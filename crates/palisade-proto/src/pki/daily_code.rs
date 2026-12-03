//! Offline rotating daily break-glass codes (#222, mechanism C).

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

crate::impl_display_error!(DailyCodeError {
    Self::RandomFailed => "secure random generation failed",
    Self::InvalidDate => "invalid UTC calendar date",
    Self::MalformedCode => "daily code must contain exactly 10 decimal digits",
    Self::ToleranceTooLarge => "daily code tolerance must be 0 or 1 days",
    Self::Mismatch => "daily code did not verify",
});

/// A per-device 256-bit secret for deriving offline daily codes (#222 C).
#[derive(Clone)]
pub struct DeviceSecret(Zeroizing<[u8; DEVICE_SECRET_LEN]>);

impl DeviceSecret {
    /// Generates a fresh 256-bit secret from the OS CSPRNG.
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

    /// Exposes the raw 32-byte key material.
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
    pub const fn new(year: u16, month: u8, day: u8) -> Result<Self, DailyCodeError> {
        if year == 0
            || year > 9999
            || month == 0
            || month > 12
            || day == 0
            || day > palisade_core::time::days_in_month(year as i64, month)
        {
            return Err(DailyCodeError::InvalidDate);
        }
        Ok(Self { year, month, day })
    }

    /// Extracts the UTC calendar day of a [`Timestamp`].
    #[must_use]
    pub fn from_timestamp(ts: Timestamp) -> Self {
        Self::from_unix_days(ts.unix_micros().div_euclid(MICROS_PER_DAY)).unwrap_or(Self {
            year: 1970,
            month: 1,
            day: 1,
        })
    }

    /// Converts days since `1970-01-01` (signed) into a [`UtcDay`].
    pub fn from_unix_days(days: i64) -> Result<Self, DailyCodeError> {
        days.checked_add(719_468)
            .ok_or(DailyCodeError::InvalidDate)?;
        let (year, month, day) = palisade_core::time::civil_from_days(days);
        Self::new(
            u16::try_from(year).map_err(|_| DailyCodeError::InvalidDate)?,
            month,
            day,
        )
    }

    /// Days since `1970-01-01` (proleptic Gregorian).
    #[must_use]
    pub fn to_unix_days(self) -> i64 {
        palisade_core::time::days_from_civil(i64::from(self.year), self.month, self.day)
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
    pub fn parse_iso(s: &str) -> Result<Self, DailyCodeError> {
        let b = s.as_bytes();
        if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
            return Err(DailyCodeError::InvalidDate);
        }
        let num = |range: std::ops::Range<usize>| -> Result<u16, DailyCodeError> {
            let slice = b.get(range).ok_or(DailyCodeError::InvalidDate)?;
            slice.iter().try_fold(0u16, |acc, &c| {
                c.is_ascii_digit()
                    .then(|| acc * 10 + u16::from(c - b'0'))
                    .ok_or(DailyCodeError::InvalidDate)
            })
        };
        let byte = |range| u8::try_from(num(range)?).map_err(|_| DailyCodeError::InvalidDate);
        Self::new(num(0..4)?, byte(5..7)?, byte(8..10)?)
    }
}

impl fmt::Display for UtcDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// A 10-digit offline daily break-glass code (`XXXXX-XXXXX`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DailyCode(u64);

impl DailyCode {
    /// Derives the daily code for `day` and `ops` under `secret`.
    #[must_use]
    pub fn derive(secret: &DeviceSecret, day: UtcDay, ops: Operations) -> Self {
        let iso = day.format_iso();
        let mut msg = Vec::with_capacity(DAILY_CODE_DOMAIN.len() + 12);
        msg.extend_from_slice(DAILY_CODE_DOMAIN);
        msg.extend_from_slice(iso.as_bytes());
        msg.extend_from_slice(&ops.bits().to_be_bytes());
        let tag = MacKey::new(secret.as_bytes()).tag(&msg);
        let mut head = [0u8; 8];
        head.copy_from_slice(&tag[..8]);
        Self(u64::from_be_bytes(head) % CODE_MODULUS)
    }

    /// Parses a user-entered daily code.
    pub fn parse(input: &str) -> Result<Self, DailyCodeError> {
        if input.len() > MAX_INPUT_LEN {
            return Err(DailyCodeError::MalformedCode);
        }
        let (mut digits, mut acc) = (0usize, 0u64);
        for b in input.bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if !b.is_ascii_digit() || digits == DAILY_CODE_DIGITS {
                return Err(DailyCodeError::MalformedCode);
            }
            digits += 1;
            acc = acc * 10 + u64::from(b - b'0');
        }
        (digits == DAILY_CODE_DIGITS)
            .then_some(Self(acc))
            .ok_or(DailyCodeError::MalformedCode)
    }

    /// Formats the code as `XXXXX-XXXXX`.
    #[must_use]
    pub fn to_text(self) -> String {
        format!("{:05}-{:05}", self.0 / 100_000, self.0 % 100_000)
    }

    /// Verifies `candidate` against `secret` for `ops` on `today` with `±tolerance_days` (`0` or `1`).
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
        let candidate_bytes = Self::parse(candidate)?.0.to_be_bytes();
        let days = [
            Some(today),
            (tolerance_days == 1).then(|| today.prev_day()).flatten(),
            (tolerance_days == 1).then(|| today.next_day()).flatten(),
        ];
        let mut matched = None;
        for day in days.into_iter().flatten() {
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
        for (y, m, d, unix_days) in [
            (1970, 1, 1, 0),
            (1969, 12, 31, -1),
            (2000, 2, 29, 11_016),
            (2024, 2, 29, 19_782),
            (2026, 11, 30, 20_787),
            (1, 1, 1, -719_162),
            (9999, 12, 31, 2_932_896),
        ] {
            let day = UtcDay::new(y, m, d).unwrap();
            assert_eq!(day.to_unix_days(), unix_days);
            assert_eq!(UtcDay::from_unix_days(unix_days).unwrap(), day);
            assert_eq!(UtcDay::parse_iso(&day.format_iso()).unwrap(), day);
        }
        for (y, m, d) in [(2025, 2, 29), (2100, 2, 29), (2026, 4, 31)] {
            assert_eq!(UtcDay::new(y, m, d), Err(DailyCodeError::InvalidDate));
        }
        assert!(UtcDay::new(1, 1, 1).unwrap().prev_day().is_none());
        assert!(UtcDay::new(9999, 12, 31).unwrap().next_day().is_none());
        let ts = Timestamp::from_str("2026-11-30T23:59:59.999999Z").unwrap();
        assert_eq!(
            UtcDay::from_timestamp(ts),
            UtcDay::new(2026, 11, 30).unwrap()
        );
    }

    #[test]
    fn known_answer_vector_and_redaction() {
        let secret = DeviceSecret::from_bytes([0x01; DEVICE_SECRET_LEN]);
        let day = UtcDay::new(2026, 11, 30).unwrap();
        let ops = Operations::new(&[Operation::Stop]).unwrap();
        let code = DailyCode::derive(&secret, day, ops);
        let mut msg = b"palisade-daily-code-v1\x002026-11-30".to_vec();
        msg.extend_from_slice(&0x0001u16.to_be_bytes());
        let tag = MacKey::new(&[0x01; 32]).tag(&msg);
        let n = u64::from_be_bytes([
            tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7],
        ]) % CODE_MODULUS;
        let text = code.to_text();
        assert_eq!(text, format!("{:05}-{:05}", n / 100_000, n % 100_000));
        assert_eq!(text.len(), 11);
        assert_eq!(format!("{secret:?}"), "DeviceSecret(..)");
        assert!(
            !format!("{code:?}").contains(&text.replace('-', ""))
                && !format!("{code:?}").contains(&text)
        );
    }

    #[test]
    fn verify_and_parse_rules() {
        let (secret, other) = (
            DeviceSecret::generate().unwrap(),
            DeviceSecret::generate().unwrap(),
        );
        let today = UtcDay::new(2026, 11, 30).unwrap();
        let (yesterday, tomorrow) = (today.prev_day().unwrap(), today.next_day().unwrap());
        let old = yesterday.prev_day().unwrap();
        let stop = Operations::new(&[Operation::Stop]).unwrap();
        let uninstall = Operations::new(&[Operation::Uninstall]).unwrap();
        let c = |d| DailyCode::derive(&secret, d, stop).to_text();
        let (ct, cy, cm, co) = (c(today), c(yesterday), c(tomorrow), c(old));

        let spaced = format!("  {}  ", ct.replace('-', " "));
        assert_eq!(
            DailyCode::verify(&secret, &spaced, today, stop, 0).unwrap(),
            today
        );
        assert_eq!(
            DailyCode::verify(&secret, &ct, today, stop, 1).unwrap(),
            today
        );
        assert_eq!(
            DailyCode::verify(&secret, &cy, today, stop, 0),
            Err(DailyCodeError::Mismatch)
        );
        assert_eq!(
            DailyCode::verify(&secret, &cy, today, stop, 1).unwrap(),
            yesterday
        );
        assert_eq!(
            DailyCode::verify(&secret, &cm, today, stop, 1).unwrap(),
            tomorrow
        );
        assert_eq!(
            DailyCode::verify(&secret, &co, today, stop, 1),
            Err(DailyCodeError::Mismatch)
        );
        assert_eq!(
            DailyCode::verify(&secret, &ct, today, stop, 2),
            Err(DailyCodeError::ToleranceTooLarge)
        );
        assert_eq!(
            DailyCode::verify(&secret, &ct, today, uninstall, 1),
            Err(DailyCodeError::Mismatch)
        );
        assert_eq!(
            DailyCode::verify(&other, &ct, today, stop, 1),
            Err(DailyCodeError::Mismatch)
        );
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
