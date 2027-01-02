//! Console authentication, Argon2id password hashing, RFC 6238 TOTP MFA,
//! 256-bit hashed sessions, CSRF double-submit protection, lockout throttling,
//! and unified principal resolution (#130, #229).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::PoisonError;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use palisade_proto::events::Uuid7;
use palisade_proto::pki::qr::QrCode;
use ring::rand::{SecureRandom as _, SystemRandom};

/// Constant-time byte-slice equality check without early exit.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::audit::{ActorKind, AuditChannel, AuthMethod, hex_encode};
use super::rbac::PermSet;

/// Cookie name for the HttpOnly session token (`__Host-` prefix per #229).
pub const SESSION_COOKIE_NAME: &str = "__Host-palisade_session";
/// Cookie name for the double-submit CSRF token.
pub const CSRF_COOKIE_NAME: &str = "__Host-palisade_csrf";
/// Request header carrying the double-submit CSRF token.
pub const CSRF_HEADER_NAME: &str = "x-palisade-csrf";

/// Minimum password length per NIST SP 800-63B and #130 / #229.
pub const MIN_PASSWORD_LEN: usize = 14;
/// Maximum password length per #229.
pub const MAX_PASSWORD_LEN: usize = 128;
/// Hard byte cap accepted before invoking Argon2id, preventing CPU/memory DoS
/// from oversized login or step-up payloads.
pub const MAX_PASSWORD_INPUT_BYTES: usize = 1024;
/// Grace period after session expiry or revocation before the record is
/// permanently pruned from the in-memory session maps.
pub const SESSION_PRUNE_GRACE_SECS: i64 = 3600;
/// Maximum concurrent Argon2id hashes/verifications allowed per [`AuthStore`].
const MAX_CONCURRENT_PASSWORD_HASHES: usize = 8;
/// Session map size threshold that triggers opportunistic expired-session pruning.
const AUTO_PRUNE_SESSION_THRESHOLD: usize = 1024;

/// Default per-username failure threshold inside [`LOCKOUT_WINDOW_SECS`].
pub const MAX_USER_FAILURES: usize = 10;
/// Default per-IP failure threshold inside [`LOCKOUT_WINDOW_SECS`].
pub const MAX_IP_FAILURES: usize = 30;
/// Failure tracking sliding window in seconds (3 minutes).
pub const LOCKOUT_WINDOW_SECS: i64 = 180;
/// Base lockout duration in seconds (15 minutes).
pub const BASE_LOCKOUT_SECS: i64 = 900;
/// Maximum exponential lockout cap in seconds (4 hours).
pub const MAX_LOCKOUT_SECS: i64 = 14_400;

/// Default session idle timeout (30 minutes).
pub const DEFAULT_IDLE_TIMEOUT_SECS: i64 = 30 * 60;
/// Default session absolute timeout (12 hours).
pub const DEFAULT_ABSOLUTE_TIMEOUT_SECS: i64 = 12 * 3600;
/// Default step-up re-authentication window (5 minutes).
pub const DEFAULT_STEP_UP_WINDOW_SECS: i64 = 5 * 60;

/// Offline breached-password SHA-256 prefix check list (lowercase passwords).
const BREACHED_PASSWORDS: &[&str] = &[
    "password123456",
    "12345678901234",
    "qwertyuiopasdf",
    "correcthorsebatterystaple",
    "letmeinletmein",
    "adminadminadmin",
    "palisadepassword",
    "changemechangeme",
    "welcome1234567",
    "iloveyouiloveyou",
];

/// Argon2id parameters (#130: defaults `m=64 MiB, t=3, p=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (default 65,536 = 64 MiB).
    pub memory_kib: u32,
    /// Time cost / iterations (default 3).
    pub iterations: u32,
    /// Parallelism lanes (default 1).
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }
}

impl Argon2Params {
    /// Lightweight Argon2id parameters for unit and HTTP integration tests.
    #[must_use]
    pub const fn for_tests() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Password policy validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordPolicyError {
    /// Password is shorter than the configured minimum.
    TooShort {
        /// Minimum required length.
        min: usize,
    },
    /// Password exceeds the 128-character upper bound.
    TooLong {
        /// Maximum allowed length.
        max: usize,
    },
    /// Password appears in the offline breached-password list.
    Breached,
    /// Password matches one of the user's recent passwords.
    Reused,
    /// Password is missing a character class required by tenant policy.
    MissingCharacterClass(&'static str),
}

impl std::fmt::Display for PasswordPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort { min } => write!(f, "password must be at least {min} characters long"),
            Self::TooLong { max } => write!(f, "password must be at most {max} characters long"),
            Self::Breached => f.write_str("password appears in a known breach list"),
            Self::Reused => f.write_str("password was used recently; choose a new one"),
            Self::MissingCharacterClass(cls) => write!(f, "password must include {cls}"),
        }
    }
}

/// Effective password policy rules enforced on account creation and rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordRequirements {
    /// Minimum character count (floored at 12; default [`MIN_PASSWORD_LEN`]).
    pub min_length: usize,
    /// Require at least one uppercase letter.
    pub require_uppercase: bool,
    /// Require at least one lowercase letter.
    pub require_lowercase: bool,
    /// Require at least one ASCII decimal digit.
    pub require_digit: bool,
    /// Require at least one non-alphanumeric symbol.
    pub require_symbol: bool,
    /// Number of prior password hashes retained to reject reuse.
    pub history_depth: usize,
}

impl Default for PasswordRequirements {
    fn default() -> Self {
        Self {
            min_length: MIN_PASSWORD_LEN,
            require_uppercase: false,
            require_lowercase: false,
            require_digit: false,
            require_symbol: false,
            history_depth: 5,
        }
    }
}

/// Validates a candidate password against NIST SP 800-63B / #130 / #229 rules.
pub fn validate_password_policy(password: &str, min_len: usize) -> Result<(), PasswordPolicyError> {
    validate_password_with_requirements(
        password,
        PasswordRequirements {
            min_length: min_len.max(MIN_PASSWORD_LEN),
            ..PasswordRequirements::default()
        },
    )
}

/// Validates a candidate password against explicit tenant [`PasswordRequirements`].
pub fn validate_password_with_requirements(
    password: &str,
    reqs: PasswordRequirements,
) -> Result<(), PasswordPolicyError> {
    let min = reqs.min_length.max(12);
    let len = password.chars().count();
    if len < min {
        return Err(PasswordPolicyError::TooShort { min });
    }
    if len > MAX_PASSWORD_LEN {
        return Err(PasswordPolicyError::TooLong {
            max: MAX_PASSWORD_LEN,
        });
    }
    let lowered = password.to_ascii_lowercase();
    if BREACHED_PASSWORDS.iter().any(|b| *b == lowered) {
        return Err(PasswordPolicyError::Breached);
    }
    if reqs.require_uppercase && !password.chars().any(char::is_uppercase) {
        return Err(PasswordPolicyError::MissingCharacterClass(
            "at least one uppercase letter",
        ));
    }
    if reqs.require_lowercase && !password.chars().any(char::is_lowercase) {
        return Err(PasswordPolicyError::MissingCharacterClass(
            "at least one lowercase letter",
        ));
    }
    if reqs.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
        return Err(PasswordPolicyError::MissingCharacterClass(
            "at least one digit",
        ));
    }
    if reqs.require_symbol && !password.chars().any(|c| !c.is_alphanumeric()) {
        return Err(PasswordPolicyError::MissingCharacterClass(
            "at least one symbol",
        ));
    }
    Ok(())
}

/// Generates `N` cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], &'static str> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| "system CSPRNG failed")?;
    Ok(out)
}

/// Generates a 256-bit URL-safe random token (base64url no-pad, 43 chars).
pub fn random_token_256() -> Result<String, &'static str> {
    let bytes = random_bytes::<32>()?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Computes lowercase hex SHA-256 digest of a UTF-8 string.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex_encode(&digest)
}

/// Hashes `password` with Argon2id and encodes it as a PHC string:
/// `$argon2id$v=19$m=<kib>,t=<iters>,p=<lanes>$<salt_b64>$<hash_b64>`.
pub fn hash_password(password: &str, params: Argon2Params) -> Result<String, &'static str> {
    let salt = random_bytes::<16>()?;
    hash_password_with_salt(password, &salt, params)
}

fn hash_password_with_salt(
    password: &str,
    salt: &[u8],
    params: Argon2Params,
) -> Result<String, &'static str> {
    if password.len() > MAX_PASSWORD_INPUT_BYTES {
        return Err("password exceeds maximum allowed byte length");
    }
    let a2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| "invalid argon2id parameters")?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params)
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|_| "argon2id hashing failed")?;
    let salt_b64 = STANDARD_NO_PAD.encode(salt);
    let hash_b64 = STANDARD_NO_PAD.encode(out);
    Ok(format!(
        "$argon2id$v=19$m={},t={},p={}${salt_b64}${hash_b64}",
        params.memory_kib, params.iterations, params.parallelism
    ))
}

struct ParsedPhc {
    params: Argon2Params,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

fn parse_phc(encoded: &str) -> Option<ParsedPhc> {
    let parts: Vec<&str> = encoded.split('$').collect();
    // "", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash
    if parts.len() != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
        return None;
    }
    let mut m = None;
    let mut t = None;
    let mut p = None;
    for kv in parts[3].split(',') {
        let (k, v) = kv.split_once('=')?;
        let val = v.parse::<u32>().ok()?;
        match k {
            "m" => m = Some(val),
            "t" => t = Some(val),
            "p" => p = Some(val),
            _ => return None,
        }
    }
    let salt = STANDARD_NO_PAD.decode(parts[4]).ok()?;
    let hash = STANDARD_NO_PAD.decode(parts[5]).ok()?;
    Some(ParsedPhc {
        params: Argon2Params {
            memory_kib: m?,
            iterations: t?,
            parallelism: p?,
        },
        salt,
        hash,
    })
}

/// Verifies `password` against a PHC-encoded Argon2id hash in constant time.
#[must_use]
pub fn verify_password(password: &str, encoded: &str) -> bool {
    if password.len() > MAX_PASSWORD_INPUT_BYTES {
        return false;
    }
    let Some(parsed) = parse_phc(encoded) else {
        return false;
    };
    let Ok(a2_params) = Params::new(
        parsed.params.memory_kib,
        parsed.params.iterations,
        parsed.params.parallelism,
        Some(parsed.hash.len()),
    ) else {
        return false;
    };
    let mut derived = vec![0u8; parsed.hash.len()];
    if Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params)
        .hash_password_into(password.as_bytes(), &parsed.salt, &mut derived)
        .is_err()
    {
        return false;
    }
    ct_eq(&derived, &parsed.hash)
}

/// Returns `true` if `encoded` was computed with weaker or different parameters
/// than `target` and should be upgraded on successful login (#130).
#[must_use]
pub fn needs_rehash(encoded: &str, target: Argon2Params) -> bool {
    parse_phc(encoded).is_none_or(|p| p.params != target)
}

// ============================================================================
// Pure-Rust RFC 6238 TOTP & Base32 (#130, #229)
// ============================================================================

/// HMAC algorithm used for RFC 6238 TOTP.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TotpAlgorithm {
    /// RFC 6238 default HMAC-SHA1 (universal authenticator compatibility).
    #[default]
    Sha1,
    /// Optional HMAC-SHA256.
    Sha256,
}

impl TotpAlgorithm {
    /// Label used in `otpauth://` URIs.
    #[must_use]
    pub const fn uri_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
        }
    }
}

/// Computes an RFC 6238 TOTP numeric code (6 or 8 digits) for `secret` at
/// `unix_secs`.
#[must_use]
pub fn totp_code(
    secret: &[u8],
    unix_secs: u64,
    period: u64,
    digits: u32,
    alg: TotpAlgorithm,
) -> u32 {
    let step = unix_secs / period.max(1);
    hotp_code(secret, step, digits, alg)
}

/// Computes an RFC 4226 HOTP code for `counter`.
#[must_use]
pub fn hotp_code(secret: &[u8], counter: u64, digits: u32, alg: TotpAlgorithm) -> u32 {
    let msg = counter.to_be_bytes();
    let digest: Vec<u8> = match alg {
        TotpAlgorithm::Sha1 => {
            type HmacSha1 = Hmac<Sha1>;
            let Ok(mut mac) = HmacSha1::new_from_slice(secret) else {
                return 0;
            };
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            type HmacSha256 = Hmac<Sha256>;
            let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
                return 0;
            };
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    };
    let Some(&last) = digest.last() else {
        return 0;
    };
    let offset = usize::from(last & 0x0f);
    let Some(slice) = digest.get(offset..offset + 4) else {
        return 0;
    };
    let bin_code = (u32::from(slice[0] & 0x7f) << 24)
        | (u32::from(slice[1]) << 16)
        | (u32::from(slice[2]) << 8)
        | u32::from(slice[3]);
    let modulo = 10_u32.saturating_pow(digits.min(9));
    if modulo == 0 { 0 } else { bin_code % modulo }
}

/// Verifies a 6-digit TOTP code with ±`skew_steps` (default ±1) and replay
/// rejection against `last_used_step`. Returns the accepted time step on
/// success.
#[must_use]
pub fn verify_totp(
    secret: &[u8],
    code: &str,
    now_secs: u64,
    period: u64,
    skew_steps: u64,
    last_used_step: Option<u64>,
    alg: TotpAlgorithm,
) -> Option<u64> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = now_secs / period.max(1);
    let min_step = current_step.saturating_sub(skew_steps);
    let max_step = current_step.saturating_add(skew_steps);
    for step in min_step..=max_step {
        if last_used_step.is_some_and(|prev| step <= prev) {
            continue;
        }
        let expected = format!("{:06}", hotp_code(secret, step, 6, alg));
        if ct_eq(expected.as_bytes(), trimmed.as_bytes()) {
            return Some(step);
        }
    }
    None
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 unpadded Base32 encoding for TOTP secrets.
#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((buffer >> bits) & 0x1f).unwrap_or(0);
            if let Some(&ch) = BASE32_ALPHABET.get(idx) {
                out.push(char::from(ch));
            }
        }
    }
    if bits > 0 {
        let idx = usize::try_from((buffer << (5 - bits)) & 0x1f).unwrap_or(0);
        if let Some(&ch) = BASE32_ALPHABET.get(idx) {
            out.push(char::from(ch));
        }
    }
    out
}

/// RFC 4648 Base32 decoding (case-insensitive, ignores spaces/hyphens/`=`).
#[must_use]
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.bytes() {
        if matches!(ch, b' ' | b'-' | b'=') {
            continue;
        }
        let val = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => ch.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// Builds a standard `otpauth://totp/` enrolment URI.
#[must_use]
pub fn build_otpauth_uri(
    issuer: &str,
    account: &str,
    secret_base32: &str,
    alg: TotpAlgorithm,
) -> String {
    let enc_issuer: String = form_urlencoded::byte_serialize(issuer.as_bytes()).collect();
    let enc_account: String = form_urlencoded::byte_serialize(account.as_bytes()).collect();
    format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={secret_base32}&issuer={enc_issuer}&algorithm={}&digits=6&period=30",
        alg.uri_name()
    )
}

/// Renders a Unicode QR code for an `otpauth://` URI via
/// [`palisade_proto::pki::qr::QrCode`].
pub fn render_totp_qr(otpauth_uri: &str) -> Result<String, String> {
    let qr = QrCode::encode_text(otpauth_uri).map_err(|e| e.to_string())?;
    Ok(qr.render_unicode(false))
}

/// Generates 10 single-use recovery codes (`XXXX-XXXX-XXXX`) and their SHA-256
/// hashes.
pub fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), &'static str> {
    const CHARS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut plain = Vec::with_capacity(10);
    let mut hashes = Vec::with_capacity(10);
    for _ in 0..10 {
        let raw = random_bytes::<12>()?;
        let mut code = String::with_capacity(14);
        for (i, &b) in raw.iter().enumerate() {
            if i == 4 || i == 8 {
                code.push('-');
            }
            let idx = usize::from(b & 0x1f);
            code.push(char::from(CHARS[idx]));
        }
        hashes.push(sha256_hex(&code));
        plain.push(code);
    }
    Ok((plain, hashes))
}

// ============================================================================
// Session IP Binding & Cookies (#130, #229)
// ============================================================================

/// How tightly a session is bound to the client IP address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionIpBinding {
    /// Do not reject session on IP changes.
    #[default]
    Off,
    /// Client IP must match the session's original IP exactly.
    Exact,
    /// Client IP must stay within the same IPv4 `/24` or IPv6 `/64`.
    Subnet,
}

/// Checks whether `current_ip` satisfies `mode` against `bound_ip`.
#[must_use]
pub fn ip_matches_binding(mode: SessionIpBinding, bound_ip: &str, current_ip: &str) -> bool {
    match mode {
        SessionIpBinding::Off => true,
        SessionIpBinding::Exact => bound_ip == current_ip,
        SessionIpBinding::Subnet => {
            match (bound_ip.parse::<IpAddr>(), current_ip.parse::<IpAddr>()) {
                (Ok(IpAddr::V4(a)), Ok(IpAddr::V4(b))) => a.octets()[..3] == b.octets()[..3],
                (Ok(IpAddr::V6(a)), Ok(IpAddr::V6(b))) => a.octets()[..8] == b.octets()[..8],
                _ => bound_ip == current_ip,
            }
        }
    }
}

/// Formats the `Set-Cookie` header value for the `__Host-palisade_session`
/// cookie (`Secure; HttpOnly; SameSite=Strict; Path=/`).
#[must_use]
pub fn format_session_cookie(raw_token: &str, max_age_secs: i64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={raw_token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        max_age_secs.max(0)
    )
}

/// Formats the `Set-Cookie` header value for the `__Host-palisade_csrf`
/// double-submit cookie (readable by JS on same origin, `Secure; SameSite=Strict`).
#[must_use]
pub fn format_csrf_cookie(raw_csrf: &str, max_age_secs: i64) -> String {
    format!(
        "{CSRF_COOKIE_NAME}={raw_csrf}; Path=/; Secure; SameSite=Strict; Max-Age={}",
        max_age_secs.max(0)
    )
}

/// Formats a clearing `Set-Cookie` header for logout.
#[must_use]
pub fn clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
}

/// Extracts a named cookie value from an HTTP `Cookie` header.
#[must_use]
pub fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            return Some(v.trim());
        }
    }
    None
}

/// Extracts a named cookie across all `Cookie` request headers, supporting
/// HTTP/2 cookie crumbing (RFC 9113 §8.2.3) where proxies and browsers split
/// multiple cookies across separate `cookie` header frames.
#[must_use]
pub fn extract_cookie_from_headers<'a>(
    headers: &'a axum::http::HeaderMap,
    name: &str,
) -> Option<&'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| extract_cookie(raw, name))
}

// ============================================================================
// Accounts, MFA, Sessions, Lockout & Principal (#130, #229)
// ============================================================================

/// Status of a local console user account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    /// Active account.
    Active,
    /// Disabled by admin or 45-day inactivity policy (ISM-1648).
    Disabled,
    /// Temporarily locked.
    Locked,
}

/// Stored local user account (password hash is never serialized to API DTOs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserAccount {
    /// User UUIDv7.
    pub id: String,
    /// Home tenant ID.
    pub tenant_id: String,
    /// Display username.
    pub username: String,
    /// Lowercased username for case-insensitive uniqueness.
    pub username_norm: String,
    /// Email address.
    pub email: String,
    /// Human-readable display name.
    pub display_name: String,
    /// PHC Argon2id password hash.
    pub password_hash: String,
    /// Account status.
    pub status: AccountStatus,
    /// Designated break-glass account (allowed in `sso_only` mode).
    pub is_break_glass: bool,
    /// Hosting instance operator subject to tenant `support_access` dial.
    pub is_instance_operator: bool,
    /// Whether the user must rotate password on next login.
    pub force_password_change: bool,
    /// Recent password hashes for password history enforcement.
    pub password_history: Vec<String>,
    /// Last successful login time (epoch seconds).
    pub last_login_secs: Option<i64>,
    /// Optional account expiry time (epoch seconds).
    pub expires_at_secs: Option<i64>,
    /// Revision counter.
    pub revision: i64,
}

/// Public summary of a user account (never exposes `password_hash`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct UserSummary {
    /// User UUIDv7.
    pub id: String,
    /// Home tenant ID.
    pub tenant_id: String,
    /// Username.
    pub username: String,
    /// Email address.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Status.
    pub status: AccountStatus,
    /// Break-glass flag.
    pub is_break_glass: bool,
    /// Instance operator flag.
    pub is_instance_operator: bool,
    /// Whether TOTP MFA is enabled and verified.
    pub mfa_enabled: bool,
    /// Last login timestamp (epoch seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_login_secs: Option<i64>,
    /// Revision.
    pub revision: i64,
}

/// Stored TOTP MFA factor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaFactor {
    /// Factor UUIDv7.
    pub id: String,
    /// Owning user ID.
    pub user_id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Label.
    pub label: String,
    /// HMAC algorithm.
    pub algorithm: TotpAlgorithm,
    /// Raw secret bytes.
    pub secret_bytes: Vec<u8>,
    /// SHA-256 hashes of remaining single-use recovery codes.
    pub recovery_code_hashes: Vec<String>,
    /// Verified by confirming a live TOTP code.
    pub verified: bool,
    /// Active flag.
    pub enabled: bool,
    /// Highest consumed TOTP step to prevent replay.
    pub last_used_step: Option<u64>,
}

/// Response returned once on MFA enrolment (`POST /api/v1/auth/mfa/enrol`).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct MfaEnrolResponse {
    /// Factor ID.
    pub factor_id: String,
    /// Base32-encoded TOTP secret (shown once).
    pub secret_base32: String,
    /// `otpauth://` provisioning URI.
    pub otpauth_uri: String,
    /// Deterministic Unicode QR code rendered by `palisade_proto::pki::qr`.
    pub qr_unicode: String,
    /// 10 single-use recovery codes (shown once).
    pub recovery_codes: Vec<String>,
}

/// Server-side session record (only SHA-256 hashes of tokens are stored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Session UUIDv7.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Authenticated user ID.
    pub user_id: String,
    /// SHA-256 hex digest of the raw `__Host-palisade_session` cookie value.
    pub token_hash: String,
    /// SHA-256 hex digest of the raw `__Host-palisade_csrf` cookie value.
    pub csrf_token_hash: String,
    /// Authentication method (`password`, `password+totp`, etc.).
    pub auth_method: AuthMethod,
    /// Time of last primary/step-up authentication (epoch seconds).
    pub auth_time_secs: i64,
    /// Last activity time (epoch seconds).
    pub last_active_secs: i64,
    /// Idle expiry timestamp (epoch seconds).
    pub idle_expires_secs: i64,
    /// Absolute expiry timestamp (epoch seconds).
    pub absolute_expires_secs: i64,
    /// Client IP bound at creation.
    pub client_ip: String,
    /// SHA-256 digest of User-Agent header.
    pub user_agent_hash: String,
    /// Revocation timestamp, if revoked.
    pub revoked_at_secs: Option<i64>,
}

/// Non-secret session summary for the Active Sessions view.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionSummary {
    /// Session ID.
    pub id: String,
    /// User ID.
    pub user_id: String,
    /// Auth method.
    pub auth_method: String,
    /// Last primary auth time (epoch seconds).
    pub auth_time_secs: i64,
    /// Last activity time (epoch seconds).
    pub last_active_secs: i64,
    /// Idle expiry time (epoch seconds).
    pub idle_expires_secs: i64,
    /// Absolute expiry time (epoch seconds).
    pub absolute_expires_secs: i64,
    /// Bound client IP.
    pub client_ip: String,
    /// Whether revoked.
    pub revoked: bool,
}

/// Issued session returned on login (raw cookies shown once).
#[derive(Debug, Clone)]
pub struct IssuedSession {
    /// Session summary.
    pub summary: SessionSummary,
    /// Raw 256-bit session cookie token.
    pub raw_session_token: String,
    /// Raw 256-bit CSRF token.
    pub raw_csrf_token: String,
}

/// Unified authenticated principal produced by cookie OR bearer-token auth.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Principal identifier (user UUIDv7 or API token ID).
    pub id: String,
    /// Human-readable username / label.
    pub username: String,
    /// Display name.
    pub display_name: String,
    /// Home tenant ID.
    pub home_tenant: String,
    /// Currently selected acting tenant ID (may be child via impersonation).
    pub acting_tenant: String,
    /// Impersonated tenant ID when acting on behalf of a child tenant.
    pub on_behalf_of_tenant: Option<String>,
    /// Authentication method used.
    pub auth_method: AuthMethod,
    /// Actor kind.
    pub actor_kind: ActorKind,
    /// Request channel (`Console` for cookie, `Api` for bearer).
    pub channel: AuditChannel,
    /// Session ID (if cookie-authenticated).
    pub session_id: Option<String>,
    /// API token ID (if bearer-authenticated).
    pub token_id: Option<String>,
    /// Time of last primary/step-up auth (epoch seconds).
    pub auth_time_secs: i64,
    /// Whether authenticated via browser cookie (triggers CSRF check).
    pub is_cookie_auth: bool,
    /// Whether this principal is an instance operator.
    pub is_instance_operator: bool,
    /// Effective permissions in `acting_tenant`.
    pub permissions: PermSet,
    /// Source IP of this request.
    pub source_ip: String,
    /// User-Agent header of this request.
    pub user_agent: String,
}

impl Principal {
    /// Checks whether the principal has authenticated recently enough for a
    /// step-up protected action.
    #[must_use]
    pub const fn has_recent_step_up(&self, now_secs: i64, window_secs: i64) -> bool {
        now_secs.saturating_sub(self.auth_time_secs) <= window_secs
    }
}

/// Login failure reason (generic HTTP messages avoid user enumeration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Generic invalid credentials (same error for unknown user, bad password,
    /// disabled account, or invalid TOTP to prevent enumeration).
    InvalidCredentials,
    /// Per-user or per-IP lockout active.
    LockedOut {
        /// Seconds remaining until lockout clears.
        retry_after_secs: i64,
    },
    /// User has verified TOTP and must supply a `totp_code` or recovery code.
    MfaRequired,
    /// Tenant requires MFA (`mfa_required = true`), but the user has no
    /// verified MFA factor enrolled yet.
    MfaEnrollmentRequired,
    /// Local password login disabled because tenant is in `sso_only` mode.
    SsoOnly,
    /// Session expired, revoked, or IP/UA mismatch.
    SessionInvalid(&'static str),
    /// Missing or mismatched CSRF token on a cookie-authenticated mutation.
    CsrfInvalid,
    /// Password policy rejection.
    PasswordPolicy(PasswordPolicyError),
    /// Duplicate username.
    DuplicateUser(String),
    /// User or factor not found.
    NotFound(String),
    /// Account is protected (e.g. break-glass or instance operator) and cannot be modified this way.
    ProtectedAccount(&'static str),
    /// Invalid field value supplied for an account operation.
    Validation(String),
    /// Internal crypto/CSPRNG failure.
    Internal(&'static str),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::LockedOut { retry_after_secs } => {
                write!(
                    f,
                    "too many failed login attempts; retry after {retry_after_secs}s"
                )
            }
            Self::MfaRequired => f.write_str("multi-factor authentication code required"),
            Self::MfaEnrollmentRequired => {
                f.write_str("multi-factor authentication enrollment is required for this tenant")
            }
            Self::SsoOnly => f.write_str("local login is disabled for this tenant (SSO only)"),
            Self::SessionInvalid(msg) => f.write_str(msg),
            Self::CsrfInvalid => f.write_str("missing or invalid CSRF token"),
            Self::PasswordPolicy(e) => write!(f, "{e}"),
            Self::DuplicateUser(u) => write!(f, "user '{u}' already exists"),
            Self::NotFound(m) => f.write_str(m),
            Self::ProtectedAccount(m) => f.write_str(m),
            Self::Validation(m) => f.write_str(m),
            Self::Internal(m) => f.write_str(m),
        }
    }
}

const MAX_LOCKOUT_BUCKETS: usize = 10_000;
const LOCKOUT_IDLE_TTL_SECS: i64 = 3600;

fn prune_lockout_map(map: &mut BTreeMap<String, LockoutBucket>, now_secs: i64) {
    if map.len() < 256 {
        return;
    }
    let idle_cutoff = now_secs - LOCKOUT_IDLE_TTL_SECS;
    map.retain(|_, b| {
        if b.remaining_lockout(now_secs).is_some() {
            return true;
        }
        b.prune(now_secs);
        if !b.failures.is_empty() {
            return true;
        }
        // Keep recent post-lockout backoff state until idle TTL elapses.
        b.locked_until_secs > idle_cutoff
    });
    if map.len() > MAX_LOCKOUT_BUCKETS {
        // Evict by `(is_locked, failure_count, last_activity_secs)` rather than
        // lexicographic key order: lowest-count / oldest unlocked spray buckets
        // are dropped first, and if locked entries alone exceed the cap, the
        // soonest-expiring lockouts are evicted to keep memory strictly bounded.
        let excess = map.len() - MAX_LOCKOUT_BUCKETS;
        let mut ranked: Vec<((bool, usize, i64), String)> = map
            .iter()
            .map(|(k, b)| {
                let is_locked = b.remaining_lockout(now_secs).is_some();
                let key = if is_locked {
                    (true, usize::MAX, b.locked_until_secs)
                } else {
                    (false, b.failures.len(), b.last_activity())
                };
                (key, k.clone())
            })
            .collect();
        ranked.select_nth_unstable_by(excess - 1, |a, b| a.0.cmp(&b.0));
        for (_, k) in ranked.into_iter().take(excess) {
            map.remove(&k);
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LockoutBucket {
    failures: VecDeque<i64>,
    lockout_count: u32,
    locked_until_secs: i64,
    #[serde(default)]
    last_activity_secs: i64,
}

impl LockoutBucket {
    fn last_activity(&self) -> i64 {
        self.last_activity_secs
            .max(self.failures.back().copied().unwrap_or(0))
            .max(self.locked_until_secs)
    }

    fn prune(&mut self, now_secs: i64) {
        let cutoff = now_secs - LOCKOUT_WINDOW_SECS;
        while self.failures.front().is_some_and(|&ts| ts < cutoff) {
            self.failures.pop_front();
        }
    }

    fn remaining_lockout(&self, now_secs: i64) -> Option<i64> {
        if self.locked_until_secs > now_secs {
            Some(self.locked_until_secs - now_secs)
        } else {
            None
        }
    }

    fn record_failure(&mut self, now_secs: i64, threshold: usize) -> Option<i64> {
        self.prune(now_secs);
        self.failures.push_back(now_secs);
        self.last_activity_secs = self.last_activity_secs.max(now_secs);
        if self.failures.len() >= threshold {
            let shift = self.lockout_count.min(4);
            let duration = BASE_LOCKOUT_SECS
                .saturating_mul(1_i64 << shift)
                .min(MAX_LOCKOUT_SECS);
            self.lockout_count = self.lockout_count.saturating_add(1);
            self.locked_until_secs = now_secs.saturating_add(duration);
            self.failures.clear();
            Some(duration)
        } else {
            None
        }
    }

    fn reset(&mut self) {
        self.failures.clear();
        self.lockout_count = 0;
        self.locked_until_secs = 0;
        self.last_activity_secs = 0;
    }
}

#[derive(Debug)]
struct AuthInner {
    users: BTreeMap<String, UserAccount>,
    mfa_factors: BTreeMap<String, MfaFactor>,
    sessions: BTreeMap<String, SessionRecord>,
    sessions_by_hash: BTreeMap<String, String>,
    user_lockouts: BTreeMap<String, LockoutBucket>,
    ip_lockouts: BTreeMap<String, LockoutBucket>,
}

fn active_lockout_remaining(
    guard: &AuthInner,
    user_bucket_key: &str,
    client_ip: &str,
    now_secs: i64,
) -> Option<i64> {
    let ip_rem = guard
        .ip_lockouts
        .get(client_ip)
        .and_then(|b| b.remaining_lockout(now_secs));
    let user_rem = guard
        .user_lockouts
        .get(user_bucket_key)
        .and_then(|b| b.remaining_lockout(now_secs));
    match (ip_rem, user_rem) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Checks all eligible verified MFA factors for a user and consumes the
/// matching TOTP step or single-use recovery code on that exact factor.
fn verify_any_factor(
    guard: &mut AuthInner,
    eligible_ids: &[String],
    code: &str,
    now_secs: i64,
    allow_recovery: bool,
) -> bool {
    let now_u64 = u64::try_from(now_secs.max(0)).unwrap_or(0);
    for fid in eligible_ids {
        if let Some(factor) = guard.mfa_factors.get_mut(fid)
            && let Some(step) = verify_totp(
                &factor.secret_bytes,
                code,
                now_u64,
                30,
                1,
                factor.last_used_step,
                factor.algorithm,
            )
        {
            factor.last_used_step = Some(step);
            return true;
        }
    }
    if allow_recovery {
        let code_hash = sha256_hex(&code.trim().to_ascii_uppercase());
        for fid in eligible_ids {
            if let Some(factor) = guard.mfa_factors.get_mut(fid)
                && let Some(idx) = factor
                    .recovery_code_hashes
                    .iter()
                    .position(|h| ct_eq(h.as_bytes(), code_hash.as_bytes()))
            {
                factor.recovery_code_hashes.remove(idx);
                return true;
            }
        }
    }
    false
}

fn prune_expired_sessions_locked(guard: &mut AuthInner, now_secs: i64) -> usize {
    let before = guard.sessions.len();
    let mut removed_hashes = Vec::new();
    guard.sessions.retain(|_, s| {
        let past_revoked = s
            .revoked_at_secs
            .is_some_and(|rev| now_secs.saturating_sub(rev) >= SESSION_PRUNE_GRACE_SECS);
        let past_absolute =
            now_secs.saturating_sub(s.absolute_expires_secs) >= SESSION_PRUNE_GRACE_SECS;
        let past_idle = now_secs.saturating_sub(s.idle_expires_secs) >= SESSION_PRUNE_GRACE_SECS;
        if past_revoked || past_absolute || past_idle {
            removed_hashes.push(s.token_hash.clone());
            false
        } else {
            true
        }
    });
    for hash in removed_hashes {
        guard.sessions_by_hash.remove(&hash);
    }
    let live_ids: std::collections::BTreeSet<&str> =
        guard.sessions.keys().map(String::as_str).collect();
    guard
        .sessions_by_hash
        .retain(|_, sid| live_ids.contains(sid.as_str()));
    before.saturating_sub(guard.sessions.len())
}

/// Thread-safe authentication, MFA, session, and lockout store.
#[derive(Debug)]
pub struct AuthStore {
    params: Argon2Params,
    dummy_hash: String,
    hash_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
    inner: Tracked<AuthInner>,
}

impl AuthStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "user", users, |_, v| Some(v.tenant_id.clone())),
            part!(self.inner, "mfa_factor", mfa_factors, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.inner, "session", sessions, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.inner, "session_by_token", sessions_by_hash, |_, _| {
                None
            }),
            part!(self.inner, "user_lockout", user_lockouts, |_, _| None),
            part!(self.inner, "ip_lockout", ip_lockouts, |_, _| None),
        ]
    }

    /// Creates an [`AuthStore`] with explicit Argon2id parameters and a
    /// precomputed dummy hash for timing-equalised unknown-user verification.
    #[must_use]
    pub fn with_params(params: Argon2Params) -> Self {
        // Precompute a valid dummy hash with the exact same Argon2id parameters
        // so unknown-user lookups perform identical cryptographic work.
        let dummy_hash = hash_password_with_salt(
            "palisade-dummy-timing-equaliser-secret",
            b"0123456789abcdef",
            params,
        )
        .unwrap_or_default();
        Self {
            params,
            dummy_hash,
            hash_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_PASSWORD_HASHES,
            )),
            inner: Tracked::new(AuthInner {
                users: BTreeMap::new(),
                mfa_factors: BTreeMap::new(),
                sessions: BTreeMap::new(),
                sessions_by_hash: BTreeMap::new(),
                user_lockouts: BTreeMap::new(),
                ip_lockouts: BTreeMap::new(),
            }),
        }
    }

    fn lock(&self) -> TrackedGuard<'_, AuthInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Configured Argon2id parameters.
    #[must_use]
    pub const fn params(&self) -> Argon2Params {
        self.params
    }

    /// Creates a local user account after enforcing the ≥14-char password policy.
    #[allow(clippy::too_many_arguments)]
    pub fn create_user(
        &self,
        id: Uuid7,
        tenant_id: String,
        username: String,
        email: String,
        display_name: String,
        password: &str,
        is_break_glass: bool,
        is_instance_operator: bool,
    ) -> Result<UserSummary, AuthError> {
        self.create_user_with_requirements(
            id,
            tenant_id,
            username,
            email,
            display_name,
            password,
            PasswordRequirements::default(),
            is_break_glass,
            is_instance_operator,
        )
    }

    /// Creates a local user account after enforcing explicit tenant
    /// [`PasswordRequirements`].
    #[allow(clippy::too_many_arguments)]
    pub fn create_user_with_requirements(
        &self,
        id: Uuid7,
        tenant_id: String,
        username: String,
        email: String,
        display_name: String,
        password: &str,
        reqs: PasswordRequirements,
        is_break_glass: bool,
        is_instance_operator: bool,
    ) -> Result<UserSummary, AuthError> {
        validate_password_with_requirements(password, reqs).map_err(AuthError::PasswordPolicy)?;
        let username_trimmed = username.trim();
        let email_trimmed = email.trim();
        let display_trimmed = display_name.trim();
        if username_trimmed.is_empty()
            || username_trimmed.chars().count() > 200
            || username_trimmed.chars().any(char::is_control)
        {
            return Err(AuthError::Validation(
                "username must be 1..=200 characters without control characters".to_owned(),
            ));
        }
        if display_trimmed.is_empty()
            || display_trimmed.chars().count() > 200
            || display_trimmed.chars().any(char::is_control)
        {
            return Err(AuthError::Validation(
                "display_name must be 1..=200 characters without control characters".to_owned(),
            ));
        }
        if email_trimmed.is_empty()
            || email_trimmed.chars().count() > 254
            || !email_trimmed.contains('@')
            || email_trimmed.chars().any(char::is_control)
        {
            return Err(AuthError::Validation(
                "email must be a valid email address".to_owned(),
            ));
        }
        let hash = hash_password(password, self.params).map_err(AuthError::Internal)?;
        let username_norm = username_trimmed.to_ascii_lowercase();
        let mut guard = self.lock();
        if guard
            .users
            .values()
            .any(|u| u.tenant_id == tenant_id && u.username_norm == username_norm)
        {
            return Err(AuthError::DuplicateUser(username));
        }
        let account = UserAccount {
            id: id.to_string(),
            tenant_id,
            username: username_trimmed.to_owned(),
            username_norm,
            email: email_trimmed.to_owned(),
            display_name: display_trimmed.to_owned(),
            password_hash: hash.clone(),
            status: AccountStatus::Active,
            is_break_glass,
            is_instance_operator,
            force_password_change: false,
            password_history: vec![hash],
            last_login_secs: None,
            expires_at_secs: None,
            revision: 1,
        };
        let summary = summarize_user(&account, false);
        guard.users.insert(account.id.clone(), account);
        Ok(summary)
    }

    /// Lists all users in `tenant_id`.
    #[must_use]
    pub fn list_users(&self, tenant_id: &str) -> Vec<UserSummary> {
        let guard = self.lock();
        guard
            .users
            .values()
            .filter(|u| u.tenant_id == tenant_id)
            .map(|u| {
                let mfa = guard
                    .mfa_factors
                    .values()
                    .any(|f| f.user_id == u.id && f.enabled && f.verified);
                summarize_user(u, mfa)
            })
            .collect()
    }

    /// Looks up one user by ID.
    #[must_use]
    pub fn get_user(&self, user_id: &str) -> Option<UserAccount> {
        self.lock().users.get(user_id).cloned()
    }

    /// Looks up one user in `tenant_id` by exact user ID or case-insensitive username.
    #[must_use]
    pub fn find_user_in_tenant(
        &self,
        tenant_id: &str,
        id_or_username: &str,
    ) -> Option<UserAccount> {
        let key = id_or_username.trim();
        if key.is_empty() {
            return None;
        }
        let guard = self.lock();
        if let Some(u) = guard.users.get(key)
            && u.tenant_id == tenant_id
        {
            return Some(u.clone());
        }
        let norm = key.to_ascii_lowercase();
        guard
            .users
            .values()
            .find(|u| u.tenant_id == tenant_id && u.username_norm == norm)
            .cloned()
    }

    /// Hydrates a persisted user account (e.g. a break-glass admin created by
    /// `palisade-server create-admin`) into the in-memory auth store.
    pub fn upsert_hydrated_user(&self, user: UserAccount) {
        self.lock().users.insert(user.id.clone(), user);
    }

    /// Starts TOTP enrolment for `user_id`, returning secret, `otpauth://` URI,
    /// Unicode QR code, and 10 single-use recovery codes (shown once).
    pub fn enrol_totp(
        &self,
        factor_id: Uuid7,
        user_id: &str,
        issuer: &str,
        label: String,
        alg: TotpAlgorithm,
    ) -> Result<MfaEnrolResponse, AuthError> {
        let secret_bytes = random_bytes::<20>().map_err(AuthError::Internal)?.to_vec();
        let secret_base32 = base32_encode(&secret_bytes);
        let (recovery_codes, recovery_hashes) =
            generate_recovery_codes().map_err(AuthError::Internal)?;

        let mut guard = self.lock();
        let user = guard
            .users
            .get(user_id)
            .ok_or_else(|| AuthError::NotFound(format!("user {user_id} not found")))?;
        let uri = build_otpauth_uri(issuer, &user.username, &secret_base32, alg);
        let qr = render_totp_qr(&uri).map_err(|_| AuthError::Internal("QR encoding failed"))?;
        let factor = MfaFactor {
            id: factor_id.to_string(),
            user_id: user.id.clone(),
            tenant_id: user.tenant_id.clone(),
            label,
            algorithm: alg,
            secret_bytes,
            recovery_code_hashes: recovery_hashes,
            verified: false,
            enabled: true,
            last_used_step: None,
        };
        guard.mfa_factors.insert(factor.id.clone(), factor);
        Ok(MfaEnrolResponse {
            factor_id: factor_id.to_string(),
            secret_base32,
            otpauth_uri: uri,
            qr_unicode: qr,
            recovery_codes,
        })
    }

    /// Confirms a pending TOTP factor with a live 6-digit code.
    pub fn verify_totp_enrolment(
        &self,
        user_id: &str,
        factor_id: &str,
        code: &str,
        now_secs: u64,
    ) -> Result<(), AuthError> {
        let mut guard = self.lock();
        let factor = guard
            .mfa_factors
            .get_mut(factor_id)
            .filter(|f| f.user_id == user_id)
            .ok_or_else(|| AuthError::NotFound("MFA factor not found".to_owned()))?;
        let step = verify_totp(
            &factor.secret_bytes,
            code,
            now_secs,
            30,
            1,
            factor.last_used_step,
            factor.algorithm,
        )
        .ok_or(AuthError::InvalidCredentials)?;
        factor.verified = true;
        factor.last_used_step = Some(step);
        Ok(())
    }

    /// Authenticates a local user with password (+ optional TOTP or recovery
    /// code), enforcing timing equalisation, per-IP and per-user lockouts, and
    /// SSO-only break-glass policy.
    #[allow(clippy::too_many_arguments)]
    pub fn login(
        &self,
        tenant_id: &str,
        username: &str,
        password: &str,
        totp_or_recovery: Option<&str>,
        client_ip: &str,
        user_agent: &str,
        sso_only: bool,
        idle_timeout_secs: i64,
        absolute_timeout_secs: i64,
        session_id: Uuid7,
        now_secs: i64,
    ) -> Result<(UserAccount, IssuedSession), AuthError> {
        self.login_with_policy(
            tenant_id,
            username,
            password,
            totp_or_recovery,
            client_ip,
            user_agent,
            sso_only,
            false,
            idle_timeout_secs,
            absolute_timeout_secs,
            session_id,
            now_secs,
        )
    }

    /// Authenticates a local user enforcing tenant `sso_only` and `mfa_required`
    /// policies, checking all verified authenticators, and preserving any
    /// concurrent lockout established during password verification.
    #[allow(clippy::too_many_arguments)]
    pub fn login_with_policy(
        &self,
        tenant_id: &str,
        username: &str,
        password: &str,
        totp_or_recovery: Option<&str>,
        client_ip: &str,
        user_agent: &str,
        sso_only: bool,
        mfa_required: bool,
        idle_timeout_secs: i64,
        absolute_timeout_secs: i64,
        session_id: Uuid7,
        now_secs: i64,
    ) -> Result<(UserAccount, IssuedSession), AuthError> {
        let uname = username.trim().to_ascii_lowercase();
        let user_bucket_key = format!("{tenant_id}:{uname}");

        // Check active lockouts before hashing.
        {
            let guard = self.lock();
            if let Some(rem) =
                active_lockout_remaining(&guard, &user_bucket_key, client_ip, now_secs)
            {
                return Err(AuthError::LockedOut {
                    retry_after_secs: rem,
                });
            }
        }

        // Snapshot account without holding the mutex across Argon2id hashing.
        let maybe_user = {
            let guard = self.lock();
            guard
                .users
                .values()
                .find(|u| u.tenant_id == tenant_id && u.username_norm == uname)
                .cloned()
        };

        // Timing-equalised verification: always run Argon2id even when the
        // account does not exist.
        let (pw_ok, needs_upgrade) = match &maybe_user {
            Some(user) => (
                verify_password(password, &user.password_hash),
                needs_rehash(&user.password_hash, self.params),
            ),
            None => {
                let _ = verify_password(password, &self.dummy_hash);
                (false, false)
            }
        };

        let Some(user) = maybe_user else {
            return Err(self.record_login_failure(&user_bucket_key, client_ip, now_secs));
        };

        if !pw_ok
            || user.status != AccountStatus::Active
            || user.expires_at_secs.is_some_and(|exp| now_secs >= exp)
        {
            return Err(self.record_login_failure(&user_bucket_key, client_ip, now_secs));
        }

        if sso_only && !user.is_break_glass {
            return Err(AuthError::SsoOnly);
        }

        // Upgrade hash if Argon2id parameters changed (before acquiring lock).
        let upgraded_hash = if needs_upgrade {
            hash_password(password, self.params).ok()
        } else {
            None
        };

        let raw_session_token = random_token_256().map_err(AuthError::Internal)?;
        let raw_csrf_token = random_token_256().map_err(AuthError::Internal)?;
        let token_hash = sha256_hex(&raw_session_token);
        let csrf_token_hash = sha256_hex(&raw_csrf_token);

        // Atomically re-check lockouts, verify any eligible MFA factor, reset
        // user lockout, and commit the session under one lock so a concurrent
        // lockout established during Argon2id verification is never bypassed
        // and no factor is consumed when locked out.
        let (updated_user, summary) = {
            let mut guard = self.lock();
            if let Some(rem) =
                active_lockout_remaining(&guard, &user_bucket_key, client_ip, now_secs)
            {
                return Err(AuthError::LockedOut {
                    retry_after_secs: rem,
                });
            }

            let eligible_ids: Vec<String> = guard
                .mfa_factors
                .values()
                .filter(|f| f.user_id == user.id && f.enabled && f.verified)
                .map(|f| f.id.clone())
                .collect();

            let mut auth_method = AuthMethod::Password;
            if !eligible_ids.is_empty() {
                let Some(code) = totp_or_recovery else {
                    return Err(AuthError::MfaRequired);
                };
                if !verify_any_factor(&mut guard, &eligible_ids, code, now_secs, true) {
                    drop(guard);
                    return Err(self.record_login_failure(&user_bucket_key, client_ip, now_secs));
                }
                auth_method = AuthMethod::PasswordTotp;
            } else if mfa_required {
                return Err(AuthError::MfaEnrollmentRequired);
            }

            let record = SessionRecord {
                id: session_id.to_string(),
                tenant_id: user.tenant_id.clone(),
                user_id: user.id.clone(),
                token_hash: token_hash.clone(),
                csrf_token_hash,
                auth_method,
                auth_time_secs: now_secs,
                last_active_secs: now_secs,
                idle_expires_secs: now_secs.saturating_add(idle_timeout_secs),
                absolute_expires_secs: now_secs.saturating_add(absolute_timeout_secs),
                client_ip: client_ip.to_owned(),
                user_agent_hash: sha256_hex(user_agent),
                revoked_at_secs: None,
            };
            let summary = summarize_session(&record);

            if let Some(b) = guard.user_lockouts.get_mut(&user_bucket_key) {
                b.reset();
            }
            if let Some(u) = guard.users.get_mut(&user.id) {
                u.last_login_secs = Some(now_secs);
                if let Some(h) = upgraded_hash {
                    u.password_hash = h;
                }
            }
            if guard.sessions.len() >= AUTO_PRUNE_SESSION_THRESHOLD {
                prune_expired_sessions_locked(&mut guard, now_secs);
            }
            guard.sessions_by_hash.insert(token_hash, record.id.clone());
            guard.sessions.insert(record.id.clone(), record);
            let updated_user = guard.users.get(&user.id).cloned().unwrap_or(user);
            (updated_user, summary)
        };

        Ok((
            updated_user,
            IssuedSession {
                summary,
                raw_session_token,
                raw_csrf_token,
            },
        ))
    }

    /// Async wrapper around [`Self::login_with_policy`] that bounds concurrent
    /// Argon2id evaluations with an internal semaphore and offloads hashing to
    /// Tokio's blocking thread pool so login bursts cannot starve async workers
    /// or exhaust memory.
    #[allow(clippy::too_many_arguments)]
    pub async fn login_with_policy_async(
        self: &std::sync::Arc<Self>,
        tenant_id: String,
        username: String,
        password: String,
        totp_or_recovery: Option<String>,
        client_ip: String,
        user_agent: String,
        sso_only: bool,
        mfa_required: bool,
        idle_timeout_secs: i64,
        absolute_timeout_secs: i64,
        session_id: Uuid7,
        now_secs: i64,
    ) -> Result<(UserAccount, IssuedSession), AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password verification pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.login_with_policy(
                &tenant_id,
                &username,
                &password,
                totp_or_recovery.as_deref(),
                &client_ip,
                &user_agent,
                sso_only,
                mfa_required,
                idle_timeout_secs,
                absolute_timeout_secs,
                session_id,
                now_secs,
            )
        })
        .await
        .map_err(|_| AuthError::Internal("password verification worker failed"))?
    }

    /// Async wrapper around [`Self::create_user`] that bounds and offloads
    /// Argon2id password hashing to Tokio's blocking pool.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_user_async(
        self: &std::sync::Arc<Self>,
        id: Uuid7,
        tenant_id: String,
        username: String,
        email: String,
        display_name: String,
        password: String,
        is_break_glass: bool,
        is_instance_operator: bool,
    ) -> Result<UserSummary, AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password hashing pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.create_user(
                id,
                tenant_id,
                username,
                email,
                display_name,
                &password,
                is_break_glass,
                is_instance_operator,
            )
        })
        .await
        .map_err(|_| AuthError::Internal("password hashing worker failed"))?
    }

    /// Async wrapper around [`Self::step_up_session`] that bounds and offloads
    /// Argon2id verification to Tokio's blocking pool.
    pub async fn step_up_session_async(
        self: &std::sync::Arc<Self>,
        session_id: String,
        password: String,
        totp_code_opt: Option<String>,
        now_secs: i64,
    ) -> Result<(), AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password verification pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.step_up_session(&session_id, &password, totp_code_opt.as_deref(), now_secs)
        })
        .await
        .map_err(|_| AuthError::Internal("password verification worker failed"))?
    }

    fn record_login_failure(
        &self,
        user_bucket_key: &str,
        client_ip: &str,
        now_secs: i64,
    ) -> AuthError {
        let mut guard = self.lock();
        prune_lockout_map(&mut guard.ip_lockouts, now_secs);
        prune_lockout_map(&mut guard.user_lockouts, now_secs);
        let ip_lock = guard
            .ip_lockouts
            .entry(client_ip.to_owned())
            .or_default()
            .record_failure(now_secs, MAX_IP_FAILURES);
        let user_lock = guard
            .user_lockouts
            .entry(user_bucket_key.to_owned())
            .or_default()
            .record_failure(now_secs, MAX_USER_FAILURES);
        if let Some(rem) = ip_lock.or(user_lock) {
            AuthError::LockedOut {
                retry_after_secs: rem,
            }
        } else {
            AuthError::InvalidCredentials
        }
    }

    /// Returns the home tenant ID for a raw session token without mutating
    /// sliding expiry state, so callers can load tenant-specific idle/binding
    /// settings before calling [`Self::authenticate_session`].
    #[must_use]
    pub fn session_tenant_for_token(&self, raw_session_token: &str) -> Option<String> {
        let hash = sha256_hex(raw_session_token);
        let guard = self.lock();
        let sess_id = guard.sessions_by_hash.get(&hash)?;
        guard.sessions.get(sess_id).map(|s| s.tenant_id.clone())
    }

    /// Returns `(user_id, tenant_id)` for a stored session ID, if it exists.
    #[must_use]
    pub fn session_owner(&self, session_id: &str) -> Option<(String, String)> {
        let guard = self.lock();
        guard
            .sessions
            .get(session_id)
            .map(|s| (s.user_id.clone(), s.tenant_id.clone()))
    }

    /// Validates a session cookie token, checks idle/absolute expiry, IP
    /// binding, and User-Agent binding, and refreshes the idle expiry sliding
    /// window.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_session(
        &self,
        raw_session_token: &str,
        client_ip: &str,
        user_agent: &str,
        ip_binding: SessionIpBinding,
        check_ua: bool,
        idle_timeout_secs: i64,
        now_secs: i64,
    ) -> Result<(UserAccount, SessionRecord), AuthError> {
        let hash = sha256_hex(raw_session_token);
        let mut guard = self.lock();
        let Some(sess_id) = guard.sessions_by_hash.get(&hash).cloned() else {
            return Err(AuthError::SessionInvalid("invalid session"));
        };
        let Some(sess) = guard.sessions.get_mut(&sess_id) else {
            return Err(AuthError::SessionInvalid("invalid session"));
        };
        if sess.revoked_at_secs.is_some() {
            return Err(AuthError::SessionInvalid("session revoked"));
        }
        if now_secs >= sess.absolute_expires_secs {
            sess.revoked_at_secs = Some(now_secs);
            return Err(AuthError::SessionInvalid(
                "session absolute lifetime expired",
            ));
        }
        if now_secs >= sess.idle_expires_secs {
            sess.revoked_at_secs = Some(now_secs);
            return Err(AuthError::SessionInvalid("session idle timeout expired"));
        }
        if !ip_matches_binding(ip_binding, &sess.client_ip, client_ip) {
            sess.revoked_at_secs = Some(now_secs);
            return Err(AuthError::SessionInvalid("session IP address changed"));
        }
        if check_ua && !sess.user_agent_hash.is_empty() {
            let ua_hash = sha256_hex(user_agent);
            if !ct_eq(sess.user_agent_hash.as_bytes(), ua_hash.as_bytes()) {
                sess.revoked_at_secs = Some(now_secs);
                return Err(AuthError::SessionInvalid("session user agent changed"));
            }
        }
        sess.last_active_secs = now_secs;
        sess.idle_expires_secs = now_secs
            .saturating_add(idle_timeout_secs)
            .min(sess.absolute_expires_secs);
        let session_snapshot = sess.clone();
        let user = guard
            .users
            .get(&session_snapshot.user_id)
            .cloned()
            .ok_or(AuthError::SessionInvalid("account disabled"))?;
        if user.status != AccountStatus::Active {
            if let Some(sess) = guard.sessions.get_mut(&sess_id) {
                sess.revoked_at_secs = Some(now_secs);
            }
            return Err(AuthError::SessionInvalid("account disabled"));
        }
        if user.expires_at_secs.is_some_and(|exp| now_secs >= exp) {
            if let Some(sess) = guard.sessions.get_mut(&sess_id) {
                sess.revoked_at_secs = Some(now_secs);
            }
            return Err(AuthError::SessionInvalid("account expired"));
        }
        Ok((user, session_snapshot))
    }

    /// Verifies double-submit CSRF token for cookie-authenticated mutations.
    pub fn verify_csrf(
        &self,
        session: &SessionRecord,
        csrf_cookie: Option<&str>,
        csrf_header: Option<&str>,
    ) -> Result<(), AuthError> {
        let (Some(cookie_val), Some(header_val)) = (csrf_cookie, csrf_header) else {
            return Err(AuthError::CsrfInvalid);
        };
        if cookie_val.is_empty() || !ct_eq(cookie_val.as_bytes(), header_val.as_bytes()) {
            return Err(AuthError::CsrfInvalid);
        }
        let hashed = sha256_hex(header_val);
        if !ct_eq(hashed.as_bytes(), session.csrf_token_hash.as_bytes()) {
            return Err(AuthError::CsrfInvalid);
        }
        Ok(())
    }

    /// Refreshes `auth_time_secs` on an active session after verifying the
    /// user's password (and TOTP if enrolled) for step-up authentication (#130).
    pub fn step_up_session(
        &self,
        session_id: &str,
        password: &str,
        totp_code_opt: Option<&str>,
        now_secs: i64,
    ) -> Result<(), AuthError> {
        // Failures share the login lockout, so a stolen session cannot guess
        // the password or code here instead of at the login endpoint.
        let (user_id, password_hash, bucket_key, client_ip) = {
            let guard = self.lock();
            let sess = guard
                .sessions
                .get(session_id)
                .ok_or(AuthError::SessionInvalid("invalid session"))?;
            let user = guard
                .users
                .get(&sess.user_id)
                .ok_or(AuthError::InvalidCredentials)?;
            let bucket_key = format!("{}:{}", user.tenant_id, user.username_norm);
            if let Some(retry_after_secs) =
                active_lockout_remaining(&guard, &bucket_key, &sess.client_ip, now_secs)
            {
                return Err(AuthError::LockedOut { retry_after_secs });
            }
            (
                user.id.clone(),
                user.password_hash.clone(),
                bucket_key,
                sess.client_ip.clone(),
            )
        };

        if !verify_password(password, &password_hash) {
            return Err(self.record_login_failure(&bucket_key, &client_ip, now_secs));
        }

        let mut guard = self.lock();
        if let Some(retry_after_secs) =
            active_lockout_remaining(&guard, &bucket_key, &client_ip, now_secs)
        {
            return Err(AuthError::LockedOut { retry_after_secs });
        }
        let eligible_ids: Vec<String> = guard
            .mfa_factors
            .values()
            .filter(|f| f.user_id == user_id && f.enabled && f.verified)
            .map(|f| f.id.clone())
            .collect();
        if !eligible_ids.is_empty() {
            let code = totp_code_opt.ok_or(AuthError::MfaRequired)?;
            if !verify_any_factor(&mut guard, &eligible_ids, code, now_secs, true) {
                drop(guard);
                return Err(self.record_login_failure(&bucket_key, &client_ip, now_secs));
            }
        }
        if let Some(b) = guard.user_lockouts.get_mut(&bucket_key) {
            b.reset();
        }
        let sess = guard
            .sessions
            .get_mut(session_id)
            .ok_or(AuthError::SessionInvalid("invalid session"))?;
        sess.auth_time_secs = now_secs;
        if !eligible_ids.is_empty() {
            sess.auth_method = AuthMethod::PasswordTotp;
        }
        Ok(())
    }

    /// Creates or updates a directory-managed account (SSO JIT or SCIM, #204).
    ///
    /// Directory accounts have no usable local password: their hash is a
    /// fresh Argon2id hash of 256 random bits that is immediately discarded,
    /// so local password login can never succeed for them. Returns the
    /// stored account. Break-glass and instance-operator flags are never set
    /// by directory provisioning.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_directory_user(
        &self,
        id: Option<&str>,
        new_id: Uuid7,
        tenant_id: &str,
        username: &str,
        email: &str,
        display_name: &str,
        active: bool,
    ) -> Result<UserAccount, AuthError> {
        let username_norm = username.trim().to_ascii_lowercase();
        if username_norm.is_empty() || username_norm.len() > 256 {
            return Err(AuthError::NotFound("invalid username".to_owned()));
        }
        let mut guard = self.lock();
        if let Some(existing_id) = id {
            if guard.users.values().any(|u| {
                u.tenant_id == tenant_id && u.username_norm == username_norm && u.id != existing_id
            }) {
                return Err(AuthError::DuplicateUser(username.to_owned()));
            }
            let user = guard
                .users
                .get_mut(existing_id)
                .filter(|u| u.tenant_id == tenant_id)
                .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
            user.username = username.trim().to_owned();
            user.username_norm = username_norm;
            user.email = email.trim().to_owned();
            user.display_name = display_name.trim().to_owned();
            user.status = if active {
                AccountStatus::Active
            } else {
                AccountStatus::Disabled
            };
            user.revision += 1;
            return Ok(user.clone());
        }
        if guard
            .users
            .values()
            .any(|u| u.tenant_id == tenant_id && u.username_norm == username_norm)
        {
            return Err(AuthError::DuplicateUser(username.to_owned()));
        }
        drop(guard);
        let unusable = random_token_256().map_err(AuthError::Internal)?;
        let hash = hash_password(&unusable, self.params).map_err(AuthError::Internal)?;
        let account = UserAccount {
            id: new_id.to_string(),
            tenant_id: tenant_id.to_owned(),
            username: username.trim().to_owned(),
            username_norm,
            email: email.trim().to_owned(),
            display_name: display_name.trim().to_owned(),
            password_hash: hash,
            status: if active {
                AccountStatus::Active
            } else {
                AccountStatus::Disabled
            },
            is_break_glass: false,
            is_instance_operator: false,
            force_password_change: false,
            password_history: Vec::new(),
            last_login_secs: None,
            expires_at_secs: None,
            revision: 1,
        };
        let mut guard = self.lock();
        if guard
            .users
            .values()
            .any(|u| u.tenant_id == tenant_id && u.username_norm == account.username_norm)
        {
            return Err(AuthError::DuplicateUser(username.to_owned()));
        }
        guard.users.insert(account.id.clone(), account.clone());
        Ok(account)
    }

    /// Sets an account's status; disabling revokes every active session
    /// immediately (SCIM `active=false`, #204). Returns revoked session count.
    pub fn set_user_active(
        &self,
        user_id: &str,
        active: bool,
        now_secs: i64,
    ) -> Result<usize, AuthError> {
        let mut guard = self.lock();
        let user = guard
            .users
            .get_mut(user_id)
            .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
        user.status = if active {
            AccountStatus::Active
        } else {
            AccountStatus::Disabled
        };
        user.revision += 1;
        let mut revoked = 0usize;
        if !active {
            for s in guard.sessions.values_mut() {
                if s.user_id == user_id && s.revoked_at_secs.is_none() {
                    s.revoked_at_secs = Some(now_secs);
                    revoked += 1;
                }
            }
        }
        Ok(revoked)
    }

    /// Deletes a directory-managed account and revokes its sessions.
    pub fn delete_user(&self, user_id: &str, now_secs: i64) -> bool {
        let mut guard = self.lock();
        let Some(user) = guard.users.get(user_id) else {
            return false;
        };
        if user.is_break_glass || user.is_instance_operator {
            return false;
        }
        guard.users.remove(user_id);
        guard.mfa_factors.retain(|_, f| f.user_id != user_id);
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at_secs.is_none() {
                s.revoked_at_secs = Some(now_secs);
            }
        }
        true
    }

    /// Finds a user by tenant and username (case-insensitive).
    #[must_use]
    pub fn find_user(&self, tenant_id: &str, username: &str) -> Option<UserAccount> {
        let norm = username.trim().to_ascii_lowercase();
        self.lock()
            .users
            .values()
            .find(|u| u.tenant_id == tenant_id && u.username_norm == norm)
            .cloned()
    }

    /// Issues a console session after a verified SSO login (#204).
    ///
    /// `auth_time_secs` is the IdP's authentication time (OIDC `auth_time`
    /// or SAML `AuthnInstant`), so step-up checks reflect when the user last
    /// actually authenticated.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_sso_session(
        &self,
        user_id: &str,
        method: AuthMethod,
        auth_time_secs: i64,
        client_ip: &str,
        user_agent: &str,
        idle_timeout_secs: i64,
        absolute_timeout_secs: i64,
        session_id: Uuid7,
        now_secs: i64,
    ) -> Result<IssuedSession, AuthError> {
        if !matches!(method, AuthMethod::Oidc | AuthMethod::Saml) {
            return Err(AuthError::Internal("not an SSO method"));
        }
        let raw_session_token = random_token_256().map_err(AuthError::Internal)?;
        let raw_csrf_token = random_token_256().map_err(AuthError::Internal)?;
        let token_hash = sha256_hex(&raw_session_token);
        let mut guard = self.lock();
        let user = guard
            .users
            .get_mut(user_id)
            .filter(|u| u.status == AccountStatus::Active)
            .ok_or(AuthError::InvalidCredentials)?;
        if user.expires_at_secs.is_some_and(|exp| now_secs >= exp) {
            return Err(AuthError::InvalidCredentials);
        }
        user.last_login_secs = Some(now_secs);
        let record = SessionRecord {
            id: session_id.to_string(),
            tenant_id: user.tenant_id.clone(),
            user_id: user.id.clone(),
            token_hash: token_hash.clone(),
            csrf_token_hash: sha256_hex(&raw_csrf_token),
            auth_method: method,
            auth_time_secs: auth_time_secs.min(now_secs),
            last_active_secs: now_secs,
            idle_expires_secs: now_secs.saturating_add(idle_timeout_secs),
            absolute_expires_secs: now_secs.saturating_add(absolute_timeout_secs),
            client_ip: client_ip.to_owned(),
            user_agent_hash: sha256_hex(user_agent),
            revoked_at_secs: None,
        };
        let summary = summarize_session(&record);
        if guard.sessions.len() >= AUTO_PRUNE_SESSION_THRESHOLD {
            prune_expired_sessions_locked(&mut guard, now_secs);
        }
        guard.sessions_by_hash.insert(token_hash, record.id.clone());
        guard.sessions.insert(record.id.clone(), record);
        Ok(IssuedSession {
            summary,
            raw_session_token,
            raw_csrf_token,
        })
    }

    /// Refreshes `auth_time_secs` on a session after an SSO re-authentication
    /// (`prompt=login` / `max_age`) for the same user (#204).
    pub fn step_up_session_sso(
        &self,
        session_id: &str,
        user_id: &str,
        auth_time_secs: i64,
        now_secs: i64,
    ) -> Result<(), AuthError> {
        let mut guard = self.lock();
        // The session may have expired while the user was at the IdP; an
        // expired session is never refreshed.
        let sess = guard
            .sessions
            .get_mut(session_id)
            .filter(|s| {
                s.user_id == user_id
                    && s.revoked_at_secs.is_none()
                    && now_secs < s.idle_expires_secs
                    && now_secs < s.absolute_expires_secs
            })
            .ok_or(AuthError::SessionInvalid("invalid session"))?;
        sess.auth_time_secs = auth_time_secs.min(now_secs);
        Ok(())
    }

    /// Revokes one session by ID.
    pub fn revoke_session(&self, session_id: &str, now_secs: i64) -> bool {
        let mut guard = self.lock();
        if let Some(s) = guard.sessions.get_mut(session_id)
            && s.revoked_at_secs.is_none()
        {
            s.revoked_at_secs = Some(now_secs);
            return true;
        }
        false
    }

    /// Revokes every active session belonging to `user_id` ("logout everywhere").
    pub fn revoke_all_user_sessions(&self, user_id: &str, now_secs: i64) -> usize {
        let mut guard = self.lock();
        let mut count = 0usize;
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at_secs.is_none() {
                s.revoked_at_secs = Some(now_secs);
                count += 1;
            }
        }
        count
    }

    /// Lists all sessions belonging to `user_id`.
    #[must_use]
    pub fn list_user_sessions(&self, user_id: &str) -> Vec<SessionSummary> {
        self.lock()
            .sessions
            .values()
            .filter(|s| s.user_id == user_id)
            .map(summarize_session)
            .collect()
    }

    /// Removes sessions that have been expired or revoked for at least
    /// [`SESSION_PRUNE_GRACE_SECS`] from both `sessions` and `sessions_by_hash`.
    /// Returns the number of pruned session records.
    pub fn prune_expired_sessions(&self, now_secs: i64) -> usize {
        let mut guard = self.lock();
        prune_expired_sessions_locked(&mut guard, now_secs)
    }

    /// Disables accounts inactive for at least `inactive_days` (default 45,
    /// ISM-1648) and revokes their active sessions. Returns disabled user IDs.
    pub fn disable_inactive_accounts(&self, inactive_days: i64, now_secs: i64) -> Vec<String> {
        let threshold = inactive_days.saturating_mul(86_400);
        let mut guard = self.lock();
        let mut disabled = Vec::new();
        for user in guard.users.values_mut() {
            if user.status != AccountStatus::Active || user.is_break_glass {
                continue;
            }
            if let Some(last) = user.last_login_secs
                && now_secs.saturating_sub(last) >= threshold
            {
                user.status = AccountStatus::Disabled;
                disabled.push(user.id.clone());
            }
        }
        for uid in &disabled {
            for s in guard.sessions.values_mut() {
                if &s.user_id == uid && s.revoked_at_secs.is_none() {
                    s.revoked_at_secs = Some(now_secs);
                }
            }
        }
        disabled
    }

    /// Async wrapper around [`Self::create_user_with_requirements`] that
    /// bounds and offloads Argon2id password hashing to Tokio's blocking pool.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_user_with_requirements_async(
        self: &std::sync::Arc<Self>,
        id: Uuid7,
        tenant_id: String,
        username: String,
        email: String,
        display_name: String,
        password: String,
        reqs: PasswordRequirements,
        is_break_glass: bool,
        is_instance_operator: bool,
    ) -> Result<UserSummary, AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password hashing pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.create_user_with_requirements(
                id,
                tenant_id,
                username,
                email,
                display_name,
                &password,
                reqs,
                is_break_glass,
                is_instance_operator,
            )
        })
        .await
        .map_err(|_| AuthError::Internal("password hashing worker failed"))?
    }

    /// Returns whether `user_id` has at least one enabled, verified TOTP factor.
    #[must_use]
    pub fn user_has_verified_mfa(&self, user_id: &str) -> bool {
        self.lock()
            .mfa_factors
            .values()
            .any(|f| f.user_id == user_id && f.enabled && f.verified)
    }

    /// Updates a tenant user's profile fields and/or account status.
    /// Disabling or locking revokes active sessions; activating clears user
    /// lockouts. Returns `(before, after, revoked_session_count)`.
    pub fn update_user(
        &self,
        tenant_id: &str,
        user_id: &str,
        display_name: Option<String>,
        email: Option<String>,
        status: Option<AccountStatus>,
        now_secs: i64,
    ) -> Result<(UserSummary, UserSummary, usize), AuthError> {
        let trimmed_display = match display_name {
            Some(d) => {
                let t = d.trim();
                if t.is_empty() || t.chars().count() > 200 || t.chars().any(char::is_control) {
                    return Err(AuthError::Validation(
                        "display_name must be 1..=200 characters without control characters"
                            .to_owned(),
                    ));
                }
                Some(t.to_owned())
            }
            None => None,
        };
        let trimmed_email = match email {
            Some(e) => {
                let t = e.trim();
                if t.is_empty()
                    || t.chars().count() > 254
                    || !t.contains('@')
                    || t.chars().any(char::is_control)
                {
                    return Err(AuthError::Validation(
                        "email must be a valid email address".to_owned(),
                    ));
                }
                Some(t.to_owned())
            }
            None => None,
        };
        let mut guard = self.lock();
        let mfa_enabled = guard
            .mfa_factors
            .values()
            .any(|f| f.user_id == user_id && f.enabled && f.verified);
        let Some(existing) = guard
            .users
            .get(user_id)
            .filter(|u| u.tenant_id == tenant_id)
            .cloned()
        else {
            return Err(AuthError::NotFound("user not found".to_owned()));
        };
        if let Some(next_status) = status
            && next_status != AccountStatus::Active
            && (existing.is_break_glass || existing.is_instance_operator)
        {
            return Err(AuthError::ProtectedAccount(
                "break-glass and instance-operator accounts cannot be disabled or locked",
            ));
        }
        let before = summarize_user(&existing, mfa_enabled);
        let bucket_key = format!("{}:{}", existing.tenant_id, existing.username_norm);
        let Some(user) = guard.users.get_mut(user_id) else {
            return Err(AuthError::NotFound("user not found".to_owned()));
        };
        if let Some(d) = trimmed_display {
            user.display_name = d;
        }
        if let Some(e) = trimmed_email {
            user.email = e;
        }
        if let Some(st) = status {
            user.status = st;
        }
        user.revision += 1;
        let after = summarize_user(user, mfa_enabled);

        let mut revoked = 0usize;
        match status {
            Some(AccountStatus::Disabled | AccountStatus::Locked) => {
                for s in guard.sessions.values_mut() {
                    if s.user_id == user_id && s.revoked_at_secs.is_none() {
                        s.revoked_at_secs = Some(now_secs);
                        revoked += 1;
                    }
                }
            }
            Some(AccountStatus::Active) => {
                if let Some(b) = guard.user_lockouts.get_mut(&bucket_key) {
                    b.reset();
                }
            }
            None => {}
        }
        Ok((before, after, revoked))
    }

    /// Deletes a local user account within `tenant_id`, removes its MFA
    /// factors, clears lockouts, and revokes every active session. Refuses
    /// protected break-glass and instance-operator accounts.
    pub fn delete_user_in_tenant(
        &self,
        tenant_id: &str,
        user_id: &str,
        now_secs: i64,
    ) -> Result<(UserSummary, usize), AuthError> {
        let mut guard = self.lock();
        let mfa_enabled = guard
            .mfa_factors
            .values()
            .any(|f| f.user_id == user_id && f.enabled && f.verified);
        let Some(existing) = guard
            .users
            .get(user_id)
            .filter(|u| u.tenant_id == tenant_id)
            .cloned()
        else {
            return Err(AuthError::NotFound("user not found".to_owned()));
        };
        if existing.is_break_glass || existing.is_instance_operator {
            return Err(AuthError::ProtectedAccount(
                "break-glass and instance-operator accounts cannot be deleted",
            ));
        }
        let summary = summarize_user(&existing, mfa_enabled);
        let bucket_key = format!("{}:{}", existing.tenant_id, existing.username_norm);
        guard.users.remove(user_id);
        guard.mfa_factors.retain(|_, f| f.user_id != user_id);
        guard.user_lockouts.remove(&bucket_key);
        let mut revoked = 0usize;
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at_secs.is_none() {
                s.revoked_at_secs = Some(now_secs);
                revoked += 1;
            }
        }
        Ok((summary, revoked))
    }

    /// Removes all enrolled MFA factors for `user_id` within `tenant_id` and
    /// revokes active sessions so the user re-authenticates cleanly.
    pub fn reset_mfa(
        &self,
        tenant_id: &str,
        user_id: &str,
        now_secs: i64,
    ) -> Result<(UserSummary, usize, usize), AuthError> {
        let mut guard = self.lock();
        let Some(user) = guard
            .users
            .get(user_id)
            .filter(|u| u.tenant_id == tenant_id)
            .cloned()
        else {
            return Err(AuthError::NotFound("user not found".to_owned()));
        };
        let before_factors = guard.mfa_factors.len();
        guard.mfa_factors.retain(|_, f| f.user_id != user_id);
        let removed_factors = before_factors.saturating_sub(guard.mfa_factors.len());
        let mut revoked_sessions = 0usize;
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at_secs.is_none() {
                s.revoked_at_secs = Some(now_secs);
                revoked_sessions += 1;
            }
        }
        if let Some(u) = guard.users.get_mut(user_id) {
            u.revision += 1;
            return Ok((summarize_user(u, false), removed_factors, revoked_sessions));
        }
        Ok((
            summarize_user(&user, false),
            removed_factors,
            revoked_sessions,
        ))
    }

    /// Self-service password rotation: verifies `current_password` (enforcing
    /// login lockout on failure), validates `new_password` against `reqs` and
    /// recent password history, updates the Argon2id hash, clears
    /// `force_password_change`, and revokes every session except
    /// `keep_session_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn change_password(
        &self,
        user_id: &str,
        current_password: &str,
        new_password: &str,
        reqs: PasswordRequirements,
        keep_session_id: Option<&str>,
        client_ip: &str,
        now_secs: i64,
    ) -> Result<usize, AuthError> {
        validate_password_with_requirements(new_password, reqs)
            .map_err(AuthError::PasswordPolicy)?;
        let (password_hash, history, bucket_key) = {
            let guard = self.lock();
            let user = guard
                .users
                .get(user_id)
                .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
            let bucket_key = format!("{}:{}", user.tenant_id, user.username_norm);
            if let Some(retry_after_secs) =
                active_lockout_remaining(&guard, &bucket_key, client_ip, now_secs)
            {
                return Err(AuthError::LockedOut { retry_after_secs });
            }
            (
                user.password_hash.clone(),
                user.password_history.clone(),
                bucket_key,
            )
        };

        if !verify_password(current_password, &password_hash) {
            return Err(self.record_login_failure(&bucket_key, client_ip, now_secs));
        }

        if verify_password(new_password, &password_hash) {
            return Err(AuthError::PasswordPolicy(PasswordPolicyError::Reused));
        }
        let check_depth = reqs.history_depth;
        if check_depth > 0 {
            let recent = history.iter().rev().take(check_depth);
            for old_hash in recent {
                if old_hash != &password_hash && verify_password(new_password, old_hash) {
                    return Err(AuthError::PasswordPolicy(PasswordPolicyError::Reused));
                }
            }
        }

        let new_hash = hash_password(new_password, self.params).map_err(AuthError::Internal)?;
        let mut guard = self.lock();
        if let Some(retry_after_secs) =
            active_lockout_remaining(&guard, &bucket_key, client_ip, now_secs)
        {
            return Err(AuthError::LockedOut { retry_after_secs });
        }
        let user = guard
            .users
            .get_mut(user_id)
            .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
        user.password_hash = new_hash.clone();
        user.force_password_change = false;
        user.password_history.push(new_hash);
        let max_keep = reqs.history_depth.max(1);
        if user.password_history.len() > max_keep {
            let drop_n = user.password_history.len() - max_keep;
            user.password_history.drain(..drop_n);
        }
        user.revision += 1;
        if let Some(b) = guard.user_lockouts.get_mut(&bucket_key) {
            b.reset();
        }
        let mut revoked_others = 0usize;
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id
                && s.revoked_at_secs.is_none()
                && keep_session_id != Some(s.id.as_str())
            {
                s.revoked_at_secs = Some(now_secs);
                revoked_others += 1;
            }
        }
        Ok(revoked_others)
    }

    /// Async wrapper around [`Self::change_password`] offloading Argon2id work
    /// to Tokio's blocking pool under the hash concurrency semaphore.
    #[allow(clippy::too_many_arguments)]
    pub async fn change_password_async(
        self: &std::sync::Arc<Self>,
        user_id: String,
        current_password: String,
        new_password: String,
        reqs: PasswordRequirements,
        keep_session_id: Option<String>,
        client_ip: String,
        now_secs: i64,
    ) -> Result<usize, AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password hashing pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.change_password(
                &user_id,
                &current_password,
                &new_password,
                reqs,
                keep_session_id.as_deref(),
                &client_ip,
                now_secs,
            )
        })
        .await
        .map_err(|_| AuthError::Internal("password hashing worker failed"))?
    }

    /// Administrative password reset for a tenant user: validates
    /// `new_password` against `reqs` and history, updates the Argon2id hash,
    /// sets `force_password_change`, resets lockout, and revokes all active
    /// sessions.
    #[allow(clippy::too_many_arguments)]
    pub fn admin_reset_password(
        &self,
        tenant_id: &str,
        user_id: &str,
        new_password: &str,
        reqs: PasswordRequirements,
        force_password_change: bool,
        now_secs: i64,
    ) -> Result<(UserSummary, usize), AuthError> {
        validate_password_with_requirements(new_password, reqs)
            .map_err(AuthError::PasswordPolicy)?;
        let (history, bucket_key) = {
            let guard = self.lock();
            let user = guard
                .users
                .get(user_id)
                .filter(|u| u.tenant_id == tenant_id)
                .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
            if user.is_instance_operator {
                return Err(AuthError::ProtectedAccount(
                    "instance-operator passwords cannot be reset from a tenant API",
                ));
            }
            (
                user.password_history.clone(),
                format!("{}:{}", user.tenant_id, user.username_norm),
            )
        };
        let check_depth = reqs.history_depth;
        if check_depth > 0 {
            for old_hash in history.iter().rev().take(check_depth) {
                if verify_password(new_password, old_hash) {
                    return Err(AuthError::PasswordPolicy(PasswordPolicyError::Reused));
                }
            }
        }
        let new_hash = hash_password(new_password, self.params).map_err(AuthError::Internal)?;
        let mut guard = self.lock();
        let mfa_enabled = guard
            .mfa_factors
            .values()
            .any(|f| f.user_id == user_id && f.enabled && f.verified);
        let user = guard
            .users
            .get_mut(user_id)
            .filter(|u| u.tenant_id == tenant_id)
            .ok_or_else(|| AuthError::NotFound("user not found".to_owned()))?;
        user.password_hash = new_hash.clone();
        user.force_password_change = force_password_change;
        user.password_history.push(new_hash);
        let max_keep = reqs.history_depth.max(1);
        if user.password_history.len() > max_keep {
            let drop_n = user.password_history.len() - max_keep;
            user.password_history.drain(..drop_n);
        }
        user.revision += 1;
        let summary = summarize_user(user, mfa_enabled);
        if let Some(b) = guard.user_lockouts.get_mut(&bucket_key) {
            b.reset();
        }
        let mut revoked = 0usize;
        for s in guard.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at_secs.is_none() {
                s.revoked_at_secs = Some(now_secs);
                revoked += 1;
            }
        }
        Ok((summary, revoked))
    }

    /// Async wrapper around [`Self::admin_reset_password`] offloading Argon2id
    /// work to Tokio's blocking pool under the hash concurrency semaphore.
    #[allow(clippy::too_many_arguments)]
    pub async fn admin_reset_password_async(
        self: &std::sync::Arc<Self>,
        tenant_id: String,
        user_id: String,
        new_password: String,
        reqs: PasswordRequirements,
        force_password_change: bool,
        now_secs: i64,
    ) -> Result<(UserSummary, usize), AuthError> {
        let permit = self
            .hash_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AuthError::Internal("password hashing pool closed"))?;
        let store = std::sync::Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.admin_reset_password(
                &tenant_id,
                &user_id,
                &new_password,
                reqs,
                force_password_change,
                now_secs,
            )
        })
        .await
        .map_err(|_| AuthError::Internal("password hashing worker failed"))?
    }
}

fn summarize_user(u: &UserAccount, mfa_enabled: bool) -> UserSummary {
    UserSummary {
        id: u.id.clone(),
        tenant_id: u.tenant_id.clone(),
        username: u.username.clone(),
        email: u.email.clone(),
        display_name: u.display_name.clone(),
        status: u.status,
        is_break_glass: u.is_break_glass,
        is_instance_operator: u.is_instance_operator,
        mfa_enabled,
        last_login_secs: u.last_login_secs,
        revision: u.revision,
    }
}

fn summarize_session(s: &SessionRecord) -> SessionSummary {
    SessionSummary {
        id: s.id.clone(),
        user_id: s.user_id.clone(),
        auth_method: s.auth_method.as_str().to_owned(),
        auth_time_secs: s.auth_time_secs,
        last_active_secs: s.last_active_secs,
        idle_expires_secs: s.idle_expires_secs,
        absolute_expires_secs: s.absolute_expires_secs,
        client_ip: s.client_ip.clone(),
        revoked: s.revoked_at_secs.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    #[test]
    fn password_policy_and_argon2id_upgrade() {
        assert_eq!(
            validate_password_policy("short123", 14),
            Err(PasswordPolicyError::TooShort { min: 14 })
        );
        assert_eq!(
            validate_password_policy("password123456", 14),
            Err(PasswordPolicyError::Breached)
        );
        let good = "a-strong-passphrase-for-palisade";
        assert!(validate_password_policy(good, 14).is_ok());

        let old_params = Argon2Params {
            memory_kib: 512,
            iterations: 1,
            parallelism: 1,
        };
        let new_params = Argon2Params::for_tests();
        let hash = hash_password(good, old_params).unwrap();
        assert!(verify_password(good, &hash));
        assert!(!verify_password("wrong-passphrase-for-palisade", &hash));
        assert!(needs_rehash(&hash, new_params));
        assert!(!needs_rehash(&hash, old_params));
    }

    #[test]
    fn rfc_6238_totp_test_vectors() {
        // RFC 6238 Appendix B test vector for SHA-1 (8 digits) & SHA-256 (8 digits).
        let secret_sha1 = b"12345678901234567890";
        assert_eq!(
            totp_code(secret_sha1, 59, 30, 8, TotpAlgorithm::Sha1),
            94_287_082
        );
        assert_eq!(
            totp_code(secret_sha1, 1_111_111_109, 30, 8, TotpAlgorithm::Sha1),
            7_081_804
        );
        assert_eq!(
            totp_code(secret_sha1, 1_234_567_890, 30, 8, TotpAlgorithm::Sha1),
            89_005_924
        );

        let secret_sha256 = b"12345678901234567890123456789012";
        assert_eq!(
            totp_code(secret_sha256, 59, 30, 8, TotpAlgorithm::Sha256),
            46_119_246
        );

        // Base32 round-trip.
        let encoded = base32_encode(secret_sha1);
        assert_eq!(base32_decode(&encoded).unwrap(), secret_sha1);
    }

    #[test]
    fn totp_enrolment_qr_recovery_and_replay_protection() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let user = store
            .create_user(
                test_uuid(1),
                "t1".to_owned(),
                "alice".to_owned(),
                "alice@example.test".to_owned(),
                "Alice".to_owned(),
                "correct-palisade-passphrase-1",
                false,
                false,
            )
            .unwrap();

        let enrol = store
            .enrol_totp(
                test_uuid(2),
                &user.id,
                "Palisade",
                "Phone".to_owned(),
                TotpAlgorithm::Sha1,
            )
            .unwrap();
        assert_eq!(enrol.recovery_codes.len(), 10);
        assert!(
            enrol
                .otpauth_uri
                .starts_with("otpauth://totp/Palisade:alice")
        );
        assert!(!enrol.qr_unicode.is_empty());

        let secret = base32_decode(&enrol.secret_base32).unwrap();
        let now = 1_700_000_000_u64;
        let code = format!("{:06}", totp_code(&secret, now, 30, 6, TotpAlgorithm::Sha1));
        store
            .verify_totp_enrolment(&user.id, &enrol.factor_id, &code, now)
            .unwrap();

        // Login without TOTP fails with MfaRequired.
        let err = store
            .login(
                "t1",
                "alice",
                "correct-palisade-passphrase-1",
                None,
                "198.51.100.5",
                "ua",
                false,
                1800,
                43200,
                test_uuid(3),
                i64::try_from(now).unwrap(),
            )
            .unwrap_err();
        assert_eq!(err, AuthError::MfaRequired);

        // Replaying the exact same step fails.
        let replay = store
            .login(
                "t1",
                "alice",
                "correct-palisade-passphrase-1",
                Some(&code),
                "198.51.100.5",
                "ua",
                false,
                1800,
                43200,
                test_uuid(4),
                i64::try_from(now).unwrap(),
            )
            .unwrap_err();
        assert_eq!(replay, AuthError::InvalidCredentials);

        // Recovery code works once, then fails on second use.
        let (_, issued) = store
            .login(
                "t1",
                "alice",
                "correct-palisade-passphrase-1",
                Some(&enrol.recovery_codes[0]),
                "198.51.100.5",
                "ua",
                false,
                1800,
                43200,
                test_uuid(5),
                i64::try_from(now + 30).unwrap(),
            )
            .unwrap();
        assert_eq!(issued.summary.auth_method, "password+totp");

        let reused = store
            .login(
                "t1",
                "alice",
                "correct-palisade-passphrase-1",
                Some(&enrol.recovery_codes[0]),
                "198.51.100.5",
                "ua",
                false,
                1800,
                43200,
                test_uuid(6),
                i64::try_from(now + 60).unwrap(),
            )
            .unwrap_err();
        assert_eq!(reused, AuthError::InvalidCredentials);
    }

    #[test]
    fn lockout_thresholds_and_ip_binding_and_csrf() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let user = store
            .create_user(
                test_uuid(10),
                "t1".to_owned(),
                "bob".to_owned(),
                "bob@example.test".to_owned(),
                "Bob".to_owned(),
                "another-strong-palisade-pass",
                false,
                false,
            )
            .unwrap();

        // 10 failed logins trigger lockout; unknown user returns identical InvalidCredentials.
        let unknown_err = store
            .login(
                "t1",
                "nobody",
                "wrong-password-123456",
                None,
                "203.0.113.1",
                "ua",
                false,
                1800,
                43200,
                test_uuid(11),
                1000,
            )
            .unwrap_err();
        assert_eq!(unknown_err, AuthError::InvalidCredentials);

        for i in 0..MAX_USER_FAILURES {
            let err = store
                .login(
                    "t1",
                    "bob",
                    "wrong-password-123456",
                    None,
                    "203.0.113.2",
                    "ua",
                    false,
                    1800,
                    43200,
                    test_uuid(12),
                    1000 + i64::try_from(i).unwrap(),
                )
                .unwrap_err();
            if i + 1 == MAX_USER_FAILURES {
                assert!(matches!(err, AuthError::LockedOut { .. }));
            } else {
                assert_eq!(err, AuthError::InvalidCredentials);
            }
        }

        // After lockout expires, login succeeds.
        let (_, issued) = store
            .login(
                "t1",
                "bob",
                "another-strong-palisade-pass",
                None,
                "203.0.113.2",
                "agent-v1",
                false,
                1800,
                43200,
                test_uuid(13),
                2000,
            )
            .unwrap();

        let (_, sess) = store
            .authenticate_session(
                &issued.raw_session_token,
                "203.0.113.2",
                "agent-v1",
                SessionIpBinding::Exact,
                true,
                1800,
                2100,
            )
            .unwrap();
        assert!(
            store
                .verify_csrf(
                    &sess,
                    Some(&issued.raw_csrf_token),
                    Some(&issued.raw_csrf_token),
                )
                .is_ok()
        );
        assert_eq!(
            store.verify_csrf(&sess, Some(&issued.raw_csrf_token), Some("wrong")),
            Err(AuthError::CsrfInvalid)
        );

        // Changing IP ends the session under Exact binding.
        let ip_err = store
            .authenticate_session(
                &issued.raw_session_token,
                "203.0.113.99",
                "agent-v1",
                SessionIpBinding::Exact,
                true,
                1800,
                2101,
            )
            .unwrap_err();
        assert!(matches!(ip_err, AuthError::SessionInvalid(_)));
        assert!(store.list_user_sessions(&user.id)[0].revoked);
    }

    #[test]
    fn mfa_required_enforced_and_multiple_verified_totp_factors_supported() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let user = store
            .create_user(
                test_uuid(20),
                "t1".to_owned(),
                "mfa-user".to_owned(),
                "mfa@palisade.test".to_owned(),
                "MFA User".to_owned(),
                "super-long-mfa-test-passphrase",
                false,
                false,
            )
            .unwrap();

        // Tenant with mfa_required=true rejects unenrolled user.
        let err = store
            .login_with_policy(
                "t1",
                "mfa-user",
                "super-long-mfa-test-passphrase",
                None,
                "198.51.100.10",
                "browser",
                false,
                true,
                1800,
                3600,
                test_uuid(21),
                1_700_000_000,
            )
            .unwrap_err();
        assert_eq!(err, AuthError::MfaEnrollmentRequired);

        // Enrol and verify TWO separate TOTP factors.
        let f1 = store
            .enrol_totp(
                test_uuid(22),
                &user.id,
                "Palisade",
                "Primary".to_owned(),
                TotpAlgorithm::Sha1,
            )
            .unwrap();
        let f2 = store
            .enrol_totp(
                test_uuid(23),
                &user.id,
                "Palisade",
                "Backup Key".to_owned(),
                TotpAlgorithm::Sha1,
            )
            .unwrap();
        let s1 = base32_decode(&f1.secret_base32).unwrap();
        let s2 = base32_decode(&f2.secret_base32).unwrap();
        let t0 = 1_700_000_000_u64;
        let c1 = format!("{:06}", totp_code(&s1, t0, 30, 6, TotpAlgorithm::Sha1));
        let c2 = format!("{:06}", totp_code(&s2, t0, 30, 6, TotpAlgorithm::Sha1));
        store
            .verify_totp_enrolment(&user.id, &f1.factor_id, &c1, t0)
            .unwrap();
        store
            .verify_totp_enrolment(&user.id, &f2.factor_id, &c2, t0)
            .unwrap();

        // Login using the SECOND verified TOTP factor succeeds!
        let t1 = t0 + 60;
        let code_f2_login = format!("{:06}", totp_code(&s2, t1, 30, 6, TotpAlgorithm::Sha1));
        let (_, issued) = store
            .login_with_policy(
                "t1",
                "mfa-user",
                "super-long-mfa-test-passphrase",
                Some(&code_f2_login),
                "198.51.100.10",
                "browser",
                false,
                true,
                1800,
                3600,
                test_uuid(24),
                i64::try_from(t1).unwrap(),
            )
            .unwrap();

        // Step-up using the SECOND verified TOTP factor on the next step succeeds!
        let t2 = t1 + 60;
        let code_f2_step = format!("{:06}", totp_code(&s2, t2, 30, 6, TotpAlgorithm::Sha1));
        store
            .step_up_session(
                &issued.summary.id,
                "super-long-mfa-test-passphrase",
                Some(&code_f2_step),
                i64::try_from(t2).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn extract_cookie_from_headers_supports_http2_split_cookie_frames() {
        let mut headers = axum::http::HeaderMap::new();
        headers.append(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("__Host-palisade_session=sess123"),
        );
        headers.append(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("__Host-palisade_csrf=csrf456"),
        );
        assert_eq!(
            extract_cookie_from_headers(&headers, SESSION_COOKIE_NAME),
            Some("sess123")
        );
        assert_eq!(
            extract_cookie_from_headers(&headers, CSRF_COOKIE_NAME),
            Some("csrf456")
        );
        assert_eq!(extract_cookie_from_headers(&headers, "missing"), None);
    }

    #[test]
    fn authenticate_session_rejects_and_revokes_expired_account() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let summary = store
            .create_user(
                test_uuid(30),
                "t1".to_owned(),
                "temp-admin".to_owned(),
                "temp@example.com".to_owned(),
                "Temp Admin".to_owned(),
                "super-long-expiry-passphrase",
                false,
                false,
            )
            .unwrap();
        let mut user = store.get_user(&summary.id).unwrap();
        user.expires_at_secs = Some(1_700_001_000);
        store.upsert_hydrated_user(user);

        let (_, issued) = store
            .login_with_policy(
                "t1",
                "temp-admin",
                "super-long-expiry-passphrase",
                None,
                "198.51.100.11",
                "browser",
                false,
                false,
                1800,
                7200,
                test_uuid(31),
                1_700_000_000,
            )
            .unwrap();

        // Valid before account expiry.
        assert!(
            store
                .authenticate_session(
                    &issued.raw_session_token,
                    "198.51.100.11",
                    "browser",
                    SessionIpBinding::Exact,
                    true,
                    1800,
                    1_700_000_999,
                )
                .is_ok()
        );

        // Rejected once account reaches expires_at_secs and session is revoked.
        let err = store
            .authenticate_session(
                &issued.raw_session_token,
                "198.51.100.11",
                "browser",
                SessionIpBinding::Exact,
                true,
                1800,
                1_700_001_000,
            )
            .unwrap_err();
        assert!(matches!(err, AuthError::SessionInvalid("account expired")));
        let err2 = store
            .authenticate_session(
                &issued.raw_session_token,
                "198.51.100.11",
                "browser",
                SessionIpBinding::Exact,
                true,
                1800,
                1_700_000_500,
            )
            .unwrap_err();
        assert!(matches!(err2, AuthError::SessionInvalid("session revoked")));
    }

    #[test]
    fn oversized_password_rejected_before_argon2id() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let hash = hash_password("valid-palisade-passphrase-1", Argon2Params::for_tests()).unwrap();
        let huge = "a".repeat(MAX_PASSWORD_INPUT_BYTES + 1);
        assert!(!verify_password(&huge, &hash));
        assert!(hash_password(&huge, Argon2Params::for_tests()).is_err());
        let err = store
            .login_with_policy(
                "t1",
                "nobody",
                &huge,
                None,
                "198.51.100.22",
                "ua",
                false,
                false,
                1800,
                3600,
                test_uuid(40),
                1_700_000_000,
            )
            .unwrap_err();
        assert_eq!(err, AuthError::InvalidCredentials);
    }

    #[test]
    fn prune_expired_sessions_removes_old_and_keeps_active_and_recent_revoked() {
        let store = AuthStore::with_params(Argon2Params::for_tests());
        let user = store
            .create_user(
                test_uuid(41),
                "t1".to_owned(),
                "pruner".to_owned(),
                "pruner@example.test".to_owned(),
                "Pruner".to_owned(),
                "super-long-prune-passphrase",
                false,
                false,
            )
            .unwrap();
        let t0 = 1_700_000_000_i64;
        let (_, s_expired) = store
            .login_with_policy(
                "t1",
                "pruner",
                "super-long-prune-passphrase",
                None,
                "198.51.100.30",
                "ua",
                false,
                false,
                600,
                1200,
                test_uuid(42),
                t0,
            )
            .unwrap();
        let (_, s_revoked_recent) = store
            .login_with_policy(
                "t1",
                "pruner",
                "super-long-prune-passphrase",
                None,
                "198.51.100.30",
                "ua",
                false,
                false,
                10_000,
                20_000,
                test_uuid(43),
                t0 + 4_900,
            )
            .unwrap();
        let (_, s_active) = store
            .login_with_policy(
                "t1",
                "pruner",
                "super-long-prune-passphrase",
                None,
                "198.51.100.30",
                "ua",
                false,
                false,
                10_000,
                20_000,
                test_uuid(44),
                t0 + 5_000,
            )
            .unwrap();
        assert!(store.revoke_session(&s_revoked_recent.summary.id, t0 + 4_950));

        // At t0 + 5_000, `s_expired` has been expired past SESSION_PRUNE_GRACE_SECS
        // (600 + 3600 = 4200 <= 5000), while `s_revoked_recent` is still inside grace
        // and `s_active` is live.
        let removed = store.prune_expired_sessions(t0 + 5_000);
        assert_eq!(removed, 1);
        let remaining = store.list_user_sessions(&user.id);
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|s| s.id != s_expired.summary.id));
        assert!(
            store
                .session_tenant_for_token(&s_expired.raw_session_token)
                .is_none()
        );
        assert!(
            store
                .session_tenant_for_token(&s_active.raw_session_token)
                .is_some()
        );

        // Once grace elapses past revocation too, `s_revoked_recent` is pruned.
        let removed2 = store.prune_expired_sessions(t0 + 4_950 + SESSION_PRUNE_GRACE_SECS);
        assert_eq!(removed2, 1);
        assert_eq!(store.list_user_sessions(&user.id).len(), 1);
    }

    #[tokio::test]
    async fn login_with_policy_async_runs_on_blocking_pool() {
        let store = std::sync::Arc::new(AuthStore::with_params(Argon2Params::for_tests()));
        let user = store
            .create_user_async(
                test_uuid(45),
                "t1".to_owned(),
                "async-user".to_owned(),
                "async@example.test".to_owned(),
                "Async User".to_owned(),
                "strong-async-passphrase-14+".to_owned(),
                false,
                false,
            )
            .await
            .unwrap();
        let (logged_in, issued) = store
            .login_with_policy_async(
                "t1".to_owned(),
                "async-user".to_owned(),
                "strong-async-passphrase-14+".to_owned(),
                None,
                "198.51.100.31".to_owned(),
                "ua".to_owned(),
                false,
                false,
                1800,
                3600,
                test_uuid(46),
                1_700_000_000,
            )
            .await
            .unwrap();
        assert_eq!(logged_in.id, user.id);
        store
            .step_up_session_async(
                issued.summary.id,
                "strong-async-passphrase-14+".to_owned(),
                None,
                1_700_000_120,
            )
            .await
            .unwrap();
    }

    #[test]
    fn prune_lockout_map_preserves_victim_against_lexicographic_flood_and_caps_locked_entries() {
        let now = 1_700_000_000;
        let mut map = BTreeMap::new();

        // Victim "admin" is lexicographically smallest and has 5 recent failures.
        let mut admin_bucket = LockoutBucket::default();
        for i in 0..5 {
            admin_bucket.record_failure(now - 50 + i, MAX_USER_FAILURES);
        }
        map.insert("admin".to_owned(), admin_bucket);

        // Attacker floods 10,500 single-failure keys lexicographically greater than "admin".
        for i in 0..10_500usize {
            let mut b = LockoutBucket::default();
            b.record_failure(now - 10, MAX_USER_FAILURES);
            map.insert(format!("z{i:05}"), b);
        }

        prune_lockout_map(&mut map, now);
        assert_eq!(map.len(), MAX_LOCKOUT_BUCKETS);
        let kept = map
            .get("admin")
            .expect("victim lockout bucket must not be evicted by lexicographic spray");
        assert_eq!(kept.failures.len(), 5);

        // Even when > MAX_LOCKOUT_BUCKETS entries are actively locked, the map stays
        // strictly bounded at MAX_LOCKOUT_BUCKETS by evicting soonest-expiring lockouts.
        let mut locked_map = BTreeMap::new();
        for i in 0..10_200usize {
            let b = LockoutBucket {
                locked_until_secs: now + 100 + i64::try_from(i).unwrap(),
                lockout_count: 1,
                ..LockoutBucket::default()
            };
            locked_map.insert(format!("locked-{i:05}"), b);
        }
        prune_lockout_map(&mut locked_map, now);
        assert_eq!(locked_map.len(), MAX_LOCKOUT_BUCKETS);
        assert!(!locked_map.contains_key("locked-00000"));
        assert!(locked_map.contains_key("locked-10199"));
    }
}
