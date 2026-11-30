//! Inbound syslog (RFC 5424, RFC 3164), CEF, LEEF, and key=value parser plus
//! canonical network event normalisation (#207).
//!
//! Pure, bounded, `#![forbid(unsafe_code)]` decoding for untrusted inbound
//! firewall and network appliance logs, plus CIDR source allowlisting and
//! per-source token-bucket rate limiting for UDP/TCP/TLS syslog listeners.
//!
//! Every normalised [`Event`] is validated against the canonical schema
//! (`EventType::NetworkHostDecision`, `SourceKind::ThirdParty`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::events::{
    CURRENT, Category, Description, Direction, DnsName, Event, EventMode, EventType, IpAddress,
    LongText, Name, Network, Outcome, ResolutionMethod, Severity, Source, SourceKind, Timestamp,
    Token,
};
use crate::mapping::Envelope;

/// Maximum accepted inbound syslog message size in bytes (16 KiB).
pub const MAX_SYSLOG_BYTES: usize = 16 * 1024;
/// Maximum number of structured-data elements parsed in an RFC 5424 header.
pub const MAX_SD_ELEMENTS: usize = 16;
/// Maximum number of key-value pairs extracted from a payload or SD element.
pub const MAX_KV_PAIRS: usize = 128;
/// Maximum number of distinct source IPs tracked by [`SourceRateLimiter`].
pub const MAX_RATE_SOURCES: usize = 4096;

/// Why an inbound syslog message or network normalisation was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyslogError {
    /// Input was empty or exceeded [`MAX_SYSLOG_BYTES`].
    InvalidLength,
    /// Input was not valid UTF-8.
    InvalidUtf8,
    /// Missing or malformed `<PRI>` header (must be 0..=191).
    InvalidPriority,
    /// Header did not conform to RFC 5424 or RFC 3164.
    InvalidHeader(&'static str),
    /// Structured-data or payload structure was malformed or exceeded limits.
    InvalidPayload(&'static str),
    /// Parsed message did not contain enough network fields to form a valid
    /// canonical network event.
    InsufficientNetworkFields,
    /// Produced event failed canonical schema validation.
    SchemaValidation(String),
}

impl fmt::Display for SyslogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                write!(f, "syslog message must be 1 to {MAX_SYSLOG_BYTES} bytes")
            }
            Self::InvalidUtf8 => f.write_str("syslog message is not valid UTF-8"),
            Self::InvalidPriority => f.write_str("missing or invalid syslog <PRI> header"),
            Self::InvalidHeader(what) => write!(f, "invalid syslog header: {what}"),
            Self::InvalidPayload(what) => write!(f, "invalid syslog payload: {what}"),
            Self::InsufficientNetworkFields => {
                f.write_str("syslog payload lacks network address fields")
            }
            Self::SchemaValidation(msg) => write!(f, "canonical event validation failed: {msg}"),
        }
    }
}

impl std::error::Error for SyslogError {}

/// Which wire format the syslog header used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyslogFormat {
    /// RFC 5424 (`<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG`).
    Rfc5424,
    /// RFC 3164 (`<PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG`).
    Rfc3164,
}

/// One RFC 5424 structured-data element (`[sd-id k="v" ...]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredData {
    /// Structured-data identifier (for example `meta@32473`).
    pub id: String,
    /// Ordered key-value parameters.
    pub params: BTreeMap<String, String>,
}

/// Parsed Common Event Format (`CEF:0|...`) body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CefPayload {
    /// CEF format version (typically `0`).
    pub version: u8,
    /// Device vendor field.
    pub vendor: String,
    /// Device product field.
    pub product: String,
    /// Device version field.
    pub device_version: String,
    /// Signature / rule ID field.
    pub signature_id: String,
    /// Human-readable event name.
    pub name: String,
    /// Raw CEF severity string (0..=10 or Low/Medium/High/Very-High).
    pub severity: String,
    /// Extension key-value pairs (unescaped).
    pub extensions: BTreeMap<String, String>,
}

/// Parsed Log Event Extended Format (`LEEF:1.0|...` or `LEEF:2.0|...`) body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeefPayload {
    /// LEEF version string (`1.0` or `2.0`).
    pub version: String,
    /// Device vendor field.
    pub vendor: String,
    /// Device product field.
    pub product: String,
    /// Device version field.
    pub device_version: String,
    /// Event identifier field.
    pub event_id: String,
    /// Key-value attribute pairs.
    pub attributes: BTreeMap<String, String>,
}

/// Parsed structured payload inside a syslog message body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyslogPayload {
    /// Common Event Format (`CEF:`).
    Cef(CefPayload),
    /// Log Event Extended Format (`LEEF:`).
    Leef(LeefPayload),
    /// Generic `key=value` pairs extracted from the message body.
    KeyValue(BTreeMap<String, String>),
    /// Unstructured free text.
    Text(String),
}

/// A parsed inbound syslog message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyslogMessage {
    /// RFC 5424 or RFC 3164.
    pub format: SyslogFormat,
    /// Syslog facility (`pri / 8`, 0..=23).
    pub facility: u8,
    /// Syslog severity (`pri % 8`, 0 = Emergency .. 7 = Debug).
    pub severity: u8,
    /// Parsed UTC timestamp, if present and valid.
    pub timestamp: Option<Timestamp>,
    /// Reported hostname, if present (`-` in RFC 5424 becomes `None`).
    pub hostname: Option<String>,
    /// Application / tag name, if present.
    pub app_name: Option<String>,
    /// Process ID string, if present.
    pub proc_id: Option<String>,
    /// RFC 5424 message ID, if present.
    pub msg_id: Option<String>,
    /// RFC 5424 structured data elements.
    pub structured_data: Vec<StructuredData>,
    /// Raw message text after the header and structured data.
    pub raw_message: String,
    /// Parsed structured payload (CEF, LEEF, key=value, or raw text).
    pub payload: SyslogPayload,
}

/// Parses one inbound RFC 5424 or RFC 3164 syslog line.
///
/// `received_at` supplies the receiver's UTC timestamp for resolving RFC 3164
/// timestamps (which omit the year).
///
/// # Errors
///
/// [`SyslogError`] on oversized input, invalid UTF-8, bad `<PRI>`, or
/// malformed headers.
pub fn parse_syslog(raw: &[u8], received_at: Timestamp) -> Result<SyslogMessage, SyslogError> {
    if raw.is_empty() || raw.len() > MAX_SYSLOG_BYTES {
        return Err(SyslogError::InvalidLength);
    }
    let text = std::str::from_utf8(raw).map_err(|_| SyslogError::InvalidUtf8)?;
    let trimmed = text.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(SyslogError::InvalidLength);
    }

    let (pri, rest) = parse_pri(trimmed)?;
    let facility = pri / 8;
    let severity = pri % 8;

    // RFC 5424 starts immediately after `<PRI>` with version digit(s) + SP.
    if let Some(after_ver) = rest.strip_prefix("1 ") {
        return parse_rfc5424(facility, severity, after_ver);
    }
    parse_rfc3164(facility, severity, rest, received_at)
}

fn parse_pri(input: &str) -> Result<(u8, &str), SyslogError> {
    let rest = input
        .strip_prefix('<')
        .ok_or(SyslogError::InvalidPriority)?;
    let end = rest.find('>').ok_or(SyslogError::InvalidPriority)?;
    if end == 0 || end > 3 {
        return Err(SyslogError::InvalidPriority);
    }
    let digits = rest.get(..end).ok_or(SyslogError::InvalidPriority)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SyslogError::InvalidPriority);
    }
    let pri: u8 = digits.parse().map_err(|_| SyslogError::InvalidPriority)?;
    if pri > 191 {
        return Err(SyslogError::InvalidPriority);
    }
    let after = rest.get(end + 1..).ok_or(SyslogError::InvalidPriority)?;
    Ok((pri, after))
}

fn next_token(input: &str) -> Option<(&str, &str)> {
    let idx = input.find(' ')?;
    let tok = input.get(..idx)?;
    let rest = input.get(idx + 1..)?;
    Some((tok, rest))
}

fn nil_value(tok: &str) -> Option<String> {
    if tok.is_empty() || tok == "-" {
        None
    } else {
        Some(tok.to_owned())
    }
}

fn parse_rfc5424(facility: u8, severity: u8, rest: &str) -> Result<SyslogMessage, SyslogError> {
    let (ts_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("timestamp"))?;
    let (host_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("hostname"))?;
    let (app_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("app-name"))?;
    let (proc_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("procid"))?;
    let (msgid_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("msgid"))?;

    let timestamp = if ts_tok == "-" {
        None
    } else {
        Some(parse_rfc5424_timestamp(ts_tok).ok_or(SyslogError::InvalidHeader("timestamp"))?)
    };
    let (structured_data, msg_part) = parse_structured_data(rest)?;
    let raw_message = msg_part
        .strip_prefix('\u{feff}')
        .unwrap_or(msg_part)
        .to_owned();
    let payload = parse_payload(&raw_message)?;

    Ok(SyslogMessage {
        format: SyslogFormat::Rfc5424,
        facility,
        severity,
        timestamp,
        hostname: nil_value(host_tok),
        app_name: nil_value(app_tok),
        proc_id: nil_value(proc_tok),
        msg_id: nil_value(msgid_tok),
        structured_data,
        raw_message,
        payload,
    })
}

/// Parses an RFC 5424 timestamp (UTC `Z` or `±HH:MM` offset) into UTC [`Timestamp`].
fn parse_rfc5424_timestamp(raw: &str) -> Option<Timestamp> {
    // Direct UTC timestamps pass straight through `Timestamp::parse_utc`.
    if raw.ends_with('Z') || raw.ends_with('z') {
        let normalized = if raw.ends_with('z') {
            format!("{}Z", raw.get(..raw.len().saturating_sub(1))?)
        } else {
            raw.to_owned()
        };
        return Timestamp::parse_utc(&normalized).ok();
    }
    // Handle `YYYY-MM-DDTHH:MM:SS(.frac)?±HH:MM`.
    if raw.len() < 25 {
        return None;
    }
    let sign_pos = raw.len().checked_sub(6)?;
    let sign_byte = raw.as_bytes().get(sign_pos).copied()?;
    let sign: i64 = match sign_byte {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let offset_str = raw.get(sign_pos + 1..)?;
    let (oh_s, om_s) = offset_str.split_once(':')?;
    if oh_s.len() != 2 || om_s.len() != 2 {
        return None;
    }
    let oh: i64 = oh_s.parse().ok()?;
    let om: i64 = om_s.parse().ok()?;
    if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
        return None;
    }
    let base_str = format!("{}Z", raw.get(..sign_pos)?);
    let local_as_utc = Timestamp::parse_utc(&base_str).ok()?;
    let offset_micros = sign
        .checked_mul(oh * 3600 + om * 60)?
        .checked_mul(1_000_000)?;
    let utc_micros = local_as_utc.unix_micros().checked_sub(offset_micros)?;
    Timestamp::from_unix_micros(utc_micros)
}

fn parse_structured_data(input: &str) -> Result<(Vec<StructuredData>, &str), SyslogError> {
    if input == "-" {
        return Ok((Vec::new(), ""));
    }
    if let Some(after) = input.strip_prefix("- ") {
        return Ok((Vec::new(), after));
    }
    let mut elements = Vec::new();
    let mut cursor = input;
    while let Some(after_open) = cursor.strip_prefix('[') {
        if elements.len() >= MAX_SD_ELEMENTS {
            return Err(SyslogError::InvalidPayload(
                "too many structured-data elements",
            ));
        }
        let mut rest = after_open;
        let id_end = rest
            .find([' ', ']'])
            .ok_or(SyslogError::InvalidPayload("unterminated SD-ELEMENT"))?;
        let id = rest
            .get(..id_end)
            .ok_or(SyslogError::InvalidPayload("bad SD-ID"))?;
        if id.is_empty() {
            return Err(SyslogError::InvalidPayload("empty SD-ID"));
        }
        rest = rest
            .get(id_end..)
            .ok_or(SyslogError::InvalidPayload("truncated SD-ELEMENT"))?;

        let mut params = BTreeMap::new();
        loop {
            if let Some(after_close) = rest.strip_prefix(']') {
                cursor = after_close;
                break;
            }
            rest = rest
                .strip_prefix(' ')
                .ok_or(SyslogError::InvalidPayload("expected space or ] in SD"))?;
            if params.len() >= MAX_KV_PAIRS {
                return Err(SyslogError::InvalidPayload(
                    "too many structured-data parameters",
                ));
            }
            let eq = rest
                .find('=')
                .ok_or(SyslogError::InvalidPayload("missing = in SD-PARAM"))?;
            let key = rest
                .get(..eq)
                .ok_or(SyslogError::InvalidPayload("bad SD-PARAM name"))?;
            if key.is_empty() {
                return Err(SyslogError::InvalidPayload("empty SD-PARAM name"));
            }
            let after_eq = rest
                .get(eq + 1..)
                .ok_or(SyslogError::InvalidPayload("truncated SD-PARAM"))?;
            let after_quote = after_eq
                .strip_prefix('"')
                .ok_or(SyslogError::InvalidPayload("SD-PARAM value must be quoted"))?;
            let (val, after_val) = parse_sd_quoted_value(after_quote)?;
            params.insert(key.to_owned(), val);
            rest = after_val;
        }
        elements.push(StructuredData {
            id: id.to_owned(),
            params,
        });
    }
    if cursor.is_empty() {
        Ok((elements, ""))
    } else if let Some(msg) = cursor.strip_prefix(' ') {
        Ok((elements, msg))
    } else {
        Err(SyslogError::InvalidHeader("expected space after SD"))
    }
}

fn parse_sd_quoted_value(input: &str) -> Result<(String, &str), SyslogError> {
    let mut out = String::new();
    let mut chars = input.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => {
                let rest = input.get(idx + 1..).unwrap_or("");
                return Ok((out, rest));
            }
            '\\' => {
                let Some((_, escaped)) = chars.next() else {
                    return Err(SyslogError::InvalidPayload("dangling escape in SD-PARAM"));
                };
                out.push(escaped);
            }
            other => out.push(other),
        }
    }
    Err(SyslogError::InvalidPayload("unterminated quoted SD-PARAM"))
}

fn parse_rfc3164(
    facility: u8,
    severity: u8,
    rest: &str,
    received_at: Timestamp,
) -> Result<SyslogMessage, SyslogError> {
    // Try `Mmm dd hh:mm:ss HOSTNAME TAG: MSG` (15 bytes for timestamp).
    let (timestamp, after_ts) = if let Some((ts, tail)) = parse_rfc3164_timestamp(rest, received_at)
    {
        (Some(ts), tail)
    } else {
        (None, rest)
    };

    let (hostname, after_host) = if timestamp.is_some() {
        match next_token(after_ts) {
            Some((h, tail)) if !h.contains(':') => (nil_value(h), tail),
            _ => (None, after_ts),
        }
    } else {
        (None, after_ts)
    };

    let (app_name, proc_id, body) = parse_rfc3164_tag(after_host);
    let raw_message = body.to_owned();
    let payload = parse_payload(&raw_message)?;

    Ok(SyslogMessage {
        format: SyslogFormat::Rfc3164,
        facility,
        severity,
        timestamp,
        hostname,
        app_name,
        proc_id,
        msg_id: None,
        structured_data: Vec::new(),
        raw_message,
        payload,
    })
}

fn parse_rfc3164_timestamp(input: &str, received_at: Timestamp) -> Option<(Timestamp, &str)> {
    // Format: `Mmm dd hh:mm:ss ` (16 ASCII bytes, with single-digit day space-padded).
    if input.len() < 16 {
        return None;
    }
    let month_str = input.get(0..3)?;
    let month: u8 = match month_str {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    if input.get(3..4)? != " " || input.get(6..7)? != " " || input.get(15..16)? != " " {
        return None;
    }
    let day: u8 = input.get(4..6)?.trim_start().parse().ok()?;
    let time_str = input.get(7..15)?;
    let hour: u8 = time_str.get(0..2)?.parse().ok()?;
    if time_str.get(2..3)? != ":" || time_str.get(5..6)? != ":" {
        return None;
    }
    let minute: u8 = time_str.get(3..5)?.parse().ok()?;
    let second: u8 = time_str.get(6..8)?.parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    // Resolve year against `received_at`, handling Dec/Jan year rollover.
    let (mut year, recv_month) = utc_year_month(received_at);
    if month == 12 && recv_month == 1 {
        year = year.saturating_sub(1);
    } else if month == 1 && recv_month == 12 {
        year = year.saturating_add(1);
    }
    let iso = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    let ts = Timestamp::parse_utc(&iso).ok()?;
    let tail = input.get(16..)?;
    Some((ts, tail))
}

/// Extracts `(year, month)` in UTC from `ts` using Howard Hinnant's civil
/// calendar algorithm.
fn utc_year_month(ts: Timestamp) -> (u16, u8) {
    let secs = ts.unix_micros().div_euclid(1_000_000);
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (
        u16::try_from(y.clamp(0, 9999)).unwrap_or(1970),
        u8::try_from(m).unwrap_or(1),
    )
}

fn parse_rfc3164_tag(input: &str) -> (Option<String>, Option<String>, &str) {
    // Do not misparse `CEF:0|...` or `LEEF:1.0|...` as an RFC 3164 tag.
    if input.starts_with("CEF:") || input.starts_with("LEEF:") {
        return (None, None, input);
    }
    let Some(colon) = input.find(": ") else {
        return (None, None, input);
    };
    let Some(tag) = input.get(..colon) else {
        return (None, None, input);
    };
    if tag.is_empty() || tag.len() > 64 || tag.contains(' ') || tag.contains('=') {
        return (None, None, input);
    }
    let body = input.get(colon + 2..).unwrap_or("");
    if let Some(open) = tag.find('[')
        && let Some(close) = tag.strip_suffix(']')
    {
        let app = close.get(..open).unwrap_or("").to_owned();
        let pid = close.get(open + 1..).unwrap_or("").to_owned();
        return (
            (!app.is_empty()).then_some(app),
            (!pid.is_empty()).then_some(pid),
            body,
        );
    }
    (Some(tag.to_owned()), None, body)
}

/// Parses a structured payload (CEF, LEEF, generic `key=value`, or raw text).
///
/// # Errors
///
/// [`SyslogError::InvalidPayload`] if a `CEF:` or `LEEF:` header is malformed.
pub fn parse_payload(message: &str) -> Result<SyslogPayload, SyslogError> {
    let trimmed = message.trim();
    if let Some(rest) = trimmed.strip_prefix("CEF:") {
        return parse_cef(rest).map(SyslogPayload::Cef);
    }
    if let Some(rest) = trimmed.strip_prefix("LEEF:") {
        return parse_leef(rest).map(SyslogPayload::Leef);
    }
    let kv = parse_kv_pairs(trimmed);
    if kv.len() >= 2 {
        Ok(SyslogPayload::KeyValue(kv))
    } else {
        Ok(SyslogPayload::Text(trimmed.to_owned()))
    }
}

fn parse_cef(after_prefix: &str) -> Result<CefPayload, SyslogError> {
    let mut fields = Vec::with_capacity(7);
    let mut current = String::new();
    let mut chars = after_prefix.char_indices();
    let mut ext_start = after_prefix.len();

    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, esc)) = chars.next() {
                match esc {
                    '|' | '\\' => current.push(esc),
                    'n' => current.push('\n'),
                    'r' => current.push('\r'),
                    other => {
                        current.push('\\');
                        current.push(other);
                    }
                }
            }
        } else if ch == '|' {
            fields.push(std::mem::take(&mut current));
            if fields.len() == 7 {
                ext_start = idx + 1;
                break;
            }
        } else {
            current.push(ch);
        }
    }
    if fields.len() < 7 {
        return Err(SyslogError::InvalidPayload("CEF requires 7 header fields"));
    }
    let ver_str = fields
        .first()
        .ok_or(SyslogError::InvalidPayload("missing CEF version"))?;
    let version: u8 = ver_str
        .parse()
        .map_err(|_| SyslogError::InvalidPayload("invalid CEF version"))?;
    let ext_raw = after_prefix.get(ext_start..).unwrap_or("");
    let extensions = parse_cef_extensions(ext_raw);

    Ok(CefPayload {
        version,
        vendor: fields.get(1).cloned().unwrap_or_default(),
        product: fields.get(2).cloned().unwrap_or_default(),
        device_version: fields.get(3).cloned().unwrap_or_default(),
        signature_id: fields.get(4).cloned().unwrap_or_default(),
        name: fields.get(5).cloned().unwrap_or_default(),
        severity: fields.get(6).cloned().unwrap_or_default(),
        extensions,
    })
}

/// Parses CEF extension `key=value key2=value with spaces` pairs, handling
/// `\\`, `\=`, `\n`, `\r` escapes.
fn parse_cef_extensions(input: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = input.as_bytes();
    let mut eq_positions: Vec<(usize, usize)> = Vec::new();

    // Locate unescaped `=` tokens preceded by a valid key (`[A-Za-z0-9_.-]+`)
    // that starts either at index 0 or immediately after whitespace.
    let mut i = 0;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == b'=' {
            // Walk back to start of key.
            let mut kstart = i;
            while kstart > 0 {
                let Some(&prev) = bytes.get(kstart - 1) else {
                    break;
                };
                if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'-') {
                    kstart -= 1;
                } else {
                    break;
                }
            }
            let preceded_by_ws = kstart == 0
                || bytes
                    .get(kstart - 1)
                    .is_some_and(|c| c.is_ascii_whitespace());
            if preceded_by_ws && kstart < i {
                eq_positions.push((kstart, i));
                if eq_positions.len() >= MAX_KV_PAIRS {
                    break;
                }
            }
        }
        i += 1;
    }

    for (idx, &(kstart, eq_pos)) in eq_positions.iter().enumerate() {
        let Some(key) = input.get(kstart..eq_pos) else {
            continue;
        };
        let vstart = eq_pos + 1;
        let vend = eq_positions
            .get(idx + 1)
            .map_or(input.len(), |&(next_kstart, _)| next_kstart);
        let Some(raw_val) = input.get(vstart..vend) else {
            continue;
        };
        let val = unescape_cef_value(raw_val.trim_end());
        map.insert(key.to_owned(), val);
    }
    map
}

fn unescape_cef_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('=') => out.push('='),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_leef(after_prefix: &str) -> Result<LeefPayload, SyslogError> {
    let mut parts = after_prefix.splitn(6, '|');
    let version = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF version"))?;
    let vendor = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF vendor"))?;
    let product = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF product"))?;
    let device_version = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF device version"))?;
    let event_id = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF event ID"))?;
    let rest = parts
        .next()
        .ok_or(SyslogError::InvalidPayload("missing LEEF attributes"))?;

    let (delimiter, attrs_str) = if version == "2.0" {
        if let Some((delim_spec, after_delim)) = rest.split_once('|') {
            let delim = parse_leef_delimiter(delim_spec)?;
            (delim, after_delim)
        } else {
            ('\t', rest)
        }
    } else if version == "1.0" {
        ('\t', rest)
    } else {
        return Err(SyslogError::InvalidPayload("unsupported LEEF version"));
    };

    let mut attributes = BTreeMap::new();
    for pair in attrs_str.split(delimiter) {
        if attributes.len() >= MAX_KV_PAIRS {
            break;
        }
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            let k = k.trim();
            if !k.is_empty() {
                attributes.insert(k.to_owned(), v.trim().to_owned());
            }
        }
    }

    Ok(LeefPayload {
        version: version.to_owned(),
        vendor: vendor.to_owned(),
        product: product.to_owned(),
        device_version: device_version.to_owned(),
        event_id: event_id.to_owned(),
        attributes,
    })
}

fn parse_leef_delimiter(spec: &str) -> Result<char, SyslogError> {
    if spec.is_empty() {
        return Ok('\t');
    }
    if let Some(hex) = spec
        .strip_prefix("0x")
        .or_else(|| spec.strip_prefix("0X"))
        .or_else(|| spec.strip_prefix('x'))
        .or_else(|| spec.strip_prefix('X'))
    {
        let code = u32::from_str_radix(hex, 16)
            .map_err(|_| SyslogError::InvalidPayload("invalid LEEF hex delimiter"))?;
        return char::from_u32(code)
            .ok_or(SyslogError::InvalidPayload("invalid LEEF delimiter char"));
    }
    let mut chars = spec.chars();
    let ch = chars
        .next()
        .ok_or(SyslogError::InvalidPayload("empty LEEF delimiter"))?;
    if chars.next().is_some() {
        return Err(SyslogError::InvalidPayload(
            "LEEF delimiter must be a single char or hex code",
        ));
    }
    Ok(ch)
}

/// Parses generic `key=value` and `key="quoted value"` pairs from a syslog body.
#[must_use]
pub fn parse_kv_pairs(input: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut rest = input.trim();
    while !rest.is_empty() && out.len() < MAX_KV_PAIRS {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(eq) = rest.find('=') else {
            break;
        };
        let Some(candidate_key) = rest.get(..eq) else {
            break;
        };
        // If there was non-kv preamble words before the key, take the last token.
        let key = candidate_key
            .rsplit(|c: char| c.is_ascii_whitespace() || c == ',')
            .next()
            .unwrap_or("");
        let after_eq = rest.get(eq + 1..).unwrap_or("");
        let (val, next_rest) = if let Some(after_q) = after_eq.strip_prefix('"') {
            if let Some(end_q) = after_q.find('"') {
                (
                    after_q.get(..end_q).unwrap_or("").to_owned(),
                    after_q.get(end_q + 1..).unwrap_or(""),
                )
            } else {
                (after_q.to_owned(), "")
            }
        } else {
            let end = after_eq
                .find(|c: char| c.is_ascii_whitespace() || c == ',')
                .unwrap_or(after_eq.len());
            (
                after_eq.get(..end).unwrap_or("").to_owned(),
                after_eq.get(end..).unwrap_or(""),
            )
        };
        if !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            out.insert(key.to_owned(), val);
        }
        rest = next_rest;
    }
    out
}

/// Normalises a parsed inbound syslog message (CEF, LEEF, or `key=value`) into
/// a validated canonical [`Event`] (`network.host.decision`, `SourceKind::ThirdParty`).
///
/// # Errors
///
/// [`SyslogError::InsufficientNetworkFields`] if the message carries no
/// parseable network endpoint, or [`SyslogError::SchemaValidation`] if the
/// resulting event fails canonical validation.
pub fn normalize_network_event(
    msg: &SyslogMessage,
    envelope: &Envelope,
    received_at: Timestamp,
) -> Result<Event, SyslogError> {
    let (format_tag, rule_name, description_raw, fields, cef_sev) = match &msg.payload {
        SyslogPayload::Cef(c) => (
            "cef",
            (!c.name.is_empty()).then_some(c.name.as_str()),
            if !c.name.is_empty() {
                format!("Inbound firewall event: {}", c.name)
            } else {
                "Inbound CEF network event".to_owned()
            },
            &c.extensions,
            Some(c.severity.as_str()),
        ),
        SyslogPayload::Leef(l) => (
            "leef",
            (!l.event_id.is_empty()).then_some(l.event_id.as_str()),
            if !l.event_id.is_empty() {
                format!("Inbound firewall event: {}", l.event_id)
            } else {
                "Inbound LEEF network event".to_owned()
            },
            &l.attributes,
            None,
        ),
        SyslogPayload::KeyValue(kv) => (
            "syslog",
            kv.get("rule")
                .or_else(|| kv.get("policy"))
                .map(String::as_str),
            "Inbound syslog network event".to_owned(),
            kv,
            None,
        ),
        SyslogPayload::Text(_) => return Err(SyslogError::InsufficientNetworkFields),
    };

    let src_ip = lookup_first(fields, &["src", "src_ip", "source_ip", "saddr"])
        .and_then(|s| IpAddress::from_str(s).ok());
    let dst_ip = lookup_first(fields, &["dst", "dst_ip", "dest_ip", "daddr", "remote_ip"])
        .and_then(|s| IpAddress::from_str(s).ok());
    let src_port = lookup_first(fields, &["spt", "srcPort", "src_port", "sport"])
        .and_then(|s| s.parse::<u16>().ok());
    let dst_port = lookup_first(
        fields,
        &["dpt", "dstPort", "dst_port", "dport", "remote_port"],
    )
    .and_then(|s| s.parse::<u16>().ok());
    let protocol = lookup_first(fields, &["proto", "protocol"]).and_then(parse_ip_protocol);
    let direction =
        lookup_first(fields, &["deviceDirection", "direction", "dir"]).and_then(parse_direction);
    let remote_hostname = lookup_first(fields, &["dhost", "dstHost", "remote_host", "hostname"])
        .and_then(|s| DnsName::from_str(s).ok());
    let url =
        lookup_first(fields, &["request", "url"]).and_then(|s| LongText::new(s.to_owned()).ok());

    if src_ip.is_none() && dst_ip.is_none() && remote_hostname.is_none() {
        return Err(SyslogError::InsufficientNetworkFields);
    }

    let action_str =
        lookup_first(fields, &["act", "action", "disposition", "verdict"]).unwrap_or("info");
    let (outcome, mode) = map_network_outcome(action_str);

    let severity = cef_sev
        .and_then(parse_cef_severity)
        .or_else(|| map_syslog_severity(msg.severity, outcome))
        .ok_or_else(|| SyslogError::SchemaValidation("invalid severity".to_owned()))?;

    let network = Network {
        direction,
        protocol,
        local_ip: src_ip,
        local_port: src_port,
        remote_ip: dst_ip,
        remote_port: dst_port,
        resolution: remote_hostname
            .as_ref()
            .map(|_| ResolutionMethod::Requested),
        remote_hostname,
        url,
        unc: None,
    };

    let format =
        Token::from_str(format_tag).map_err(|e| SyslogError::SchemaValidation(e.to_string()))?;
    let action =
        Token::from_str("connect").map_err(|e| SyslogError::SchemaValidation(e.to_string()))?;
    let desc_clamped: String = description_raw.chars().take(512).collect();
    let description =
        Description::new(desc_clamped).map_err(|e| SyslogError::SchemaValidation(e.to_string()))?;
    let channel = msg
        .app_name
        .as_deref()
        .and_then(|s| Name::new(s.chars().take(256).collect::<String>()).ok());
    let rule_name = rule_name.and_then(|s| Name::new(s.chars().take(256).collect::<String>()).ok());

    let event = Event {
        schema_version: CURRENT,
        event_id: envelope.event_id,
        event_type: EventType::NetworkHostDecision,
        category: Category::Network,
        action,
        outcome,
        severity,
        mode,
        description,
        ts: msg.timestamp.unwrap_or(received_at),
        ts_agent_monotonic: envelope.ts_agent_monotonic,
        clock_synced: envelope.clock_synced,
        clock_skew_ms: envelope.clock_skew_ms,
        tenant_id: envelope.tenant_id,
        host: envelope.host.clone(),
        user: None,
        policy: None,
        seq: envelope.seq,
        prev_hash: envelope.prev_hash,
        labels: envelope.labels.clone(),
        source: Some(Source {
            kind: SourceKind::ThirdParty,
            event_id: None,
            record_id: None,
            channel,
            activity_id: None,
            format: Some(format),
            rule_name,
        }),
        process: None,
        file: None,
        script: None,
        native: None,
        agent: None,
        network: Some(network),
        device: None,
        registry: None,
        elevation: None,
        approval: None,
        admin: None,
        identity: None,
        audit_policy: None,
        restriction: None,
        probe: None,
        fim: None,
        aggregate: None,
        learning: None,
        mode_change: None,
    };

    event.validate().map_err(|errs| {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        SyslogError::SchemaValidation(joined)
    })?;
    Ok(event)
}

fn lookup_first<'a>(map: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(v) = map.get(key)
            && !v.is_empty()
            && v != "-"
        {
            return Some(v.as_str());
        }
    }
    None
}

fn parse_ip_protocol(raw: &str) -> Option<u8> {
    if let Ok(n) = raw.parse::<u8>() {
        return Some(n);
    }
    match raw.to_ascii_lowercase().as_str() {
        "icmp" => Some(1),
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmpv6" | "ipv6-icmp" => Some(58),
        _ => None,
    }
}

fn parse_direction(raw: &str) -> Option<Direction> {
    match raw.to_ascii_lowercase().as_str() {
        "0" | "in" | "inbound" | "ingress" => Some(Direction::Inbound),
        "1" | "out" | "outbound" | "egress" => Some(Direction::Outbound),
        "local" => Some(Direction::Local),
        _ => None,
    }
}

fn map_network_outcome(raw: &str) -> (Outcome, Option<EventMode>) {
    match raw.to_ascii_lowercase().as_str() {
        "block" | "blocked" | "deny" | "denied" | "drop" | "dropped" | "reject" | "rejected"
        | "reset" => (Outcome::Blocked, Some(EventMode::Enforce)),
        "allow" | "allowed" | "accept" | "accepted" | "permit" | "permitted" | "pass" => {
            (Outcome::Allowed, Some(EventMode::Enforce))
        }
        "audit" | "audited" | "alert" | "monitor" | "log" => {
            (Outcome::Audited, Some(EventMode::Audit))
        }
        _ => (Outcome::Info, None),
    }
}

fn parse_cef_severity(raw: &str) -> Option<Severity> {
    if let Ok(n) = raw.parse::<u8>() {
        return Severity::new(n.min(10));
    }
    let mapped = match raw.to_ascii_lowercase().as_str() {
        "low" => 3,
        "medium" => 5,
        "high" => 7,
        "very-high" | "critical" => 9,
        _ => return None,
    };
    Severity::new(mapped)
}

fn map_syslog_severity(syslog_sev: u8, outcome: Outcome) -> Option<Severity> {
    let val = match syslog_sev {
        0 => 10,
        1 => 9,
        2 => 8,
        3 => 7,
        4 => 5,
        5 => 3,
        6 => 2,
        _ => 1,
    };
    let val = if outcome == Outcome::Blocked && val < 5 {
        6
    } else {
        val
    };
    Severity::new(val)
}

// ---------------------------------------------------------------------------
// Listener guardrails: CIDR allowlist & per-source token-bucket rate limiter
// ---------------------------------------------------------------------------

/// An IPv4 or IPv6 CIDR prefix (for example `10.0.0.0/8` or `2001:db8::/32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrPrefix {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked network address.
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked network address.
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl CidrPrefix {
    /// Parses `<addr>/<prefix_len>` (or a bare IP address as `/32` or `/128`).
    ///
    /// # Errors
    ///
    /// Returns a static reason if the address or prefix length is invalid.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        let (addr_str, len_opt) = match trimmed.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str.parse().map_err(|_| "invalid IP address")?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match len_opt {
                    Some(l) => l.parse::<u8>().map_err(|_| "invalid IPv4 prefix length")?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return Err("IPv4 prefix length exceeds 32");
                }
                let mask = v4_mask(prefix_len);
                Ok(Self::V4 {
                    network: Ipv4Addr::from(u32::from(v4) & mask),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match len_opt {
                    Some(l) => l.parse::<u8>().map_err(|_| "invalid IPv6 prefix length")?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return Err("IPv6 prefix length exceeds 128");
                }
                let mask = v6_mask(prefix_len);
                Ok(Self::V6 {
                    network: Ipv6Addr::from(u128::from(v6) & mask),
                    prefix_len,
                })
            }
        }
    }

    /// Whether `ip` falls within this CIDR prefix.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & v4_mask(prefix_len)) == u32::from(network),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & v6_mask(prefix_len)) == u128::from(network),
            _ => false,
        }
    }
}

const fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Allowed-sources CIDR list for inbound syslog listeners (#207).
///
/// An empty allowlist fails closed (denies all sources).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrAllowlist {
    prefixes: Vec<CidrPrefix>,
}

impl CidrAllowlist {
    /// Builds an allowlist from CIDR strings.
    ///
    /// # Errors
    ///
    /// Returns the first invalid CIDR error.
    pub fn from_strs<I, S>(iter: I) -> Result<Self, &'static str>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut prefixes = Vec::new();
        for item in iter {
            prefixes.push(CidrPrefix::parse(item.as_ref())?);
        }
        Ok(Self { prefixes })
    }

    /// Whether `ip` matches any configured CIDR prefix.
    #[must_use]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        self.prefixes.iter().any(|p| p.contains(ip))
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: u64,
    last_micros: u64,
}

/// Bounded per-source IP token-bucket rate limiter for inbound syslog (#207).
#[derive(Debug)]
pub struct SourceRateLimiter {
    rate_per_sec: u64,
    burst: u64,
    buckets: BTreeMap<IpAddr, Bucket>,
    dropped: u64,
}

impl SourceRateLimiter {
    /// Creates a rate limiter allowing `rate_per_sec` messages per second per
    /// source IP (with a 1-second burst capacity).
    #[must_use]
    pub const fn new(rate_per_sec: u32) -> Self {
        let r = rate_per_sec as u64;
        Self {
            rate_per_sec: r,
            burst: r,
            buckets: BTreeMap::new(),
            dropped: 0,
        }
    }

    /// Total messages dropped by rate limiting.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Returns `true` if `source` is permitted to send a message at monotonic
    /// time `now_micros`.
    pub fn allow(&mut self, source: IpAddr, now_micros: u64) -> bool {
        if self.rate_per_sec == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        if !self.buckets.contains_key(&source) && self.buckets.len() >= MAX_RATE_SOURCES {
            // Evict the stalest bucket so unbounded source IPs cannot exhaust memory.
            if let Some(oldest_ip) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_micros)
                .map(|(ip, _)| *ip)
            {
                self.buckets.remove(&oldest_ip);
            }
        }
        let burst = self.burst;
        let rate = self.rate_per_sec;
        let bucket = self.buckets.entry(source).or_insert(Bucket {
            tokens: burst,
            last_micros: now_micros,
        });
        let elapsed = now_micros.saturating_sub(bucket.last_micros);
        let added =
            u64::try_from(u128::from(elapsed) * u128::from(rate) / 1_000_000).unwrap_or(u64::MAX);
        if added > 0 {
            bucket.tokens = bucket.tokens.saturating_add(added).min(burst);
            bucket.last_micros = now_micros;
        }
        if bucket.tokens > 0 {
            bucket.tokens -= 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{Host, HostId, Labels, TenantId, Uuid7};

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
    }

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [n; 16];
        b[6] = 0x70 | (n & 0x0f);
        b[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn test_envelope() -> Envelope {
        Envelope {
            event_id: uuid(1),
            tenant_id: TenantId(uuid(2)),
            host: Host {
                id: HostId(uuid(3)),
                name: Some(Name::new("fw-edge-01".to_owned()).unwrap()),
                fqdn: None,
                domain: None,
                os: None,
                os_build: None,
                arch: None,
                agent_version: None,
                ips: Default::default(),
                groups: Default::default(),
            },
            seq: 0,
            prev_hash: None,
            clock_synced: true,
            ts_agent_monotonic: None,
            clock_skew_ms: None,
            labels: Labels::default(),
        }
    }

    #[test]
    fn parses_rfc5424_cef_and_normalizes_to_valid_canonical_event() {
        let line = b"<134>1 2026-11-30T11:55:00Z fw-edge-01 netwall 421 - [meta@32473 env=\"prod\"] CEF:0|Acme|EdgeWall|2.4|FW-100|Outbound\\|Block|7|src=10.1.2.3 spt=54321 dst=198.51.100.7 dpt=443 proto=TCP act=block deviceDirection=1 dhost=bad.example.test msg=blocked\\=rule\n";
        let parsed = parse_syslog(line, ts()).unwrap();
        assert_eq!(parsed.format, SyslogFormat::Rfc5424);
        assert_eq!(parsed.facility, 16);
        assert_eq!(parsed.severity, 6);
        assert_eq!(parsed.hostname.as_deref(), Some("fw-edge-01"));
        assert_eq!(parsed.app_name.as_deref(), Some("netwall"));
        assert_eq!(parsed.structured_data.len(), 1);
        assert_eq!(
            parsed
                .structured_data
                .first()
                .unwrap()
                .params
                .get("env")
                .map(String::as_str),
            Some("prod")
        );

        let SyslogPayload::Cef(ref cef) = parsed.payload else {
            panic!("expected CEF payload");
        };
        assert_eq!(cef.name, "Outbound|Block");
        assert_eq!(
            cef.extensions.get("msg").map(String::as_str),
            Some("blocked=rule")
        );

        let event = normalize_network_event(&parsed, &test_envelope(), ts()).unwrap();
        assert_eq!(event.event_type, EventType::NetworkHostDecision);
        assert_eq!(event.outcome, Outcome::Blocked);
        assert_eq!(event.severity.get(), 7);
        assert_eq!(
            event
                .source
                .as_ref()
                .and_then(|s| s.format.as_ref().map(Token::as_str)),
            Some("cef")
        );
        let net = event.network.as_ref().unwrap();
        assert_eq!(net.direction, Some(Direction::Outbound));
        assert_eq!(net.protocol, Some(6));
        assert_eq!(net.local_port, Some(54321));
        assert_eq!(net.remote_port, Some(443));
        assert_eq!(
            net.remote_hostname.as_ref().map(DnsName::as_str),
            Some("bad.example.test")
        );
    }

    #[test]
    fn parses_rfc3164_leef_2_with_custom_delimiter() {
        let line = b"<14>Nov 30 11:59:59 border-gw fw[99]: LEEF:2.0|Acme|Gateway|1.0|DENY_CONN|^|src=192.0.2.10^dst=203.0.113.5^dstPort=22^proto=tcp^action=deny";
        let parsed = parse_syslog(line, ts()).unwrap();
        assert_eq!(parsed.format, SyslogFormat::Rfc3164);
        assert_eq!(parsed.hostname.as_deref(), Some("border-gw"));
        assert_eq!(parsed.app_name.as_deref(), Some("fw"));
        assert_eq!(parsed.proc_id.as_deref(), Some("99"));

        let event = normalize_network_event(&parsed, &test_envelope(), ts()).unwrap();
        assert_eq!(event.outcome, Outcome::Blocked);
        assert_eq!(
            event
                .source
                .as_ref()
                .and_then(|s| s.format.as_ref().map(Token::as_str)),
            Some("leef")
        );
        let net = event.network.as_ref().unwrap();
        assert_eq!(net.remote_port, Some(22));
        assert_eq!(net.protocol, Some(6));
    }

    #[test]
    fn parses_key_value_firewall_syslog() {
        let line = b"<134>1 2026-11-30T11:50:00+02:00 gw01 pktfilter - - - action=allow src_ip=10.0.0.5 dst_ip=198.51.100.20 dst_port=80 proto=tcp direction=outbound";
        let parsed = parse_syslog(line, ts()).unwrap();
        assert_eq!(
            parsed.timestamp,
            Some(Timestamp::parse_utc("2026-11-30T09:50:00Z").unwrap())
        );
        let event = normalize_network_event(&parsed, &test_envelope(), ts()).unwrap();
        assert_eq!(event.outcome, Outcome::Allowed);
        assert_eq!(event.network.as_ref().unwrap().remote_port, Some(80));
    }

    #[test]
    fn cidr_allowlist_and_rate_limiter_enforce_bounds() {
        let list = CidrAllowlist::from_strs(["10.0.0.0/8", "2001:db8::/32"]).unwrap();
        assert!(list.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))));
        assert!(!list.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(list.is_allowed("2001:db8::1".parse().unwrap()));
        assert!(!list.is_allowed("2001:db9::1".parse().unwrap()));

        let mut rl = SourceRateLimiter::new(2);
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(rl.allow(src, 0));
        assert!(rl.allow(src, 100));
        assert!(!rl.allow(src, 200));
        assert_eq!(rl.dropped(), 1);
        // After 1 second, tokens refill.
        assert!(rl.allow(src, 1_000_200));
    }
}
