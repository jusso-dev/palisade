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
/// Maximum number of per-source parser profiles in a [`SourceParserRegistry`].
pub const MAX_PARSER_PROFILES: usize = 64;
/// Maximum byte length of one per-source regex parser pattern.
pub const MAX_REGEX_PATTERN_BYTES: usize = 1024;
/// Maximum compiled automaton memory budget per regex parser profile (256 KiB).
const MAX_REGEX_ENGINE_BYTES: usize = 256 * 1024;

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
    if elements.is_empty() {
        return Err(SyslogError::InvalidHeader(
            "missing RFC 5424 structured data",
        ));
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
                if matches!(escaped, '"' | '\\' | ']') {
                    out.push(escaped);
                } else {
                    out.push('\\');
                    out.push(escaped);
                }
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
            Some((h, tail)) if !h.contains(':') || h.parse::<Ipv6Addr>().is_ok() => {
                (nil_value(h), tail)
            }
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
    let Some(colon) = input.find(':') else {
        return (None, None, input);
    };
    let Some(tag) = input.get(..colon) else {
        return (None, None, input);
    };
    if tag.is_empty() || tag.len() > 64 || tag.contains(' ') || tag.contains('=') {
        return (None, None, input);
    }
    let after_colon = input.get(colon + 1..).unwrap_or("");
    let body = after_colon.strip_prefix(' ').unwrap_or(after_colon);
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

/// Returns `true` when `kv` contains at least one recognised network endpoint
/// key so single-pair network logs (for example `src=192.0.2.10`) stay
/// structured for [`normalize_network_event`].
fn has_network_endpoint_key(kv: &BTreeMap<String, String>) -> bool {
    const ENDPOINT_KEYS: &[&str] = &[
        "src",
        "srcip",
        "src_ip",
        "source_ip",
        "saddr",
        "dst",
        "dstip",
        "dst_ip",
        "dest_ip",
        "daddr",
        "remote_ip",
        "dhost",
        "dstHost",
        "remote_host",
        "hostname",
    ];
    ENDPOINT_KEYS.iter().any(|k| kv.contains_key(*k))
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
    if kv.len() >= 2 || (kv.len() == 1 && has_network_endpoint_key(&kv)) {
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
                // Scan one past `MAX_KV_PAIRS` so the last retained field's value
                // terminates cleanly at the start of field `MAX_KV_PAIRS + 1`.
                if eq_positions.len() > MAX_KV_PAIRS {
                    break;
                }
            }
        }
        i += 1;
    }

    for (idx, &(kstart, eq_pos)) in eq_positions.iter().take(MAX_KV_PAIRS).enumerate() {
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
    let mut chars = spec.chars();
    let first = chars
        .next()
        .ok_or(SyslogError::InvalidPayload("empty LEEF delimiter"))?;
    // A single-character delimiter spec (including literal `x`/`X`) is literal.
    if chars.next().is_none() {
        return Ok(first);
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
    Err(SyslogError::InvalidPayload(
        "LEEF delimiter must be a single char or hex code",
    ))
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
    normalize_network_event_with_profiles(
        msg,
        None,
        &SourceParserRegistry::default(),
        envelope,
        received_at,
    )
}

/// Normalises a parsed inbound syslog message into a validated canonical
/// [`Event`] (`network.host.decision`, `SourceKind::ThirdParty`), trying any
/// matching per-source parser profile in `profiles` before falling back to
/// built-in CEF, LEEF, and `key=value` extraction (#207).
///
/// # Errors
///
/// [`SyslogError::InsufficientNetworkFields`] if the message carries no
/// parseable network endpoint, or [`SyslogError::SchemaValidation`] if the
/// resulting event fails canonical validation.
pub fn normalize_network_event_with_profiles(
    msg: &SyslogMessage,
    peer_ip: Option<IpAddr>,
    profiles: &SourceParserRegistry,
    envelope: &Envelope,
    received_at: Timestamp,
) -> Result<Event, SyslogError> {
    if let Some((profile_name, extracted)) = profiles.extract(peer_ip, msg) {
        let rule_name = extracted
            .get("rule")
            .or_else(|| extracted.get("policy"))
            .map(String::as_str)
            .or(Some(profile_name));
        let desc = format!("Inbound syslog event ({profile_name})");
        return normalize_network_fields(
            msg,
            "syslog",
            rule_name,
            desc,
            &extracted,
            None,
            envelope,
            received_at,
        );
    }

    let (format_tag, rule_name, description_raw, fields, payload_sev) = match &msg.payload {
        SyslogPayload::Cef(c) => (
            "cef",
            (!c.name.is_empty()).then_some(c.name.as_str()),
            if !c.name.is_empty() {
                format!("Inbound firewall event: {}", c.name)
            } else {
                "Inbound CEF network event".to_owned()
            },
            &c.extensions,
            parse_cef_severity(&c.severity),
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
            l.attributes.get("sev").and_then(|s| parse_leef_severity(s)),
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

    normalize_network_fields(
        msg,
        format_tag,
        rule_name,
        description_raw,
        fields,
        payload_sev,
        envelope,
        received_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn normalize_network_fields(
    msg: &SyslogMessage,
    format_tag: &str,
    rule_name: Option<&str>,
    description_raw: String,
    fields: &BTreeMap<String, String>,
    payload_sev: Option<Severity>,
    envelope: &Envelope,
    received_at: Timestamp,
) -> Result<Event, SyslogError> {
    let src_ip = lookup_first(fields, &["src", "srcip", "src_ip", "source_ip", "saddr"])
        .and_then(|s| IpAddress::from_str(s).ok());
    let dst_ip = lookup_first(
        fields,
        &["dst", "dstip", "dst_ip", "dest_ip", "daddr", "remote_ip"],
    )
    .and_then(|s| IpAddress::from_str(s).ok());
    let src_port = lookup_first(fields, &["spt", "srcPort", "srcport", "src_port", "sport"])
        .and_then(|s| s.parse::<u16>().ok());
    let dst_port = lookup_first(
        fields,
        &[
            "dpt",
            "dstPort",
            "dstport",
            "dst_port",
            "dport",
            "remote_port",
        ],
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

    let severity = payload_sev
        .or_else(|| map_syslog_severity(msg.severity, outcome))
        .ok_or_else(|| SyslogError::SchemaValidation("invalid severity".to_owned()))?;

    // `Network` defines `local_*` as the device's endpoint and `remote_*` as
    // the peer. For inbound traffic, the source is the remote peer and the
    // destination is the local device.
    let (local_ip, local_port, remote_ip, remote_port) = if direction == Some(Direction::Inbound) {
        (dst_ip, dst_port, src_ip, src_port)
    } else {
        (src_ip, src_port, dst_ip, dst_port)
    };

    let network = Network {
        direction,
        protocol,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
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
        time_source: None,
        local_ts: None,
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

/// Parses an IBM LEEF `sev` attribute (integer on the 1..=10 scale).
fn parse_leef_severity(raw: &str) -> Option<Severity> {
    let n: u8 = raw.trim().parse().ok()?;
    if (1..=10).contains(&n) {
        Severity::new(n)
    } else {
        None
    }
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
    ///
    /// Out-of-range prefix lengths (`> 32` for IPv4 or `> 128` for IPv6)
    /// defensively return `false` without panicking.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) if prefix_len <= 32 => {
                let mask = v4_mask(prefix_len);
                (u32::from(v4) & mask) == (u32::from(network) & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) if prefix_len <= 128 => {
                let mask = v6_mask(prefix_len);
                (u128::from(v6) & mask) == (u128::from(network) & mask)
            }
            _ => false,
        }
    }
}

const fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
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

    /// Whether the allowlist has no CIDR entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Configurable per-source parser profiles (regex named captures & key=value)
// ---------------------------------------------------------------------------

/// Why a per-source syslog parser profile could not be compiled (#207).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceParserError {
    /// More than [`MAX_PARSER_PROFILES`] profiles were provided.
    TooManyProfiles,
    /// A profile's name was empty.
    EmptyName,
    /// A regex pattern exceeded [`MAX_REGEX_PATTERN_BYTES`].
    PatternTooLong,
    /// A regex pattern failed syntax or size-bounded compilation.
    InvalidPattern(String),
    /// A key-value profile used invalid or identical delimiter/separator characters.
    InvalidSeparator,
}

impl fmt::Display for SourceParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyProfiles => {
                write!(f, "at most {MAX_PARSER_PROFILES} parser profiles allowed")
            }
            Self::EmptyName => f.write_str("parser profile name must not be empty"),
            Self::PatternTooLong => write!(
                f,
                "parser regex pattern exceeds {MAX_REGEX_PATTERN_BYTES} bytes"
            ),
            Self::InvalidPattern(msg) => write!(f, "invalid parser regex pattern: {msg}"),
            Self::InvalidSeparator => f.write_str("invalid key-value delimiter or separator"),
        }
    }
}

impl std::error::Error for SourceParserError {}

/// How a per-source syslog parser extracts network fields from `raw_message` (#207).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceParserKind {
    /// Linear-time regular expression with named capture groups (for example
    /// `(?<src>[0-9.]+)`). Optional `field_map` renames capture group names to
    /// canonical keys (`src`, `dst`, `spt`, `dpt`, `proto`, `act`, `direction`,
    /// `dhost`, `rule`).
    Regex {
        /// Regular expression pattern (bounded to [`MAX_REGEX_PATTERN_BYTES`]).
        pattern: String,
        /// Optional capture-group name to canonical field key remapping.
        field_map: BTreeMap<String, String>,
    },
    /// Delimited `key<sep>value` extraction with configurable pair delimiter,
    /// key/value separator, and optional field-name remapping.
    KeyValue {
        /// Character separating pairs (for example `' '`, `','`, `';'`, `'|'`, `'\t'`).
        delimiter: char,
        /// Character separating key from value (for example `'='` or `':'`).
        kv_separator: char,
        /// Optional source key to canonical field key remapping.
        field_map: BTreeMap<String, String>,
    },
}

/// Configuration for one per-source inbound syslog parser profile (#207).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceParserProfile {
    /// Stable profile name (used as fallback `source.rule_name`).
    pub name: String,
    /// Optional peer IP CIDR selector. When empty, matches any allowed peer.
    pub source_cidrs: CidrAllowlist,
    /// Optional case-insensitive exact match on syslog `app_name`.
    pub app_name: Option<String>,
    /// Optional case-insensitive exact match on syslog `hostname`.
    pub hostname: Option<String>,
    /// Extraction method (regex named captures or custom key=value).
    pub kind: SourceParserKind,
}

#[derive(Clone)]
enum CompiledParser {
    Regex {
        regex: regex_automata::meta::Regex,
        capture_names: Vec<(usize, String)>,
        field_map: BTreeMap<String, String>,
    },
    KeyValue {
        delimiter: char,
        kv_separator: char,
        field_map: BTreeMap<String, String>,
    },
}

#[derive(Clone)]
struct CompiledProfile {
    name: String,
    source_cidrs: CidrAllowlist,
    app_name: Option<String>,
    hostname: Option<String>,
    parser: CompiledParser,
}

impl CompiledProfile {
    fn matches(&self, peer_ip: Option<IpAddr>, msg: &SyslogMessage) -> bool {
        if !self.source_cidrs.is_empty()
            && !peer_ip.is_some_and(|ip| self.source_cidrs.is_allowed(ip))
        {
            return false;
        }
        if let Some(expected_app) = &self.app_name
            && !msg
                .app_name
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(expected_app))
        {
            return false;
        }
        if let Some(expected_host) = &self.hostname
            && !msg
                .hostname
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(expected_host))
        {
            return false;
        }
        true
    }

    fn extract(&self, raw_message: &str) -> Option<BTreeMap<String, String>> {
        match &self.parser {
            CompiledParser::Regex {
                regex,
                capture_names,
                field_map,
            } => {
                let mut caps = regex.create_captures();
                regex.captures(raw_message, &mut caps);
                if !caps.is_match() {
                    return None;
                }
                let mut out = BTreeMap::new();
                for (group_idx, name) in capture_names {
                    if out.len() >= MAX_KV_PAIRS {
                        break;
                    }
                    if let Some(span) = caps.get_group(*group_idx)
                        && let Some(val) = raw_message.get(span.start..span.end)
                    {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() {
                            let target =
                                field_map.get(name).cloned().unwrap_or_else(|| name.clone());
                            out.insert(target, trimmed.to_owned());
                        }
                    }
                }
                (!out.is_empty()).then_some(out)
            }
            CompiledParser::KeyValue {
                delimiter,
                kv_separator,
                field_map,
            } => {
                let raw_pairs = parse_delimited_kv_pairs(raw_message, *delimiter, *kv_separator);
                if raw_pairs.is_empty() {
                    return None;
                }
                let mut out = BTreeMap::new();
                for (k, v) in raw_pairs {
                    if out.len() >= MAX_KV_PAIRS {
                        break;
                    }
                    let target = field_map.get(&k).cloned().unwrap_or(k);
                    out.insert(target, v);
                }
                (!out.is_empty()).then_some(out)
            }
        }
    }
}

/// Compiled registry of per-source inbound syslog parser profiles (#207).
#[derive(Clone, Default)]
pub struct SourceParserRegistry {
    profiles: Vec<CompiledProfile>,
}

impl fmt::Debug for SourceParserRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.profiles.iter().map(|p| p.name.as_str()).collect();
        f.debug_struct("SourceParserRegistry")
            .field("profiles", &names)
            .finish()
    }
}

impl SourceParserRegistry {
    /// Compiles a bounded ordered list of per-source parser profiles.
    ///
    /// # Errors
    ///
    /// [`SourceParserError`] if the profile count, pattern length, syntax, or
    /// memory budget is exceeded.
    pub fn compile(profiles: &[SourceParserProfile]) -> Result<Self, SourceParserError> {
        if profiles.len() > MAX_PARSER_PROFILES {
            return Err(SourceParserError::TooManyProfiles);
        }
        let mut compiled = Vec::with_capacity(profiles.len());
        for profile in profiles {
            if profile.name.trim().is_empty() {
                return Err(SourceParserError::EmptyName);
            }
            let parser = match &profile.kind {
                SourceParserKind::Regex { pattern, field_map } => {
                    if pattern.is_empty() {
                        return Err(SourceParserError::InvalidPattern(
                            "pattern must not be empty".to_owned(),
                        ));
                    }
                    if pattern.len() > MAX_REGEX_PATTERN_BYTES {
                        return Err(SourceParserError::PatternTooLong);
                    }
                    let regex = regex_automata::meta::Regex::builder()
                        .configure(
                            regex_automata::meta::Config::new()
                                .nfa_size_limit(Some(MAX_REGEX_ENGINE_BYTES))
                                .hybrid_cache_capacity(MAX_REGEX_ENGINE_BYTES)
                                .dfa_size_limit(Some(MAX_REGEX_ENGINE_BYTES)),
                        )
                        .build(pattern)
                        .map_err(|e| SourceParserError::InvalidPattern(e.to_string()))?;
                    let capture_names: Vec<(usize, String)> = regex
                        .group_info()
                        .pattern_names(regex_automata::PatternID::ZERO)
                        .enumerate()
                        .filter_map(|(idx, name)| name.map(|n| (idx, n.to_owned())))
                        .collect();
                    if capture_names.is_empty() {
                        return Err(SourceParserError::InvalidPattern(
                            "pattern must define at least one named capture group".to_owned(),
                        ));
                    }
                    CompiledParser::Regex {
                        regex,
                        capture_names,
                        field_map: field_map.clone(),
                    }
                }
                SourceParserKind::KeyValue {
                    delimiter,
                    kv_separator,
                    field_map,
                } => {
                    if *delimiter == *kv_separator
                        || *delimiter == '"'
                        || *kv_separator == '"'
                        || delimiter.is_control() && *delimiter != '\t'
                        || kv_separator.is_control()
                    {
                        return Err(SourceParserError::InvalidSeparator);
                    }
                    CompiledParser::KeyValue {
                        delimiter: *delimiter,
                        kv_separator: *kv_separator,
                        field_map: field_map.clone(),
                    }
                }
            };
            compiled.push(CompiledProfile {
                name: profile.name.clone(),
                source_cidrs: profile.source_cidrs.clone(),
                app_name: profile.app_name.clone(),
                hostname: profile.hostname.clone(),
                parser,
            });
        }
        Ok(Self { profiles: compiled })
    }

    /// Number of compiled profiles in this registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    /// Whether no profiles are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Applies the first matching profile to `msg` and returns `(profile_name, fields)`.
    #[must_use]
    pub fn extract(
        &self,
        peer_ip: Option<IpAddr>,
        msg: &SyslogMessage,
    ) -> Option<(&str, BTreeMap<String, String>)> {
        for profile in &self.profiles {
            if !profile.matches(peer_ip, msg) {
                continue;
            }
            if let Some(fields) = profile.extract(&msg.raw_message) {
                return Some((profile.name.as_str(), fields));
            }
        }
        None
    }
}

/// Parses delimited `key<sep>value` pairs respecting double-quoted values.
#[must_use]
pub fn parse_delimited_kv_pairs(
    input: &str,
    delimiter: char,
    kv_separator: char,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut token = String::new();
    let mut in_quotes = false;
    let mut push_token = |raw_tok: &str| {
        if out.len() >= MAX_KV_PAIRS {
            return;
        }
        let trimmed = raw_tok.trim();
        let Some((k, v)) = trimmed.split_once(kv_separator) else {
            return;
        };
        let key = k.trim();
        let val = v.trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(val);
        if !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            out.insert(key.to_owned(), unquoted.to_owned());
        }
    };
    for ch in input.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            token.push(ch);
        } else if !in_quotes && ch == delimiter {
            push_token(&token);
            token.clear();
        } else {
            token.push(ch);
        }
    }
    if !token.is_empty() {
        push_token(&token);
    }
    out
}

/// Fixed-point token scale: `1_000_000` micro-tokens equal 1 whole token, so
/// fractional refill credit is preserved losslessly across calls.
const MICRO_TOKEN_SCALE: u128 = 1_000_000;

#[derive(Debug)]
struct Bucket {
    micro_tokens: u128,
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

    fn capacity_micro_tokens(&self) -> u128 {
        u128::from(self.burst).saturating_mul(MICRO_TOKEN_SCALE)
    }

    fn refilled_micro_tokens(&self, bucket: &Bucket, now_micros: u64) -> u128 {
        let cap = self.capacity_micro_tokens();
        let elapsed = u128::from(now_micros.saturating_sub(bucket.last_micros));
        let added = elapsed.saturating_mul(u128::from(self.rate_per_sec));
        bucket.micro_tokens.saturating_add(added).min(cap)
    }

    /// Returns `true` if `source` is permitted to send a message at monotonic
    /// time `now_micros`.
    pub fn allow(&mut self, source: IpAddr, now_micros: u64) -> bool {
        if self.rate_per_sec == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let cap = self.capacity_micro_tokens();
        if !self.buckets.contains_key(&source) && self.buckets.len() >= MAX_RATE_SOURCES {
            // Only evict a bucket that has fully refilled to `burst`, so we
            // never clear an active rate quota early. If every slot carries an
            // active quota, reject untracked sources fail-closed.
            let full_oldest = self
                .buckets
                .iter()
                .filter(|(_, b)| self.refilled_micro_tokens(b, now_micros) >= cap)
                .min_by_key(|(_, b)| b.last_micros)
                .map(|(ip, _)| *ip);
            if let Some(evict_ip) = full_oldest {
                self.buckets.remove(&evict_ip);
            } else {
                self.dropped = self.dropped.saturating_add(1);
                return false;
            }
        }
        let rate = u128::from(self.rate_per_sec);
        let bucket = self.buckets.entry(source).or_insert(Bucket {
            micro_tokens: cap,
            last_micros: now_micros,
        });
        let elapsed = u128::from(now_micros.saturating_sub(bucket.last_micros));
        let added = elapsed.saturating_mul(rate);
        bucket.micro_tokens = bucket.micro_tokens.saturating_add(added).min(cap);
        bucket.last_micros = now_micros;
        if bucket.micro_tokens >= MICRO_TOKEN_SCALE {
            bucket.micro_tokens -= MICRO_TOKEN_SCALE;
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

    #[test]
    fn rfc5424_sd_validation_and_escape_preservation() {
        // Missing structured-data field must be rejected.
        assert!(parse_syslog(b"<14>1 - - - - - ", ts()).is_err());
        // `-` and SD-only remain valid.
        assert!(parse_syslog(b"<14>1 - - - - - -", ts()).is_ok());
        let sd_only = parse_syslog(
            br#"<14>1 - - - - - [meta@32473 path="C:\temp" q="a\"b\\c\]"]"#,
            ts(),
        )
        .unwrap();
        let sd = sd_only.structured_data.first().unwrap();
        assert_eq!(sd.params.get("path").map(String::as_str), Some(r"C:\temp"));
        assert_eq!(sd.params.get("q").map(String::as_str), Some(r#"a"b\c]"#));
    }

    #[test]
    fn rfc3164_ipv6_hostname_and_no_space_tag() {
        let ipv6 = parse_syslog(b"<14>Nov 30 11:59:59 2001:db8::1 fw: hello", ts()).unwrap();
        assert_eq!(ipv6.hostname.as_deref(), Some("2001:db8::1"));
        assert_eq!(ipv6.app_name.as_deref(), Some("fw"));
        assert_eq!(ipv6.raw_message, "hello");

        let tight = parse_syslog(b"<14>Nov 30 11:59:59 gw fw:hello", ts()).unwrap();
        assert_eq!(tight.hostname.as_deref(), Some("gw"));
        assert_eq!(tight.app_name.as_deref(), Some("fw"));
        assert_eq!(tight.raw_message, "hello");
    }

    #[test]
    fn cef_overflow_boundary_and_inbound_direction_swap() {
        let mut ext = String::new();
        for idx in 0..127 {
            ext.push_str(&format!("k{idx}=v{idx} "));
        }
        ext.push_str("src=192.0.2.1 msg=closed");
        let line = format!("<14>1 - fw - - - - CEF:0|V|P|1|1|In|5|{ext}");
        let parsed = parse_syslog(line.as_bytes(), ts()).unwrap();
        if let SyslogPayload::Cef(c) = &parsed.payload {
            assert_eq!(
                c.extensions.get("src").map(String::as_str),
                Some("192.0.2.1")
            );
            assert!(!c.extensions.contains_key("msg"));
        } else {
            panic!("expected CEF payload");
        }

        // Inbound direction swaps src -> remote and dst -> local.
        let inbound = parse_syslog(
            b"<14>1 - fw - - - - CEF:0|V|P|1|1|In|5|src=198.51.100.9 spt=55555 dst=10.0.0.8 dpt=443 deviceDirection=0 act=block",
            ts(),
        )
        .unwrap();
        let ev = normalize_network_event(&inbound, &test_envelope(), ts()).unwrap();
        let net = ev.network.as_ref().unwrap();
        assert_eq!(net.direction, Some(Direction::Inbound));
        assert_eq!(net.local_ip, IpAddress::from_str("10.0.0.8").ok());
        assert_eq!(net.local_port, Some(443));
        assert_eq!(net.remote_ip, IpAddress::from_str("198.51.100.9").ok());
        assert_eq!(net.remote_port, Some(55555));
    }

    #[test]
    fn leef_literal_x_delimiter_sev_and_firewall_aliases_and_single_endpoint() {
        // Literal `x` delimiter and `sev=10` override PRI 14.
        let leef = parse_syslog(
            b"<14>1 - fw - - - - LEEF:2.0|V|P|1|ALLOW|x|src=10.0.0.1xdst=198.51.100.2xaction=allowxsev=10",
            ts(),
        )
        .unwrap();
        let ev = normalize_network_event(&leef, &test_envelope(), ts()).unwrap();
        assert_eq!(ev.severity.get(), 10);

        // Hex `x78` delimiter also splits on `x`.
        let leef_hex = parse_syslog(
            b"<14>1 - fw - - - - LEEF:2.0|V|P|1|ALLOW|x78|src=10.0.0.1xaction=allow",
            ts(),
        )
        .unwrap();
        assert!(normalize_network_event(&leef_hex, &test_envelope(), ts()).is_ok());

        // Raw firewall endpoint aliases (`srcip`/`dstip`/`srcport`/`dstport`).
        let fw = parse_syslog(
            b"<14>1 - fw - - - - action=\"accept\" srcip=10.1.1.2 dstip=198.51.100.4 srcport=12345 dstport=8443",
            ts(),
        )
        .unwrap();
        let fw_ev = normalize_network_event(&fw, &test_envelope(), ts()).unwrap();
        let net = fw_ev.network.as_ref().unwrap();
        assert_eq!(net.local_port, Some(12345));
        assert_eq!(net.remote_port, Some(8443));

        // Single recognized endpoint key stays structured.
        let single = parse_syslog(b"<14>1 - gw - - - - src=192.0.2.10", ts()).unwrap();
        assert!(normalize_network_event(&single, &test_envelope(), ts()).is_ok());
    }

    #[test]
    fn cidr_invalid_len_does_not_panic_and_rate_limiter_preserves_credit_and_active_quotas() {
        let bad_v4 = CidrPrefix::V4 {
            network: Ipv4Addr::new(10, 0, 0, 0),
            prefix_len: 33,
        };
        assert!(!bad_v4.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        let bad_v6 = CidrPrefix::V6 {
            network: Ipv6Addr::LOCALHOST,
            prefix_len: 129,
        };
        assert!(!bad_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        // Fractional refill credit preserved across calls at rate 2.
        let mut rl = SourceRateLimiter::new(2);
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(rl.allow(src, 0));
        assert!(rl.allow(src, 0));
        assert!(!rl.allow(src, 0));
        // After 750ms, 1.5 tokens earned -> 1 allowed, 0.5 remaining.
        assert!(rl.allow(src, 750_000));
        // 250ms later (t=1s), +0.5 -> 1.0 token earned -> 2nd call allowed!
        assert!(rl.allow(src, 1_000_000));

        // Active quotas are never evicted when MAX_RATE_SOURCES is full.
        let mut cap_rl = SourceRateLimiter::new(1);
        let first = IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32));
        for idx in 0..u32::try_from(MAX_RATE_SOURCES).unwrap() {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32 + idx));
            assert!(cap_rl.allow(ip, 0));
        }
        // Extra untracked source at t=500ms must be rejected rather than evicting `first`.
        let extra = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        assert!(!cap_rl.allow(extra, 500_000));
        assert!(!cap_rl.allow(first, 500_000));
        // Once `first` refills fully at t=1s, `extra` can evict an idle full bucket.
        assert!(cap_rl.allow(extra, 1_000_000));
    }

    #[test]
    fn per_source_regex_and_custom_kv_profiles_extract_and_normalize() {
        let regex_profile = SourceParserProfile {
            name: "edge-appliance-regex".to_owned(),
            source_cidrs: CidrAllowlist::from_strs(["10.50.0.0/16"]).unwrap(),
            app_name: Some("edgefw".to_owned()),
            hostname: None,
            kind: SourceParserKind::Regex {
                pattern: r"FLOW\s+(?P<verdict>DENY|ALLOW)\s+(?P<proto>TCP|UDP)\s+(?P<client>[0-9.]+):(?P<cport>\d+)\s+->\s+(?P<target>[0-9.]+):(?P<tport>\d+)".to_owned(),
                field_map: BTreeMap::from([
                    ("verdict".to_owned(), "act".to_owned()),
                    ("client".to_owned(), "src".to_owned()),
                    ("cport".to_owned(), "spt".to_owned()),
                    ("target".to_owned(), "dst".to_owned()),
                    ("tport".to_owned(), "dpt".to_owned()),
                ]),
            },
        };
        let kv_profile = SourceParserProfile {
            name: "semicolon-kv".to_owned(),
            source_cidrs: CidrAllowlist::default(),
            app_name: Some("proxy".to_owned()),
            hostname: Some("proxy-01".to_owned()),
            kind: SourceParserKind::KeyValue {
                delimiter: ';',
                kv_separator: ':',
                field_map: BTreeMap::from([
                    ("client_ip".to_owned(), "src".to_owned()),
                    ("dest_ip".to_owned(), "dst".to_owned()),
                    ("dest_port".to_owned(), "dpt".to_owned()),
                    ("result".to_owned(), "act".to_owned()),
                ]),
            },
        };
        let registry = SourceParserRegistry::compile(&[regex_profile, kv_profile]).unwrap();
        assert_eq!(registry.len(), 2);
        assert!(!registry.is_empty());

        let regex_line = b"<134>1 2026-11-30T11:55:00Z fw-01 edgefw - - - FLOW DENY TCP 10.50.1.8:51000 -> 198.51.100.9:443";
        let msg = parse_syslog(regex_line, ts()).unwrap();
        assert!(matches!(msg.payload, SyslogPayload::Text(_)));
        // Peer outside CIDR does not match regex profile -> InsufficientNetworkFields.
        assert_eq!(
            normalize_network_event_with_profiles(
                &msg,
                Some("192.0.2.1".parse().unwrap()),
                &registry,
                &test_envelope(),
                ts()
            )
            .unwrap_err(),
            SyslogError::InsufficientNetworkFields
        );
        // Matching peer extracts via regex profile and validates canonically.
        let ev = normalize_network_event_with_profiles(
            &msg,
            Some("10.50.2.1".parse().unwrap()),
            &registry,
            &test_envelope(),
            ts(),
        )
        .unwrap();
        assert_eq!(ev.outcome, Outcome::Blocked);
        assert_eq!(
            ev.source
                .as_ref()
                .and_then(|s| s.rule_name.as_ref().map(Name::as_str)),
            Some("edge-appliance-regex")
        );
        let net = ev.network.as_ref().unwrap();
        assert_eq!(net.protocol, Some(6));
        assert_eq!(net.local_port, Some(51000));
        assert_eq!(net.remote_port, Some(443));

        // Custom semicolon/colon key-value profile with hostname + app_name match.
        let kv_line = b"<134>1 2026-11-30T11:56:00Z proxy-01 proxy - - - client_ip:10.0.0.5;dest_ip:203.0.113.4;dest_port:8443;proto:tcp;result:\"allow\"";
        let kv_msg = parse_syslog(kv_line, ts()).unwrap();
        let kv_ev = normalize_network_event_with_profiles(
            &kv_msg,
            Some("10.0.0.1".parse().unwrap()),
            &registry,
            &test_envelope(),
            ts(),
        )
        .unwrap();
        assert_eq!(kv_ev.outcome, Outcome::Allowed);
        assert_eq!(kv_ev.network.as_ref().unwrap().remote_port, Some(8443));
    }

    #[test]
    fn source_parser_registry_rejects_invalid_or_unbounded_profiles() {
        // Empty name.
        assert_eq!(
            SourceParserRegistry::compile(&[SourceParserProfile {
                name: " ".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: None,
                hostname: None,
                kind: SourceParserKind::KeyValue {
                    delimiter: ';',
                    kv_separator: '=',
                    field_map: BTreeMap::new(),
                },
            }])
            .unwrap_err(),
            SourceParserError::EmptyName
        );
        // Identical delimiter & separator.
        assert_eq!(
            SourceParserRegistry::compile(&[SourceParserProfile {
                name: "bad-kv".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: None,
                hostname: None,
                kind: SourceParserKind::KeyValue {
                    delimiter: '=',
                    kv_separator: '=',
                    field_map: BTreeMap::new(),
                },
            }])
            .unwrap_err(),
            SourceParserError::InvalidSeparator
        );
        // Oversized regex pattern.
        assert_eq!(
            SourceParserRegistry::compile(&[SourceParserProfile {
                name: "long-re".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: None,
                hostname: None,
                kind: SourceParserKind::Regex {
                    pattern: "a".repeat(MAX_REGEX_PATTERN_BYTES + 1),
                    field_map: BTreeMap::new(),
                },
            }])
            .unwrap_err(),
            SourceParserError::PatternTooLong
        );
        // Regex without named captures is rejected.
        assert!(matches!(
            SourceParserRegistry::compile(&[SourceParserProfile {
                name: "no-groups".to_owned(),
                source_cidrs: CidrAllowlist::default(),
                app_name: None,
                hostname: None,
                kind: SourceParserKind::Regex {
                    pattern: r"FLOW (\d+)".to_owned(),
                    field_map: BTreeMap::new(),
                },
            }]),
            Err(SourceParserError::InvalidPattern(_))
        ));
        // Too many profiles.
        let many: Vec<_> = (0..=MAX_PARSER_PROFILES)
            .map(|i| SourceParserProfile {
                name: format!("p-{i}"),
                source_cidrs: CidrAllowlist::default(),
                app_name: None,
                hostname: None,
                kind: SourceParserKind::KeyValue {
                    delimiter: ';',
                    kv_separator: '=',
                    field_map: BTreeMap::new(),
                },
            })
            .collect();
        assert_eq!(
            SourceParserRegistry::compile(&many).unwrap_err(),
            SourceParserError::TooManyProfiles
        );
    }
}
