//! Inbound syslog (RFC 5424, RFC 3164), CEF, LEEF, and key=value parser plus canonical network event normalisation (#207).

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
    /// Parsed message did not contain enough network fields to form a valid canonical network event.
    InsufficientNetworkFields,
    /// Produced event failed canonical schema validation.
    SchemaValidation(String),
}

crate::impl_display_error!(SyslogError, |s, f| match s {
    Self::InvalidLength => write!(f, "syslog message must be 1 to {MAX_SYSLOG_BYTES} bytes"),
    Self::InvalidUtf8 => f.write_str("syslog message is not valid UTF-8"),
    Self::InvalidPriority => f.write_str("missing or invalid syslog <PRI> header"),
    Self::InvalidHeader(w) => write!(f, "invalid syslog header: {w}"),
    Self::InvalidPayload(w) => write!(f, "invalid syslog payload: {w}"),
    Self::InsufficientNetworkFields => f.write_str("syslog payload lacks network address fields"),
    Self::SchemaValidation(m) => write!(f, "canonical event validation failed: {m}"),
});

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
pub fn parse_syslog(raw: &[u8], received_at: Timestamp) -> Result<SyslogMessage, SyslogError> {
    if raw.is_empty() || raw.len() > MAX_SYSLOG_BYTES {
        return Err(SyslogError::InvalidLength);
    }
    if raw.contains(&0) {
        return Err(SyslogError::InvalidPayload("embedded NUL byte"));
    }
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| SyslogError::InvalidUtf8)?
        .trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(SyslogError::InvalidLength);
    }
    let (pri, rest) = parse_pri(trimmed)?;
    let (facility, severity) = (pri / 8, pri % 8);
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
    Ok((
        pri,
        rest.get(end + 1..).ok_or(SyslogError::InvalidPriority)?,
    ))
}

fn next_token(input: &str) -> Option<(&str, &str)> {
    let idx = input.find(' ')?;
    Some((input.get(..idx)?, input.get(idx + 1..)?))
}

fn nil_value(tok: &str) -> Option<String> {
    (!tok.is_empty() && tok != "-").then(|| tok.to_owned())
}

fn parse_ascii_u8(s: &str) -> Option<u8> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn parse_ascii_u16(s: &str) -> Option<u16> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn is_rfc5424_header_token(tok: &str) -> bool {
    !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_rfc5424(facility: u8, severity: u8, rest: &str) -> Result<SyslogMessage, SyslogError> {
    let (ts_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("timestamp"))?;
    let (host_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("hostname"))?;
    let (app_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("app-name"))?;
    let (proc_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("procid"))?;
    let (msgid_tok, rest) = next_token(rest).ok_or(SyslogError::InvalidHeader("msgid"))?;
    if !is_rfc5424_header_token(host_tok) {
        return Err(SyslogError::InvalidHeader("hostname"));
    }
    if !is_rfc5424_header_token(app_tok) {
        return Err(SyslogError::InvalidHeader("app-name"));
    }
    if !is_rfc5424_header_token(proc_tok) {
        return Err(SyslogError::InvalidHeader("procid"));
    }
    if !is_rfc5424_header_token(msgid_tok) {
        return Err(SyslogError::InvalidHeader("msgid"));
    }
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

fn parse_rfc5424_timestamp(raw: &str) -> Option<Timestamp> {
    if raw.ends_with(['Z', 'z']) {
        let normalized = if raw.ends_with('z') {
            format!("{}Z", raw.get(..raw.len().saturating_sub(1))?)
        } else {
            raw.to_owned()
        };
        return Timestamp::parse_utc(&normalized).ok();
    }
    if raw.len() < 25 {
        return None;
    }
    let sign_pos = raw.len().checked_sub(6)?;
    let sign: i64 = match raw.as_bytes().get(sign_pos).copied()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (oh_s, om_s) = raw.get(sign_pos + 1..)?.split_once(':')?;
    if oh_s.len() != 2 || om_s.len() != 2 {
        return None;
    }
    let (oh, om) = (
        i64::from(parse_ascii_u8(oh_s)?),
        i64::from(parse_ascii_u8(om_s)?),
    );
    if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
        return None;
    }
    let local_as_utc = Timestamp::parse_utc(&format!("{}Z", raw.get(..sign_pos)?)).ok()?;
    let offset_micros = sign
        .checked_mul(oh * 3600 + om * 60)?
        .checked_mul(1_000_000)?;
    Timestamp::from_unix_micros(local_as_utc.unix_micros().checked_sub(offset_micros)?)
}

fn parse_structured_data(input: &str) -> Result<(Vec<StructuredData>, &str), SyslogError> {
    if input == "-" {
        return Ok((Vec::new(), ""));
    }
    if let Some(after) = input.strip_prefix("- ") {
        return Ok((Vec::new(), after));
    }
    let (mut elements, mut cursor) = (Vec::new(), input);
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
            let after_quote = rest
                .get(eq + 1..)
                .ok_or(SyslogError::InvalidPayload("truncated SD-PARAM"))?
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
    let (mut out, mut chars) = (String::new(), input.char_indices());
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, input.get(idx + 1..).unwrap_or(""))),
            '\\' => {
                let Some((_, esc)) = chars.next() else {
                    return Err(SyslogError::InvalidPayload("dangling escape in SD-PARAM"));
                };
                if matches!(esc, '"' | '\\' | ']') {
                    out.push(esc);
                } else {
                    out.push('\\');
                    out.push(esc);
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
    let (timestamp, after_ts) = match parse_rfc3164_timestamp(rest, received_at) {
        Some((ts, tail)) => (Some(ts), tail),
        None => (None, rest),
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
    if input.len() < 16 {
        return None;
    }
    let month: u8 = match input.get(0..3)? {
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
    let day_field = input.get(4..6)?;
    let day = parse_ascii_u8(day_field.strip_prefix(' ').unwrap_or(day_field))?;
    let t = input.get(7..15)?;
    if t.get(2..3)? != ":" || t.get(5..6)? != ":" {
        return None;
    }
    let (hour, minute, second) = (
        parse_ascii_u8(t.get(0..2)?)?,
        parse_ascii_u8(t.get(3..5)?)?,
        parse_ascii_u8(t.get(6..8)?)?,
    );
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let (mut year, recv_month) = utc_year_month(received_at);
    if month == 12 && recv_month == 1 {
        year = year.saturating_sub(1);
    } else if month == 1 && recv_month == 12 {
        year = year.saturating_add(1);
    }
    let ts = Timestamp::parse_utc(&format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
    .ok()?;
    Some((ts, input.get(16..)?))
}

fn utc_year_month(ts: Timestamp) -> (u16, u8) {
    let (y, m, _) = palisade_core::time::civil_from_days(
        ts.unix_micros().div_euclid(1_000_000).div_euclid(86_400),
    );
    (u16::try_from(y.clamp(0, 9999)).unwrap_or(1970), m)
}

fn parse_rfc3164_tag(input: &str) -> (Option<String>, Option<String>, &str) {
    if input.starts_with("CEF:") || input.starts_with("LEEF:") {
        return (None, None, input);
    }
    let Some(colon) = input.find(':') else {
        return (None, None, input);
    };
    let Some(tag) = input.get(..colon) else {
        return (None, None, input);
    };
    if tag.is_empty() || tag.len() > 64 || tag.contains([' ', '=']) {
        return (None, None, input);
    }
    let after_colon = input.get(colon + 1..).unwrap_or("");
    let body = after_colon.strip_prefix(' ').unwrap_or(after_colon);
    if let Some(open) = tag.find('[')
        && let Some(close) = tag.strip_suffix(']')
    {
        let (app, pid) = (
            close.get(..open).unwrap_or("").to_owned(),
            close.get(open + 1..).unwrap_or("").to_owned(),
        );
        return (
            (!app.is_empty()).then_some(app),
            (!pid.is_empty()).then_some(pid),
            body,
        );
    }
    (Some(tag.to_owned()), None, body)
}

fn has_network_endpoint_key(kv: &BTreeMap<String, String>) -> bool {
    const KEYS: &[&str] = &[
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
    KEYS.iter().any(|k| kv.contains_key(*k))
}

/// Parses a structured payload (CEF, LEEF, generic `key=value`, or raw text).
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
    let (mut fields, mut current, mut chars, mut ext_start) = (
        Vec::with_capacity(7),
        String::new(),
        after_prefix.char_indices(),
        after_prefix.len(),
    );
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, esc)) = chars.next() {
                match esc {
                    '|' | '\\' => current.push(esc),
                    'n' => current.push('\n'),
                    'r' => current.push('\r'),
                    o => {
                        current.push('\\');
                        current.push(o);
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
    let version = parse_ascii_u8(
        fields
            .first()
            .ok_or(SyslogError::InvalidPayload("missing CEF version"))?,
    )
    .ok_or(SyslogError::InvalidPayload("invalid CEF version"))?;
    let f = |i: usize| fields.get(i).cloned().unwrap_or_default();
    Ok(CefPayload {
        version,
        vendor: f(1),
        product: f(2),
        device_version: f(3),
        signature_id: f(4),
        name: f(5),
        severity: f(6),
        extensions: parse_cef_extensions(after_prefix.get(ext_start..).unwrap_or("")),
    })
}

fn parse_cef_extensions(input: &str) -> BTreeMap<String, String> {
    let (mut map, bytes, mut eq_positions, mut i) =
        (BTreeMap::new(), input.as_bytes(), Vec::new(), 0);
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == b'=' {
            let mut ks = i;
            while ks > 0
                && bytes
                    .get(ks - 1)
                    .is_some_and(|&p| p.is_ascii_alphanumeric() || matches!(p, b'_' | b'.' | b'-'))
            {
                ks -= 1;
            }
            if (ks == 0 || bytes.get(ks - 1).is_some_and(u8::is_ascii_whitespace)) && ks < i {
                eq_positions.push((ks, i));
                if eq_positions.len() > MAX_KV_PAIRS {
                    break;
                }
            }
        }
        i += 1;
    }
    for (idx, &(ks, eq)) in eq_positions.iter().take(MAX_KV_PAIRS).enumerate() {
        let vend = eq_positions.get(idx + 1).map_or(input.len(), |&(n, _)| n);
        if let (Some(key), Some(raw_val)) = (input.get(ks..eq), input.get(eq + 1..vend)) {
            map.insert(key.to_owned(), unescape_cef_value(raw_val.trim_end()));
        }
    }
    map
}

fn unescape_cef_value(input: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(input.len()), input.chars());
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('=') => out.push('='),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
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
    let mut p = after_prefix.splitn(6, '|');
    let mut req = |msg| p.next().ok_or(SyslogError::InvalidPayload(msg));
    let (version, vendor, product, device_version, event_id, rest) = (
        req("missing LEEF version")?,
        req("missing LEEF vendor")?,
        req("missing LEEF product")?,
        req("missing LEEF device version")?,
        req("missing LEEF event ID")?,
        req("missing LEEF attributes")?,
    );
    let (delimiter, attrs_str) = match version {
        "2.0" => match rest.split_once('|') {
            Some((spec, after)) => (parse_leef_delimiter(spec)?, after),
            None => ('\t', rest),
        },
        "1.0" => ('\t', rest),
        _ => return Err(SyslogError::InvalidPayload("unsupported LEEF version")),
    };
    let mut attributes = BTreeMap::new();
    for pair in attrs_str.split(delimiter) {
        if attributes.len() >= MAX_KV_PAIRS {
            break;
        }
        if let Some((k, v)) = pair.trim().split_once('=') {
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

fn validate_leef_delimiter(ch: char) -> Result<char, SyslogError> {
    if ch == '=' || ch == '|' || (ch.is_control() && ch != '\t') {
        return Err(SyslogError::InvalidPayload("invalid LEEF delimiter char"));
    }
    Ok(ch)
}

fn parse_leef_delimiter(spec: &str) -> Result<char, SyslogError> {
    if spec.is_empty() {
        return Ok('\t');
    }
    let mut chars = spec.chars();
    let first = chars
        .next()
        .ok_or(SyslogError::InvalidPayload("empty LEEF delimiter"))?;
    if chars.next().is_none() {
        return validate_leef_delimiter(first);
    }
    if let Some(hex) = spec
        .strip_prefix("0x")
        .or_else(|| spec.strip_prefix("0X"))
        .or_else(|| spec.strip_prefix('x'))
        .or_else(|| spec.strip_prefix('X'))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SyslogError::InvalidPayload("invalid LEEF hex delimiter"));
        }
        let code = u32::from_str_radix(hex, 16)
            .map_err(|_| SyslogError::InvalidPayload("invalid LEEF hex delimiter"))?;
        let ch = char::from_u32(code)
            .ok_or(SyslogError::InvalidPayload("invalid LEEF delimiter char"))?;
        return validate_leef_delimiter(ch);
    }
    Err(SyslogError::InvalidPayload(
        "LEEF delimiter must be a single char or hex code",
    ))
}

fn parse_kv_quoted_value(after_open_quote: &str) -> (String, &str, bool) {
    let (mut out, mut chars) = (String::new(), after_open_quote.char_indices());
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return (out, after_open_quote.get(idx + 1..).unwrap_or(""), true),
            '\\' => match chars.next() {
                Some((_, esc @ ('"' | '\\'))) => out.push(esc),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            other => out.push(other),
        }
    }
    (out, "", false)
}

fn valid_kv_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Parses generic `key=value` and `key="quoted value"` pairs from a syslog body.
#[must_use]
pub fn parse_kv_pairs(input: &str) -> BTreeMap<String, String> {
    let (mut out, mut rest) = (BTreeMap::new(), input.trim());
    while !rest.is_empty() && out.len() < MAX_KV_PAIRS {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        let Some(eq) = rest.find('=') else { break };
        let Some(candidate) = rest.get(..eq) else {
            break;
        };
        let key = candidate
            .rsplit(|c: char| c.is_ascii_whitespace() || c == ',')
            .next()
            .unwrap_or("");
        let after_eq = rest.get(eq + 1..).unwrap_or("");
        let (val, next_rest) = if let Some(after_q) = after_eq.strip_prefix('"') {
            let (unescaped, tail, _) = parse_kv_quoted_value(after_q);
            (unescaped, tail)
        } else {
            let end = after_eq
                .find(|c: char| c.is_ascii_whitespace() || c == ',')
                .unwrap_or(after_eq.len());
            (
                after_eq.get(..end).unwrap_or("").to_owned(),
                after_eq.get(end..).unwrap_or(""),
            )
        };
        if valid_kv_key(key) {
            out.insert(key.to_owned(), val);
        }
        rest = next_rest;
    }
    out
}

/// Normalises a parsed inbound syslog message into a validated canonical [`Event`].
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

/// Normalises a parsed inbound syslog message using per-source parser profiles before built-in extractors (#207).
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
        return normalize_network_fields(
            msg,
            "syslog",
            rule_name,
            format!("Inbound syslog event ({profile_name})"),
            &extracted,
            None,
            envelope,
            received_at,
        );
    }
    let (format_tag, rule_name, desc, fields, payload_sev) = match &msg.payload {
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
        desc,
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
        .and_then(parse_ascii_u16);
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
    .and_then(parse_ascii_u16);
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

    let (outcome, mode) = map_network_outcome(
        lookup_first(fields, &["act", "action", "disposition", "verdict"]).unwrap_or("info"),
    );
    let severity = payload_sev
        .or_else(|| map_syslog_severity(msg.severity, outcome))
        .ok_or_else(|| SyslogError::SchemaValidation("invalid severity".to_owned()))?;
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
    let description = Description::new(description_raw.chars().take(512).collect::<String>())
        .map_err(|e| SyslogError::SchemaValidation(e.to_string()))?;
    let clamp_name = |s: &str| Name::new(s.chars().take(256).collect::<String>()).ok();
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
            channel: msg.app_name.as_deref().and_then(clamp_name),
            activity_id: None,
            format: Some(format),
            rule_name: rule_name.and_then(clamp_name),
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
        SyslogError::SchemaValidation(
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "),
        )
    })?;
    Ok(event)
}

fn lookup_first<'a>(map: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|&k| {
        map.get(k)
            .filter(|v| !v.is_empty() && v.as_str() != "-")
            .map(String::as_str)
    })
}

fn parse_ip_protocol(raw: &str) -> Option<u8> {
    parse_ascii_u8(raw).or_else(|| match raw.to_ascii_lowercase().as_str() {
        "icmp" => Some(1),
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmpv6" | "ipv6-icmp" => Some(58),
        _ => None,
    })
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
    if let Some(n) = parse_ascii_u8(raw) {
        return Severity::new(n.min(10));
    }
    Severity::new(match raw.to_ascii_lowercase().as_str() {
        "low" => 3,
        "medium" => 5,
        "high" => 7,
        "very-high" | "critical" => 9,
        _ => return None,
    })
}

fn parse_leef_severity(raw: &str) -> Option<Severity> {
    let n = parse_ascii_u8(raw.trim())?;
    (1..=10).contains(&n).then(|| Severity::new(n)).flatten()
}

fn map_syslog_severity(syslog_sev: u8, outcome: Outcome) -> Option<Severity> {
    let v = match syslog_sev {
        0 => 10,
        1 => 9,
        2 => 8,
        3 => 7,
        4 => 5,
        5 => 3,
        6 => 2,
        _ => 1,
    };
    Severity::new(if outcome == Outcome::Blocked && v < 5 {
        6
    } else {
        v
    })
}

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
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let trimmed = raw.trim();
        let (addr_str, len_opt) = trimmed
            .split_once('/')
            .map_or((trimmed, None), |(a, l)| (a, Some(l)));
        match addr_str
            .parse::<IpAddr>()
            .map_err(|_| "invalid IP address")?
        {
            IpAddr::V4(v4) => {
                let prefix_len = len_opt.map_or(Ok(32), |l| {
                    parse_ascii_u8(l).ok_or("invalid IPv4 prefix length")
                })?;
                if prefix_len > 32 {
                    return Err("IPv4 prefix length exceeds 32");
                }
                Ok(Self::V4 {
                    network: Ipv4Addr::from(u32::from(v4) & v4_mask(prefix_len)),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = len_opt.map_or(Ok(128), |l| {
                    parse_ascii_u8(l).ok_or("invalid IPv6 prefix length")
                })?;
                if prefix_len > 128 {
                    return Err("IPv6 prefix length exceeds 128");
                }
                Ok(Self::V6 {
                    network: Ipv6Addr::from(u128::from(v6) & v6_mask(prefix_len)),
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
            ) if prefix_len <= 32 => {
                let m = v4_mask(prefix_len);
                (u32::from(v4) & m) == (u32::from(network) & m)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) if prefix_len <= 128 => {
                let m = v6_mask(prefix_len);
                (u128::from(v6) & m) == (u128::from(network) & m)
            }
            _ => false,
        }
    }
}

const fn v4_mask(n: u8) -> u32 {
    if n == 0 {
        0
    } else if n >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - n)
    }
}
const fn v6_mask(n: u8) -> u128 {
    if n == 0 {
        0
    } else if n >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - n)
    }
}

/// Allowed-sources CIDR list for inbound syslog listeners (#207).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrAllowlist {
    prefixes: Vec<CidrPrefix>,
}

impl CidrAllowlist {
    /// Builds an allowlist from CIDR strings.
    pub fn from_strs<I: IntoIterator<Item = S>, S: AsRef<str>>(
        iter: I,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            prefixes: iter
                .into_iter()
                .map(|i| CidrPrefix::parse(i.as_ref()))
                .collect::<Result<_, _>>()?,
        })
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

crate::impl_display_error!(SourceParserError, |s, f| match s {
    Self::TooManyProfiles => write!(f, "at most {MAX_PARSER_PROFILES} parser profiles allowed"),
    Self::EmptyName => f.write_str("parser profile name must not be empty"),
    Self::PatternTooLong => write!(
        f,
        "parser regex pattern exceeds {MAX_REGEX_PATTERN_BYTES} bytes"
    ),
    Self::InvalidPattern(m) => write!(f, "invalid parser regex pattern: {m}"),
    Self::InvalidSeparator => f.write_str("invalid key-value delimiter or separator"),
});

/// How a per-source syslog parser extracts network fields from `raw_message` (#207).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceParserKind {
    /// Linear-time regular expression with named capture groups.
    Regex {
        /// Regular expression pattern (bounded to [`MAX_REGEX_PATTERN_BYTES`]).
        pattern: String,
        /// Optional capture-group name to canonical field key remapping.
        field_map: BTreeMap<String, String>,
    },
    /// Delimited `key<sep>value` extraction with configurable pair delimiter and separator.
    KeyValue {
        /// Character separating pairs.
        delimiter: char,
        /// Character separating key from value.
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
        let eq_opt = |exp: &Option<String>, got: &Option<String>| {
            exp.as_deref()
                .is_none_or(|e| got.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(e)))
        };
        (self.source_cidrs.is_empty() || peer_ip.is_some_and(|ip| self.source_cidrs.is_allowed(ip)))
            && eq_opt(&self.app_name, &msg.app_name)
            && eq_opt(&self.hostname, &msg.hostname)
    }

    fn extract(&self, raw_message: &str) -> Option<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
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
                for (idx, name) in capture_names {
                    if out.len() >= MAX_KV_PAIRS {
                        break;
                    }
                    if let Some(span) = caps.get_group(*idx)
                        && let Some(v) = raw_message.get(span.start..span.end)
                    {
                        let t = v.trim();
                        if !t.is_empty() {
                            out.insert(
                                field_map.get(name).cloned().unwrap_or_else(|| name.clone()),
                                t.to_owned(),
                            );
                        }
                    }
                }
            }
            CompiledParser::KeyValue {
                delimiter,
                kv_separator,
                field_map,
            } => {
                for (k, v) in parse_delimited_kv_pairs(raw_message, *delimiter, *kv_separator) {
                    if out.len() >= MAX_KV_PAIRS {
                        break;
                    }
                    out.insert(field_map.get(&k).cloned().unwrap_or(k), v);
                }
            }
        }
        (!out.is_empty()).then_some(out)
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
                    let capture_names: Vec<_> = regex
                        .group_info()
                        .pattern_names(regex_automata::PatternID::ZERO)
                        .enumerate()
                        .filter_map(|(i, n)| n.map(|s| (i, s.to_owned())))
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
                        || *delimiter == '\\'
                        || *kv_separator == '\\'
                        || (delimiter.is_control() && *delimiter != '\t')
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
        self.profiles
            .iter()
            .filter(|p| p.matches(peer_ip, msg))
            .find_map(|p| p.extract(&msg.raw_message).map(|f| (p.name.as_str(), f)))
    }
}

/// Parses delimited `key<sep>value` pairs respecting double-quoted values
/// and `\"` / `\\` escapes inside quotes.
#[must_use]
pub fn parse_delimited_kv_pairs(
    input: &str,
    delimiter: char,
    kv_separator: char,
) -> BTreeMap<String, String> {
    let (mut out, mut token, mut in_quotes, mut escaped) =
        (BTreeMap::new(), String::new(), false, false);
    let mut push = |raw_tok: &str| {
        if out.len() >= MAX_KV_PAIRS {
            return;
        }
        let Some((k, v)) = raw_tok.trim().split_once(kv_separator) else {
            return;
        };
        let (key, val) = (k.trim(), v.trim());
        let unquoted = if let Some(after_open) = val.strip_prefix('"') {
            let (unescaped, tail, closed) = parse_kv_quoted_value(after_open);
            if closed && tail.is_empty() {
                unescaped
            } else {
                val.to_owned()
            }
        } else {
            val.to_owned()
        };
        if valid_kv_key(key) {
            out.insert(key.to_owned(), unquoted);
        }
    };
    for ch in input.chars() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            token.push(ch);
        } else if ch == '"' {
            in_quotes = true;
            token.push(ch);
        } else if ch == delimiter {
            push(&token);
            token.clear();
        } else {
            token.push(ch);
        }
    }
    if !token.is_empty() {
        push(&token);
    }
    out
}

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
    /// Creates a rate limiter allowing `rate_per_sec` messages per second per source IP (with a 1-second burst capacity).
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
    fn refilled_micro_tokens(&self, b: &Bucket, now: u64) -> u128 {
        b.micro_tokens
            .saturating_add(
                u128::from(now.saturating_sub(b.last_micros))
                    .saturating_mul(u128::from(self.rate_per_sec)),
            )
            .min(self.capacity_micro_tokens())
    }

    /// Returns `true` if `source` is permitted to send a message at monotonic time `now_micros`.
    pub fn allow(&mut self, source: IpAddr, now_micros: u64) -> bool {
        if self.rate_per_sec == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let cap = self.capacity_micro_tokens();
        if !self.buckets.contains_key(&source) && self.buckets.len() >= MAX_RATE_SOURCES {
            if let Some(evict) = self
                .buckets
                .iter()
                .filter(|(_, b)| self.refilled_micro_tokens(b, now_micros) >= cap)
                .min_by_key(|(_, b)| b.last_micros)
                .map(|(ip, _)| *ip)
            {
                self.buckets.remove(&evict);
            } else {
                self.dropped = self.dropped.saturating_add(1);
                return false;
            }
        }
        let rate = u128::from(self.rate_per_sec);
        let b = self.buckets.entry(source).or_insert(Bucket {
            micro_tokens: cap,
            last_micros: now_micros,
        });
        b.micro_tokens = b
            .micro_tokens
            .saturating_add(
                u128::from(now_micros.saturating_sub(b.last_micros)).saturating_mul(rate),
            )
            .min(cap);
        b.last_micros = now_micros;
        if b.micro_tokens >= MICRO_TOKEN_SCALE {
            b.micro_tokens -= MICRO_TOKEN_SCALE;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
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
    fn profile(name: &str, kind: SourceParserKind) -> SourceParserProfile {
        SourceParserProfile {
            name: name.to_owned(),
            source_cidrs: CidrAllowlist::default(),
            app_name: None,
            hostname: None,
            kind,
        }
    }

    #[test]
    fn parses_rfc5424_cef_and_normalizes_to_valid_canonical_event() {
        let line = b"<134>1 2026-11-30T11:55:00Z fw-edge-01 netwall 421 - [meta@32473 env=\"prod\"] CEF:0|Acme|EdgeWall|2.4|FW-100|Outbound\\|Block|7|src=10.1.2.3 spt=54321 dst=198.51.100.7 dpt=443 proto=TCP act=block deviceDirection=1 dhost=bad.example.test msg=blocked\\=rule\n";
        let p = parse_syslog(line, ts()).unwrap();
        assert_eq!(
            (
                p.format,
                p.facility,
                p.severity,
                p.hostname.as_deref(),
                p.app_name.as_deref(),
                p.structured_data.len()
            ),
            (
                SyslogFormat::Rfc5424,
                16,
                6,
                Some("fw-edge-01"),
                Some("netwall"),
                1
            )
        );
        assert_eq!(
            p.structured_data[0].params.get("env").map(String::as_str),
            Some("prod")
        );
        let SyslogPayload::Cef(ref cef) = p.payload else {
            panic!("expected CEF payload")
        };
        assert_eq!(
            (
                cef.name.as_str(),
                cef.extensions.get("msg").map(String::as_str)
            ),
            ("Outbound|Block", Some("blocked=rule"))
        );
        let ev = normalize_network_event(&p, &test_envelope(), ts()).unwrap();
        assert_eq!(
            (
                ev.event_type,
                ev.outcome,
                ev.severity.get(),
                ev.source
                    .as_ref()
                    .and_then(|s| s.format.as_ref().map(Token::as_str))
            ),
            (
                EventType::NetworkHostDecision,
                Outcome::Blocked,
                7,
                Some("cef")
            )
        );
        let net = ev.network.as_ref().unwrap();
        assert_eq!(
            (
                net.direction,
                net.protocol,
                net.local_port,
                net.remote_port,
                net.remote_hostname.as_ref().map(DnsName::as_str)
            ),
            (
                Some(Direction::Outbound),
                Some(6),
                Some(54321),
                Some(443),
                Some("bad.example.test")
            )
        );
    }

    #[test]
    fn parses_rfc3164_leef_2_and_kv_syslog() {
        let p = parse_syslog(b"<14>Nov 30 11:59:59 border-gw fw[99]: LEEF:2.0|Acme|Gateway|1.0|DENY_CONN|^|src=192.0.2.10^dst=203.0.113.5^dstPort=22^proto=tcp^action=deny", ts()).unwrap();
        assert_eq!(
            (
                p.format,
                p.hostname.as_deref(),
                p.app_name.as_deref(),
                p.proc_id.as_deref()
            ),
            (
                SyslogFormat::Rfc3164,
                Some("border-gw"),
                Some("fw"),
                Some("99")
            )
        );
        let ev = normalize_network_event(&p, &test_envelope(), ts()).unwrap();
        assert_eq!(
            (
                ev.outcome,
                ev.source
                    .as_ref()
                    .and_then(|s| s.format.as_ref().map(Token::as_str)),
                ev.network.as_ref().unwrap().remote_port,
                ev.network.as_ref().unwrap().protocol
            ),
            (Outcome::Blocked, Some("leef"), Some(22), Some(6))
        );

        let kv = parse_syslog(b"<134>1 2026-11-30T11:50:00+02:00 gw01 pktfilter - - - action=allow src_ip=10.0.0.5 dst_ip=198.51.100.20 dst_port=80 proto=tcp direction=outbound", ts()).unwrap();
        assert_eq!(
            kv.timestamp,
            Some(Timestamp::parse_utc("2026-11-30T09:50:00Z").unwrap())
        );
        let kv_ev = normalize_network_event(&kv, &test_envelope(), ts()).unwrap();
        assert_eq!(
            (kv_ev.outcome, kv_ev.network.as_ref().unwrap().remote_port),
            (Outcome::Allowed, Some(80))
        );
    }

    #[test]
    fn cidr_allowlist_and_rate_limiter_enforce_bounds() {
        let list = CidrAllowlist::from_strs(["10.0.0.0/8", "2001:db8::/32"]).unwrap();
        assert!(
            list.is_allowed(IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9)))
                && !list.is_allowed(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert!(
            list.is_allowed("2001:db8::1".parse().unwrap())
                && !list.is_allowed("2001:db9::1".parse().unwrap())
        );
        assert!(
            !CidrPrefix::V4 {
                network: Ipv4Addr::new(10, 0, 0, 0),
                prefix_len: 33
            }
            .contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        );
        assert!(
            !CidrPrefix::V6 {
                network: Ipv6Addr::LOCALHOST,
                prefix_len: 129
            }
            .contains(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );

        let (mut rl, src) = (
            SourceRateLimiter::new(2),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        );
        assert!(
            rl.allow(src, 0)
                && rl.allow(src, 100)
                && !rl.allow(src, 200)
                && rl.dropped() == 1
                && rl.allow(src, 1_000_200)
        );
        let mut rl2 = SourceRateLimiter::new(2);
        assert!(
            rl2.allow(src, 0)
                && rl2.allow(src, 0)
                && !rl2.allow(src, 0)
                && rl2.allow(src, 750_000)
                && rl2.allow(src, 1_000_000)
        );

        let mut cap = SourceRateLimiter::new(1);
        let first = IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32));
        for i in 0..u32::try_from(MAX_RATE_SOURCES).unwrap() {
            assert!(cap.allow(IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32 + i)), 0));
        }
        let extra = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        assert!(
            !cap.allow(extra, 500_000) && !cap.allow(first, 500_000) && cap.allow(extra, 1_000_000)
        );
    }

    #[test]
    fn rfc5424_sd_rfc3164_edge_cases_cef_and_leef_edges() {
        assert!(
            parse_syslog(b"<14>1 - - - - - ", ts()).is_err()
                && parse_syslog(b"<14>1 - - - - - -", ts()).is_ok()
        );
        let sd = &parse_syslog(
            br#"<14>1 - - - - - [meta@32473 path="C:\temp" q="a\"b\\c\]"]"#,
            ts(),
        )
        .unwrap()
        .structured_data[0];
        assert_eq!(
            (
                sd.params.get("path").map(String::as_str),
                sd.params.get("q").map(String::as_str)
            ),
            (Some(r"C:\temp"), Some(r#"a"b\c]"#))
        );
        for (line, host, app, msg) in [
            (
                &b"<14>Nov 30 11:59:59 2001:db8::1 fw: hello"[..],
                "2001:db8::1",
                "fw",
                "hello",
            ),
            (b"<14>Nov 30 11:59:59 gw fw:hello", "gw", "fw", "hello"),
        ] {
            let p = parse_syslog(line, ts()).unwrap();
            assert_eq!(
                (
                    p.hostname.as_deref(),
                    p.app_name.as_deref(),
                    p.raw_message.as_str()
                ),
                (Some(host), Some(app), msg)
            );
        }
        let mut ext: String = (0..127).map(|i| format!("k{i}=v{i} ")).collect();
        ext.push_str("src=192.0.2.1 msg=closed");
        let p = parse_syslog(
            format!("<14>1 - fw - - - - CEF:0|V|P|1|1|In|5|{ext}").as_bytes(),
            ts(),
        )
        .unwrap();
        let SyslogPayload::Cef(c) = &p.payload else {
            panic!("expected CEF")
        };
        assert_eq!(
            c.extensions.get("src").map(String::as_str),
            Some("192.0.2.1")
        );
        assert!(!c.extensions.contains_key("msg"));

        let inbound = parse_syslog(b"<14>1 - fw - - - - CEF:0|V|P|1|1|In|5|src=198.51.100.9 spt=55555 dst=10.0.0.8 dpt=443 deviceDirection=0 act=block", ts()).unwrap();
        let net = normalize_network_event(&inbound, &test_envelope(), ts())
            .unwrap()
            .network
            .unwrap();
        assert_eq!(
            (
                net.direction,
                net.local_ip,
                net.local_port,
                net.remote_ip,
                net.remote_port
            ),
            (
                Some(Direction::Inbound),
                IpAddress::from_str("10.0.0.8").ok(),
                Some(443),
                IpAddress::from_str("198.51.100.9").ok(),
                Some(55555)
            )
        );

        let leef = parse_syslog(b"<14>1 - fw - - - - LEEF:2.0|V|P|1|ALLOW|x|src=10.0.0.1xdst=198.51.100.2xaction=allowxsev=10", ts()).unwrap();
        assert_eq!(
            normalize_network_event(&leef, &test_envelope(), ts())
                .unwrap()
                .severity
                .get(),
            10
        );
        assert!(
            normalize_network_event(
                &parse_syslog(
                    b"<14>1 - fw - - - - LEEF:2.0|V|P|1|ALLOW|x78|src=10.0.0.1xaction=allow",
                    ts()
                )
                .unwrap(),
                &test_envelope(),
                ts()
            )
            .is_ok()
        );
        let fw = normalize_network_event(&parse_syslog(b"<14>1 - fw - - - - action=\"accept\" srcip=10.1.1.2 dstip=198.51.100.4 srcport=12345 dstport=8443", ts()).unwrap(), &test_envelope(), ts()).unwrap().network.unwrap();
        assert_eq!((fw.local_port, fw.remote_port), (Some(12345), Some(8443)));
        assert!(
            normalize_network_event(
                &parse_syslog(b"<14>1 - gw - - - - src=192.0.2.10", ts()).unwrap(),
                &test_envelope(),
                ts()
            )
            .is_ok()
        );
    }

    #[test]
    fn per_source_profiles_extract_and_validate() {
        let map = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        let reg = SourceParserRegistry::compile(&[
            SourceParserProfile {
                name: "edge-appliance-regex".to_owned(), source_cidrs: CidrAllowlist::from_strs(["10.50.0.0/16"]).unwrap(),
                app_name: Some("edgefw".to_owned()), hostname: None,
                kind: SourceParserKind::Regex {
                    pattern: r"FLOW\s+(?P<verdict>DENY|ALLOW)\s+(?P<proto>TCP|UDP)\s+(?P<client>[0-9.]+):(?P<cport>\d+)\s+->\s+(?P<target>[0-9.]+):(?P<tport>\d+)".to_owned(),
                    field_map: map(&[("verdict", "act"), ("client", "src"), ("cport", "spt"), ("target", "dst"), ("tport", "dpt")]),
                },
            },
            SourceParserProfile {
                name: "semicolon-kv".to_owned(), source_cidrs: CidrAllowlist::default(),
                app_name: Some("proxy".to_owned()), hostname: Some("proxy-01".to_owned()),
                kind: SourceParserKind::KeyValue {
                    delimiter: ';', kv_separator: ':',
                    field_map: map(&[("client_ip", "src"), ("dest_ip", "dst"), ("dest_port", "dpt"), ("result", "act")]),
                },
            },
        ]).unwrap();
        assert_eq!((reg.len(), reg.is_empty()), (2, false));
        let msg = parse_syslog(b"<134>1 2026-11-30T11:55:00Z fw-01 edgefw - - - FLOW DENY TCP 10.50.1.8:51000 -> 198.51.100.9:443", ts()).unwrap();
        assert!(matches!(msg.payload, SyslogPayload::Text(_)));
        assert_eq!(
            normalize_network_event_with_profiles(
                &msg,
                Some("192.0.2.1".parse().unwrap()),
                &reg,
                &test_envelope(),
                ts()
            )
            .unwrap_err(),
            SyslogError::InsufficientNetworkFields
        );
        let ev = normalize_network_event_with_profiles(
            &msg,
            Some("10.50.2.1".parse().unwrap()),
            &reg,
            &test_envelope(),
            ts(),
        )
        .unwrap();
        assert_eq!(
            (
                ev.outcome,
                ev.source
                    .as_ref()
                    .and_then(|s| s.rule_name.as_ref().map(Name::as_str))
            ),
            (Outcome::Blocked, Some("edge-appliance-regex"))
        );
        let net = ev.network.as_ref().unwrap();
        assert_eq!(
            (net.protocol, net.local_port, net.remote_port),
            (Some(6), Some(51000), Some(443))
        );

        let kv_msg = parse_syslog(b"<134>1 2026-11-30T11:56:00Z proxy-01 proxy - - - client_ip:10.0.0.5;dest_ip:203.0.113.4;dest_port:8443;proto:tcp;result:\"allow\"", ts()).unwrap();
        let kv_ev = normalize_network_event_with_profiles(
            &kv_msg,
            Some("10.0.0.1".parse().unwrap()),
            &reg,
            &test_envelope(),
            ts(),
        )
        .unwrap();
        assert_eq!(
            (kv_ev.outcome, kv_ev.network.as_ref().unwrap().remote_port),
            (Outcome::Allowed, Some(8443))
        );

        let kv = |d, s| SourceParserKind::KeyValue {
            delimiter: d,
            kv_separator: s,
            field_map: BTreeMap::new(),
        };
        let re = |p: String| SourceParserKind::Regex {
            pattern: p,
            field_map: BTreeMap::new(),
        };
        assert_eq!(
            SourceParserRegistry::compile(&[profile(" ", kv(';', '='))]).unwrap_err(),
            SourceParserError::EmptyName
        );
        assert_eq!(
            SourceParserRegistry::compile(&[profile("bad-kv", kv('=', '='))]).unwrap_err(),
            SourceParserError::InvalidSeparator
        );
        assert_eq!(
            SourceParserRegistry::compile(&[profile(
                "long-re",
                re("a".repeat(MAX_REGEX_PATTERN_BYTES + 1))
            )])
            .unwrap_err(),
            SourceParserError::PatternTooLong
        );
        assert!(matches!(
            SourceParserRegistry::compile(&[profile("no-groups", re(r"FLOW (\d+)".to_owned()))]),
            Err(SourceParserError::InvalidPattern(_))
        ));
        let many: Vec<_> = (0..=MAX_PARSER_PROFILES)
            .map(|i| profile(&format!("p-{i}"), kv(';', '=')))
            .collect();
        assert_eq!(
            SourceParserRegistry::compile(&many).unwrap_err(),
            SourceParserError::TooManyProfiles
        );
        assert_eq!(
            SourceParserRegistry::compile(&[profile("bs-delim", kv('\\', '='))]).unwrap_err(),
            SourceParserError::InvalidSeparator
        );
        assert_eq!(
            SourceParserRegistry::compile(&[profile("bs-sep", kv(';', '\\'))]).unwrap_err(),
            SourceParserError::InvalidSeparator
        );
    }

    #[test]
    fn kv_parsers_prevent_escaped_quote_smuggling_and_roundtrip_escapes() {
        let pairs = parse_kv_pairs(
            r#"msg="user said \"hi\" act=allow src=10.0.0.1" act=block src=198.51.100.2 path="C:\temp\app.exe" slash="end\\""#,
        );
        assert_eq!(
            pairs.get("msg").map(String::as_str),
            Some("user said \"hi\" act=allow src=10.0.0.1")
        );
        assert_eq!(pairs.get("act").map(String::as_str), Some("block"));
        assert_eq!(pairs.get("src").map(String::as_str), Some("198.51.100.2"));
        assert_eq!(
            pairs.get("path").map(String::as_str),
            Some(r"C:\temp\app.exe")
        );
        assert_eq!(pairs.get("slash").map(String::as_str), Some(r"end\"));

        let delimited = parse_delimited_kv_pairs(
            r#"msg:"foo \";act:allow;src:10.0.0.1";act:block;src:198.51.100.3;trail:"ok\\""#,
            ';',
            ':',
        );
        assert_eq!(
            delimited.get("msg").map(String::as_str),
            Some("foo \";act:allow;src:10.0.0.1")
        );
        assert_eq!(delimited.get("act").map(String::as_str), Some("block"));
        assert_eq!(
            delimited.get("src").map(String::as_str),
            Some("198.51.100.3")
        );
        assert_eq!(delimited.get("trail").map(String::as_str), Some(r"ok\"));

        let unclosed = parse_delimited_kv_pairs(r#"msg:"unclosed\""#, ';', ':');
        assert_eq!(
            unclosed.get("msg").map(String::as_str),
            Some(r#""unclosed\""#)
        );
    }

    #[test]
    fn rejects_nul_control_headers_signed_numbers_and_bad_leef_delimiters() {
        assert_eq!(
            parse_syslog(b"<14>1 - fw - - - - src=10.0.0.1\0dst=10.0.0.2", ts()).unwrap_err(),
            SyslogError::InvalidPayload("embedded NUL byte")
        );
        assert_eq!(
            parse_syslog(b"<14>1 - fw\tbad app - - - src=10.0.0.1", ts()).unwrap_err(),
            SyslogError::InvalidHeader("hostname")
        );
        assert_eq!(
            parse_syslog(b"<14>1 - fw app\nfake - - - src=10.0.0.1", ts()).unwrap_err(),
            SyslogError::InvalidHeader("app-name")
        );
        assert_eq!(
            parse_syslog(b"<14>1 -  app - - - src=10.0.0.1", ts()).unwrap_err(),
            SyslogError::InvalidHeader("hostname")
        );
        assert_eq!(
            parse_syslog(
                b"<14>1 2026-11-30T11:50:00++2:+0 gw app - - - src=10.0.0.1",
                ts()
            )
            .unwrap_err(),
            SyslogError::InvalidHeader("timestamp")
        );
        // Signed day/time tokens in RFC 3164 must not parse as a valid timestamp.
        let rfc3164_signed =
            parse_syslog(b"<14>Nov +5 +1:+2:+3 gw fw: src=10.0.0.1", ts()).unwrap();
        assert!(rfc3164_signed.timestamp.is_none());

        // Signed CEF version and invalid/signed LEEF delimiters must be rejected.
        assert!(
            parse_syslog(b"<14>1 - fw - - - - CEF:+0|V|P|1|1|In|5|src=10.0.0.1", ts()).is_err()
        );
        for bad_delim in [
            "=", "x+9", "0x+9", "x00", "x0a", "x0d", "x3d", "x7c", "0x7c",
        ] {
            let line = format!("<14>1 - fw - - - - LEEF:2.0|V|P|1|EVT|{bad_delim}|src=10.0.0.1");
            assert!(
                parse_syslog(line.as_bytes(), ts()).is_err(),
                "expected LEEF delimiter {bad_delim:?} to be rejected"
            );
        }

        // Signed CIDR prefix lengths must be rejected.
        assert!(CidrPrefix::parse("10.0.0.0/+8").is_err());
        assert!(CidrPrefix::parse("2001:db8::/+32").is_err());

        // Signed ports/protocol/severities must not be accepted as numeric values.
        let signed_fields = parse_syslog(
            b"<14>1 - fw - - - - CEF:0|V|P|1|1|In|+7|src=10.0.0.1 spt=+5000 dst=198.51.100.2 dpt=+443 proto=+6 act=block",
            ts(),
        )
        .unwrap();
        let ev = normalize_network_event(&signed_fields, &test_envelope(), ts()).unwrap();
        let net = ev.network.as_ref().unwrap();
        assert_eq!(
            (net.local_port, net.remote_port, net.protocol),
            (None, None, None)
        );
        // Signed CEF severity "+7" falls back to syslog severity + Blocked lift (6), not 7.
        assert_eq!(ev.severity.get(), 6);
    }
}
