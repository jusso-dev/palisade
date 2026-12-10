//! osquery remote TLS API payloads (#370): the request bodies an external
//! `osqueryd` sends to the server's companion endpoints.
//!
//! Every body is untrusted. Each parser checks the size first, then reads
//! only the fields it needs, bounds every string, row, column and map, and
//! fails closed on anything it does not understand. The server alone uses
//! these: the agent never talks to `osqueryd` (ADR 0022).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::osquery::MAX_COLUMNS;

/// One result row: column name to value, as text.
pub type Row = BTreeMap<String, String>;

/// What a companion request may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireLimits {
    /// The largest body, in bytes.
    pub max_bytes: usize,
    /// The most query results in one distributed write.
    pub max_queries: usize,
    /// The most rows in one query result.
    pub max_rows: usize,
    /// The most columns in a row.
    pub max_columns: usize,
    /// The longest column value, in characters.
    pub max_value_chars: usize,
    /// The most logger records in one request.
    pub max_records: usize,
}

impl WireLimits {
    /// 1 MiB bodies, 256 queries, 10,000 rows of up to 256 columns, 64 KiB values, 10,000 log records.
    pub const DEFAULT: Self = Self {
        max_bytes: 1024 * 1024,
        max_queries: 256,
        max_rows: 10_000,
        max_columns: MAX_COLUMNS,
        max_value_chars: 64 * 1024,
        max_records: 10_000,
    };
}

impl Default for WireLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The longest node key accepted, in characters.
pub const MAX_NODE_KEY_CHARS: usize = 256;
/// The longest enrolment secret accepted, in characters.
pub const MAX_ENROLL_SECRET_CHARS: usize = 1024;
/// The longest hardware UUID or serial accepted, in characters.
pub const MAX_HARDWARE_ID_CHARS: usize = 128;
/// The longest host name accepted, in characters.
pub const MAX_HOST_CHARS: usize = 256;
/// The longest query ID accepted, in characters.
pub const MAX_QUERY_ID_CHARS: usize = 128;
/// The longest error message kept per query, in characters.
pub const MAX_MESSAGE_CHARS: usize = 4096;
/// The longest log type accepted, in characters.
pub const MAX_LOG_TYPE_CHARS: usize = 32;

/// Why a body was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    /// Larger than [`WireLimits::max_bytes`].
    TooLarge(usize),
    /// Not a valid body: why.
    Format(String),
}

crate::impl_display_error!(WireError {
    Self::TooLarge(n) => "{n} bytes is larger than the osquery request limit",
    Self::Format(m) => "{m}",
});

/// `POST /enroll`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollRequest {
    /// The tenant's enrolment secret.
    pub enroll_secret: String,
    /// The host identifier `osqueryd` chose (display only).
    pub host_identifier: Option<String>,
    /// The SMBIOS system UUID (`system_info.uuid`).
    pub hardware_uuid: Option<String>,
    /// The hardware serial (`system_info.hardware_serial`).
    pub hardware_serial: Option<String>,
    /// The host name (`system_info.hostname`, display only).
    pub hostname: Option<String>,
    /// The `osqueryd` version (`osquery_info.version`).
    pub osquery_version: Option<String>,
    /// The platform (`os_version.platform`).
    pub platform: Option<String>,
}

/// One query's answer in a distributed write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryResult {
    /// The rows.
    pub rows: Vec<Row>,
    /// The node's status code; `0` is success.
    pub status: i64,
    /// The node's error message, if any.
    pub message: Option<String>,
}

/// `POST /distributed/write`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributedWrite {
    /// The calling node's key.
    pub node_key: String,
    /// Each answered query, by query ID.
    pub results: BTreeMap<String, QueryResult>,
}

/// The kind of logger batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogType {
    /// Scheduled query results.
    Result,
    /// `osqueryd`'s own status lines.
    Status,
    /// Anything else, kept by name.
    Other(String),
}

impl LogType {
    /// The wire name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Result => "result",
            Self::Status => "status",
            Self::Other(s) => s,
        }
    }
}

/// `POST /log`.
#[derive(Clone, Debug, PartialEq)]
pub struct LoggerPayload {
    /// The calling node's key.
    pub node_key: String,
    /// The batch kind.
    pub log_type: LogType,
    /// The records that were JSON objects.
    pub records: Vec<Map<String, Value>>,
    /// Records refused: not an object, or a string that is not one.
    pub rejected: u64,
}

fn object(data: &[u8], limits: &WireLimits) -> Result<Map<String, Value>, WireError> {
    if data.len() > limits.max_bytes {
        return Err(WireError::TooLarge(data.len()));
    }
    match serde_json::from_slice(data) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(WireError::Format("the body is not a JSON object".into())),
        Err(e) => Err(WireError::Format(format!("the body is not JSON: {e}"))),
    }
}

fn format(msg: impl Into<String>) -> WireError {
    WireError::Format(msg.into())
}

/// A bounded, trimmed text value with no control characters; `None` when absent or blank.
fn opt_text(field: &str, v: Option<&Value>, max: usize) -> Result<Option<String>, WireError> {
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.trim(),
        Some(_) => return Err(format(format!("{field} is not a string"))),
    };
    if s.is_empty() {
        return Ok(None);
    }
    if s.chars().count() > max {
        return Err(format(format!("{field} is longer than {max} characters")));
    }
    if s.chars().any(char::is_control) {
        return Err(format(format!("{field} contains a control character")));
    }
    Ok(Some(s.to_owned()))
}

fn required(field: &str, v: Option<&Value>, max: usize) -> Result<String, WireError> {
    opt_text(field, v, max)?.ok_or_else(|| format(format!("{field} is required")))
}

fn node_key(m: &Map<String, Value>) -> Result<String, WireError> {
    let key = required("node_key", m.get("node_key"), MAX_NODE_KEY_CHARS)?;
    if !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format("node_key is not printable ASCII"));
    }
    Ok(key)
}

/// Reads an enrolment request.
///
/// # Errors
///
/// [`WireError`] when the body is too large, not an object, has no
/// enrolment secret, or a field is not bounded text.
pub fn parse_enroll(data: &[u8], limits: &WireLimits) -> Result<EnrollRequest, WireError> {
    let m = object(data, limits)?;
    let enroll_secret = required(
        "enroll_secret",
        m.get("enroll_secret"),
        MAX_ENROLL_SECRET_CHARS,
    )?;
    let details = match m.get("host_details") {
        None | Some(Value::Null) => None,
        Some(Value::Object(d)) => Some(d),
        Some(_) => return Err(format("host_details is not an object")),
    };
    let section = |name: &str| -> Result<Option<&Map<String, Value>>, WireError> {
        match details.and_then(|d| d.get(name)) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Object(s)) => Ok(Some(s)),
            Some(_) => Err(format(format!("host_details.{name} is not an object"))),
        }
    };
    let system = section("system_info")?;
    let info = section("osquery_info")?;
    let os = section("os_version")?;
    let hardware_uuid = match opt_text(
        "system_info.uuid",
        system.and_then(|s| s.get("uuid")),
        MAX_HARDWARE_ID_CHARS,
    )? {
        Some(u) => Some(u),
        None => opt_text(
            "host_details.hardware_uuid",
            details.and_then(|d| d.get("hardware_uuid")),
            MAX_HARDWARE_ID_CHARS,
        )?,
    };
    Ok(EnrollRequest {
        enroll_secret,
        host_identifier: opt_text("host_identifier", m.get("host_identifier"), MAX_HOST_CHARS)?,
        hardware_uuid,
        hardware_serial: opt_text(
            "system_info.hardware_serial",
            system.and_then(|s| s.get("hardware_serial")),
            MAX_HARDWARE_ID_CHARS,
        )?,
        hostname: opt_text(
            "system_info.hostname",
            system.and_then(|s| s.get("hostname")),
            MAX_HOST_CHARS,
        )?,
        osquery_version: opt_text(
            "osquery_info.version",
            info.and_then(|s| s.get("version")),
            64,
        )?,
        platform: opt_text(
            "os_version.platform",
            os.and_then(|s| s.get("platform")),
            64,
        )?,
    })
}

/// Reads the node key of a config or distributed read request.
///
/// # Errors
///
/// [`WireError`] when the body is too large, not an object, or has no
/// usable node key.
pub fn parse_node_key(data: &[u8], limits: &WireLimits) -> Result<String, WireError> {
    node_key(&object(data, limits)?)
}

fn cell(column: &str, v: &Value, limits: &WireLimits) -> Result<String, WireError> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        _ => return Err(format(format!("column {column:?} is not a value"))),
    };
    if s.chars().count() > limits.max_value_chars {
        return Err(format(format!(
            "column {column:?} is longer than {} characters",
            limits.max_value_chars
        )));
    }
    Ok(s)
}

fn row(v: &Value, limits: &WireLimits) -> Result<Row, WireError> {
    let Value::Object(m) = v else {
        return Err(format("a row is not an object"));
    };
    if m.len() > limits.max_columns {
        return Err(format(format!(
            "a row has more than {} columns",
            limits.max_columns
        )));
    }
    let mut out = Row::new();
    for (k, v) in m {
        if k.is_empty() || k.chars().count() > 128 || k.chars().any(char::is_control) {
            return Err(format("a column name is empty, too long or not text"));
        }
        out.insert(k.to_ascii_lowercase(), cell(k, v, limits)?);
    }
    Ok(out)
}

fn query_id(id: &str) -> Result<(), WireError> {
    if id.is_empty()
        || id.chars().count() > MAX_QUERY_ID_CHARS
        || !id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(format(
            "a query ID is empty, too long or not printable ASCII",
        ));
    }
    Ok(())
}

fn status_code(id: &str, v: &Value) -> Result<i64, WireError> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .ok_or_else(|| format(format!("the status of {id:?} is not an integer")))
}

fn entry<'a>(
    results: &'a mut BTreeMap<String, QueryResult>,
    id: &str,
    limits: &WireLimits,
) -> Result<&'a mut QueryResult, WireError> {
    query_id(id)?;
    if !results.contains_key(id) && results.len() >= limits.max_queries {
        return Err(format(format!(
            "more than {} query results",
            limits.max_queries
        )));
    }
    Ok(results.entry(id.to_owned()).or_default())
}

fn map_field<'a>(
    m: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a Map<String, Value>>, WireError> {
    match m.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => Err(format(format!("{field} is not an object"))),
    }
}

/// Reads a distributed write: each query's rows, status and message.
///
/// # Errors
///
/// [`WireError`] when the body is too large, not an object, has no node
/// key, or any query ID, row, column, status or message breaks the limits.
pub fn parse_distributed_write(
    data: &[u8],
    limits: &WireLimits,
) -> Result<DistributedWrite, WireError> {
    let m = object(data, limits)?;
    let node_key = node_key(&m)?;
    let queries = map_field(&m, "queries")?;
    let statuses = map_field(&m, "statuses")?;
    let messages = map_field(&m, "messages")?;
    let mut results: BTreeMap<String, QueryResult> = BTreeMap::new();
    for (id, rows) in queries.into_iter().flatten() {
        let list = match rows {
            Value::Array(a) => a.as_slice(),
            // osquery sends an empty string for a query that returned nothing.
            Value::Null => &[],
            Value::String(s) if s.is_empty() => &[],
            _ => return Err(format(format!("the rows of {id:?} are not an array"))),
        };
        if list.len() > limits.max_rows {
            return Err(format(format!(
                "{id:?} has more than {} rows",
                limits.max_rows
            )));
        }
        let parsed = list
            .iter()
            .map(|r| row(r, limits))
            .collect::<Result<Vec<_>, _>>()?;
        entry(&mut results, id, limits)?.rows = parsed;
    }
    for (id, v) in statuses.into_iter().flatten() {
        let code = status_code(id, v)?;
        entry(&mut results, id, limits)?.status = code;
    }
    for (id, v) in messages.into_iter().flatten() {
        let msg = opt_text(
            &format!("the message of {id:?}"),
            Some(v),
            MAX_MESSAGE_CHARS,
        )?;
        entry(&mut results, id, limits)?.message = msg;
    }
    Ok(DistributedWrite { node_key, results })
}

/// Reads a logger batch.
///
/// # Errors
///
/// [`WireError`] when the body is too large, not an object, has no node
/// key, an unusable log type, or more than [`WireLimits::max_records`]
/// records. Individual records that are not objects are counted in
/// [`LoggerPayload::rejected`] instead.
pub fn parse_logger(data: &[u8], limits: &WireLimits) -> Result<LoggerPayload, WireError> {
    let m = object(data, limits)?;
    let node_key = node_key(&m)?;
    let log_type = match opt_text("log_type", m.get("log_type"), MAX_LOG_TYPE_CHARS)? {
        None => LogType::Result,
        Some(t) => match t.to_ascii_lowercase().as_str() {
            "result" => LogType::Result,
            "status" => LogType::Status,
            other => {
                if !other
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format("log_type is not a plain word"));
                }
                LogType::Other(other.to_owned())
            }
        },
    };
    let list = match m.get("data") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(a)) => a.as_slice(),
        Some(_) => return Err(format("data is not an array")),
    };
    if list.len() > limits.max_records {
        return Err(format(format!(
            "more than {} log records",
            limits.max_records
        )));
    }
    let mut records = Vec::with_capacity(list.len());
    let mut rejected = 0_u64;
    for rec in list {
        match rec {
            Value::Object(o) => records.push(o.clone()),
            // Some forwarders send each record as a JSON string.
            Value::String(s) => match serde_json::from_str::<Value>(s) {
                Ok(Value::Object(o)) => records.push(o),
                _ => rejected = rejected.saturating_add(1),
            },
            _ => rejected = rejected.saturating_add(1),
        }
    }
    Ok(LoggerPayload {
        node_key,
        log_type,
        records,
        rejected,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]
    use super::*;

    const L: WireLimits = WireLimits::DEFAULT;

    #[test]
    fn enroll_reads_hardware_identity_and_bounds_fields() {
        let body = br#"{"enroll_secret":"s3cret-s3cret-s3cret","host_identifier":"ws-1",
            "host_details":{"system_info":{"uuid":" 4C4C4544-0042 ","hardware_serial":"SN1","hostname":"ws-1"},
            "osquery_info":{"version":"5.12.1"},"os_version":{"platform":"windows"}}}"#;
        let e = parse_enroll(body, &L).unwrap();
        assert_eq!(e.hardware_uuid.as_deref(), Some("4C4C4544-0042"));
        assert_eq!(e.hardware_serial.as_deref(), Some("SN1"));
        assert_eq!(e.hostname.as_deref(), Some("ws-1"));
        assert_eq!(e.osquery_version.as_deref(), Some("5.12.1"));
        assert_eq!(e.platform.as_deref(), Some("windows"));

        let fallback = br#"{"enroll_secret":"x","host_details":{"hardware_uuid":"abc"}}"#;
        assert_eq!(
            parse_enroll(fallback, &L).unwrap().hardware_uuid.as_deref(),
            Some("abc")
        );
        for bad in [
            &br#"{"host_details":{}}"#[..],
            br#"{"enroll_secret":"x","host_details":[]}"#,
            br#"{"enroll_secret":"x","host_details":{"system_info":"u"}}"#,
            br#"{"enroll_secret":"x","host_identifier":"a\u0001b"}"#,
            br#"[]"#,
            b"nope",
        ] {
            assert!(
                parse_enroll(bad, &L).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = format!(
            r#"{{"enroll_secret":"x","host_details":{{"system_info":{{"uuid":"{}"}}}}}}"#,
            "u".repeat(MAX_HARDWARE_ID_CHARS + 1)
        );
        assert!(parse_enroll(long.as_bytes(), &L).is_err());
    }

    #[test]
    fn node_key_must_be_printable_and_bounded() {
        assert_eq!(parse_node_key(br#"{"node_key":"abc"}"#, &L).unwrap(), "abc");
        for bad in [
            &br#"{"node_key":""}"#[..],
            br#"{"node_key":"a b"}"#,
            br#"{"node_key":1}"#,
            br#"{}"#,
        ] {
            assert!(parse_node_key(bad, &L).is_err());
        }
        let small = WireLimits { max_bytes: 8, ..L };
        assert_eq!(
            parse_node_key(br#"{"node_key":"abc"}"#, &small),
            Err(WireError::TooLarge(18))
        );
    }

    #[test]
    fn distributed_write_reads_rows_statuses_and_messages() {
        let body = br#"{"node_key":"k","queries":{"q1":[{"PID":"4","path":"C:\\a.exe","n":7,"b":true,"z":null}],"q2":""},
            "statuses":{"q1":0,"q2":"1","q3":2},"messages":{"q2":"no such table: nope"}}"#;
        let w = parse_distributed_write(body, &L).unwrap();
        assert_eq!(w.node_key, "k");
        assert_eq!(w.results.len(), 3);
        let q1 = &w.results["q1"];
        assert_eq!(q1.status, 0);
        assert_eq!(q1.rows[0]["pid"], "4");
        assert_eq!(q1.rows[0]["n"], "7");
        assert_eq!(q1.rows[0]["b"], "true");
        assert_eq!(q1.rows[0]["z"], "");
        assert_eq!(w.results["q2"].status, 1);
        assert_eq!(
            w.results["q2"].message.as_deref(),
            Some("no such table: nope")
        );
        assert!(w.results["q3"].rows.is_empty());
    }

    #[test]
    fn distributed_write_enforces_limits() {
        let tight = WireLimits {
            max_queries: 1,
            max_rows: 1,
            max_columns: 1,
            max_value_chars: 3,
            ..L
        };
        for bad in [
            &br#"{"node_key":"k","queries":{"a":[],"b":[]}}"#[..],
            br#"{"node_key":"k","queries":{"a":[{"x":"1"},{"x":"2"}]}}"#,
            br#"{"node_key":"k","queries":{"a":[{"x":"1","y":"2"}]}}"#,
            br#"{"node_key":"k","queries":{"a":[{"x":"long"}]}}"#,
            br#"{"node_key":"k","queries":{"a":[{"x":{"nested":1}}]}}"#,
            br#"{"node_key":"k","queries":{"a":[1]}}"#,
            br#"{"node_key":"k","queries":{"a":{}}}"#,
            br#"{"node_key":"k","queries":[]}"#,
            br#"{"node_key":"k","statuses":{"a":"x"}}"#,
            br#"{"node_key":"k","statuses":{"a b":0}}"#,
            br#"{"node_key":"k","messages":{"a":7}}"#,
        ] {
            assert!(
                parse_distributed_write(bad, &tight).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn logger_reads_records_and_counts_rejects() {
        let body = br#"{"node_key":"k","log_type":"result","data":[
            {"name":"p","hostIdentifier":"h","columns":{"path":"C:\\a.exe"}},
            "{\"name\":\"s\",\"snapshot\":[]}",
            "not json", 7]}"#;
        let p = parse_logger(body, &L).unwrap();
        assert_eq!(p.log_type, LogType::Result);
        assert_eq!(p.records.len(), 2);
        assert_eq!(p.rejected, 2);

        let status = parse_logger(br#"{"node_key":"k","log_type":"STATUS"}"#, &L).unwrap();
        assert_eq!(status.log_type, LogType::Status);
        assert!(status.records.is_empty());
        let other = parse_logger(br#"{"node_key":"k","log_type":"snapshot"}"#, &L).unwrap();
        assert_eq!(other.log_type.as_str(), "snapshot");
        assert_eq!(
            parse_logger(br#"{"node_key":"k"}"#, &L).unwrap().log_type,
            LogType::Result
        );

        let few = WireLimits {
            max_records: 1,
            ..L
        };
        for bad in [
            &br#"{"node_key":"k","data":[{},{}]}"#[..],
            br#"{"node_key":"k","data":{}}"#,
            br#"{"node_key":"k","log_type":"a-b"}"#,
            br#"{"data":[]}"#,
        ] {
            assert!(parse_logger(bad, &few).is_err());
        }
    }
}
