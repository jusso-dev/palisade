//! The `[syslog_output]` configuration section (#198).
//!
//! ```toml
//! [syslog_output]
//! queue_dir = "/var/lib/palisade/syslog"
//!
//! [[syslog_output.destinations]]
//! name = "siem"
//! host = "siem.example.org"
//! port = 6514
//! transport = "tls"          # udp | tcp | tls
//! framing = "rfc5424"        # rfc5424 | rfc3164
//! encoding = "cef"           # json | cef | leef | kv
//!
//! [syslog_output.destinations.tls]
//! ca_file = "siem-ca.pem"
//! client_cert_file = "palisade-client.pem"
//! client_key_file = "palisade-client.key"
//!
//! [syslog_output.destinations.filter]
//! min_severity = 4
//! exclude_categories = ["admin_audit"]
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use palisade_proto::encode::{
    self, EncodeOptions, Encoding, Facility, Filter, Framing, LeefVersion, StreamFraming,
};
use palisade_proto::events::{Category, EventType, HostId, Outcome, Severity, TenantId};
use serde::Deserialize;
use serde_json::{Value, json};

use super::transport::{TlsClientSettings, Transport};
use super::{DestinationSettings, ForwardSettings};
use crate::config::{CryptoProfile, TlsVersion};

/// The most destinations.
pub const MAX_DESTINATIONS: usize = 32;
/// The default maximum queue age: 7 days.
pub const DEFAULT_MAX_QUEUE_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// The default maximum queue size: 1 GiB.
pub const DEFAULT_MAX_QUEUE_BYTES: u64 = 1 << 30;
/// The default backlog alert threshold, in messages.
pub const DEFAULT_BACKLOG_ALERT_MESSAGES: u64 = 10_000;
/// The default backlog alert threshold, by the oldest message's age.
pub const DEFAULT_BACKLOG_ALERT_AGE: Duration = Duration::from_secs(300);
/// The device ID admin audit events carry when `server_host_id` is not set.
pub const DEFAULT_SERVER_HOST_ID: &str = "01950000-0000-7000-8000-5345525645ff";

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawForward {
    queue_dir: Option<PathBuf>,
    server_host_id: Option<String>,
    server_host_name: Option<String>,
    destinations: Vec<RawDestination>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDestination {
    name: Option<String>,
    enabled: Option<bool>,
    host: Option<String>,
    port: Option<u16>,
    transport: Option<String>,
    framing: Option<String>,
    encoding: Option<String>,
    facility: Option<String>,
    app_name: Option<String>,
    tcp_framing: Option<String>,
    structured_data: Option<bool>,
    pen: Option<u32>,
    leef_version: Option<String>,
    leef_delimiter: Option<String>,
    max_message_bytes: Option<usize>,
    max_queue_age_secs: Option<u64>,
    max_queue_bytes: Option<u64>,
    backlog_alert_messages: Option<u64>,
    backlog_alert_age_secs: Option<u64>,
    retry_initial_ms: Option<u64>,
    retry_max_secs: Option<u64>,
    timeout_secs: Option<u64>,
    tls: Option<RawTls>,
    filter: RawFilter,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawTls {
    ca_file: Option<PathBuf>,
    client_cert_file: Option<PathBuf>,
    client_key_file: Option<PathBuf>,
    server_name: Option<String>,
    min_version: Option<String>,
    profile: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawFilter {
    categories: Vec<String>,
    exclude_categories: Vec<String>,
    event_types: Vec<String>,
    min_severity: Option<u8>,
    outcomes: Vec<String>,
    tenants: Vec<String>,
    groups: Vec<String>,
}

fn resolve(base: &Path, p: PathBuf) -> PathBuf {
    if p.is_absolute() { p } else { base.join(p) }
}

fn parse<T: std::str::FromStr<Err = String>>(
    raw: Option<&str>,
    default: T,
    key: &str,
    errors: &mut Vec<String>,
) -> Option<T> {
    match raw {
        None => Some(default),
        Some(s) => match s.parse() {
            Ok(v) => Some(v),
            Err(e) => {
                errors.push(format!("{key}: {e}"));
                None
            }
        },
    }
}

fn parse_list<T>(
    raw: &[String],
    key: &str,
    errors: &mut Vec<String>,
    f: impl Fn(&str) -> Option<T>,
) -> Vec<T> {
    raw.iter()
        .filter_map(|s| {
            let v = f(s.trim());
            if v.is_none() {
                errors.push(format!("{key}: unknown value `{s}`"));
            }
            v
        })
        .collect()
}

fn enum_from_str<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(Value::String(s.to_owned())).ok()
}

fn filter(raw: RawFilter, key: &str, errors: &mut Vec<String>) -> Filter {
    let min_severity = raw.min_severity.and_then(|s| {
        let v = Severity::new(s);
        if v.is_none() {
            errors.push(format!("{key}.min_severity: must be 0 to 10, got {s}"));
        }
        v
    });
    Filter {
        categories: parse_list(
            &raw.categories,
            &format!("{key}.categories"),
            errors,
            enum_from_str::<Category>,
        ),
        exclude_categories: parse_list(
            &raw.exclude_categories,
            &format!("{key}.exclude_categories"),
            errors,
            enum_from_str::<Category>,
        ),
        event_types: parse_list(
            &raw.event_types,
            &format!("{key}.event_types"),
            errors,
            |s| s.parse::<EventType>().ok(),
        ),
        min_severity,
        outcomes: parse_list(
            &raw.outcomes,
            &format!("{key}.outcomes"),
            errors,
            enum_from_str::<Outcome>,
        ),
        tenants: parse_list(&raw.tenants, &format!("{key}.tenants"), errors, |s| {
            s.parse().ok().map(TenantId)
        }),
        groups: raw.groups,
    }
}

fn tls(raw: Option<RawTls>, base: &Path, key: &str, errors: &mut Vec<String>) -> TlsClientSettings {
    let raw = raw.unwrap_or_default();
    let min_version = match raw.min_version.as_deref() {
        None | Some("1.2") => TlsVersion::Tls12,
        Some("1.3") => TlsVersion::Tls13,
        Some(other) => {
            errors.push(format!(
                "{key}.tls.min_version: expected `1.2` or `1.3`, got `{other}`"
            ));
            TlsVersion::Tls12
        }
    };
    let profile = match raw.profile.as_deref() {
        None | Some("default") => CryptoProfile::Default,
        Some("asd-strict") => CryptoProfile::AsdStrict,
        Some(other) => {
            errors.push(format!(
                "{key}.tls.profile: expected `default` or `asd-strict`, got `{other}`"
            ));
            CryptoProfile::Default
        }
    };
    if raw.client_cert_file.is_some() != raw.client_key_file.is_some() {
        errors.push(format!(
            "{key}.tls: client_cert_file and client_key_file must be set together"
        ));
    }
    TlsClientSettings {
        ca_file: raw.ca_file.map(|p| resolve(base, p)),
        client_cert_file: raw.client_cert_file.map(|p| resolve(base, p)),
        client_key_file: raw.client_key_file.map(|p| resolve(base, p)),
        server_name: raw.server_name,
        min_version,
        profile,
    }
}

fn leef_delimiter(raw: Option<&str>, key: &str, errors: &mut Vec<String>) -> char {
    let Some(s) = raw else { return '\t' };
    let parsed = match s {
        "\\t" | "tab" | "x09" | "0x09" => Some('\t'),
        _ => {
            let mut chars = s.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => Some(c),
                _ => None,
            }
        }
    };
    parsed.unwrap_or_else(|| {
        errors.push(format!(
            "{key}.leef_delimiter: expected one character or `tab`, got `{s}`"
        ));
        '\t'
    })
}

fn bounded(v: u64, lo: u64, hi: u64, key: &str, errors: &mut Vec<String>) -> u64 {
    if !(lo..=hi).contains(&v) {
        errors.push(format!("{key}: must be between {lo} and {hi}, got {v}"));
    }
    v
}

fn destination(
    raw: RawDestination,
    index: usize,
    base: &Path,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<DestinationSettings> {
    let start = errors.len();
    let name = raw.name.unwrap_or_default();
    let key = if name.is_empty() {
        format!("syslog_output.destinations[{index}]")
    } else {
        format!("syslog_output.destinations.{name}")
    };
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        errors.push(format!(
            "{key}.name: required, 1 to 64 ASCII letters, digits, `-`, `_` or `.`"
        ));
    }
    let host = raw.host.unwrap_or_default();
    if host.trim().is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        errors.push(format!("{key}.host: required host name or IP address"));
    }
    let transport = parse(
        raw.transport.as_deref(),
        Transport::Tls,
        &format!("{key}.transport"),
        errors,
    );
    let port = raw.port.unwrap_or(match transport {
        Some(Transport::Tls) => 6514,
        _ => 514,
    });
    if port == 0 {
        errors.push(format!("{key}.port: must not be 0"));
    }
    if transport == Some(Transport::Udp) {
        warnings.push(format!(
            "{key}: UDP syslog is lossy and unencrypted; events can be lost without notice. Use tcp or tls where the receiver supports it"
        ));
    } else if transport == Some(Transport::Tcp) {
        warnings.push(format!(
            "{key}: TCP syslog is unencrypted (ISM-1984 wants encryption in transit); prefer tls"
        ));
    }
    let framing = parse(
        raw.framing.as_deref(),
        Framing::Rfc5424,
        &format!("{key}.framing"),
        errors,
    );
    let encoding = parse(
        raw.encoding.as_deref(),
        Encoding::Json,
        &format!("{key}.encoding"),
        errors,
    );
    let facility = parse(
        raw.facility.as_deref(),
        Facility::Local0,
        &format!("{key}.facility"),
        errors,
    );
    let stream_framing = parse(
        raw.tcp_framing.as_deref(),
        StreamFraming::OctetCounting,
        &format!("{key}.tcp_framing"),
        errors,
    );
    let leef_version = parse(
        raw.leef_version.as_deref(),
        LeefVersion::V2,
        &format!("{key}.leef_version"),
        errors,
    );
    let default_max = if transport == Some(Transport::Udp) {
        encode::DEFAULT_MAX_UDP_BYTES
    } else {
        encode::DEFAULT_MAX_STREAM_BYTES
    };
    let max_bytes = raw.max_message_bytes.unwrap_or(default_max);
    if transport == Some(Transport::Udp) && max_bytes > encode::MAX_UDP_MESSAGE_BYTES {
        errors.push(format!(
            "{key}.max_message_bytes: at most {} over UDP",
            encode::MAX_UDP_MESSAGE_BYTES
        ));
    }
    let encode_opts = EncodeOptions {
        framing: framing.unwrap_or(Framing::Rfc5424),
        encoding: encoding.unwrap_or(Encoding::Json),
        facility: facility.unwrap_or(Facility::Local0),
        app_name: raw
            .app_name
            .unwrap_or_else(|| encode::DEFAULT_APP_NAME.to_owned()),
        product_version: env!("CARGO_PKG_VERSION").to_owned(),
        structured_data: raw.structured_data.unwrap_or(true),
        pen: raw.pen.unwrap_or(encode::PLACEHOLDER_PEN),
        leef_version: leef_version.unwrap_or(LeefVersion::V2),
        leef_delimiter: leef_delimiter(raw.leef_delimiter.as_deref(), &key, errors),
        max_bytes,
    };
    if let Err(e) = encode_opts.validate() {
        errors.push(format!("{key}: {e}"));
    }
    let tls = tls(raw.tls, base, &key, errors);
    let max_queue_age = bounded(
        raw.max_queue_age_secs
            .unwrap_or(DEFAULT_MAX_QUEUE_AGE.as_secs()),
        60,
        90 * 24 * 3600,
        &format!("{key}.max_queue_age_secs"),
        errors,
    );
    let max_queue_bytes = bounded(
        raw.max_queue_bytes.unwrap_or(DEFAULT_MAX_QUEUE_BYTES),
        1 << 20,
        1 << 40,
        &format!("{key}.max_queue_bytes"),
        errors,
    );
    let backlog_alert_messages = bounded(
        raw.backlog_alert_messages
            .unwrap_or(DEFAULT_BACKLOG_ALERT_MESSAGES),
        1,
        u64::MAX,
        &format!("{key}.backlog_alert_messages"),
        errors,
    );
    let backlog_alert_age = bounded(
        raw.backlog_alert_age_secs
            .unwrap_or(DEFAULT_BACKLOG_ALERT_AGE.as_secs()),
        1,
        90 * 24 * 3600,
        &format!("{key}.backlog_alert_age_secs"),
        errors,
    );
    let retry_initial = bounded(
        raw.retry_initial_ms.unwrap_or(500),
        10,
        60_000,
        &format!("{key}.retry_initial_ms"),
        errors,
    );
    let retry_max = bounded(
        raw.retry_max_secs.unwrap_or(60),
        1,
        3600,
        &format!("{key}.retry_max_secs"),
        errors,
    );
    let timeout = bounded(
        raw.timeout_secs.unwrap_or(10),
        1,
        300,
        &format!("{key}.timeout_secs"),
        errors,
    );
    let filter = filter(raw.filter, &format!("{key}.filter"), errors);
    if errors.len() != start {
        return None;
    }
    Some(DestinationSettings {
        name,
        enabled: raw.enabled.unwrap_or(true),
        host,
        port,
        transport: transport?,
        stream_framing: stream_framing?,
        tls,
        encode: encode_opts,
        filter,
        max_queue_age: Duration::from_secs(max_queue_age),
        max_queue_bytes,
        backlog_alert_messages,
        backlog_alert_age: Duration::from_secs(backlog_alert_age),
        retry_initial: Duration::from_millis(retry_initial),
        retry_max: Duration::from_secs(retry_max),
        timeout: Duration::from_secs(timeout),
    })
}

/// Validates the section. Errors and warnings are appended.
pub(crate) fn validate(
    raw: RawForward,
    base: &Path,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Option<ForwardSettings> {
    let start = errors.len();
    let queue_dir = match raw.queue_dir {
        Some(p) => Some(resolve(base, p)),
        None => {
            errors
                .push("syslog_output.queue_dir: required directory for the durable queues".into());
            None
        }
    };
    let server_host_id = raw
        .server_host_id
        .as_deref()
        .unwrap_or(DEFAULT_SERVER_HOST_ID)
        .trim()
        .parse()
        .map(HostId)
        .map_err(|_| {
            errors.push(format!(
                "syslog_output.server_host_id: invalid UUIDv7 `{}`",
                raw.server_host_id.as_deref().unwrap_or_default()
            ));
        })
        .ok();
    if raw.destinations.is_empty() {
        errors.push("syslog_output: configure at least one [[syslog_output.destinations]]".into());
    }
    if raw.destinations.len() > MAX_DESTINATIONS {
        errors.push(format!(
            "syslog_output: at most {MAX_DESTINATIONS} destinations"
        ));
    }
    let destinations: Vec<DestinationSettings> = raw
        .destinations
        .into_iter()
        .enumerate()
        .filter_map(|(i, d)| destination(d, i, base, errors, warnings))
        .collect();
    let mut names: Vec<&str> = destinations.iter().map(|d| d.name.as_str()).collect();
    names.sort_unstable();
    for w in names.windows(2) {
        if w.first() == w.get(1) {
            errors.push(format!(
                "syslog_output.destinations: the name `{}` is used twice",
                w.first().copied().unwrap_or_default()
            ));
        }
    }
    if errors.len() != start {
        return None;
    }
    Some(ForwardSettings {
        queue_dir: queue_dir?,
        server_host_id: server_host_id?,
        server_host_name: raw.server_host_name,
        destinations,
    })
}

impl ForwardSettings {
    /// The effective settings, for `check-config`. Key files are shown by
    /// path only.
    #[must_use]
    pub fn effective_json(&self) -> Value {
        json!({
            "queue_dir": self.queue_dir.display().to_string(),
            "server_host_id": self.server_host_id.0.to_string(),
            "server_host_name": self.server_host_name,
            "destinations": self.destinations.iter().map(|d| json!({
                "name": d.name,
                "enabled": d.enabled,
                "host": d.host,
                "port": d.port,
                "transport": d.transport.as_str(),
                "tcp_framing": d.stream_framing.as_str(),
                "framing": d.encode.framing.as_str(),
                "encoding": d.encode.encoding.as_str(),
                "facility": d.encode.facility.as_str(),
                "app_name": d.encode.app_name,
                "structured_data": d.encode.structured_data,
                "pen": d.encode.pen,
                "leef_version": d.encode.leef_version.as_str(),
                "leef_delimiter": d.encode.leef_delimiter.to_string(),
                "max_message_bytes": d.encode.max_bytes,
                "max_queue_age_secs": d.max_queue_age.as_secs(),
                "max_queue_bytes": d.max_queue_bytes,
                "backlog_alert_messages": d.backlog_alert_messages,
                "backlog_alert_age_secs": d.backlog_alert_age.as_secs(),
                "tls": (d.transport == Transport::Tls).then(|| json!({
                    "ca_file": d.tls.ca_file.as_ref().map(|p| p.display().to_string()),
                    "client_cert_file": d.tls.client_cert_file.as_ref().map(|p| p.display().to_string()),
                    "client_key_file": d.tls.client_key_file.as_ref().map(|p| format!("{} (secret file; contents never shown)", p.display())),
                    "server_name": d.tls.server_name,
                    "min_version": match d.tls.min_version { TlsVersion::Tls12 => "1.2", TlsVersion::Tls13 => "1.3" },
                    "verify": "always",
                })),
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(text: &str) -> (Option<ForwardSettings>, Vec<String>, Vec<String>) {
        let raw: RawForward = toml::from_str(text).unwrap();
        let (mut e, mut w) = (Vec::new(), Vec::new());
        let s = validate(raw, Path::new("/etc/palisade"), &mut e, &mut w);
        (s, e, w)
    }

    #[test]
    fn defaults() {
        let (s, e, w) = load(
            r#"
            queue_dir = "q"
            [[destinations]]
            name = "siem"
            host = "siem.example.org"
            "#,
        );
        assert!(e.is_empty(), "{e:?}");
        assert!(w.is_empty(), "{w:?}");
        let s = s.unwrap();
        assert_eq!(s.queue_dir, Path::new("/etc/palisade/q"));
        let d = &s.destinations[0];
        assert_eq!(d.transport, Transport::Tls);
        assert_eq!(d.port, 6514);
        assert_eq!(d.encode.framing, Framing::Rfc5424);
        assert_eq!(d.encode.encoding, Encoding::Json);
        assert_eq!(d.encode.facility, Facility::Local0);
        assert_eq!(d.encode.max_bytes, encode::DEFAULT_MAX_STREAM_BYTES);
        assert_eq!(d.stream_framing, StreamFraming::OctetCounting);
        assert_eq!(d.max_queue_age, DEFAULT_MAX_QUEUE_AGE);
        assert!(d.enabled);
        assert_eq!(d.tls.min_version, TlsVersion::Tls12);
    }

    #[test]
    fn udp_warns_and_defaults_to_8k() {
        let (s, e, w) = load(
            r#"
            queue_dir = "q"
            [[destinations]]
            name = "lossy"
            host = "192.0.2.1"
            transport = "udp"
            encoding = "leef"
            leef_delimiter = "^"
            [destinations.filter]
            categories = ["execution"]
            exclude_categories = ["admin_audit"]
            event_types = ["exec.decision"]
            outcomes = ["blocked"]
            min_severity = 5
            "#,
        );
        assert!(e.is_empty(), "{e:?}");
        assert!(w[0].contains("lossy"), "{w:?}");
        let d = &s.unwrap().destinations[0];
        assert_eq!(d.port, 514);
        assert_eq!(d.encode.max_bytes, encode::DEFAULT_MAX_UDP_BYTES);
        assert_eq!(d.encode.leef_delimiter, '^');
        assert_eq!(d.filter.categories, [Category::Execution]);
        assert_eq!(d.filter.exclude_categories, [Category::AdminAudit]);
        assert_eq!(d.filter.event_types, [EventType::ExecDecision]);
        assert_eq!(d.filter.outcomes, [Outcome::Blocked]);
        assert_eq!(d.filter.min_severity, Severity::new(5));
    }

    #[test]
    fn every_problem_is_reported() {
        let (s, e, _) = load(
            r#"
            [[destinations]]
            name = "bad name"
            host = ""
            transport = "quic"
            framing = "rfc9999"
            encoding = "xml"
            facility = "local9"
            leef_delimiter = "ab"
            max_message_bytes = 10
            [destinations.tls]
            client_cert_file = "c.pem"
            min_version = "1.1"
            [destinations.filter]
            categories = ["nope"]
            min_severity = 11
            [[destinations]]
            name = "dup"
            host = "h"
            [[destinations]]
            name = "dup"
            host = "h"
            "#,
        );
        assert!(s.is_none());
        let all = e.join("\n");
        for needle in [
            "queue_dir",
            ".name",
            ".host",
            "transport",
            "framing",
            "encoding",
            "facility",
            "leef_delimiter",
            "max_bytes",
            "client_cert_file and client_key_file",
            "min_version",
            "categories",
            "min_severity",
            "used twice",
        ] {
            assert!(all.contains(needle), "missing `{needle}` in:\n{all}");
        }
    }
}
