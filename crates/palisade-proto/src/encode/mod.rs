//! Outbound syslog encoders (#198): RFC 5424 and RFC 3164 framing around a
//! canonical JSON, CEF, LEEF or `key=value` body.
//!
//! Everything here is a pure function from a canonical [`Event`] to text,
//! so the server's forwarder and the agent's direct sink produce the same
//! bytes. Transport (UDP, TCP, TLS) lives with the caller; the
//! [`frame_for_stream`] helper adds the RFC 6587 framing for TCP and TLS.
//!
//! # Safety of the output
//!
//! Every event value passes through [`escape`] before it reaches the wire.
//! No encoded message contains CR, LF, NUL, any other control character
//! (except the LEEF tab delimiter), or the Unicode line and paragraph
//! separators, so a hostile file name, command line or user name cannot
//! start a new record or forge a header field. A property test checks this
//! for arbitrary events.
//!
//! # Severity
//!
//! | Canonical | Syslog | CEF | LEEF |
//! |---|---|---|---|
//! | 0 | 7 debug | 0 | 1 |
//! | 1 to 3 | 6 informational | same | same |
//! | 4, 5 | 5 notice | same | same |
//! | 6, 7 | 4 warning | same | same |
//! | 8 | 3 error | 8 | 8 |
//! | 9 | 2 critical | 9 | 9 |
//! | 10 | 1 alert | 10 | 10 |
//!
//! # Size
//!
//! A message longer than [`EncodeOptions::max_bytes`] is shortened: the
//! command lines (the process's, its parent's and aggregate samples), script
//! text and admin before and after documents are cut first, in steps, and the
//! message is marked truncated (`truncated="true"` in the RFC 5424
//! structured data, `cn1Label=truncated cn1=1` in CEF, `palisade_truncated`
//! in LEEF, `truncated=true` in `key=value`). Cut values end in
//! [`TRUNCATION_MARKER`]. Only if that is not enough is the message cut at
//! the limit. The canonical schema has no decision trace field yet; when it
//! gains one, it is cut in the first step too.

pub mod cef;
pub mod escape;
pub mod leef;
pub mod rfc3164;
pub mod rfc5424;

use std::fmt;
use std::str::FromStr;

use serde::Serialize;

use crate::events::{
    BoundedVec, Category, Event, EventType, HostId, LongText, Outcome, Severity, TenantId,
    Timestamp, Uuid7,
};

/// The default RFC 5424 `APP-NAME` and RFC 3164 tag.
pub const DEFAULT_APP_NAME: &str = "palisade";
/// The CEF and LEEF vendor field.
pub const VENDOR: &str = "Palisade";
/// The CEF and LEEF product field.
pub const PRODUCT: &str = "Palisade";
/// The default maximum message size over UDP: 8 KiB.
pub const DEFAULT_MAX_UDP_BYTES: usize = 8 * 1024;
/// The default maximum message size over TCP and TLS: 64 KiB.
pub const DEFAULT_MAX_STREAM_BYTES: usize = 64 * 1024;
/// The smallest configurable maximum message size, the RFC 3164 limit.
pub const MIN_MESSAGE_BYTES: usize = 1024;
/// The largest configurable maximum message size.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// The largest message that fits one UDP datagram over IPv4.
pub const MAX_UDP_MESSAGE_BYTES: usize = 65_507;
/// The private enterprise number in the RFC 5424 structured-data ID until
/// Palisade registers one: 32473, which RFC 5612 reserves for
/// documentation. Set [`EncodeOptions::pen`] to your own number to change it.
pub const PLACEHOLDER_PEN: u32 = 32473;
/// The suffix written on a value that was cut to fit.
pub const TRUNCATION_MARKER: &str = "...[truncated]";

/// The byte limits tried, in turn, for long values when a message is too
/// big. `0` drops them.
const TRUNCATION_STEPS: [usize; 5] = [8192, 2048, 512, 128, 0];

/// Why an event could not be encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The options are not usable; the message says why.
    InvalidOptions(&'static str),
    /// The event could not be serialised to JSON.
    Json(String),
}

crate::impl_display_error!(EncodeError, |s, f| match s {
    Self::InvalidOptions(m) => write!(f, "invalid syslog encode options: {m}"),
    Self::Json(m) => write!(f, "cannot serialise the event: {m}"),
});

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident, $what:literal { $($(#[$vmeta:meta])* $v:ident => $s:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$vmeta])* $v,)+
        }
        impl $name {
            /// Every value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];
            /// The configuration name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$v => $s,)+
                }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
        impl FromStr for $name {
            type Err = String;
            fn from_str(s: &str) -> Result<Self, String> {
                Self::ALL
                    .iter()
                    .copied()
                    .find(|v| v.as_str().eq_ignore_ascii_case(s.trim()))
                    .ok_or_else(|| {
                        let names: Vec<&str> = Self::ALL.iter().map(|v| v.as_str()).collect();
                        format!("unknown {} `{s}`; expected one of {}", $what, names.join(", "))
                    })
            }
        }
    };
}

text_enum!(
    /// A syslog facility (RFC 5424, section 6.2.1).
    Facility, "facility" {
        /// 0: kernel messages.
        Kern => "kern",
        /// 1: user-level messages.
        User => "user",
        /// 2: mail system.
        Mail => "mail",
        /// 3: system daemons.
        Daemon => "daemon",
        /// 4: security and authorisation messages.
        Auth => "auth",
        /// 5: messages generated by syslogd.
        Syslog => "syslog",
        /// 6: line printer subsystem.
        Lpr => "lpr",
        /// 7: network news subsystem.
        News => "news",
        /// 8: UUCP subsystem.
        Uucp => "uucp",
        /// 9: clock daemon.
        Cron => "cron",
        /// 10: security and authorisation messages (private).
        Authpriv => "authpriv",
        /// 11: FTP daemon.
        Ftp => "ftp",
        /// 12: NTP subsystem.
        Ntp => "ntp",
        /// 13: log audit.
        Audit => "audit",
        /// 14: log alert.
        Alert => "alert",
        /// 15: clock daemon (second).
        Clock => "clock",
        /// 16: local use 0.
        Local0 => "local0",
        /// 17: local use 1.
        Local1 => "local1",
        /// 18: local use 2.
        Local2 => "local2",
        /// 19: local use 3.
        Local3 => "local3",
        /// 20: local use 4.
        Local4 => "local4",
        /// 21: local use 5.
        Local5 => "local5",
        /// 22: local use 6.
        Local6 => "local6",
        /// 23: local use 7.
        Local7 => "local7",
    }
);

impl Facility {
    /// The numeric code, 0 to 23.
    #[must_use]
    pub fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|f| *f == self)
            .and_then(|i| u8::try_from(i).ok())
            .unwrap_or(1)
    }
}

text_enum!(
    /// The syslog header format.
    Framing, "framing" {
        /// RFC 3164 (BSD syslog): `<PRI>Mmm dd hh:mm:ss HOST TAG: MSG`.
        Rfc3164 => "rfc3164",
        /// RFC 5424: `<PRI>1 TIMESTAMP HOST APP - MSGID SD MSG`.
        Rfc5424 => "rfc5424",
    }
);

text_enum!(
    /// The message body format.
    Encoding, "encoding" {
        /// The event's canonical JSON.
        Json => "json",
        /// Common Event Format.
        Cef => "cef",
        /// Log Event Extended Format.
        Leef => "leef",
        /// Space-separated `key=value` pairs.
        Kv => "kv",
    }
);

text_enum!(
    /// The LEEF version.
    LeefVersion, "LEEF version" {
        /// LEEF 1.0: always tab-delimited.
        V1 => "1.0",
        /// LEEF 2.0: the delimiter is named in the header.
        V2 => "2.0",
    }
);

text_enum!(
    /// How messages are separated on a TCP or TLS stream (RFC 6587).
    StreamFraming, "TCP framing" {
        /// `<length> <message>` (RFC 6587 section 3.4.1, RFC 5425).
        OctetCounting => "octet-counting",
        /// `<message>\n` (RFC 6587 section 3.4.2).
        NonTransparent => "lf",
    }
);

/// The syslog severity code (0 to 7) for a canonical severity.
#[must_use]
pub const fn syslog_severity(severity: Severity) -> u8 {
    severity.syslog().code()
}

/// The CEF severity (0 to 10) for a canonical severity.
#[must_use]
pub const fn cef_severity(severity: Severity) -> u8 {
    severity.get()
}

/// The LEEF severity (1 to 10) for a canonical severity.
#[must_use]
pub const fn leef_severity(severity: Severity) -> u8 {
    if severity.get() == 0 {
        1
    } else {
        severity.get()
    }
}

/// The syslog `PRI` value: `facility * 8 + severity`, at most 191.
#[must_use]
pub fn priority(facility: Facility, severity: Severity) -> u8 {
    facility.code() * 8 + syslog_severity(severity)
}

/// How to encode events for one destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeOptions {
    /// The header format.
    pub framing: Framing,
    /// The body format.
    pub encoding: Encoding,
    /// The facility in `PRI`.
    pub facility: Facility,
    /// The RFC 5424 `APP-NAME` or RFC 3164 tag.
    pub app_name: String,
    /// The product version in CEF and LEEF headers.
    pub product_version: String,
    /// Whether RFC 5424 messages carry the `[palisade@PEN …]` element.
    pub structured_data: bool,
    /// The private enterprise number in the structured-data ID.
    pub pen: u32,
    /// The LEEF version.
    pub leef_version: LeefVersion,
    /// The LEEF 2.0 attribute delimiter. LEEF 1.0 always uses a tab.
    pub leef_delimiter: char,
    /// The longest message, in bytes.
    pub max_bytes: usize,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            framing: Framing::Rfc5424,
            encoding: Encoding::Json,
            facility: Facility::Local0,
            app_name: DEFAULT_APP_NAME.to_owned(),
            product_version: env!("CARGO_PKG_VERSION").to_owned(),
            structured_data: true,
            pen: PLACEHOLDER_PEN,
            leef_version: LeefVersion::V2,
            leef_delimiter: '\t',
            max_bytes: DEFAULT_MAX_STREAM_BYTES,
        }
    }
}

impl EncodeOptions {
    /// Checks the options.
    ///
    /// # Errors
    ///
    /// [`EncodeError::InvalidOptions`] if the maximum size is outside
    /// [`MIN_MESSAGE_BYTES`]..=[`MAX_MESSAGE_BYTES`], the LEEF delimiter is
    /// not a tab or ASCII punctuation other than `=` and `|`, the
    /// application name is empty, or the PEN is 0.
    pub fn validate(&self) -> Result<(), EncodeError> {
        if !(MIN_MESSAGE_BYTES..=MAX_MESSAGE_BYTES).contains(&self.max_bytes) {
            return Err(EncodeError::InvalidOptions(
                "max_bytes must be between 1024 and 1048576",
            ));
        }
        let d = self.leef_delimiter;
        if !(d == '\t' || (d.is_ascii_punctuation() && d != '=' && d != '|')) {
            return Err(EncodeError::InvalidOptions(
                "the LEEF delimiter must be a tab or ASCII punctuation other than `=` and `|`",
            ));
        }
        if self.app_name.trim().is_empty() {
            return Err(EncodeError::InvalidOptions("app_name must not be empty"));
        }
        if self.pen == 0 {
            return Err(EncodeError::InvalidOptions(
                "the private enterprise number must not be 0",
            ));
        }
        Ok(())
    }
}

/// One encoded message, without transport framing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// The message.
    pub message: String,
    /// Whether values were cut to fit [`EncodeOptions::max_bytes`].
    pub truncated: bool,
}

/// Encodes `event` for a destination.
///
/// # Errors
///
/// [`EncodeError`] if the options are invalid or the event cannot be
/// serialised.
pub fn encode(event: &Event, opts: &EncodeOptions) -> Result<Encoded, EncodeError> {
    opts.validate()?;
    let full = render(event, opts, false, None)?;
    if full.len() <= opts.max_bytes {
        return Ok(Encoded {
            message: full,
            truncated: false,
        });
    }
    let mut last = full;
    for limit in TRUNCATION_STEPS {
        last = render(&shorten(event, limit), opts, true, Some(opts.max_bytes))?;
        if last.len() <= opts.max_bytes {
            return Ok(Encoded {
                message: last,
                truncated: true,
            });
        }
    }
    Ok(Encoded {
        message: hard_cut(&last, opts.max_bytes),
        truncated: true,
    })
}

fn render(
    event: &Event,
    opts: &EncodeOptions,
    truncated: bool,
    max_message_bytes: Option<usize>,
) -> Result<String, EncodeError> {
    let prefix = match opts.framing {
        Framing::Rfc5424 => rfc5424::prefix(event, opts, truncated),
        Framing::Rfc3164 => rfc3164::prefix(event, opts),
    };
    let body_budget = max_message_bytes.map(|limit| limit.saturating_sub(prefix.len()));
    let body = match opts.encoding {
        Encoding::Json => json_body(event)?,
        Encoding::Cef => {
            cef::body_with_budget(event, &opts.product_version, truncated, body_budget)
        }
        Encoding::Leef => leef::body(
            event,
            opts.leef_version,
            opts.leef_delimiter,
            &opts.product_version,
            truncated,
        ),
        Encoding::Kv => kv_body(event, truncated),
    };
    Ok(format!("{prefix}{body}"))
}

/// The canonical JSON, with the characters some receivers treat as line
/// breaks escaped.
///
/// # Errors
///
/// [`EncodeError::Json`] if serialisation fails.
pub fn json_body(event: &Event) -> Result<String, EncodeError> {
    event
        .to_canonical_json()
        .map(|j| escape::json_safe(&j))
        .map_err(|e| EncodeError::Json(e.to_string()))
}

fn hard_cut(message: &str, max: usize) -> String {
    let mut out = escape::cut_to_bytes(message, max).to_owned();
    // Never leave half an escape sequence at the end.
    while out.ends_with('\\') {
        out.pop();
    }
    out
}

fn cut_long(text: &LongText, limit: usize) -> Option<LongText> {
    if text.as_str().len() <= limit {
        return Some(text.clone());
    }
    if limit == 0 {
        return None;
    }
    let cut = escape::cut_to_bytes(text.as_str(), limit);
    LongText::new(format!("{cut}{TRUNCATION_MARKER}")).ok()
}

/// `event` with its long values cut to `limit` bytes (dropped at 0).
fn shorten(event: &Event, limit: usize) -> Event {
    let mut e = event.clone();
    if let Some(p) = e.process.as_mut() {
        p.cmdline = p.cmdline.as_ref().and_then(|c| cut_long(c, limit));
        if let Some(parent) = p.parent.as_mut() {
            parent.cmdline = parent.cmdline.as_ref().and_then(|c| cut_long(c, limit));
        }
    }
    if let Some(s) = e.script.as_mut() {
        s.text = s.text.as_ref().and_then(|t| cut_long(t, limit));
    }
    if let Some(a) = e.aggregate.as_mut() {
        let samples: Vec<LongText> = a
            .cmdline_samples
            .iter()
            .filter_map(|c| cut_long(c, limit))
            .collect();
        a.cmdline_samples = BoundedVec::new(samples).unwrap_or_default();
    }
    if limit == 0
        && let Some(admin) = e.admin.as_mut()
    {
        admin.before = None;
        admin.after = None;
    }
    e
}

/// Adds RFC 6587 framing for a TCP or TLS stream.
#[must_use]
pub fn frame_for_stream(message: &str, framing: StreamFraming) -> Vec<u8> {
    match framing {
        StreamFraming::OctetCounting => format!("{} {message}", message.len()).into_bytes(),
        StreamFraming::NonTransparent => {
            let mut out = Vec::with_capacity(message.len() + 1);
            out.extend_from_slice(message.as_bytes());
            out.push(b'\n');
            out
        }
    }
}

/// Which events go to a destination. An empty list matches anything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only these categories.
    pub categories: Vec<Category>,
    /// Never these categories, for example `admin_audit` when admin audit
    /// goes to its own destination.
    pub exclude_categories: Vec<Category>,
    /// Only these event types.
    pub event_types: Vec<EventType>,
    /// Only events at least this severe.
    pub min_severity: Option<Severity>,
    /// Only these outcomes.
    pub outcomes: Vec<Outcome>,
    /// Only these tenants.
    pub tenants: Vec<TenantId>,
    /// Only devices in at least one of these groups, by name.
    pub groups: Vec<String>,
}

impl Filter {
    /// Whether `event` passes.
    #[must_use]
    pub fn matches(&self, event: &Event) -> bool {
        let any = |list_empty: bool, hit: bool| list_empty || hit;
        any(
            self.categories.is_empty(),
            self.categories.contains(&event.category),
        ) && !self.exclude_categories.contains(&event.category)
            && any(
                self.event_types.is_empty(),
                self.event_types.contains(&event.event_type),
            )
            && self.min_severity.is_none_or(|m| event.severity >= m)
            && any(
                self.outcomes.is_empty(),
                self.outcomes.contains(&event.outcome),
            )
            && any(
                self.tenants.is_empty(),
                self.tenants.contains(&event.tenant_id),
            )
            && any(
                self.groups.is_empty(),
                event
                    .host
                    .groups
                    .iter()
                    .any(|g| self.groups.iter().any(|w| w == g.as_str())),
            )
    }
}

/// A synthetic `agent.started` event for a destination's test send.
///
/// # Errors
///
/// A message if the event cannot be built (it always can for valid IDs).
pub fn synthetic_event(
    tenant: TenantId,
    host: HostId,
    event_id: Uuid7,
    now: Timestamp,
) -> Result<Event, String> {
    let value = serde_json::json!({
        "schema_version": crate::events::CURRENT.to_string(),
        "event_id": event_id.to_string(),
        "event_type": "agent.started",
        "category": "agent",
        "action": "test",
        "outcome": "info",
        "severity": 1,
        "description": "Palisade syslog destination test event.",
        "ts": now.to_string(),
        "clock_synced": true,
        "tenant_id": tenant.0.to_string(),
        "host": { "id": host.0.to_string(), "name": "palisade-test" },
        "seq": 0,
        "labels": { "palisade.test": "true" }
    });
    let event = Event::from_json(&value.to_string()).map_err(|e| e.to_string())?;
    event
        .validate()
        .map_err(|e| format!("synthetic event is invalid: {e:?}"))?;
    Ok(event)
}

// ---------------------------------------------------------------------------
// Field mapping shared by CEF, LEEF and key=value.
// ---------------------------------------------------------------------------

/// The `snake_case` wire name of a schema enum.
pub(crate) fn wire_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn ip_protocol(n: u8) -> String {
    match n {
        1 => "icmp".to_owned(),
        6 => "tcp".to_owned(),
        17 => "udp".to_owned(),
        58 => "ipv6-icmp".to_owned(),
        other => other.to_string(),
    }
}

/// Facts about an event that CEF, LEEF and `key=value` all report, already
/// chosen among the event's alternatives (for example the normalised path
/// over the raw one). Values are raw: each encoder escapes them.
#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub rt_millis: i64,
    pub category: String,
    pub outcome: String,
    pub mode: Option<String>,
    pub host_name: Option<String>,
    pub host_ip: Option<String>,
    pub user: Option<String>,
    pub actor: Option<String>,
    pub file_name: Option<String>,
    pub file_path: Option<String>,
    pub sha256: Option<String>,
    pub file_type: Option<String>,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub rule: Option<String>,
    pub policy: Option<String>,
    pub publisher: Option<String>,
    pub parent: Option<String>,
    pub cmdline: Option<String>,
    pub src_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub proto: Option<String>,
    pub remote_host: Option<String>,
    pub url: Option<String>,
    pub resource: Option<String>,
}

pub(crate) fn facts(e: &Event) -> Facts {
    let mut f = Facts {
        rt_millis: e.ts.unix_micros().div_euclid(1000),
        category: wire_name(&e.category),
        outcome: wire_name(&e.outcome),
        mode: e.mode.as_ref().map(wire_name),
        host_name: e
            .host
            .name
            .as_ref()
            .or(e.host.fqdn.as_ref())
            .map(ToString::to_string),
        host_ip: e.host.ips.iter().next().map(ToString::to_string),
        ..Facts::default()
    };
    if let Some(u) = &e.user {
        f.user = match (&u.domain, &u.name) {
            (Some(d), Some(n)) => Some(format!("{d}\\{n}")),
            (None, Some(n)) => Some(n.to_string()),
            _ => u
                .upn
                .as_ref()
                .map(ToString::to_string)
                .or_else(|| u.sid.as_ref().map(ToString::to_string)),
        };
    }
    if let Some(file) = &e.file {
        let path = file.path_normalised.as_ref().or(file.path.as_ref());
        f.file_path = path.map(ToString::to_string);
        f.file_name = path.map(|p| basename(p.as_str()).to_owned()).or_else(|| {
            file.version_info
                .original_filename
                .as_ref()
                .map(ToString::to_string)
        });
        f.sha256 = file.hashes.sha256.as_ref().map(ToString::to_string);
        f.file_type = file.object_type.map(|t| t.to_string());
        f.publisher = file
            .signers
            .iter()
            .find_map(|s| s.publisher.as_ref())
            .map(ToString::to_string);
    }
    if let Some(p) = &e.process {
        let image = p.image_path_normalised.as_ref().or(p.image_path.as_ref());
        f.process_name = image.map(|i| basename(i.as_str()).to_owned());
        f.pid = p.pid;
        f.cmdline = p.cmdline.as_ref().map(ToString::to_string);
        f.parent = p.parent.as_ref().and_then(|pp| {
            pp.image_path_normalised
                .as_ref()
                .or(pp.image_path.as_ref())
                .map(ToString::to_string)
        });
        if f.publisher.is_none() {
            f.publisher = p
                .signers
                .iter()
                .find_map(|s| s.publisher.as_ref())
                .map(ToString::to_string);
        }
        if f.sha256.is_none() && e.file.is_none() {
            f.sha256 = p.hashes.sha256.as_ref().map(ToString::to_string);
        }
    }
    if let Some(s) = &e.script
        && f.file_path.is_none()
    {
        f.file_path = s.path.as_ref().map(ToString::to_string);
        f.file_name = s.path.as_ref().map(|p| basename(p.as_str()).to_owned());
        f.sha256 = s.content_sha256.as_ref().map(ToString::to_string);
    }
    if let Some(pol) = &e.policy {
        f.rule = pol
            .rule_name
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| pol.rule_id.as_ref().map(ToString::to_string));
        f.policy = pol
            .name
            .as_ref()
            .map(ToString::to_string)
            .or_else(|| pol.id.as_ref().map(ToString::to_string));
    }
    if f.rule.is_none() {
        f.rule = e
            .source
            .as_ref()
            .and_then(|s| s.rule_name.as_ref())
            .map(ToString::to_string);
    }
    if let Some(n) = &e.network {
        let local = (n.local_ip.map(|i| i.to_string()), n.local_port);
        let remote = (n.remote_ip.map(|i| i.to_string()), n.remote_port);
        let inbound = matches!(n.direction, Some(crate::events::Direction::Inbound));
        let ((sip, sport), (dip, dport)) = if inbound {
            (remote, local)
        } else {
            (local, remote)
        };
        (f.src_ip, f.src_port, f.dst_ip, f.dst_port) = (sip, sport, dip, dport);
        f.proto = n.protocol.map(ip_protocol);
        f.remote_host = n.remote_hostname.as_ref().map(ToString::to_string);
        f.url = n.url.as_ref().or(n.unc.as_ref()).map(ToString::to_string);
        f.resource.clone_from(&f.remote_host);
    }
    if let Some(a) = &e.admin {
        f.actor = a.actor.as_ref().and_then(|p| {
            p.name
                .as_ref()
                .or(p.upn.as_ref())
                .or(p.id.as_ref())
                .map(ToString::to_string)
        });
        if f.src_ip.is_none() {
            f.src_ip = a.source_ip.map(|i| i.to_string());
        }
        f.resource = a
            .object_name
            .as_ref()
            .or(a.object_id.as_ref())
            .map(ToString::to_string);
    }
    if f.resource.is_none() {
        f.resource = e
            .registry
            .as_ref()
            .and_then(|r| r.key.as_ref())
            .map(ToString::to_string);
    }
    f
}

/// Space-separated `key=value` pairs, in a fixed order.
#[must_use]
pub fn kv_body(e: &Event, truncated: bool) -> String {
    let f = facts(e);
    let mut out = String::new();
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(&escape::kv_value(&v));
        }
    };
    put("ts", Some(e.ts.to_string()));
    put("event_type", Some(e.event_type.as_str().to_owned()));
    put("event_id", Some(e.event_id.to_string()));
    put("category", Some(f.category));
    put("action", Some(e.action.to_string()));
    put("outcome", Some(f.outcome));
    put("severity", Some(e.severity.get().to_string()));
    put("mode", f.mode);
    put("tenant", Some(e.tenant_id.0.to_string()));
    put("host", f.host_name);
    put("host_id", Some(e.host.id.0.to_string()));
    put("host_ip", f.host_ip);
    put("user", f.user);
    put("actor", f.actor);
    put("file_name", f.file_name);
    put("file_path", f.file_path);
    put("sha256", f.sha256);
    put("file_type", f.file_type);
    put("publisher", f.publisher);
    put("rule", f.rule);
    put("policy", f.policy);
    put("process", f.process_name);
    put("pid", f.pid.map(|p| p.to_string()));
    put("parent", f.parent);
    put("cmdline", f.cmdline);
    put("src", f.src_ip);
    put("spt", f.src_port.map(|p| p.to_string()));
    put("dst", f.dst_ip);
    put("dpt", f.dst_port.map(|p| p.to_string()));
    put("proto", f.proto);
    put("dhost", f.remote_host);
    put("url", f.url);
    put("resource", f.resource);
    put("seq", Some(e.seq.to_string()));
    put("msg", Some(e.description.to_string()));
    put("truncated", truncated.then(|| "true".to_owned()));
    out
}

#[cfg(test)]
mod tests;
