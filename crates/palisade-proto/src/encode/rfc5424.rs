//! RFC 5424 framing: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME - MSGID SD MSG`.
//!
//! - `TIMESTAMP` is the event time in UTC with microseconds.
//! - `HOSTNAME` is the device's host name, else its FQDN, first IP address
//!   or device ID.
//! - `PROCID` is always nil (`-`): the forwarder is not the process that
//!   produced the event.
//! - `MSGID` is the event type, for example `exec.decision`.
//! - `SD` is one element, `[palisade@<PEN> type="…" outcome="…" host="…"
//!   severity="…" tenant="…" event_id="…"]`, plus `truncated="true"` when
//!   values were cut. With structured data turned off it is nil, unless the
//!   message was truncated.
//! - `MSG` is the body without a byte-order mark.

use super::{EncodeOptions, escape, priority, wire_name};
use crate::events::Event;

/// The host name for the header.
pub(crate) fn host_of(e: &Event) -> String {
    e.host
        .name
        .as_ref()
        .or(e.host.fqdn.as_ref())
        .map(ToString::to_string)
        .or_else(|| e.host.ips.iter().next().map(ToString::to_string))
        .unwrap_or_else(|| e.host.id.0.to_string())
}

/// The structured-data element.
#[must_use]
pub fn structured_data(e: &Event, opts: &EncodeOptions, truncated: bool) -> String {
    let id = format!("palisade@{}", opts.pen);
    if !opts.structured_data {
        return if truncated {
            format!("[{id} truncated=\"true\"]")
        } else {
            "-".to_owned()
        };
    }
    let mut out = format!("[{id}");
    let mut param = |k: &str, v: &str| {
        out.push(' ');
        out.push_str(k);
        out.push_str("=\"");
        out.push_str(&escape::sd_param_value(v));
        out.push('"');
    };
    param("type", e.event_type.as_str());
    param("outcome", &wire_name(&e.outcome));
    // Bounded so the header always fits the smallest message size.
    param("host", escape::cut_to_bytes(&host_of(e), 128));
    param("severity", &e.severity.get().to_string());
    param("tenant", &e.tenant_id.0.to_string());
    param("event_id", &e.event_id.to_string());
    if truncated {
        param("truncated", "true");
    }
    out.push(']');
    out
}

/// The RFC 5424 header and trailing space that precede the message body.
#[must_use]
pub(crate) fn prefix(e: &Event, opts: &EncodeOptions, truncated: bool) -> String {
    format!(
        "<{}>1 {} {} {} - {} {} ",
        priority(opts.facility, e.severity),
        e.ts,
        escape::header_token(&host_of(e), 255),
        escape::header_token(&opts.app_name, 48),
        escape::header_token(e.event_type.as_str(), 32),
        structured_data(e, opts, truncated),
    )
}

/// Wraps `body` in an RFC 5424 header.
#[must_use]
pub fn frame(e: &Event, opts: &EncodeOptions, truncated: bool, body: &str) -> String {
    format!("{}{body}", prefix(e, opts, truncated))
}
