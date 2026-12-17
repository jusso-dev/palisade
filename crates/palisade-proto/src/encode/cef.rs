//! Common Event Format (CEF) version 0 bodies:
//! `CEF:0|Palisade|Palisade|<version>|<signature id>|<name>|<severity>|<extensions>`.
//!
//! The signature ID is the event type's stable `signature_id` from the
//! registry (`events/registry.yaml`), the name is the event's description,
//! and the severity is the canonical 0 to 10 value. Header fields escape `\`
//! and `|`; extension values escape `\` and `=` and write line breaks as
//! `\n` and `\r`.
//!
//! | Extension | From |
//! |---|---|
//! | `rt` | `ts`, milliseconds since the epoch |
//! | `cat` | `category` |
//! | `dvchost` | `host.name`, else `host.fqdn` |
//! | `dvc` | the first of `host.ips` |
//! | `duser` | `user`: `domain\name`, else `upn`, else `sid` |
//! | `suser` | `admin.actor`: `name`, else `upn`, else `id` |
//! | `fname` | the file name of `file.path_normalised`, else `file.path` |
//! | `filePath` | `file.path_normalised`, else `file.path`, else `script.path` |
//! | `fileHash` | `file.hashes.sha256`, else the process or script SHA-256 |
//! | `fileType` | `file.object_type` |
//! | `sproc` | the file name of `process.image_path` |
//! | `spid` | `process.pid` |
//! | `cs1` (`rule`) | `policy.rule_name`, else `policy.rule_id`, else `source.rule_name` |
//! | `cs2` (`policy`) | `policy.name`, else `policy.id` |
//! | `cs3` (`mode`) | `mode` |
//! | `cs4` (`publisher`) | the first signer's `publisher` |
//! | `cs5` (`parent`) | `process.parent.image_path` |
//! | `cs6` (`cmdline`) | `process.cmdline` |
//! | `act` | `action` |
//! | `outcome` | `outcome` |
//! | `msg` | `description` |
//! | `externalId` | `event_id` |
//! | `src`, `spt`, `dst`, `dpt` | `network` local and remote ends, swapped for `inbound`; `src` falls back to `admin.source_ip` |
//! | `proto` | `network.protocol` as a name (`tcp`, `udp`, …) |
//! | `dhost` | `network.remote_hostname` |
//! | `request` | `network.url`, else `network.unc` |
//! | `cn1` (`truncated`) | `1` when values were cut to fit |

use super::{cef_severity, escape, facts};
use crate::events::Event;

/// The longest CEF name, in characters.
const MAX_NAME_CHARS: usize = 512;

/// The CEF body for `e`.
#[must_use]
pub fn body(e: &Event, product_version: &str, truncated: bool) -> String {
    body_with_budget(e, product_version, truncated, None)
}

/// The CEF body for `e`, bounding the escaped `name` header field when
/// `max_body_bytes` is set so all seven CEF header fields still fit before
/// a hard cut.
#[must_use]
pub(crate) fn body_with_budget(
    e: &Event,
    product_version: &str,
    truncated: bool,
    max_body_bytes: Option<usize>,
) -> String {
    let f = facts(e);
    let prefix = format!(
        "CEF:0|{}|{}|{}|{}|",
        escape::cef_header(super::VENDOR),
        escape::cef_header(super::PRODUCT),
        escape::cef_header(product_version),
        e.event_type.signature_id(),
    );
    let suffix = format!("|{}|", cef_severity(e.severity));
    let name_budget = max_body_bytes.map(|limit| limit.saturating_sub(prefix.len() + suffix.len()));
    let escaped_name =
        escape::cef_header_bounded(e.description.as_str(), MAX_NAME_CHARS, name_budget);
    let mut out = format!("{prefix}{escaped_name}{suffix}");
    let mut first = true;
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            if !first {
                out.push(' ');
            }
            first = false;
            out.push_str(k);
            out.push('=');
            out.push_str(&escape::cef_ext_value(&v));
        }
    };
    let mut labelled = |n: u8, label: &str, v: Option<String>| {
        if v.is_some() {
            put(&format!("cs{n}"), v);
            put(&format!("cs{n}Label"), Some(label.to_owned()));
        }
    };
    // `labelled` borrows `put`, so these go first and the rest follow.
    labelled(1, "rule", f.rule);
    labelled(2, "policy", f.policy);
    labelled(3, "mode", f.mode);
    labelled(4, "publisher", f.publisher);
    labelled(5, "parent", f.parent);
    labelled(6, "cmdline", f.cmdline);
    put("rt", Some(f.rt_millis.to_string()));
    put("cat", Some(f.category));
    put("dvchost", f.host_name);
    put("dvc", f.host_ip);
    put("duser", f.user);
    put("suser", f.actor);
    put("fname", f.file_name);
    put("filePath", f.file_path);
    put("fileHash", f.sha256);
    put("fileType", f.file_type);
    put("sproc", f.process_name);
    put("spid", f.pid.map(|p| p.to_string()));
    put("act", Some(e.action.to_string()));
    put("outcome", Some(f.outcome));
    put("externalId", Some(e.event_id.to_string()));
    put("src", f.src_ip);
    put("spt", f.src_port.map(|p| p.to_string()));
    put("dst", f.dst_ip);
    put("dpt", f.dst_port.map(|p| p.to_string()));
    put("proto", f.proto);
    put("dhost", f.remote_host);
    put("request", f.url);
    if truncated {
        put("cn1", Some("1".to_owned()));
        put("cn1Label", Some("truncated".to_owned()));
    }
    // `msg` last: receivers that cut long lines keep everything else.
    put("msg", Some(e.description.to_string()));
    out
}
