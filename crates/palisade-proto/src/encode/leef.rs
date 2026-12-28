//! Log Event Extended Format (LEEF) bodies.
//!
//! - 2.0: `LEEF:2.0|Palisade|Palisade|<version>|<event type>|<delimiter>|<attributes>`,
//!   where the delimiter is written as a single character, or as `x09` for
//!   the default tab.
//! - 1.0: `LEEF:1.0|Palisade|Palisade|<version>|<event type>|<attributes>`,
//!   always tab-delimited.
//!
//! LEEF has no escaping. Header fields lose `|` and line breaks, and
//! attribute values lose the delimiter and line breaks (each becomes a
//! space).
//!
//! | Attribute | From |
//! |---|---|
//! | `devTime`, `devTimeFormat` | `ts` in UTC, `yyyy-MM-dd'T'HH:mm:ss.SSSX` |
//! | `cat` | `category` |
//! | `sev` | the canonical severity, 0 raised to 1 |
//! | `src`, `srcPort`, `dst`, `dstPort` | `network` ends, as for CEF; `src` falls back to `admin.source_ip` |
//! | `proto` | `network.protocol` as a name |
//! | `srcHostName` | `host.name`, else `host.fqdn` |
//! | `usrName` | `user`: `domain\name`, else `upn`, else `sid` |
//! | `identSrc` | the first of `host.ips` |
//! | `filePath`, `fileName`, `fileHash` | as CEF `filePath`, `fname`, `fileHash` |
//! | `policy`, `ruleName` | as CEF `cs2`, `cs1` |
//! | `resource` | `network.remote_hostname`, `admin.object_name`, else `registry.key` |
//! | `action`, `outcome` | `action`, `outcome` |
//! | `palisade_event_id`, `palisade_event_type`, `palisade_tenant`, `palisade_host_id`, `palisade_mode`, `palisade_publisher`, `palisade_process`, `palisade_pid`, `palisade_parent`, `palisade_cmdline`, `palisade_actor`, `palisade_url`, `palisade_msg` | the matching event fields |
//! | `palisade_truncated` | `true` when values were cut to fit |

use super::{LeefVersion, escape, facts, leef_severity};
use crate::events::{Event, Timestamp};

/// The `devTime` value, `yyyy-MM-dd'T'HH:mm:ss.SSSZ` in UTC.
fn dev_time(ts: Timestamp) -> String {
    let s = ts.to_string();
    // `YYYY-MM-DDTHH:MM:SS.ffffffZ` → milliseconds.
    format!("{}Z", s.get(..23).unwrap_or(&s))
}

fn header(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '|' || escape::is_breaking(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// The LEEF body for `e`.
///
/// For LEEF 2.0, an unsupported `delimiter` (anything other than `\t` or ASCII
/// punctuation except `=` and `|`) falls back to `\t` so direct callers cannot
/// break LEEF framing or inject line-breaking characters.
#[must_use]
pub fn body(
    e: &Event,
    version: LeefVersion,
    delimiter: char,
    product_version: &str,
    truncated: bool,
) -> String {
    let f = facts(e);
    let delimiter = match version {
        LeefVersion::V1 => '\t',
        LeefVersion::V2 => {
            if delimiter == '\t'
                || (delimiter.is_ascii_punctuation() && delimiter != '=' && delimiter != '|')
            {
                delimiter
            } else {
                '\t'
            }
        }
    };
    let mut out = format!(
        "LEEF:{}|{}|{}|{}|{}|",
        version.as_str(),
        header(super::VENDOR),
        header(super::PRODUCT),
        header(product_version),
        e.event_type.as_str(),
    );
    if version == LeefVersion::V2 {
        if delimiter == '\t' {
            out.push_str("x09|");
        } else {
            out.push(delimiter);
            out.push('|');
        }
    }
    let mut first = true;
    let mut put = |k: &str, v: Option<String>| {
        if let Some(v) = v {
            if !first {
                out.push(delimiter);
            }
            first = false;
            out.push_str(k);
            out.push('=');
            out.push_str(&escape::leef_value(&v, delimiter));
        }
    };
    put("devTime", Some(dev_time(e.ts)));
    put(
        "devTimeFormat",
        Some("yyyy-MM-dd'T'HH:mm:ss.SSSX".to_owned()),
    );
    put("cat", Some(f.category));
    put("sev", Some(leef_severity(e.severity).to_string()));
    put("src", f.src_ip);
    put("srcPort", f.src_port.map(|p| p.to_string()));
    put("dst", f.dst_ip);
    put("dstPort", f.dst_port.map(|p| p.to_string()));
    put("proto", f.proto);
    put("srcHostName", f.host_name);
    put("usrName", f.user);
    put("identSrc", f.host_ip);
    put("filePath", f.file_path);
    put("fileName", f.file_name);
    put("fileHash", f.sha256);
    put("policy", f.policy);
    put("ruleName", f.rule);
    put("resource", f.resource);
    put("action", Some(e.action.to_string()));
    put("outcome", Some(f.outcome));
    put("palisade_event_id", Some(e.event_id.to_string()));
    put(
        "palisade_event_type",
        Some(e.event_type.as_str().to_owned()),
    );
    put("palisade_tenant", Some(e.tenant_id.0.to_string()));
    put("palisade_host_id", Some(e.host.id.0.to_string()));
    put("palisade_mode", f.mode);
    put("palisade_publisher", f.publisher);
    put("palisade_process", f.process_name);
    put("palisade_pid", f.pid.map(|p| p.to_string()));
    put("palisade_parent", f.parent);
    put("palisade_actor", f.actor);
    put("palisade_url", f.url);
    put("palisade_cmdline", f.cmdline);
    put("palisade_truncated", truncated.then(|| "true".to_owned()));
    put("palisade_msg", Some(e.description.to_string()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{HostId, TenantId, Uuid7};

    #[test]
    fn direct_leef_v2_body_falls_back_to_tab_for_unsafe_delimiter() {
        let uuid = Uuid7::from_bytes([
            0x01, 0x93, 0x6b, 0x2e, 0x8c, 0x4a, 0x7b, 0x3d, 0x9f, 0x21, 0x0a, 0x1b, 0x2c, 0x3d,
            0x4e, 0x5f,
        ])
        .unwrap();
        let ev = super::super::synthetic_event(
            TenantId(uuid),
            HostId(uuid),
            uuid,
            Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap(),
        )
        .unwrap();
        for bad in ['\n', '\r', '\0', '|', '=', 'a', 'é'] {
            let rendered = body(&ev, LeefVersion::V2, bad, "1.0.0", false);
            assert!(
                rendered.starts_with("LEEF:2.0|Palisade|Palisade|1.0.0|agent.started|x09|"),
                "delimiter {bad:?} was not sanitized: {rendered}"
            );
            assert!(
                rendered
                    .chars()
                    .all(|c| c == '\t' || !escape::is_breaking(c))
            );
        }
    }
}
