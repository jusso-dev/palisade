//! Forwarded discovery log import (#73): events received over syslog/CEF/LEEF
//! or HTTP from external collectors, tagged [`DiscoverySource::Forwarded`].
//!
//! Supported payloads:
//! - A JSON array or newline-delimited JSON objects representing forwarded
//!   file decisions (fields such as `sha256`, `authenticode_sha256`, `path`,
//!   `file_name`, `folder_path`, `action`, `time`/`timestamp`, `device_name`,
//!   `user`, `process_path`, `publisher`, `issuer`, `publisher_tbs`,
//!   `issuer_tbs`, `policy_id`, `policy_name`).
//! - Line-delimited RFC 5424 / RFC 3164 syslog messages carrying CEF, LEEF,
//!   or `key=value` file telemetry.
//!
//! Every item carries `source = DiscoverySource::Forwarded` and
//! `identity_partial = true`. SHA-1 values are kept as evidence only and
//! never identify a file; reported signers are never treated as trusted.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, Limits, MAX_NAME_CHARS, MAX_PATH_CHARS,
    Outcome, ReportedSigner, bounded, check_size, digest, join_path, tbs, text,
};
use crate::events::{Event, EventType, Outcome as EventOutcome, Timestamp};
use crate::syslog::{SyslogMessage, SyslogPayload, parse_syslog};

/// Maps a forwarded action/outcome string into a discovery [`Action`].
fn parse_action(raw: &str) -> Action {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" | "blocked" | "deny" | "denied" | "prevent" | "prevented" | "drop" | "dropped"
        | "reject" | "rejected" => Action::Blocked,
        "audit" | "audited" | "would_block" | "wouldblock" | "alert" | "monitor" => Action::Audited,
        "allow" | "allowed" | "permit" | "permitted" | "accept" | "accepted" | "pass" => {
            Action::Allowed
        }
        _ => Action::Observed,
    }
}

fn lookup_ci<'a>(map: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for &wanted in keys {
        if let Some(val) = map.get(wanted)
            && let Some(t) = text(val)
            && t != "-"
        {
            return Some(t);
        }
        if let Some((_, val)) = map.iter().find(|(k, _)| k.eq_ignore_ascii_case(wanted))
            && let Some(t) = text(val)
            && t != "-"
        {
            return Some(t);
        }
    }
    None
}

/// Converts a parsed syslog/CEF/LEEF/`key=value` message into a forwarded
/// [`DiscoveryItem`] when it carries file telemetry.
///
/// Returns `Ok(None)` when the message carries no file-decision attributes
/// (for example a pure firewall network log).
///
/// # Errors
///
/// Returns an error description when the message carries file attributes that
/// fail validation (invalid digest, missing SHA-256, or invalid text).
pub fn item_from_syslog_message(
    msg: &SyslogMessage,
    received_at: Timestamp,
    device_override: Option<&str>,
) -> Result<Option<DiscoveryItem>, String> {
    let fields: &BTreeMap<String, String> = match &msg.payload {
        SyslogPayload::Cef(c) => &c.extensions,
        SyslogPayload::Leef(l) => &l.attributes,
        SyslogPayload::KeyValue(kv) => kv,
        SyslogPayload::Text(_) => return Ok(None),
    };

    let raw_sha256 = lookup_ci(
        fields,
        &["sha256", "fileHashSha256", "file_sha256", "fileHash"],
    );
    let raw_auth_sha256 = lookup_ci(
        fields,
        &[
            "authenticodeSha256",
            "authenticode_sha256",
            "authenticodeHash",
            "authenticode_hash",
        ],
    );
    let raw_sha1 = lookup_ci(fields, &["sha1", "fileHashSha1", "file_sha1"]);
    let raw_path = lookup_ci(fields, &["filePath", "file_path", "path", "targetFilePath"]);
    let raw_fname = lookup_ci(fields, &["fname", "fileName", "file_name"]);
    let raw_fdir = lookup_ci(fields, &["fdir", "folderPath", "folder_path"]);

    // Ignore pure network/non-file syslog records cleanly.
    if raw_sha256.is_none()
        && raw_auth_sha256.is_none()
        && raw_sha1.is_none()
        && raw_path.is_none()
        && raw_fname.is_none()
    {
        return Ok(None);
    }

    // `fileHash` in CEF is sometimes SHA-1 (40 hex) or SHA-256 (64 hex).
    let (sha256, inferred_sha1) = match raw_sha256 {
        Some(h) if h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()) => (None, Some(h)),
        Some(h) => (digest::<32>("sha256", h)?, None),
        None => (None, None),
    };
    let authenticode_sha256 = match raw_auth_sha256 {
        Some(h) => digest::<32>("authenticode_sha256", h)?,
        None => None,
    };
    let sha1 = match raw_sha1.or(inferred_sha1) {
        Some(h) => digest::<20>("sha1", h)?,
        None => None,
    };

    if sha256.is_none() && authenticode_sha256.is_none() {
        return Err("forwarded syslog record names no SHA-256 of the file".to_owned());
    }

    let action = lookup_ci(
        fields,
        &["act", "action", "actionType", "outcome", "verdict"],
    )
    .map_or(Action::Observed, parse_action);
    let mut item = DiscoveryItem::new(DiscoverySource::Forwarded, action);
    item.time = Some(msg.timestamp.unwrap_or(received_at));

    let raw_device = lookup_ci(
        fields,
        &[
            "dvchost",
            "shost",
            "dhost",
            "deviceName",
            "device_name",
            "hostname",
        ],
    )
    .or(msg.hostname.as_deref())
    .or(device_override);
    item.device_name = raw_device
        .map(|d| bounded("device_name", d, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.device_id = lookup_ci(fields, &["deviceExternalId", "deviceId", "device_id"])
        .map(|d| bounded("device_id", d, MAX_NAME_CHARS))
        .transpose()?
        .flatten();

    let combined_path = match raw_path {
        Some(p) => Some(p.to_owned()),
        None => join_path(raw_fdir, raw_fname),
    };
    item.path = combined_path
        .as_deref()
        .map(|p| bounded("path", p, MAX_PATH_CHARS))
        .transpose()?
        .flatten();
    item.sha256 = sha256;
    item.authenticode_sha256 = authenticode_sha256;
    item.sha1 = sha1;
    item.signer = ReportedSigner {
        publisher: lookup_ci(fields, &["publisher", "publisherName", "publisher_name"])
            .map(|v| bounded("publisher", v, MAX_NAME_CHARS))
            .transpose()?
            .flatten(),
        issuer: lookup_ci(fields, &["issuer", "issuerName", "issuer_name"])
            .map(|v| bounded("issuer", v, MAX_NAME_CHARS))
            .transpose()?
            .flatten(),
        publisher_tbs: lookup_ci(
            fields,
            &["publisherTbs", "publisher_tbs", "publisherTBSHash"],
        )
        .map(|v| tbs("publisher_tbs", v))
        .transpose()?
        .flatten(),
        issuer_tbs: lookup_ci(fields, &["issuerTbs", "issuer_tbs", "issuerTBSHash"])
            .map(|v| tbs("issuer_tbs", v))
            .transpose()?
            .flatten(),
    };
    item.policy_id = lookup_ci(fields, &["policyId", "policy_id"])
        .map(|v| bounded("policy_id", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.policy_name = lookup_ci(fields, &["policyName", "policy_name"])
        .map(|v| bounded("policy_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.user = lookup_ci(fields, &["suser", "duser", "user", "userName", "user_sid"])
        .map(|v| bounded("user", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.process_path = lookup_ci(fields, &["sproc", "processPath", "process_path"])
        .map(|v| bounded("process_path", v, MAX_PATH_CHARS))
        .transpose()?
        .flatten();
    item.product_name = lookup_ci(fields, &["productName", "product_name"])
        .map(|v| bounded("product_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.file_version = lookup_ci(fields, &["fileVersion", "file_version"])
        .map(|v| bounded("file_version", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.original_file_name = lookup_ci(fields, &["originalFileName", "original_file_name"])
        .map(|v| bounded("original_file_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();

    Ok(Some(item))
}

/// Converts a canonical forwarded [`Event`] into a [`DiscoveryItem`] tagged
/// [`DiscoverySource::Forwarded`], if it represents a file decision with a
/// SHA-256 digest.
#[must_use]
pub fn item_from_event(event: &Event) -> Option<DiscoveryItem> {
    if !matches!(
        event.event_type,
        EventType::ExecDecision
            | EventType::LibraryDecision
            | EventType::DriverDecision
            | EventType::ScriptDecision
            | EventType::InstallerDecision
            | EventType::PackagedAppDecision
    ) {
        return None;
    }
    let action = match event.outcome {
        EventOutcome::Allowed => Action::Allowed,
        EventOutcome::Audited => Action::Audited,
        EventOutcome::Blocked => Action::Blocked,
        _ => Action::Observed,
    };
    let f = event.file.as_ref()?;
    let mut item = DiscoveryItem::new(DiscoverySource::Forwarded, action);
    item.time = Some(event.ts);
    item.device_name = event.host.name.as_ref().map(|n| n.as_str().to_owned());
    item.device_id = Some(event.host.id.0.to_string());
    item.path = f.path.as_ref().map(|p| p.as_str().to_owned());
    item.sha256 = f.hashes.sha256;
    item.authenticode_sha256 = f.hashes.authenticode_sha256;
    item.sha1 = f.hashes.sha1;
    item.authenticode_sha1 = f.hashes.authenticode_sha1;
    item.key()?;
    if let Some(s) = f.signers.as_slice().first() {
        item.signer = ReportedSigner {
            publisher: s.publisher.as_ref().map(|n| n.as_str().to_owned()),
            issuer: s.issuer.as_ref().map(|n| n.as_str().to_owned()),
            publisher_tbs: s.tbs_hash.as_ref().map(ToString::to_string),
            issuer_tbs: s.issuer_tbs_hash.as_ref().map(ToString::to_string),
        };
    }
    if let Some(n) = event.native.as_ref() {
        item.policy_id = n
            .policy_id
            .as_ref()
            .map(|p| p.as_str().to_owned())
            .or_else(|| n.policy_guid.map(|g| g.to_string()));
        item.policy_name = n.policy_name.as_ref().map(|p| p.as_str().to_owned());
    }
    item.user = event
        .user
        .as_ref()
        .and_then(|u| u.sid.as_ref())
        .map(|s| s.as_str().to_owned());
    item.process_path = event
        .process
        .as_ref()
        .and_then(|p| p.image_path.as_ref())
        .map(|p| p.as_str().to_owned());
    item.product_name = f
        .version_info
        .product_name
        .as_ref()
        .map(|n| n.as_str().to_owned());
    item.file_version = f
        .version_info
        .file_version
        .as_ref()
        .map(|n| n.as_str().to_owned());
    item.original_file_name = f
        .version_info
        .original_filename
        .as_ref()
        .map(|n| n.as_str().to_owned());
    Some(item)
}

fn json_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(v) = obj.get(key).and_then(Value::as_str)
            && let Some(t) = text(v)
        {
            return Some(t);
        }
    }
    None
}

fn item_from_json_object(
    obj: &serde_json::Map<String, Value>,
    device_override: Option<&str>,
    received_at: Timestamp,
) -> Result<DiscoveryItem, String> {
    let sha256 = match json_str(obj, &["sha256", "SHA256", "file_sha256"]) {
        Some(raw) => digest::<32>("sha256", raw)?,
        None => None,
    };
    let authenticode_sha256 = match json_str(
        obj,
        &[
            "authenticode_sha256",
            "authenticode_hash",
            "AuthenticodeHash",
        ],
    ) {
        Some(raw) => digest::<32>("authenticode_sha256", raw)?,
        None => None,
    };
    let sha1 = match json_str(obj, &["sha1", "SHA1"]) {
        Some(raw) => digest::<20>("sha1", raw)?,
        None => None,
    };
    let authenticode_sha1 = match json_str(obj, &["authenticode_sha1"]) {
        Some(raw) => digest::<20>("authenticode_sha1", raw)?,
        None => None,
    };
    if sha256.is_none() && authenticode_sha256.is_none() {
        return Err("forwarded JSON record names no SHA-256 of the file".to_owned());
    }

    let time = match json_str(obj, &["time", "timestamp", "Timestamp", "ts"]) {
        Some(raw) => Timestamp::parse_utc(raw)
            .map(Some)
            .map_err(|_| "timestamp is not RFC 3339 UTC".to_owned())?,
        None => Some(received_at),
    };
    let action = json_str(obj, &["action", "action_type", "ActionType", "outcome"])
        .map_or(Action::Observed, parse_action);

    let mut item = DiscoveryItem::new(DiscoverySource::Forwarded, action);
    item.time = time;
    item.device_name = json_str(obj, &["device_name", "DeviceName", "hostname", "host"])
        .or(device_override)
        .map(|d| bounded("device_name", d, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.device_id = json_str(obj, &["device_id", "DeviceId"])
        .map(|d| bounded("device_id", d, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    let folder = json_str(obj, &["folder_path", "FolderPath"]);
    let file_name = json_str(obj, &["file_name", "FileName"]);
    let path = json_str(obj, &["path", "file_path", "FilePath"])
        .map(str::to_owned)
        .or_else(|| join_path(folder, file_name));
    item.path = path
        .as_deref()
        .map(|p| bounded("path", p, MAX_PATH_CHARS))
        .transpose()?
        .flatten();
    item.sha256 = sha256;
    item.authenticode_sha256 = authenticode_sha256;
    item.sha1 = sha1;
    item.authenticode_sha1 = authenticode_sha1;

    let signer_obj = obj.get("signer").and_then(Value::as_object);
    item.signer = ReportedSigner {
        publisher: signer_obj
            .and_then(|s| json_str(s, &["publisher", "publisher_name"]))
            .or_else(|| json_str(obj, &["publisher", "publisher_name", "PublisherName"]))
            .map(|v| bounded("publisher", v, MAX_NAME_CHARS))
            .transpose()?
            .flatten(),
        issuer: signer_obj
            .and_then(|s| json_str(s, &["issuer", "issuer_name"]))
            .or_else(|| json_str(obj, &["issuer", "issuer_name", "IssuerName"]))
            .map(|v| bounded("issuer", v, MAX_NAME_CHARS))
            .transpose()?
            .flatten(),
        publisher_tbs: signer_obj
            .and_then(|s| json_str(s, &["publisher_tbs"]))
            .or_else(|| json_str(obj, &["publisher_tbs", "PublisherTBSHash"]))
            .map(|v| tbs("publisher_tbs", v))
            .transpose()?
            .flatten(),
        issuer_tbs: signer_obj
            .and_then(|s| json_str(s, &["issuer_tbs"]))
            .or_else(|| json_str(obj, &["issuer_tbs", "IssuerTBSHash"]))
            .map(|v| tbs("issuer_tbs", v))
            .transpose()?
            .flatten(),
    };
    item.policy_id = json_str(obj, &["policy_id", "PolicyId"])
        .map(|v| bounded("policy_id", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.policy_name = json_str(obj, &["policy_name", "PolicyName"])
        .map(|v| bounded("policy_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.user = json_str(obj, &["user", "user_sid"])
        .map(|v| bounded("user", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.process_path = json_str(obj, &["process_path"])
        .map(|v| bounded("process_path", v, MAX_PATH_CHARS))
        .transpose()?
        .flatten();
    item.product_name = json_str(obj, &["product_name"])
        .map(|v| bounded("product_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.file_version = json_str(obj, &["file_version"])
        .map(|v| bounded("file_version", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    item.original_file_name = json_str(obj, &["original_file_name"])
        .map(|v| bounded("original_file_name", v, MAX_NAME_CHARS))
        .transpose()?
        .flatten();
    Ok(item)
}

/// Imports forwarded collector logs (JSON array, NDJSON, or syslog/CEF/LEEF
/// lines), tagging every produced [`DiscoveryItem`] with
/// [`DiscoverySource::Forwarded`].
///
/// # Errors
///
/// [`ImportError::TooLarge`] when `data` exceeds [`Limits::max_bytes`], or
/// [`ImportError::Format`] when `data` is not valid UTF-8 or is empty.
pub fn import(
    data: &[u8],
    device_name: Option<&str>,
    received_at: Timestamp,
    limits: Limits,
) -> Result<Outcome, ImportError> {
    check_size(data, &limits)?;
    let raw = std::str::from_utf8(data)
        .map_err(|_| ImportError::Format("forwarded payload is not valid UTF-8".to_owned()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ImportError::Format("forwarded payload is empty".to_owned()));
    }

    let mut out = Outcome::default();

    // JSON array of forwarded records.
    if trimmed.starts_with('[') {
        let rows: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| ImportError::Format(format!("invalid forwarded JSON array: {e}")))?;
        for (idx, val) in rows.into_iter().enumerate() {
            let at = u64::try_from(idx).unwrap_or(u64::MAX).saturating_add(1);
            let Some(obj) = val.as_object() else {
                out.reject(&limits, at, "expected a JSON object");
                continue;
            };
            match item_from_json_object(obj, device_name, received_at) {
                Ok(item) => {
                    if !out.keep(&limits, item) {
                        break;
                    }
                }
                Err(reason) => out.reject(&limits, at, reason),
            }
        }
        return Ok(out);
    }

    // Line-oriented: either NDJSON objects or syslog/CEF/LEEF lines.
    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let at = u64::try_from(idx).unwrap_or(u64::MAX).saturating_add(1);
        if line.starts_with('{') {
            match serde_json::from_str::<Value>(line) {
                Ok(Value::Object(obj)) => {
                    match item_from_json_object(&obj, device_name, received_at) {
                        Ok(item) => {
                            if !out.keep(&limits, item) {
                                break;
                            }
                        }
                        Err(reason) => out.reject(&limits, at, reason),
                    }
                }
                Ok(_) => out.reject(&limits, at, "expected a JSON object"),
                Err(e) => out.reject(&limits, at, format!("invalid JSON: {e}")),
            }
        } else if line.starts_with('<') {
            match parse_syslog(line.as_bytes(), received_at) {
                Ok(msg) => match item_from_syslog_message(&msg, received_at, device_name) {
                    Ok(Some(item)) => {
                        if !out.keep(&limits, item) {
                            break;
                        }
                    }
                    Ok(None) => {
                        out.skipped = out.skipped.saturating_add(1);
                    }
                    Err(reason) => out.reject(&limits, at, reason),
                },
                Err(e) => out.reject(&limits, at, format!("invalid syslog message: {e}")),
            }
        } else {
            out.reject(
                &limits,
                at,
                "unrecognised forwarded line (expected JSON object or syslog <PRI> frame)",
            );
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use super::*;

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-12-01T10:00:00Z").unwrap()
    }

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn imports_forwarded_syslog_cef_and_skips_pure_network_lines() {
        let hash = sha('a');
        let cef_file = format!(
            "<134>1 2026-12-01T09:59:00Z edge-win-1 collector - - - \
             CEF:0|Collector|Sensor|1.0|3076|App Audit|5|\
             filePath=C:\\\\Tools\\\\run.exe fileHashSha256={hash} act=audit suser=S-1-5-21-1-2-3-1001"
        );
        let cef_net = "<134>1 2026-12-01T09:59:01Z fw-1 edge-fw - - - \
             CEF:0|EdgeNet|Gateway|1.0|100|Block|7|src=10.0.0.1 dst=198.51.100.1 act=deny";
        let payload = format!("{cef_file}\n{cef_net}\n");
        let out = import(payload.as_bytes(), None, ts(), Limits::DEFAULT).unwrap();
        assert!(out.rejected.is_empty(), "{:?}", out.rejected);
        assert_eq!(out.skipped, 1);
        assert_eq!(out.items.len(), 1);
        let item = &out.items[0];
        assert_eq!(item.source, DiscoverySource::Forwarded);
        assert_eq!(item.action, Action::Audited);
        assert_eq!(item.device_name.as_deref(), Some("edge-win-1"));
        assert_eq!(item.path.as_deref(), Some(r"C:\Tools\run.exe"));
        assert_eq!(item.sha256.unwrap().to_string(), hash);
        assert_eq!(item.user.as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert!(item.identity_partial);
    }

    #[test]
    fn imports_forwarded_json_array_and_ndjson_and_rejects_sha1_only() {
        let hash = sha('b');
        let arr = format!(
            r#"[{{"sha256":"{hash}","path":"C:\\App\\a.exe","action":"blocked","device_name":"SRV-1"}},
                {{"sha1":"{}","path":"C:\\App\\only-sha1.exe"}}]"#,
            "1".repeat(40)
        );
        let out = import(arr.as_bytes(), None, ts(), Limits::DEFAULT).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.rejected_total, 1);
        assert_eq!(out.items[0].source, DiscoverySource::Forwarded);
        assert_eq!(out.items[0].action, Action::Blocked);
        assert_eq!(out.items[0].device_name.as_deref(), Some("SRV-1"));

        let ndjson = format!(
            "{{\"sha256\":\"{hash}\",\"file_name\":\"tool.exe\",\"folder_path\":\"C:\\\\Tools\"}}\nnot-json\n"
        );
        let out = import(ndjson.as_bytes(), Some("FALLBACK"), ts(), Limits::DEFAULT).unwrap();
        assert_eq!(out.items.len(), 1);
        assert_eq!(out.rejected_total, 1);
        assert_eq!(out.items[0].device_name.as_deref(), Some("FALLBACK"));
        assert_eq!(out.items[0].path.as_deref(), Some(r"C:\Tools\tool.exe"));
    }

    #[test]
    fn size_cap_fails_closed() {
        let payload = format!(r#"[{{"sha256":"{}"}}]"#, sha('c'));
        let err = import(
            payload.as_bytes(),
            None,
            ts(),
            Limits {
                max_bytes: 8,
                ..Limits::DEFAULT
            },
        )
        .unwrap_err();
        assert_eq!(err, ImportError::TooLarge(payload.len()));
    }
}
