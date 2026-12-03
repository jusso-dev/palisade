//! Forwarded discovery log import (#73): events received over syslog/CEF/LEEF or HTTP from external collectors, tagged [`DiscoverySource::Forwarded`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    Action, DiscoveryItem, DiscoverySource, ImportError, Limits, MAX_NAME_CHARS, MAX_PATH_CHARS,
    Outcome, ReportedSigner, bounded, check_size, digest, join_path, tbs, text,
};
use crate::events::{Event, EventType, Outcome as EventOutcome, Timestamp};
use crate::syslog::{SyslogMessage, SyslogPayload, parse_syslog};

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

fn opt_bounded(
    field: &'static str,
    val: Option<&str>,
    max: usize,
) -> Result<Option<String>, String> {
    Ok(val.map(|v| bounded(field, v, max)).transpose()?.flatten())
}

fn opt_tbs(field: &'static str, val: Option<&str>) -> Result<Option<String>, String> {
    Ok(val.map(|v| tbs(field, v)).transpose()?.flatten())
}

fn opt_digest<const N: usize>(
    field: &'static str,
    val: Option<&str>,
) -> Result<Option<crate::events::Hex<N>>, String> {
    match val {
        Some(raw) => digest::<N>(field, raw),
        None => Ok(None),
    }
}

fn lookup_ci<'a>(map: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    let valid = |v: &'a String| text(v).filter(|&t| t != "-");
    for &wanted in keys {
        if let Some(t) = map.get(wanted).and_then(valid) {
            return Some(t);
        }
        if let Some(t) = map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(wanted))
            .and_then(|(_, v)| valid(v))
        {
            return Some(t);
        }
    }
    None
}

/// Converts a parsed syslog/CEF/LEEF/`key=value` message into a forwarded [`DiscoveryItem`] when it carries file telemetry.
pub fn item_from_syslog_message(
    msg: &SyslogMessage,
    received_at: Timestamp,
    device_override: Option<&str>,
) -> Result<Option<DiscoveryItem>, String> {
    let fields = match &msg.payload {
        SyslogPayload::Cef(c) => &c.extensions,
        SyslogPayload::Leef(l) => &l.attributes,
        SyslogPayload::KeyValue(kv) => kv,
        SyslogPayload::Text(_) => return Ok(None),
    };
    let get = |ks: &[&str]| lookup_ci(fields, ks);
    let raw_sha256 = get(&["sha256", "fileHashSha256", "file_sha256", "fileHash"]);
    let raw_auth = get(&[
        "authenticodeSha256",
        "authenticode_sha256",
        "authenticodeHash",
        "authenticode_hash",
    ]);
    let raw_sha1 = get(&["sha1", "fileHashSha1", "file_sha1"]);
    let raw_path = get(&["filePath", "file_path", "path", "targetFilePath"]);
    let raw_fname = get(&["fname", "fileName", "file_name"]);
    let raw_fdir = get(&["fdir", "folderPath", "folder_path"]);
    if raw_sha256.is_none()
        && raw_auth.is_none()
        && raw_sha1.is_none()
        && raw_path.is_none()
        && raw_fname.is_none()
    {
        return Ok(None);
    }

    let (sha256, inferred_sha1) = match raw_sha256 {
        Some(h) if h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()) => (None, Some(h)),
        other => (opt_digest::<32>("sha256", other)?, None),
    };
    let authenticode_sha256 = opt_digest::<32>("authenticode_sha256", raw_auth)?;
    let sha1 = opt_digest::<20>("sha1", raw_sha1.or(inferred_sha1))?;
    if sha256.is_none() && authenticode_sha256.is_none() {
        return Err("forwarded syslog record names no SHA-256 of the file".to_owned());
    }

    let action = get(&["act", "action", "actionType", "outcome", "verdict"])
        .map_or(Action::Observed, parse_action);
    let mut item = DiscoveryItem::new(DiscoverySource::Forwarded, action);
    item.time = Some(msg.timestamp.unwrap_or(received_at));
    let raw_dev = get(&[
        "dvchost",
        "shost",
        "dhost",
        "deviceName",
        "device_name",
        "hostname",
    ])
    .or(msg.hostname.as_deref())
    .or(device_override);
    item.device_name = opt_bounded("device_name", raw_dev, MAX_NAME_CHARS)?;
    item.device_id = opt_bounded(
        "device_id",
        get(&["deviceExternalId", "deviceId", "device_id"]),
        MAX_NAME_CHARS,
    )?;
    let combined_path = raw_path
        .map(str::to_owned)
        .or_else(|| join_path(raw_fdir, raw_fname));
    item.path = opt_bounded("path", combined_path.as_deref(), MAX_PATH_CHARS)?;
    item.sha256 = sha256;
    item.authenticode_sha256 = authenticode_sha256;
    item.sha1 = sha1;
    item.signer = ReportedSigner {
        publisher: opt_bounded(
            "publisher",
            get(&["publisher", "publisherName", "publisher_name"]),
            MAX_NAME_CHARS,
        )?,
        issuer: opt_bounded(
            "issuer",
            get(&["issuer", "issuerName", "issuer_name"]),
            MAX_NAME_CHARS,
        )?,
        publisher_tbs: opt_tbs(
            "publisher_tbs",
            get(&["publisherTbs", "publisher_tbs", "publisherTBSHash"]),
        )?,
        issuer_tbs: opt_tbs(
            "issuer_tbs",
            get(&["issuerTbs", "issuer_tbs", "issuerTBSHash"]),
        )?,
    };
    item.policy_id = opt_bounded("policy_id", get(&["policyId", "policy_id"]), MAX_NAME_CHARS)?;
    item.policy_name = opt_bounded(
        "policy_name",
        get(&["policyName", "policy_name"]),
        MAX_NAME_CHARS,
    )?;
    item.user = opt_bounded(
        "user",
        get(&["suser", "duser", "user", "userName", "user_sid"]),
        MAX_NAME_CHARS,
    )?;
    item.process_path = opt_bounded(
        "process_path",
        get(&["sproc", "processPath", "process_path"]),
        MAX_PATH_CHARS,
    )?;
    item.product_name = opt_bounded(
        "product_name",
        get(&["productName", "product_name"]),
        MAX_NAME_CHARS,
    )?;
    item.file_version = opt_bounded(
        "file_version",
        get(&["fileVersion", "file_version"]),
        MAX_NAME_CHARS,
    )?;
    item.original_file_name = opt_bounded(
        "original_file_name",
        get(&["originalFileName", "original_file_name"]),
        MAX_NAME_CHARS,
    )?;
    Ok(Some(item))
}

/// Converts a canonical forwarded [`Event`] into a [`DiscoveryItem`] tagged [`DiscoverySource::Forwarded`].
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
    keys.iter()
        .find_map(|&k| obj.get(k).and_then(Value::as_str).and_then(text))
}

fn item_from_json_object(
    obj: &serde_json::Map<String, Value>,
    device_override: Option<&str>,
    received_at: Timestamp,
) -> Result<DiscoveryItem, String> {
    let get = |ks: &[&str]| json_str(obj, ks);
    let sha256 = opt_digest::<32>("sha256", get(&["sha256", "SHA256", "file_sha256"]))?;
    let authenticode_sha256 = opt_digest::<32>(
        "authenticode_sha256",
        get(&[
            "authenticode_sha256",
            "authenticode_hash",
            "AuthenticodeHash",
        ]),
    )?;
    let sha1 = opt_digest::<20>("sha1", get(&["sha1", "SHA1"]))?;
    let authenticode_sha1 = opt_digest::<20>("authenticode_sha1", get(&["authenticode_sha1"]))?;
    if sha256.is_none() && authenticode_sha256.is_none() {
        return Err("forwarded JSON record names no SHA-256 of the file".to_owned());
    }
    let time = match get(&["time", "timestamp", "Timestamp", "ts"]) {
        Some(raw) => Some(
            Timestamp::parse_utc(raw).map_err(|_| "timestamp is not RFC 3339 UTC".to_owned())?,
        ),
        None => Some(received_at),
    };
    let action = get(&["action", "action_type", "ActionType", "outcome"])
        .map_or(Action::Observed, parse_action);
    let mut item = DiscoveryItem::new(DiscoverySource::Forwarded, action);
    item.time = time;
    item.device_name = opt_bounded(
        "device_name",
        get(&["device_name", "DeviceName", "hostname", "host"]).or(device_override),
        MAX_NAME_CHARS,
    )?;
    item.device_id = opt_bounded("device_id", get(&["device_id", "DeviceId"]), MAX_NAME_CHARS)?;
    let path = get(&["path", "file_path", "FilePath"])
        .map(str::to_owned)
        .or_else(|| {
            join_path(
                get(&["folder_path", "FolderPath"]),
                get(&["file_name", "FileName"]),
            )
        });
    item.path = opt_bounded("path", path.as_deref(), MAX_PATH_CHARS)?;
    item.sha256 = sha256;
    item.authenticode_sha256 = authenticode_sha256;
    item.sha1 = sha1;
    item.authenticode_sha1 = authenticode_sha1;
    let s = obj.get("signer").and_then(Value::as_object);
    let sget = |sk: &[&str], ok: &[&str]| s.and_then(|m| json_str(m, sk)).or_else(|| get(ok));
    item.signer = ReportedSigner {
        publisher: opt_bounded(
            "publisher",
            sget(
                &["publisher", "publisher_name"],
                &["publisher", "publisher_name", "PublisherName"],
            ),
            MAX_NAME_CHARS,
        )?,
        issuer: opt_bounded(
            "issuer",
            sget(
                &["issuer", "issuer_name"],
                &["issuer", "issuer_name", "IssuerName"],
            ),
            MAX_NAME_CHARS,
        )?,
        publisher_tbs: opt_tbs(
            "publisher_tbs",
            sget(&["publisher_tbs"], &["publisher_tbs", "PublisherTBSHash"]),
        )?,
        issuer_tbs: opt_tbs(
            "issuer_tbs",
            sget(&["issuer_tbs"], &["issuer_tbs", "IssuerTBSHash"]),
        )?,
    };
    item.policy_id = opt_bounded("policy_id", get(&["policy_id", "PolicyId"]), MAX_NAME_CHARS)?;
    item.policy_name = opt_bounded(
        "policy_name",
        get(&["policy_name", "PolicyName"]),
        MAX_NAME_CHARS,
    )?;
    item.user = opt_bounded("user", get(&["user", "user_sid"]), MAX_NAME_CHARS)?;
    item.process_path = opt_bounded("process_path", get(&["process_path"]), MAX_PATH_CHARS)?;
    item.product_name = opt_bounded("product_name", get(&["product_name"]), MAX_NAME_CHARS)?;
    item.file_version = opt_bounded("file_version", get(&["file_version"]), MAX_NAME_CHARS)?;
    item.original_file_name = opt_bounded(
        "original_file_name",
        get(&["original_file_name"]),
        MAX_NAME_CHARS,
    )?;
    Ok(item)
}

/// Imports forwarded collector logs (JSON array, NDJSON, or syslog/CEF/LEEF lines), tagging every produced [`DiscoveryItem`] with [`DiscoverySource::Forwarded`].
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
    let push_json = |out: &mut Outcome, at: u64, obj: &serde_json::Map<String, Value>| -> bool {
        match item_from_json_object(obj, device_name, received_at) {
            Ok(item) => out.keep(&limits, item),
            Err(reason) => {
                out.reject(&limits, at, reason);
                true
            }
        }
    };
    if trimmed.starts_with('[') {
        let rows: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| ImportError::Format(format!("invalid forwarded JSON array: {e}")))?;
        for (idx, val) in rows.into_iter().enumerate() {
            let at = u64::try_from(idx).unwrap_or(u64::MAX).saturating_add(1);
            match val.as_object() {
                Some(obj) => {
                    if !push_json(&mut out, at, obj) {
                        break;
                    }
                }
                None => out.reject(&limits, at, "expected a JSON object"),
            }
        }
        return Ok(out);
    }
    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let at = u64::try_from(idx).unwrap_or(u64::MAX).saturating_add(1);
        if line.starts_with('{') {
            match serde_json::from_str::<Value>(line) {
                Ok(Value::Object(obj)) => {
                    if !push_json(&mut out, at, &obj) {
                        break;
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
                    Ok(None) => out.skipped = out.skipped.saturating_add(1),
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
    fn imports_forwarded_syslog_cef_json_and_enforces_size_cap() {
        let h_a = sha('a');
        let cef = format!(
            "<134>1 2026-12-01T09:59:00Z edge-win-1 collector - - - CEF:0|Collector|Sensor|1.0|3076|App Audit|5|filePath=C:\\\\Tools\\\\run.exe fileHashSha256={h_a} act=audit suser=S-1-5-21-1-2-3-1001\n\
             <134>1 2026-12-01T09:59:01Z fw-1 edge-fw - - - CEF:0|EdgeNet|Gateway|1.0|100|Block|7|src=10.0.0.1 dst=198.51.100.1 act=deny\n"
        );
        let out = import(cef.as_bytes(), None, ts(), Limits::DEFAULT).unwrap();
        assert!(out.rejected.is_empty() && out.skipped == 1 && out.items.len() == 1);
        let it = &out.items[0];
        assert_eq!(
            (
                it.source,
                it.action,
                it.device_name.as_deref(),
                it.path.as_deref(),
                it.user.as_deref(),
                it.identity_partial
            ),
            (
                DiscoverySource::Forwarded,
                Action::Audited,
                Some("edge-win-1"),
                Some(r"C:\Tools\run.exe"),
                Some("S-1-5-21-1-2-3-1001"),
                true
            )
        );
        assert_eq!(it.sha256.unwrap().to_string(), h_a);

        let h_b = sha('b');
        let arr = format!(
            r#"[{{"sha256":"{h_b}","path":"C:\\App\\a.exe","action":"blocked","device_name":"SRV-1"}},{{"sha1":"{}","path":"C:\\App\\only-sha1.exe"}}]"#,
            "1".repeat(40)
        );
        let out = import(arr.as_bytes(), None, ts(), Limits::DEFAULT).unwrap();
        assert_eq!(
            (
                out.items.len(),
                out.rejected_total,
                out.items[0].source,
                out.items[0].action,
                out.items[0].device_name.as_deref()
            ),
            (
                1,
                1,
                DiscoverySource::Forwarded,
                Action::Blocked,
                Some("SRV-1")
            )
        );

        let ndjson = format!(
            "{{\"sha256\":\"{h_b}\",\"file_name\":\"tool.exe\",\"folder_path\":\"C:\\\\Tools\"}}\nnot-json\n"
        );
        let out = import(ndjson.as_bytes(), Some("FALLBACK"), ts(), Limits::DEFAULT).unwrap();
        assert_eq!(
            (
                out.items.len(),
                out.rejected_total,
                out.items[0].device_name.as_deref(),
                out.items[0].path.as_deref()
            ),
            (1, 1, Some("FALLBACK"), Some(r"C:\Tools\tool.exe"))
        );

        let payload = format!(r#"[{{"sha256":"{}"}}]"#, sha('c'));
        assert_eq!(
            import(
                payload.as_bytes(),
                None,
                ts(),
                Limits {
                    max_bytes: 8,
                    ..Limits::DEFAULT
                }
            ),
            Err(ImportError::TooLarge(payload.len()))
        );
    }
}
