//! Admin audit records as canonical `admin.*` events, for syslog (#198).
//!
//! | Audit record | Event type |
//! |---|---|
//! | `admin.login.success` | `admin.login` |
//! | any action with outcome `denied` or `failed` in category `auth` | `admin.login_failed` |
//! | anything else | `admin.action` |
//!
//! The event's ID is the audit record's ID, its sequence number the
//! record's per-tenant sequence, and its `prev_hash` the record's hash
//! chain link, so a SIEM can check the audit chain from the forwarded
//! copy. Before and after documents are carried redacted, as the audit log
//! stores them.

use palisade_proto::events::{CURRENT, Event, HostId};
use serde_json::{Value, json};

use crate::mgmt::audit::{AuditEntry, GENESIS_PREV_HASH};

fn event_type(entry: &AuditEntry) -> &'static str {
    if entry.action == "admin.login.success" {
        "admin.login"
    } else if entry.category == "auth" && matches!(entry.outcome.as_str(), "denied" | "failed") {
        "admin.login_failed"
    } else {
        "admin.action"
    }
}

fn outcome(entry: &AuditEntry) -> &'static str {
    match entry.outcome.as_str() {
        "denied" => "blocked",
        "failed" => "failed",
        _ => "info",
    }
}

fn severity(entry: &AuditEntry) -> u8 {
    match entry.severity.as_str() {
        "critical" => 8,
        "warning" => 6,
        "notice" => 4,
        _ => 2,
    }
}

/// A lowercase token (`[a-z][a-z0-9_]{0,63}`) from free text.
fn token(s: &str, fallback: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(64)
        .collect();
    if !out.starts_with(|c: char| c.is_ascii_lowercase()) {
        out = fallback.to_owned();
    }
    out
}

/// At most `max` characters, `None` when empty.
fn text(s: &str, max: usize) -> Option<String> {
    let t: String = s.chars().take(max).collect();
    (!t.trim().is_empty()).then_some(t)
}

fn channel(c: &str) -> &'static str {
    match c {
        "console" => "console",
        "cli" => "cli",
        "scim" => "scim",
        "job" => "job",
        "agent" => "agent",
        _ => "api",
    }
}

fn actor_kind(k: &str) -> &'static str {
    match k {
        "api_client" => "api_client",
        "service_account" => "service_account",
        "scim" => "scim",
        "system_job" => "system_job",
        "instance_operator" => "instance_operator",
        "agent" => "agent",
        _ => "user",
    }
}

fn ts(occurred_at: &str) -> Option<String> {
    let t: jiff::Timestamp = occurred_at.parse().ok()?;
    Some(format!(
        "{}.{:06}Z",
        t.strftime("%Y-%m-%dT%H:%M:%S"),
        t.subsec_microsecond().max(0)
    ))
}

/// Strips `null`s, which the event schema does not allow, from a redacted
/// audit document.
fn strip_nulls(v: &Value) -> Option<Value> {
    match v {
        Value::Null => None,
        Value::Array(a) => Some(Value::Array(a.iter().filter_map(strip_nulls).collect())),
        Value::Object(o) => Some(Value::Object(
            o.iter()
                .filter_map(|(k, v)| strip_nulls(v).map(|v| (k.clone(), v)))
                .collect(),
        )),
        Value::Number(n) if n.is_f64() => Some(Value::String(n.to_string())),
        other => Some(other.clone()),
    }
}

/// The canonical event for `entry`, attributed to the server's own device
/// ID.
///
/// # Errors
///
/// A message if the record cannot form a valid event (for example a
/// malformed tenant or record ID).
pub fn to_event(
    entry: &AuditEntry,
    host_id: HostId,
    host_name: Option<&str>,
) -> Result<Event, String> {
    let seq = u64::try_from(entry.seq.saturating_sub(1)).unwrap_or(0);
    let mut host = json!({ "id": host_id.0.to_string() });
    if let Some(n) = host_name.and_then(|n| text(n, 256)) {
        host["name"] = json!(n);
    }
    let mut actor = json!({ "kind": actor_kind(&entry.actor_kind) });
    if let Some(id) = text(&entry.actor_id, 256) {
        actor["id"] = json!(id);
    }
    if let Some(n) = text(&entry.actor_display, 256) {
        actor["name"] = json!(n);
    }
    let mut admin = json!({ "actor": actor, "channel": channel(&entry.channel) });
    if let Ok(ip) = entry.source_ip.parse::<std::net::IpAddr>() {
        admin["source_ip"] = json!(ip.to_string());
    }
    if let Some(ua) = text(&entry.user_agent, 1024) {
        admin["user_agent"] = json!(ua);
    }
    admin["object_type"] = json!(token(&entry.target_type, "object"));
    if let Some(id) = text(&entry.target_id, 256) {
        admin["object_id"] = json!(id);
    }
    if let Some(n) = text(&entry.target_display, 256) {
        admin["object_name"] = json!(n);
    }
    for (key, doc) in [("before", &entry.before), ("after", &entry.after)] {
        if let Some(v) = doc.as_ref().and_then(strip_nulls) {
            admin[key] = v;
        }
    }
    if let Some(r) = entry.reason.as_deref().and_then(|r| text(r, 1024)) {
        admin["reason"] = json!(r);
    }
    if let Some(t) = entry.ticket_ref.as_deref().and_then(|t| text(t, 256)) {
        admin["ticket_ref"] = json!(t);
    }
    let description = text(
        &format!(
            "{} {} {} {} ({})",
            entry.actor_display,
            entry.action,
            entry.target_type,
            entry.target_display,
            entry.outcome
        ),
        1024,
    )
    .unwrap_or_else(|| entry.action.clone());
    let mut value = json!({
        "schema_version": CURRENT.to_string(),
        "event_id": entry.id,
        "event_type": event_type(entry),
        "category": "admin_audit",
        "action": token(entry.action.rsplit('.').next().unwrap_or(&entry.action), "change"),
        "outcome": outcome(entry),
        "severity": severity(entry),
        "description": description,
        "ts": ts(&entry.occurred_at).ok_or_else(|| format!("bad audit time `{}`", entry.occurred_at))?,
        "clock_synced": true,
        "tenant_id": entry.tenant_id,
        "host": host,
        "seq": seq,
        "admin": admin,
    });
    if seq > 0 && entry.prev_hash != GENESIS_PREV_HASH {
        value["prev_hash"] = json!(entry.prev_hash);
    }
    if seq > 0 && value.get("prev_hash").is_none() {
        // A record past the first without a usable link: carry its position
        // as sequence 0 rather than emit an invalid chain.
        value["seq"] = json!(0);
    }
    let mut event = Event::from_json(&value.to_string()).map_err(|e| e.to_string())?;
    if event.validate().is_err() {
        // A document the event schema cannot hold (too deep, too big): keep
        // the record, without the documents.
        if let Some(a) = event.admin.as_mut() {
            a.before = None;
            a.after = None;
        }
    }
    event
        .validate()
        .map_err(|e| format!("audit record {} is not a valid event: {e:?}", entry.id))?;
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(seq: i64, action: &str, category: &str, outcome: &str) -> AuditEntry {
        AuditEntry {
            id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".to_owned(),
            seq,
            occurred_at: "2026-11-24T03:15:22Z".to_owned(),
            tenant_id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60".to_owned(),
            on_behalf_of_tenant: None,
            actor_id: "u-1".to_owned(),
            actor_kind: "user".to_owned(),
            actor_display: "alice@example.test".to_owned(),
            auth_method: "password".to_owned(),
            session_id: None,
            source_ip: "192.0.2.4".to_owned(),
            user_agent: "test\r\nagent".to_owned(),
            channel: "console".to_owned(),
            action: action.to_owned(),
            category: category.to_owned(),
            outcome: outcome.to_owned(),
            severity: "notice".to_owned(),
            target_type: "Policy".to_owned(),
            target_id: "p-1".to_owned(),
            target_display: "Workstations".to_owned(),
            before: Some(json!({ "name": "old", "gone": null })),
            after: Some(json!({ "name": "new" })),
            diff: None,
            reason: Some("ticket work".to_owned()),
            ticket_ref: None,
            request_id: "r".to_owned(),
            correlation_id: None,
            prev_hash: "ab".repeat(32),
            entry_hash: "cd".repeat(32),
        }
    }

    fn host() -> HostId {
        HostId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61".parse().unwrap())
    }

    #[test]
    fn audit_records_become_admin_events() {
        let e = to_event(
            &entry(3, "policy.updated", "policy", "success"),
            host(),
            Some("srv-1"),
        )
        .unwrap();
        assert_eq!(e.event_type.as_str(), "admin.action");
        assert_eq!(e.outcome, palisade_proto::events::Outcome::Info);
        assert_eq!(e.severity.get(), 4);
        assert_eq!(e.seq, 2);
        assert_eq!(e.prev_hash.unwrap().to_string(), "ab".repeat(32));
        assert_eq!(e.action.as_str(), "updated");
        let a = e.admin.unwrap();
        assert_eq!(a.object_name.unwrap().as_str(), "Workstations");
        assert_eq!(a.object_type.unwrap().as_str(), "policy");
        assert_eq!(a.source_ip.unwrap().to_string(), "192.0.2.4");
        assert_eq!(a.before.unwrap().to_json(), json!({ "name": "old" }));
        assert_eq!(e.host.name.unwrap().as_str(), "srv-1");
        assert_eq!(e.ts.to_string(), "2026-11-24T03:15:22.000000Z");
    }

    #[test]
    fn login_types() {
        let ok = to_event(
            &entry(1, "admin.login.success", "auth", "success"),
            host(),
            None,
        )
        .unwrap();
        assert_eq!(ok.event_type.as_str(), "admin.login");
        assert_eq!(ok.seq, 0);
        assert!(ok.prev_hash.is_none());
        let bad = to_event(&entry(1, "auth.login", "auth", "denied"), host(), None).unwrap();
        assert_eq!(bad.event_type.as_str(), "admin.login_failed");
        assert_eq!(bad.outcome, palisade_proto::events::Outcome::Blocked);
    }

    #[test]
    fn genesis_link_past_the_first_record_falls_back_to_seq_zero() {
        let mut r = entry(5, "x.y", "system", "success");
        r.prev_hash = GENESIS_PREV_HASH.to_owned();
        let e = to_event(&r, host(), None).unwrap();
        assert_eq!(e.seq, 0);
    }
}
