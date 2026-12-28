//! Tests for the alerting engine (#201).

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::too_many_lines)]

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::actions::{
    ActionDispatcher, ActionRequest, ActionSpec, ActionStatus, AgentAction, AutomationAudit,
    GuardrailConfig, Guardrails, OutboxDispatcher, Verdict,
};
use super::builtin::builtin_rules;
use super::engine::{Engine, EngineConfig, ThreatConfig, ThreatLevel};
use super::expr::{EvalContext, Expr};
use super::incidents::{AlertBook, AlertStatus, IdSource, IncidentStatus};
use super::model::{
    Aggregation, AlertRule, Correlation, Duration, IncidentGrouping, RuleMode, RuleScope, Severity,
    Suppression, Threshold, rules_from_yaml, rules_to_yaml,
};
use super::{AlertingService, IngestSummary};
use crate::mgmt::MgmtState;
use crate::token::CreateTokenRequest;

const T0: i64 = 1_790_000_000; // 2026-09-21T...Z

fn ev(id: &str, ts: i64, extra: Value) -> Value {
    let mut base = json!({
        "event_id": id,
        "ts": ts,
        "event_type": "exec.decision",
        "outcome": "allowed",
        "host": { "id": "h1", "name": "web01", "os": "Windows Server 2022", "groups": ["servers"] },
    });
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

fn rule(id: &str, expr: &str) -> AlertRule {
    AlertRule {
        id: id.to_owned(),
        name: id.to_owned(),
        description: String::new(),
        enabled: true,
        mode: RuleMode::Active,
        auto_activate_at: None,
        severity: Severity::High,
        scope: RuleScope::default(),
        match_expr: expr.to_owned(),
        aggregation: None,
        correlation: None,
        suppression: Suppression::default(),
        actions: Vec::new(),
        threat_score_delta: None,
        incident_group_by: None,
        tags: Vec::new(),
        owner: String::new(),
    }
}

fn eval(expr: &str, event: &Value) -> bool {
    Expr::parse(expr)
        .unwrap()
        .eval(event, &EvalContext::default())
}

// ----- expressions ----------------------------------------------------------

#[test]
fn expression_operators() {
    let e = json!({
        "outcome": "Blocked",
        "severity": 7,
        "file": { "path": "C:\\Users\\a\\AppData\\x.exe", "user_writable_location": true,
                  "signers": [{ "publisher": "Contoso" }, { "publisher": "Fabrikam" }] },
        "host.ip": "10.1.2.3",
        "user": { "sid": "S-1-5-21-1" },
    });
    assert!(eval(r#"outcome = "blocked""#, &e));
    assert!(eval(r#"outcome == "BLOCKED""#, &e));
    assert!(eval(r#"outcome != "allowed""#, &e));
    assert!(eval(
        "severity > 5 AND severity >= 7 AND severity < 8 AND severity <= 7",
        &e
    ));
    assert!(!eval("severity > 7", &e));
    assert!(eval(r#"outcome in ["allowed", "blocked"]"#, &e));
    assert!(eval(r#"outcome not in ("allowed")"#, &e));
    assert!(eval(r#"file.path contains "appdata""#, &e));
    assert!(eval(r#"contains(file.path, "APPDATA")"#, &e));
    assert!(eval(r#"file.path startswith "c:\\users""#, &e));
    assert!(eval(r#"file.path endswith ".EXE""#, &e));
    assert!(eval(
        r#"file.path matches "(?i)appdata\\\\[a-z]\.exe$""#,
        &e
    ));
    assert!(eval(r#"matches(user.sid, "^S-1-5-21-\d+$")"#, &e));
    assert!(eval("exists(user.sid) AND user.sid exists", &e));
    assert!(!eval("exists(user.name)", &e));
    assert!(eval(r#"cidr_match(host.ip, "10.0.0.0/8")"#, &e));
    assert!(eval(
        r#"host.ip cidr_match ["192.168.0.0/16", "10.1.0.0/16"]"#,
        &e
    ));
    assert!(!eval(
        r#"cidr_match(host.ip, "192.168.0.0/16", "fc00::/7")"#,
        &e
    ));
    assert!(eval("file.user_writable_location = true", &e));
    assert!(eval(r#"file.signers.publisher = "fabrikam""#, &e));
    assert!(eval(
        r#"NOT (outcome = "allowed" OR severity < 3) AND (user.sid exists)"#,
        &e
    ));
    assert!(
        eval(r#"user.name != "bob""#, &e),
        "!= holds for a missing field"
    );
    assert!(eval("user.name = null", &e));
    assert!(eval("true AND NOT false", &e));
}

#[test]
fn precedence_not_and_or() {
    let e = json!({ "a": 1, "b": 2 });
    // NOT binds tighter than AND, AND tighter than OR.
    assert!(eval("a = 9 AND b = 9 OR a = 1", &e));
    assert!(!eval("a = 9 AND (b = 9 OR a = 1)", &e));
    assert!(eval("NOT a = 9 AND b = 2", &e));
}

#[test]
fn expression_rejects_bad_input() {
    for bad in [
        "",
        "outcome =",
        "outcome = \"x",
        "(outcome = 1",
        "outcome ?? 1",
        "unknownfn(a)",
        "a in []",
        "a matches \"(\"",
        "cidr_match(a, \"10.0.0.0/99\")",
        "a = 1 b = 2",
        "a..b = 1",
    ] {
        assert!(Expr::parse(bad).is_err(), "`{bad}` should fail");
    }
}

#[test]
fn expression_bounds_stop_dos() {
    let deep = format!("{}a = 1{}", "(".repeat(100), ")".repeat(100));
    assert!(Expr::parse(&deep).unwrap_err().message.contains("nest"));
    let nots = format!("{}a = 1", "NOT ".repeat(100));
    assert!(Expr::parse(&nots).is_err());
    let wide = vec!["a = 1"; 400].join(" OR ");
    assert!(Expr::parse(&wide).unwrap_err().message.contains("nodes"));
    let long = format!("a = \"{}\"", "x".repeat(10_000));
    assert!(Expr::parse(&long).is_err());
    let regex = format!("a matches \"{}\"", "a".repeat(300));
    assert!(Expr::parse(&regex).unwrap_err().message.contains("regex"));
    let list = format!(
        "a in [{}]",
        (0..300)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(Expr::parse(&list).is_err());
    // Catastrophic-backtracking shapes compile to linear-time automata.
    let e = json!({ "a": format!("{}!", "a".repeat(5_000)) });
    assert!(!eval(r#"a matches "^(a+)+$""#, &e));
}

/// A deterministic fuzz pass: random token soup must never panic, and every
/// accepted expression must evaluate.
#[test]
fn expression_parser_fuzz() {
    const TOKENS: &[&str] = &[
        "a",
        "b.c",
        "(",
        ")",
        "[",
        "]",
        ",",
        "=",
        "!=",
        ">",
        ">=",
        "<",
        "<=",
        "~",
        "AND",
        "OR",
        "NOT",
        "in",
        "contains",
        "startswith",
        "endswith",
        "matches",
        "exists",
        "cidr_match",
        "\"x\"",
        "'10.0.0.0/8'",
        "1",
        "-2.5",
        "true",
        "null",
        "\"",
        "\\",
        "é",
        "@",
    ];
    let mut seed: u64 = 0x5eed_1234_abcd_ef01;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let event = json!({ "a": "x", "b": { "c": [1, "10.1.1.1"] } });
    for _ in 0..20_000 {
        let n = usize::try_from(next() % 24).unwrap();
        let src: Vec<&str> = (0..n)
            .map(|_| TOKENS[usize::try_from(next()).unwrap() % TOKENS.len()])
            .collect();
        let src = src.join(" ");
        if let Ok(e) = Expr::parse(&src) {
            let _ = e.eval(&event, &EvalContext::default());
        }
    }
}

#[test]
fn virtual_time_fields() {
    // 2026-12-12 is a Saturday; 03:00 UTC.
    let ts = "2026-12-12T03:00:00Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_second();
    let ctx = EvalContext {
        event_secs: Some(ts),
        ..EvalContext::default()
    };
    let e = json!({});
    assert!(
        Expr::parse("time.hour = 3 AND time.weekday = 6")
            .unwrap()
            .eval(&e, &ctx)
    );
}

// ----- model and YAML -------------------------------------------------------

#[test]
fn rule_validation_bounds() {
    let mut r = rule("r1", "a = 1");
    r.aggregation = Some(Aggregation {
        group_by: vec!["host.id".into()],
        window: Duration(30),
        threshold: Threshold::Count { min: 5 },
    });
    assert!(r.compile().unwrap_err().path.contains("window"));
    r.aggregation.as_mut().unwrap().window = Duration(25 * 3600);
    assert!(r.compile().is_err());
    r.aggregation.as_mut().unwrap().window = Duration(3600);
    r.compile().unwrap();
    r.correlation = Some(Correlation {
        steps: vec!["a = 1".into(), "b = 1".into()],
        within: Duration(600),
        same: vec!["host.id".into()],
    });
    assert!(
        r.compile().is_err(),
        "aggregation and correlation are exclusive"
    );
    let mut bad = rule("Bad ID", "a = 1");
    assert!(bad.compile().is_err());
    bad.id = "ok".into();
    bad.threat_score_delta = Some(f64::NAN);
    assert!(bad.compile().is_err());
    bad.threat_score_delta = None;
    bad.auto_activate_at = Some("tomorrow".into());
    assert!(bad.compile().is_err());
}

#[test]
fn durations_parse_and_print() {
    assert_eq!(Duration::parse("5m").unwrap(), Duration(300));
    assert_eq!(Duration::parse("24h").unwrap(), Duration(86_400));
    assert_eq!(Duration::parse("90").unwrap(), Duration(90));
    assert!(Duration::parse("5y").is_err());
    assert_eq!(Duration(300).to_string(), "5m");
    assert_eq!(Duration(86_400).to_string(), "1d");
    assert_eq!(Duration(90).to_string(), "90s");
}

#[test]
fn yaml_round_trip_of_builtin_pack() {
    let rules = builtin_rules();
    let yaml = rules_to_yaml(&rules);
    let back = rules_from_yaml(&yaml).unwrap();
    assert_eq!(back, rules);
}

#[test]
fn yaml_import_forms_and_errors() {
    let one = r#"
id: custom.block_any
name: Any block
severity: medium
match: outcome = "blocked"
aggregation:
  group_by: [host.id]
  window: 10m
  threshold: { kind: distinct, field: file.hashes.sha256, min: 3 }
actions:
  - type: notify
  - type: block_hash
  - type: run_agent_action
    action: refresh_policy
"#;
    let rules = rules_from_yaml(one).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].mode, RuleMode::Monitor, "rules default to monitor");
    assert_eq!(
        rules[0].actions[1],
        ActionSpec::BlockHash {
            require_confirmation: true
        },
        "block_hash defaults to requiring confirmation"
    );
    let list = format!(
        "rules:\n{}",
        one.replace('\n', "\n    ")
            .replacen("    id:", "  - id:", 1)
    );
    assert_eq!(rules_from_yaml(&list).unwrap().len(), 1);

    // Arbitrary script execution is not an action.
    let script =
        "id: x\nname: x\nseverity: low\nactions:\n  - type: run_script\n    script: whoami\n";
    assert!(rules_from_yaml(script).is_err());
    let agent = "id: x\nname: x\nseverity: low\nactions:\n  - type: run_agent_action\n    action: run_command\n";
    assert!(rules_from_yaml(agent).is_err());
    let unknown = "id: x\nname: x\nseverity: low\nsurprise: 1\n";
    assert!(rules_from_yaml(unknown).is_err());
    let bad_expr = "id: x\nname: x\nseverity: low\nmatch: \"a = \"\n";
    assert!(
        rules_from_yaml(bad_expr)
            .unwrap_err()
            .path
            .contains("match")
    );
}

#[test]
fn builtin_pack_is_complete_and_monitor_only() {
    let rules = builtin_rules();
    assert_eq!(rules.len(), 12);
    for r in &rules {
        assert!(r.id.starts_with("builtin."));
        assert_eq!(r.mode, RuleMode::Monitor, "{} ships in monitor mode", r.id);
        assert!(r.enabled);
        r.compile().unwrap();
    }
    let ids: std::collections::BTreeSet<_> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), 12);
}

#[test]
fn builtin_rules_detect_their_scenarios() {
    let compiled: Vec<_> = builtin_rules()
        .iter()
        .map(|r| r.compile().unwrap())
        .collect();
    let fires = |id: &str, e: &Value| {
        let r = compiled.iter().find(|r| r.rule.id == id).unwrap();
        let ts = super::engine::event_secs(e).unwrap_or(T0);
        r.matcher.eval(
            e,
            &EvalContext {
                event_secs: Some(ts),
                ..EvalContext::default()
            },
        )
    };
    assert!(fires(
        "builtin.server_user_writable_block",
        &ev(
            "e",
            T0,
            json!({ "outcome": "blocked", "file": { "user_writable_location": true } })
        )
    ));
    assert!(fires(
        "builtin.recommended_blocklist_hit",
        &ev(
            "e",
            T0,
            json!({ "labels": { "rule_tag": "recommended_block" } })
        )
    ));
    assert!(fires(
        "builtin.unsigned_allowed_on_server",
        &ev("e", T0, json!({ "labels": { "allowed_via": "otp" } }))
    ));
    assert!(fires(
        "builtin.agent_tamper_or_offline",
        &ev("e", T0, json!({ "event_type": "agent.tamper" }))
    ));
    assert!(fires(
        "builtin.agent_tamper_or_offline",
        &ev(
            "e",
            T0,
            json!({ "event_type": "agent.health", "agent": { "offline_secs": 90_000 } })
        )
    ));
    let night = "2026-12-10T23:30:00Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_second();
    let noon = "2026-12-10T12:00:00Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .as_second();
    assert!(fires(
        "builtin.policy_weakened_or_off_hours",
        &ev("e", night, json!({ "event_type": "otp.session.started" }))
    ));
    assert!(!fires(
        "builtin.policy_weakened_or_off_hours",
        &ev("e", noon, json!({ "event_type": "otp.session.started" }))
    ));
    assert!(fires(
        "builtin.ransomware_canary_lure",
        &ev("e", T0, json!({ "event_type": "credential.lure.used" }))
    ));
    assert!(fires(
        "builtin.ransomware_canary_lure",
        &ev(
            "e",
            T0,
            json!({ "event_type": "containment.decision", "labels": { "detection": "canary" } })
        )
    ));
    assert!(fires(
        "builtin.log_clear_audit_policy_admin_change",
        &ev("e", T0, json!({ "event_type": "detection.log_cleared" }))
    ));
    assert!(fires(
        "builtin.malicious_reputation_hit",
        &ev("e", T0, json!({ "reputation": { "verdict": "malicious" } }))
    ));
    assert!(fires(
        "builtin.siem_destination_failure",
        &ev("e", T0, json!({ "event_type": "forward.delivery_failed" }))
    ));
    assert!(fires(
        "builtin.clock_unsynced",
        &ev("e", T0, json!({ "clock_synced": false }))
    ));
    assert!(fires(
        "builtin.approval_sla_breach",
        &ev("e", T0, json!({ "event_type": "approval.escalated" }))
    ));
}

// ----- windows, late events, correlation -------------------------------------

fn storm_rule(min: u64) -> AlertRule {
    let mut r = rule("storm", r#"outcome = "blocked""#);
    r.aggregation = Some(Aggregation {
        group_by: vec!["host.id".into()],
        window: Duration(300),
        threshold: Threshold::Count { min },
    });
    r
}

fn engine_with(rules: &[AlertRule]) -> Engine {
    let mut e = Engine::new(EngineConfig::default());
    e.set_rules(rules.iter().map(|r| r.compile().unwrap()).collect());
    e
}

#[test]
fn window_threshold_counts_within_window_only() {
    let mut eng = engine_with(&[storm_rule(3)]);
    let blocked = |id: &str, ts| ev(id, ts, json!({ "outcome": "blocked" }));
    assert!(eng.process(&blocked("1", T0), T0).is_empty());
    assert!(eng.process(&blocked("2", T0 + 100), T0 + 100).is_empty());
    // 400 s after the first: only two events in any 5 minute window.
    assert!(eng.process(&blocked("3", T0 + 400), T0 + 400).is_empty());
    // +401 is 301 s after +100: still two.
    assert!(eng.process(&blocked("3b", T0 + 401), T0 + 401).is_empty());
    // +399 completes the window [+100, +399, +400].
    let d = eng.process(&blocked("4", T0 + 399), T0 + 401);
    assert_eq!(d.len(), 1);
    assert!(d[0].count >= 3);
    // Another host is counted separately.
    let mut other = blocked("5", T0 + 402);
    other["host"]["id"] = json!("h2");
    assert!(eng.process(&other, T0 + 402).is_empty());
    // A replayed duplicate is ignored.
    assert!(eng.process(&blocked("4", T0 + 399), T0 + 402).is_empty());
}

#[test]
fn window_handles_late_and_out_of_order_events() {
    let mut eng = engine_with(&[storm_rule(3)]);
    let blocked = |id: &str, ts| ev(id, ts, json!({ "outcome": "blocked" }));
    eng.process(&blocked("a", T0 + 200), T0 + 200);
    eng.process(&blocked("b", T0 + 250), T0 + 250);
    // Arrives late but belongs inside the window.
    let d = eng.process(&blocked("c", T0 + 10), T0 + 250);
    assert_eq!(d.len(), 1, "a late event inside the window counts");
    // Far too late (beyond window + tolerance): dropped.
    let mut eng = engine_with(&[storm_rule(2)]);
    eng.process(&blocked("x", T0 + 10_000), T0 + 10_000);
    assert!(eng.process(&blocked("y", T0), T0 + 10_000).is_empty());
    assert!(eng.process(&blocked("z", T0 + 1), T0 + 10_000).is_empty());
}

#[test]
fn distinct_threshold() {
    let mut r = storm_rule(3);
    r.aggregation.as_mut().unwrap().threshold = Threshold::Distinct {
        field: "file.hashes.sha256".into(),
        min: 3,
    };
    let mut eng = engine_with(&[r]);
    let blocked = |id: &str, ts, h: &str| {
        ev(
            id,
            ts,
            json!({ "outcome": "blocked", "file": { "hashes": { "sha256": h } } }),
        )
    };
    assert!(eng.process(&blocked("1", T0, "aa"), T0).is_empty());
    assert!(eng.process(&blocked("2", T0 + 1, "aa"), T0).is_empty());
    assert!(eng.process(&blocked("3", T0 + 2, "bb"), T0).is_empty());
    let d = eng.process(&blocked("4", T0 + 3, "cc"), T0);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].count, 3);
}

fn sequence_rule() -> AlertRule {
    let mut r = rule("seq", "true");
    r.correlation = Some(Correlation {
        steps: vec![
            r#"event_type = "identity.logon_failed""#.into(),
            r#"event_type = "identity.logon""#.into(),
            r#"event_type = "detection.log_cleared""#.into(),
        ],
        within: Duration(600),
        same: vec!["host.id".into()],
    });
    r
}

#[test]
fn correlation_sequence_within_and_same_key() {
    let mut eng = engine_with(&[sequence_rule()]);
    let t = |id: &str, ts, ty: &str, host: &str| {
        let mut e = ev(id, ts, json!({ "event_type": ty }));
        e["host"]["id"] = json!(host);
        e
    };
    assert!(
        eng.process(&t("1", T0, "identity.logon_failed", "h1"), T0)
            .is_empty()
    );
    // Step 2 on a different host does not advance h1.
    assert!(
        eng.process(&t("2", T0 + 10, "identity.logon", "h2"), T0)
            .is_empty()
    );
    assert!(
        eng.process(&t("3", T0 + 20, "identity.logon", "h1"), T0)
            .is_empty()
    );
    let d = eng.process(&t("4", T0 + 30, "detection.log_cleared", "h1"), T0);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].evidence, vec!["1", "3", "4"]);
    // Expired sequence (beyond `within`) does not fire.
    assert!(
        eng.process(&t("5", T0 + 100, "identity.logon_failed", "h3"), T0 + 100)
            .is_empty()
    );
    assert!(
        eng.process(&t("6", T0 + 200, "identity.logon", "h3"), T0 + 200)
            .is_empty()
    );
    assert!(
        eng.process(&t("7", T0 + 1000, "detection.log_cleared", "h3"), T0 + 1000)
            .is_empty()
    );
    // Out of order steps do not fire.
    assert!(
        eng.process(&t("8", T0 + 2000, "identity.logon", "h4"), T0 + 2000)
            .is_empty()
    );
    assert!(
        eng.process(&t("9", T0 + 2001, "detection.log_cleared", "h4"), T0 + 2001)
            .is_empty()
    );
    eng.process(&ev("late", T0 + 10_000, json!({})), T0 + 10_000);
    eng.sweep();
    assert_eq!(eng.state_size().1, 0, "correlation states expire (TTL)");
}

#[test]
fn threat_score_decay_and_levels() {
    let cfg = ThreatConfig::default();
    assert_eq!(cfg.level(0.0), ThreatLevel::None);
    assert_eq!(cfg.level(10.0), ThreatLevel::Low);
    assert_eq!(cfg.level(100.0), ThreatLevel::Medium);
    assert_eq!(cfg.level(250.0), ThreatLevel::High);
    let mut r = rule("score", r#"outcome = "blocked""#);
    r.threat_score_delta = Some(120.0);
    let mut high = rule("escalate", r#"host.threat_level = "high""#);
    high.severity = Severity::Critical;
    let mut eng = engine_with(&[r, high]);
    let blocked = |id: &str, ts| ev(id, ts, json!({ "outcome": "blocked" }));
    eng.process(&blocked("1", T0), T0);
    let (s, l) = eng.threat("h1", T0);
    assert!((s - 120.0).abs() < 1e-9);
    assert_eq!(l, ThreatLevel::Medium);
    // One half-life later the score has halved.
    let (s, _) = eng.threat("h1", T0 + 86_400);
    assert!((s - 60.0).abs() < 1e-6);
    // Two quick hits push it to high, and the score-based rule fires.
    let d = eng.process(&blocked("2", T0 + 1), T0);
    assert!(d.iter().all(|d| d.rule_id != "escalate"));
    let d = eng.process(&blocked("3", T0 + 2), T0);
    assert!(d.iter().any(|d| d.rule_id == "escalate"), "{d:?}");
}

#[test]
fn checkpoint_restore_keeps_window_state() {
    let rules = [storm_rule(3)];
    let mut a = engine_with(&rules);
    let blocked = |id: &str, ts| ev(id, ts, json!({ "outcome": "blocked" }));
    a.process(&blocked("1", T0), T0);
    a.process(&blocked("2", T0 + 1), T0);
    let cp = serde_json::to_string(&a.checkpoint()).unwrap();
    let mut b = engine_with(&rules);
    b.restore(serde_json::from_str(&cp).unwrap());
    assert_eq!(b.process(&blocked("3", T0 + 2), T0).len(), 1);
}

// ----- alerts, dedup, lifecycle, incidents ----------------------------------

#[derive(Debug, Default)]
struct Recorder {
    sent: Mutex<Vec<ActionRequest>>,
    fail_first: Mutex<u32>,
}

impl ActionDispatcher for Recorder {
    fn dispatch(&self, request: &ActionRequest) -> Result<String, String> {
        let mut f = self.fail_first.lock().unwrap();
        if *f > 0 {
            *f -= 1;
            return Err("webhook timed out".into());
        }
        self.sent.lock().unwrap().push(request.clone());
        Ok(format!("ref-{}", request.action_id))
    }
}

fn service(rec: &Arc<Recorder>) -> AlertingService {
    AlertingService::new(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(rec) as Arc<dyn ActionDispatcher>,
    )
}

/// Acceptance: a block storm raises one deduplicated alert with an
/// occurrence count, notifies email and webhook, and creates a ticket.
#[test]
fn acceptance_block_storm_dedup_notify_webhook_ticket() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut storm = svc.rule("t1", "builtin.block_storm").unwrap();
    storm.mode = RuleMode::Active;
    storm.actions = vec![
        ActionSpec::Notify {
            channels: vec!["email-soc".into()],
            template: None,
        },
        ActionSpec::Webhook {
            subscription: "soar".into(),
        },
        ActionSpec::CreateTicket {
            connection: None,
            queue: Some("SEC".into()),
        },
    ];
    svc.upsert_rule("t1", storm).unwrap();
    let mut total = IngestSummary::default();
    for i in 0..30 {
        let s = svc.ingest(
            "t1",
            &ev(&format!("b{i}"), T0 + i, json!({ "outcome": "blocked" })),
            T0 + 60,
        );
        total.alerts_created.extend(s.alerts_created);
        total.alerts_updated.extend(s.alerts_updated);
    }
    assert_eq!(total.alerts_created.len(), 1, "one alert");
    assert_eq!(
        total.alerts_updated.len(),
        10,
        "events 21-30 add occurrences"
    );
    let alert = svc
        .with_book("t1", |b| b.alert(&total.alerts_created[0]).cloned())
        .unwrap();
    assert_eq!(alert.occurrences, 11);
    assert!(!alert.would_act);
    assert_eq!(alert.actions.len(), 3);
    assert!(
        alert
            .actions
            .iter()
            .all(|a| a.status == ActionStatus::Succeeded)
    );
    let kinds: Vec<_> = rec
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.spec.kind())
        .collect();
    assert_eq!(kinds, ["notify", "webhook", "create_ticket"]);
    let audits = svc.drain_audits();
    assert_eq!(audits.len(), 3);
    assert!(
        audits
            .iter()
            .all(|a| a.action.starts_with("admin.automation."))
    );
    // The alert is linked to a host incident.
    assert!(alert.incident_id.is_some());
}

/// Acceptance: a canary detection triggers host isolation, visible in the
/// alert action log.
#[test]
fn acceptance_canary_isolates_host() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut r = svc.rule("t1", "builtin.ransomware_canary_lure").unwrap();
    r.mode = RuleMode::Active;
    svc.upsert_rule("t1", r).unwrap();
    let s = svc.ingest(
        "t1",
        &ev(
            "c1",
            T0,
            json!({ "event_type": "containment.decision", "labels": { "detection": "canary" } }),
        ),
        T0 + 1,
    );
    assert_eq!(s.alerts_created.len(), 1);
    let alert = svc
        .with_book("t1", |b| b.alert(&s.alerts_created[0]).cloned())
        .unwrap();
    assert_eq!(alert.severity, Severity::Critical);
    let iso = alert
        .actions
        .iter()
        .find(|a| a.spec == ActionSpec::IsolateHost)
        .unwrap();
    assert_eq!(iso.status, ActionStatus::Succeeded);
    assert_eq!(iso.host_id.as_deref(), Some("h1"));
    assert!(
        rec.sent
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.spec == ActionSpec::IsolateHost && r.host_id.as_deref() == Some("h1"))
    );
    let (score, level) = svc.with_tenant("t1", |t| t.engine.threat("h1", T0));
    assert!(score >= 200.0);
    assert_eq!(level, ThreatLevel::High);
}

/// Acceptance: a monitor-mode rule records `would_act` and switches to
/// active on `auto_activate_at`.
#[test]
fn acceptance_monitor_mode_and_auto_activation() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut r = rule("watch", r#"event_type = "agent.tamper""#);
    r.mode = RuleMode::Monitor;
    r.auto_activate_at = Some(jiff::Timestamp::from_second(T0 + 3600).unwrap().to_string());
    r.actions = vec![ActionSpec::IsolateHost];
    r.suppression.quiet_period = Duration(60);
    svc.upsert_rule("t1", r).unwrap();
    let tamper = |id: &str, ts| ev(id, ts, json!({ "event_type": "agent.tamper" }));
    let s = svc.ingest("t1", &tamper("1", T0), T0);
    let a = svc
        .with_book("t1", |b| b.alert(&s.alerts_created[0]).cloned())
        .unwrap();
    assert!(a.would_act);
    assert_eq!(a.actions[0].status, ActionStatus::WouldAct);
    assert!(
        rec.sent.lock().unwrap().is_empty(),
        "monitor mode runs nothing"
    );
    assert!(svc.drain_audits().is_empty());
    // After the activation time the same rule acts.
    let s = svc.ingest("t1", &tamper("2", T0 + 7200), T0 + 7200);
    let a = svc
        .with_book("t1", |b| b.alert(&s.alerts_created[0]).cloned())
        .unwrap();
    assert!(!a.would_act);
    assert_eq!(a.mode, RuleMode::Active);
    assert_eq!(a.actions[0].status, ActionStatus::Succeeded);
}

/// Acceptance: back-test results match live results for the same data.
#[test]
fn acceptance_backtest_matches_live() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut rules = vec![storm_rule(5), sequence_rule()];
    rules[0].suppression.quiet_period = Duration(600);
    for r in &rules {
        svc.upsert_rule("live", r.clone()).unwrap();
    }
    // Remove the built-ins so only the test rules run live.
    for b in builtin_rules() {
        svc.delete_rule("live", &b.id);
    }
    let mut events = Vec::new();
    let mut seed: u64 = 42;
    for i in 0..2_000_i64 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let host = format!("h{}", (seed >> 33) % 7);
        let ty = [
            "identity.logon_failed",
            "identity.logon",
            "detection.log_cleared",
            "exec.decision",
        ][usize::try_from((seed >> 40) % 4).unwrap()];
        let outcome = if (seed >> 20).is_multiple_of(3) {
            "blocked"
        } else {
            "allowed"
        };
        let mut e = ev(
            &format!("e{i}"),
            T0 + i * 7,
            json!({ "event_type": ty, "outcome": outcome }),
        );
        e["host"]["id"] = json!(host);
        events.push(e);
    }
    let mut live_detections = 0_u64;
    let mut live_alerts = 0_u64;
    for e in &events {
        let ts = super::engine::event_secs(e).unwrap();
        let s = svc.ingest("live", e, ts);
        live_detections += s.detections as u64;
        live_alerts += s.alerts_created.len() as u64;
    }
    let report = svc.backtest(&rules, &events).unwrap();
    assert!(live_alerts > 0);
    assert_eq!(report.events, 2_000);
    assert_eq!(report.detections, live_detections);
    assert_eq!(report.alerts, live_alerts);
    // Shuffled input gives the same back-test result.
    let mut shuffled = events.clone();
    shuffled.reverse();
    assert_eq!(svc.backtest(&rules, &shuffled).unwrap(), report);
}

#[test]
fn alert_lifecycle_auto_resolve_and_reminders() {
    let mut book = AlertBook::new(IdSource::Sequential("t"));
    let mut eng = engine_with(&[rule("r", "true")]);
    let d = eng.process(&ev("1", T0, json!({})), T0).remove(0);
    let out = book.record(&d, 3600, T0);
    assert!(out.created);
    let id = out.alert_id;
    // Inside the quiet period: same alert.
    let d2 = eng.process(&ev("2", T0 + 100, json!({})), T0).remove(0);
    assert!(!book.record(&d2, 3600, T0 + 100).created);
    assert_eq!(book.alert(&id).unwrap().occurrences, 2);
    // Reminder for an open high alert.
    assert_eq!(
        book.due_reminders(T0 + 5 * 3600, 4 * 3600),
        vec![id.clone()]
    );
    assert!(book.due_reminders(T0 + 5 * 3600 + 10, 4 * 3600).is_empty());
    book.update_alert(
        &id,
        Some(AlertStatus::Acknowledged),
        Some(Some("ann".into())),
        None,
        "u1",
        T0 + 200,
    )
    .unwrap();
    assert!(
        book.due_reminders(T0 + 20 * 3600, 4 * 3600).is_empty(),
        "acknowledged"
    );
    // Auto-resolve after the quiet period.
    assert!(book.auto_resolve(T0 + 1000).is_empty());
    assert_eq!(book.auto_resolve(T0 + 100 + 3600), vec![id.clone()]);
    let a = book.alert(&id).unwrap();
    assert_eq!(a.status, AlertStatus::Resolved);
    assert_eq!(a.resolution.as_deref(), Some("auto"));
    // A later match opens a new alert.
    let d3 = eng
        .process(&ev("3", T0 + 9000, json!({})), T0 + 9000)
        .remove(0);
    assert!(book.record(&d3, 3600, T0 + 9000).created);
    // Suppressed alerts keep counting silently.
    let new_id = book.alerts().last().unwrap().id.clone();
    book.update_alert(
        &new_id,
        Some(AlertStatus::Suppressed),
        None,
        None,
        "u1",
        T0 + 9001,
    )
    .unwrap();
    let d4 = eng
        .process(&ev("4", T0 + 9002, json!({})), T0 + 9002)
        .remove(0);
    let o = book.record(&d4, 3600, T0 + 9002);
    assert!(!o.created && o.suppressed);
    assert_eq!(
        book.auto_resolve(T0 + 99_999),
        Vec::<String>::new(),
        "suppressed stays"
    );
}

#[test]
fn incidents_group_notes_and_export() {
    let mut book = AlertBook::new(IdSource::Sequential("t"));
    let mut eng = engine_with(&[
        rule("a", r#"event_type = "x""#),
        rule("b", r#"event_type = "y""#),
    ]);
    let da = eng
        .process(&ev("1", T0, json!({ "event_type": "x" })), T0)
        .remove(0);
    let db = eng
        .process(&ev("2", T0 + 60, json!({ "event_type": "y" })), T0)
        .remove(0);
    let a = book.record(&da, 3600, T0).alert_id;
    let b = book.record(&db, 3600, T0 + 60).alert_id;
    let inc = book.auto_group(&a, IncidentGrouping::Host, T0).unwrap();
    assert_eq!(
        book.auto_group(&b, IncidentGrouping::Host, T0 + 60)
            .unwrap(),
        inc
    );
    // Same host more than 24 h later: a new incident.
    let dc = eng
        .process(
            &ev(
                "3",
                T0 + 90_000,
                json!({ "event_type": "x", "user": { "sid": "S-1" } }),
            ),
            T0 + 90_000,
        )
        .remove(0);
    let c = book.record(&dc, 3600, T0 + 90_000).alert_id;
    assert_ne!(
        book.auto_group(&c, IncidentGrouping::Host, T0 + 90_000)
            .unwrap(),
        inc
    );
    book.update_incident(
        &inc,
        Some(IncidentStatus::Investigating),
        None,
        Some("Isolated web01".into()),
        "u1",
        T0 + 120,
    )
    .unwrap();
    let doc = book.export_incident(&inc, T0 + 200).unwrap();
    assert_eq!(doc["format"], "palisade.incident.v1");
    assert_eq!(doc["ism_controls"], json!(["ISM-0123", "ISM-0140"]));
    assert_eq!(doc["summary"]["alerts"], 2);
    assert_eq!(doc["incident"]["notes"][0]["text"], "Isolated web01");
    let times: Vec<i64> = doc["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["at_secs"].as_i64().unwrap())
        .collect();
    assert!(
        times.windows(2).all(|w| w[0] <= w[1]),
        "timeline is ordered"
    );
    // Manual incident creation moves an alert between incidents.
    let manual = book
        .create_incident("Manual", std::slice::from_ref(&a), "u1", T0 + 300)
        .unwrap();
    assert_eq!(
        book.alert(&a).unwrap().incident_id.as_deref(),
        Some(manual.as_str())
    );
    assert!(!book.incident(&inc).unwrap().alert_ids.contains(&a));
    assert!(
        book.create_incident("x", &["nope".into()], "u1", T0)
            .is_err()
    );
}

// ----- guardrails ------------------------------------------------------------

#[test]
fn isolation_rate_limit_requires_confirmation_beyond_ten_per_hour() {
    let mut g = Guardrails::new(GuardrailConfig::default());
    for i in 0..10 {
        let host = format!("h{i}");
        assert_eq!(
            g.check(&ActionSpec::IsolateHost, "r", Some(&host), T0),
            Verdict::Run
        );
        g.record(&ActionSpec::IsolateHost, "r", Some(&host), T0);
    }
    assert!(matches!(
        g.check(&ActionSpec::IsolateHost, "r2", Some("h99"), T0 + 10),
        Verdict::Confirm(_)
    ));
    // Notifications are not affected by the isolation cap.
    assert_eq!(
        g.check(
            &ActionSpec::Notify {
                channels: vec![],
                template: None
            },
            "r2",
            Some("h99"),
            T0
        ),
        Verdict::Run
    );
    // An hour later the window has slid.
    assert_eq!(
        g.check(&ActionSpec::IsolateHost, "r", Some("h0"), T0 + 3600),
        Verdict::Run
    );
}

#[test]
fn per_rule_and_per_host_limits() {
    let cfg = GuardrailConfig {
        max_actions_per_rule_per_hour: 3,
        max_actions_per_host_per_hour: 2,
        ..GuardrailConfig::default()
    };
    let notify = ActionSpec::Notify {
        channels: vec![],
        template: None,
    };
    let mut g = Guardrails::new(cfg);
    g.record(&notify, "r", Some("h1"), T0);
    g.record(&notify, "r", Some("h1"), T0);
    assert!(matches!(
        g.check(&notify, "other", Some("h1"), T0),
        Verdict::Limited(_)
    ));
    assert!(matches!(
        g.check(&ActionSpec::KillProcess, "other", Some("h1"), T0),
        Verdict::Confirm(_)
    ));
    g.record(&notify, "r", Some("h2"), T0);
    assert!(matches!(
        g.check(&notify, "r", Some("h3"), T0),
        Verdict::Limited(_)
    ));
    assert_eq!(g.check(&notify, "r2", Some("h3"), T0), Verdict::Run);
    assert!(matches!(
        g.check(
            &ActionSpec::BlockHash {
                require_confirmation: true
            },
            "r9",
            None,
            T0
        ),
        Verdict::Confirm(_)
    ));
    assert_eq!(
        g.check(
            &ActionSpec::BlockHash {
                require_confirmation: false
            },
            "r9",
            None,
            T0
        ),
        Verdict::Run
    );
}

#[test]
fn service_isolation_cap_then_confirmation_flow() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut r = rule("iso", r#"event_type = "agent.tamper""#);
    r.actions = vec![ActionSpec::IsolateHost];
    svc.upsert_rule("t1", r).unwrap();
    let mut alerts = Vec::new();
    for i in 0..12 {
        let mut e = ev(
            &format!("e{i}"),
            T0 + i,
            json!({ "event_type": "agent.tamper" }),
        );
        e["host"]["id"] = json!(format!("h{i}"));
        alerts.extend(svc.ingest("t1", &e, T0 + i).alerts_created);
    }
    // The built-in tamper rule fires too, in monitor mode; keep ours.
    alerts.retain(|id| svc.with_book("t1", |b| b.alert(id).unwrap().rule_id == "iso"));
    assert_eq!(alerts.len(), 12);
    let statuses: Vec<_> = alerts
        .iter()
        .map(|id| svc.with_book("t1", |b| b.alert(id).unwrap().actions[0].status))
        .collect();
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == ActionStatus::Succeeded)
            .count(),
        10
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == ActionStatus::AwaitingConfirmation)
            .count(),
        2
    );
    let waiting = &alerts[10];
    let done = svc
        .decide_action("t1", waiting, "a1", true, "user-1", T0 + 20)
        .unwrap();
    assert_eq!(done.status, ActionStatus::Succeeded);
    assert_eq!(done.decided_by.as_deref(), Some("user-1"));
    assert!(
        svc.decide_action("t1", waiting, "a1", true, "user-1", T0 + 21)
            .is_err()
    );
    let declined = svc
        .decide_action("t1", &alerts[11], "a1", false, "user-1", T0 + 22)
        .unwrap();
    assert_eq!(declined.status, ActionStatus::Declined);
    assert_eq!(rec.sent.lock().unwrap().len(), 11);
    let audits = svc.drain_audits();
    assert!(audits.iter().any(
        |a| a.action == "admin.automation.isolate_host" && a.actor.as_deref() == Some("user-1")
    ));
}

#[test]
fn failed_actions_retry_with_backoff_and_status_stays_visible() {
    let rec = Arc::new(Recorder {
        fail_first: Mutex::new(2),
        ..Recorder::default()
    });
    let svc = service(&rec);
    let mut r = rule("hook", r#"event_type = "x""#);
    r.actions = vec![ActionSpec::Webhook {
        subscription: "s".into(),
    }];
    svc.upsert_rule("t1", r).unwrap();
    let id = svc
        .ingest("t1", &ev("1", T0, json!({ "event_type": "x" })), T0)
        .alerts_created
        .remove(0);
    let get = || svc.with_book("t1", |b| b.alert(&id).unwrap().actions[0].clone());
    let a = get();
    assert_eq!((a.status, a.attempts), (ActionStatus::Failed, 1));
    assert_eq!(a.detail.as_deref(), Some("webhook timed out"));
    assert_eq!(a.next_attempt_secs, Some(T0 + 30));
    svc.tick("t1", T0 + 10);
    assert_eq!(get().attempts, 1, "not due yet");
    svc.tick("t1", T0 + 30);
    let a = get();
    assert_eq!((a.status, a.attempts), (ActionStatus::Failed, 2));
    assert_eq!(a.next_attempt_secs, Some(T0 + 30 + 60));
    svc.tick("t1", T0 + 90);
    let a = get();
    assert_eq!((a.status, a.attempts), (ActionStatus::Succeeded, 3));
    assert!(svc.drain_audits().len() >= 3);
}

#[test]
fn actions_needing_missing_targets_are_skipped() {
    let rec = Arc::new(Recorder::default());
    let svc = service(&rec);
    let mut r = rule("k", r#"event_type = "x""#);
    r.actions = vec![
        ActionSpec::KillProcess,
        ActionSpec::BlockHash {
            require_confirmation: false,
        },
        ActionSpec::RunAgentAction {
            action: AgentAction::RescanInventory,
        },
    ];
    svc.upsert_rule("t1", r).unwrap();
    let id = svc
        .ingest("t1", &ev("1", T0, json!({ "event_type": "x" })), T0)
        .alerts_created
        .remove(0);
    let acts = svc.with_book("t1", |b| b.alert(&id).unwrap().actions.clone());
    assert_eq!(acts[0].status, ActionStatus::Skipped);
    assert_eq!(acts[1].status, ActionStatus::Skipped);
    assert_eq!(acts[2].status, ActionStatus::Succeeded);
}

#[test]
fn tenants_are_isolated() {
    let svc = AlertingService::default();
    let mut r = rule("only_t1", "true");
    r.mode = RuleMode::Monitor;
    svc.upsert_rule("t1", r).unwrap();
    assert!(svc.rule("t2", "only_t1").is_none());
    svc.ingest("t1", &ev("1", T0, json!({})), T0);
    assert_eq!(svc.with_book("t2", |b| b.alerts().count()), 0);
    assert!(svc.with_book("t1", |b| b.alerts().count()) >= 1);
}

#[test]
fn scope_limits_rule_to_host_groups() {
    let mut r = rule("scoped", "true");
    r.scope.host_groups = vec!["Workstations".into()];
    let mut eng = engine_with(&[r]);
    assert!(eng.process(&ev("1", T0, json!({})), T0).is_empty());
    let mut e = ev("2", T0, json!({}));
    e["host"]["groups"] = json!(["workstations"]);
    assert_eq!(eng.process(&e, T0).len(), 1);
}

#[test]
fn outbox_dispatcher_queues_requests() {
    let svc = AlertingService::default();
    let mut r = rule("n", "true");
    r.actions = vec![ActionSpec::Notify {
        channels: vec![],
        template: None,
    }];
    let outbox = Arc::new(OutboxDispatcher::default());
    let svc2 = AlertingService::new(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&outbox) as Arc<dyn ActionDispatcher>,
    );
    svc2.upsert_rule("t", r.clone()).unwrap();
    svc2.ingest("t", &ev("1", T0, json!({})), T0);
    assert_eq!(outbox.drain().len(), 1);
    assert!(outbox.is_empty());
    svc.upsert_rule("t", r).unwrap();
}

// ----- HTTP routes -----------------------------------------------------------

fn app(state: &MgmtState) -> Router {
    use crate::config::{BindTarget, ListenerKind, ListenerSettings};
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    crate::http::apply_stack(crate::mgmt::routes::router(state.clone()), &settings)
}

fn token(state: &MgmtState, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "alerting test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<String>,
) -> (StatusCode, Value, String) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::from(body.unwrap_or_default())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 8 * 1024 * 1024).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    )
}

#[tokio::test]
async fn http_rules_alerts_incidents_end_to_end() {
    let state = MgmtState::for_tests();
    let app = app(&state);
    let admin = token(
        &state,
        &[
            "alert.view",
            "alert.triage",
            "alert_rule.manage",
            "alert.confirm_action",
            "incident.manage",
        ],
    );
    let viewer = token(&state, &["alert.view"]);

    let (st, body, _) = call(&app, "GET", "/api/v1/alert-rules", &viewer, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 12, "built-in pack is seeded");

    // A viewer cannot create rules.
    let mut r = rule("http.storm", r#"outcome = "blocked""#);
    r.actions = vec![ActionSpec::IsolateHost];
    let rule_json = serde_json::to_string(&r).unwrap();
    let (st, body, raw) = call(
        &app,
        "POST",
        "/api/v1/alert-rules",
        &viewer,
        Some(rule_json.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{raw}");
    assert_eq!(body["missing_permission"], "alert_rule.manage", "{raw}");
    let (st, _, _) = call(
        &app,
        "POST",
        "/api/v1/alert-rules",
        &admin,
        Some(rule_json.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = call(&app, "POST", "/api/v1/alert-rules", &admin, Some(rule_json)).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, body, _) = call(
        &app,
        "POST",
        "/api/v1/alert-rules",
        &admin,
        Some(json!({ "id": "bad", "name": "b", "severity": "low", "match": "a ==" }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // Export and re-import YAML.
    let (st, _, yaml) = call(&app, "GET", "/api/v1/alert-rules/export", &viewer, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(yaml.contains("http.storm"));
    let (st, body, _) = call(
        &app,
        "POST",
        "/api/v1/alert-rules/import",
        &admin,
        Some(yaml),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["imported"], 13);

    // Back-test inline events, dated now so the list's auto-resolve keeps
    // the alert open.
    let now = state.now_secs();
    let events: Vec<Value> = (0..3)
        .map(|i| ev(&format!("x{i}"), now + i, json!({ "outcome": "blocked" })))
        .collect();
    let (st, body, _) = call(
        &app,
        "POST",
        "/api/v1/alert-rules/backtest",
        &admin,
        Some(json!({ "rule_ids": ["http.storm"], "events": events }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["detections"], 3);
    assert_eq!(body["alerts"], 1);

    // Live evaluation.
    let (st, body, _) = call(
        &app,
        "POST",
        "/api/v1/alerts/evaluate",
        &admin,
        Some(json!({ "events": events }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let alert_id = body["alerts_created"][0].as_str().unwrap().to_owned();
    let (st, body, _) = call(
        &app,
        "GET",
        &format!("/api/v1/alerts/{alert_id}"),
        &viewer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["occurrences"], 3);
    assert_eq!(body["actions"][0]["status"], "pending");

    let (st, body, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/alerts/{alert_id}"),
        &admin,
        Some(json!({ "status": "acknowledged", "assignee": "ann" }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "acknowledged");
    let (st, body, _) = call(
        &app,
        "GET",
        "/api/v1/alerts?status=acknowledged",
        &viewer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 1);

    // Incidents.
    let (st, body, _) = call(
        &app,
        "POST",
        "/api/v1/incidents",
        &admin,
        Some(json!({ "title": "Storm on web01", "alert_ids": [alert_id] }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let inc = body["id"].as_str().unwrap().to_owned();
    let (st, _, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/incidents/{inc}"),
        &admin,
        Some(json!({ "status": "contained", "note": "Host isolated" }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body, _) = call(
        &app,
        "GET",
        &format!("/api/v1/incidents/{inc}/export"),
        &viewer,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["incident"]["status"], "contained");
    assert_eq!(body["alerts"][0]["id"], alert_id);

    // Confirm on an action that is not waiting is a conflict.
    let (st, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/alerts/{alert_id}/confirm-action"),
        &admin,
        Some(json!({ "action_id": "a1", "approve": true }).to_string()),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Changes and automated actions are admin-audited.
    let actions: Vec<String> = state
        .audit
        .list(&state.root_tenant_id.to_string(), None, 10_000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    for want in [
        "alert_rule.create",
        "alert_rule.import",
        "alert.update",
        "incident.create",
        "incident.export",
        "admin.automation.isolate_host",
    ] {
        assert!(
            actions.iter().any(|a| a == want),
            "missing audit `{want}` in {actions:?}"
        );
    }

    let (st, _, _) = call(
        &app,
        "DELETE",
        "/api/v1/alert-rules/http.storm",
        &admin,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(&app, "GET", "/api/v1/alert-rules/http.storm", &admin, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn http_routes_require_authentication() {
    let state = MgmtState::for_tests();
    let app = app(&state);
    for (m, uri) in [
        ("GET", "/api/v1/alerts"),
        ("GET", "/api/v1/alert-rules"),
        ("GET", "/api/v1/incidents"),
        ("POST", "/api/v1/alerts/evaluate"),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(m)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{m} {uri}");
    }
}

#[test]
fn far_future_agent_timestamp_cannot_poison_watermark_or_clear_scores() {
    let mut score_rule = rule("score", r#"event_type = "agent.tamper""#);
    score_rule.threat_score_delta = Some(120.0);
    let mut eng = engine_with(&[storm_rule(2), score_rule]);

    // Legitimate host builds a threat score at T0.
    let d = eng.process(&ev("t1", T0, json!({ "event_type": "agent.tamper" })), T0);
    assert_eq!(d.len(), 1);
    assert!(eng.threat("h1", T0).0 >= 120.0);

    // A compromised endpoint sends an event stamped years in the future.
    let mut poisoned = ev("poison", T0 + 365 * 86_400, json!({ "outcome": "blocked" }));
    poisoned["host"]["id"] = json!("evil-host");
    let _ = eng.process(&poisoned, T0);
    assert_eq!(
        eng.watermark(),
        T0 + super::engine::MAX_FUTURE_SKEW_SECS,
        "watermark must be clamped to now + MAX_FUTURE_SKEW_SECS"
    );

    // Sweeping must NOT wipe the legitimate host's threat score.
    eng.sweep();
    assert!(
        eng.threat("h1", T0).0 >= 120.0,
        "threat score must survive sweep after future-skewed event"
    );

    // Subsequent real-time events at T0 still count toward aggregation windows.
    let blocked = |id: &str, ts| ev(id, ts, json!({ "outcome": "blocked" }));
    assert!(eng.process(&blocked("r1", T0), T0).is_empty());
    let fired = eng.process(&blocked("r2", T0 + 1), T0 + 1);
    assert_eq!(
        fired.len(),
        1,
        "real-time events must not be dropped by poisoned watermark"
    );
}

#[test]
fn extreme_i64_timestamps_never_overflow_engine_or_alert_book() {
    let mut eng = engine_with(&[storm_rule(2), sequence_rule(), rule("any", "true")]);

    // Processing events at i64::MIN and i64::MAX must never panic.
    let _ = eng.process(
        &ev("min-1", i64::MIN, json!({ "outcome": "blocked" })),
        i64::MIN,
    );
    let _ = eng.process(
        &ev("min-2", i64::MIN, json!({ "outcome": "blocked" })),
        i64::MIN,
    );
    let _ = eng.process(&ev("zero-1", 0, json!({ "outcome": "blocked" })), 0);
    let _ = eng.process(
        &ev("max-1", i64::MAX, json!({ "outcome": "blocked" })),
        i64::MAX,
    );
    let _ = eng.process(
        &ev(
            "seq-min",
            i64::MIN,
            json!({ "event_type": "identity.logon_failed" }),
        ),
        i64::MIN,
    );
    let _ = eng.process(
        &ev(
            "seq-max",
            i64::MAX,
            json!({ "event_type": "identity.logon" }),
        ),
        i64::MAX,
    );
    eng.sweep();
    let _ = eng.threat("h1", i64::MAX);
    let _ = eng.threat("h1", i64::MIN);

    // AlertBook dedup, context_query, auto_group, auto_resolve and reminders with extreme timestamps.
    let mut book = AlertBook::new(IdSource::Sequential("ext"));
    let mut det_min = super::engine::Detection {
        rule_id: "any".into(),
        rule_name: "any".into(),
        severity: Severity::High,
        mode: RuleMode::Active,
        event_secs: i64::MIN,
        dedup_key: "k1".into(),
        group_key: None,
        host_id: Some("h1".into()),
        host_name: None,
        user: None,
        process_key: None,
        sha256: None,
        evidence: vec!["min-1".into()],
        count: 1,
        threat_score: None,
    };
    let a1 = book.record(&det_min, 3600, 0).alert_id;
    let inc1 = book.auto_group(&a1, IncidentGrouping::Host, 0).unwrap();

    // Detection at 0 against incident created at i64::MIN (0 - i64::MIN would overflow/panic).
    det_min.event_secs = 0;
    det_min.dedup_key = "k2".into();
    let a2 = book.record(&det_min, 3600, 0).alert_id;
    let inc2 = book.auto_group(&a2, IncidentGrouping::Host, 0).unwrap();
    assert_ne!(inc1, inc2);

    // Detection at i64::MAX against alert at 0 and vice versa.
    det_min.event_secs = i64::MAX;
    det_min.dedup_key = "k2".into();
    let a3 = book.record(&det_min, 3600, i64::MAX).alert_id;
    let _ = book.auto_group(&a3, IncidentGrouping::Host, i64::MAX);
    let _ = book.due_reminders(i64::MAX, 3600);
    let _ = book.auto_resolve(i64::MAX);
}

// ----- outbox action dispatcher worker --------------------------------------

#[derive(Debug, Default)]
struct TestNotifyHook {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl super::NotificationSinkHook for TestNotifyHook {
    fn notify<'a>(
        &'a self,
        request: &'a ActionRequest,
        channels: &'a [String],
        _template: Option<&'a str>,
    ) -> super::SinkFuture<'a, Result<String, super::SinkError>> {
        self.calls
            .lock()
            .unwrap()
            .push((request.alert_id.clone(), channels.to_vec()));
        let reference = format!("notify-hook:{}:{}", request.alert_id, request.action_id);
        Box::pin(async move { Ok(reference) })
    }
}

#[derive(Debug, Default)]
struct TestEndpointHook {
    calls: Mutex<Vec<(String, String)>>,
}

impl super::EndpointSinkHook for TestEndpointHook {
    fn execute_on_host<'a>(
        &'a self,
        request: &'a ActionRequest,
        host_id: &'a str,
    ) -> super::SinkFuture<'a, Result<String, super::SinkError>> {
        self.calls
            .lock()
            .unwrap()
            .push((request.spec.kind().to_owned(), host_id.to_owned()));
        let reference = format!("quarantine:{host_id}");
        Box::pin(async move { Ok(reference) })
    }
}

#[derive(Debug, Default)]
struct TestAuditCollector {
    audits: Mutex<Vec<AutomationAudit>>,
}

impl super::AuditCallback for TestAuditCollector {
    fn on_audit(&self, audit: &AutomationAudit) {
        self.audits.lock().unwrap().push(audit.clone());
    }
}

#[tokio::test]
async fn outbox_worker_dispatches_webhook_notify_and_quarantine_and_is_idempotent() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();

    // Register two enabled webhooks plus a host-scoped webhook in the same tenant
    // to prove targeted webhook dispatch never fans out to unrelated subscriptions.
    let wh_input = crate::webhooks::model::WebhookInput {
        name: "soc-alerts".to_owned(),
        url: "https://hooks.example.com/alerts".to_owned(),
        enabled: true,
        event_types: vec!["*".to_owned()],
        ..Default::default()
    };
    state
        .webhooks
        .store
        .create(
            &tenant,
            "wh-soc".to_owned(),
            &wh_input,
            "tester",
            &state.webhooks.settings(),
            T0,
        )
        .unwrap();
    let other_input = crate::webhooks::model::WebhookInput {
        name: "other-alerts".to_owned(),
        url: "https://hooks.example.com/other".to_owned(),
        enabled: true,
        event_types: vec!["*".to_owned()],
        ..Default::default()
    };
    state
        .webhooks
        .store
        .create(
            &tenant,
            "wh-other".to_owned(),
            &other_input,
            "tester",
            &state.webhooks.settings(),
            T0,
        )
        .unwrap();
    let scoped_input = crate::webhooks::model::WebhookInput {
        name: "scoped-alerts".to_owned(),
        url: "https://hooks.example.com/scoped".to_owned(),
        enabled: true,
        event_types: vec!["*".to_owned()],
        scope: crate::webhooks::model::WebhookScope {
            computer_ids: vec!["other-host".to_owned()],
            ..Default::default()
        },
        ..Default::default()
    };
    state
        .webhooks
        .store
        .create(
            &tenant,
            "wh-scoped".to_owned(),
            &scoped_input,
            "tester",
            &state.webhooks.settings(),
            T0,
        )
        .unwrap();

    // Configure an active alert rule firing webhook, notify, isolate_host, and a
    // host-excluded webhook (which must dead-letter without fanning out to wh-other).
    let mut r = rule("contain", r#"event_type = "agent.tamper""#);
    r.actions = vec![
        ActionSpec::Webhook {
            subscription: "wh-soc".to_owned(),
        },
        ActionSpec::Notify {
            channels: vec!["ops-chat".to_owned()],
            template: None,
        },
        ActionSpec::IsolateHost,
        ActionSpec::Webhook {
            subscription: "wh-scoped".to_owned(),
        },
    ];
    state.alerting.upsert_rule(&tenant, r).unwrap();

    let summary = state.alerting.ingest(
        &tenant,
        &ev("tamper-1", T0, json!({ "event_type": "agent.tamper" })),
        T0,
    );
    let alert_id = summary
        .alerts_created
        .into_iter()
        .find(|id| {
            state.alerting.with_book(&tenant, |b| {
                b.alert(id).is_some_and(|a| a.rule_id == "contain")
            })
        })
        .expect("contain alert must be created");
    // Enqueuing into the async outbox must keep actions Pending (never prematurely Succeeded).
    let pre_alert = state
        .alerting
        .with_book(&tenant, |b| b.alert(&alert_id).cloned())
        .unwrap();
    assert!(
        pre_alert
            .actions
            .iter()
            .all(|a| a.status == ActionStatus::Pending && a.attempts == 0)
    );
    // Drain initial enqueue audits so we observe worker execution audits clearly.
    let _ = state.alerting.drain_audits();

    let outbox = state.alerting.outbox().expect("default service has outbox");
    assert_eq!(outbox.counts().pending, 4);

    let notify_hook = Arc::new(TestNotifyHook::default());
    let endpoint_hook = Arc::new(TestEndpointHook::default());
    let audits = Arc::new(TestAuditCollector::default());
    let sink = Arc::new(
        super::MgmtActionSink::new(state.clone())
            .with_notify_hook(Arc::clone(&notify_hook) as Arc<dyn super::NotificationSinkHook>)
            .with_endpoint_hook(Arc::clone(&endpoint_hook) as Arc<dyn super::EndpointSinkHook>),
    );
    let dispatcher = super::LiveActionDispatcher::new(
        Arc::clone(&state.alerting),
        Arc::clone(&outbox),
        sink,
        super::OutboxWorkerConfig::default(),
    )
    .with_audit_callback(Arc::clone(&audits) as Arc<dyn super::AuditCallback>);

    let report = dispatcher.process_once(T0 + 5).await;
    assert_eq!(report.claimed, 4);
    assert_eq!(report.dispatched, 3);
    assert_eq!(report.failed, 0);
    assert_eq!(report.dead_lettered, 1);

    // Strictly targeted webhook delivery: 1 for wh-soc, 0 for wh-other and wh-scoped.
    assert_eq!(
        state
            .webhooks
            .deliveries
            .list_for_webhook(&tenant, "wh-soc", 10)
            .len(),
        1
    );
    assert_eq!(
        state
            .webhooks
            .deliveries
            .list_for_webhook(&tenant, "wh-other", 10)
            .len(),
        0,
        "targeted webhook action must never fan out to other subscriptions"
    );
    assert_eq!(
        state
            .webhooks
            .deliveries
            .list_for_webhook(&tenant, "wh-scoped", 10)
            .len(),
        0
    );
    assert_eq!(
        *notify_hook.calls.lock().unwrap(),
        vec![(alert_id.clone(), vec!["ops-chat".to_owned()])]
    );
    assert_eq!(
        *endpoint_hook.calls.lock().unwrap(),
        vec![("isolate_host".to_owned(), "h1".to_owned())]
    );
    assert_eq!(audits.audits.lock().unwrap().len(), 4);
    assert_eq!(
        audits
            .audits
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.success)
            .count(),
        3
    );
    assert_eq!(state.alerting.drain_audits().len(), 4);

    // Parent alert action records reflect the real downstream references and dead-letter failure.
    let alert = state
        .alerting
        .with_book(&tenant, |b| b.alert(&alert_id).cloned())
        .unwrap();
    assert_eq!(alert.actions[0].status, ActionStatus::Succeeded);
    assert_eq!(alert.actions[1].status, ActionStatus::Succeeded);
    assert_eq!(alert.actions[2].status, ActionStatus::Succeeded);
    assert_eq!(alert.actions[3].status, ActionStatus::Failed);
    assert_eq!(alert.actions[2].reference.as_deref(), Some("quarantine:h1"));

    // Idempotency: a second tick claims nothing, re-dispatching Dispatched returns the same
    // reference, and re-dispatching DeadLettered stays terminal (never resurrects to Pending).
    let second = dispatcher.process_once(T0 + 10).await;
    assert_eq!(second.claimed, 0);
    assert_eq!(second.dispatched, 0);
    let existing = outbox.entries_for_tenant(&tenant);
    assert_eq!(existing.len(), 4);
    assert!(
        outbox
            .mark_dispatched(existing[0].0, "dup".into(), T0 + 11)
            .is_none()
    );
    let dup_ref = outbox.dispatch(&existing[2].1.request).unwrap();
    assert_eq!(dup_ref, "quarantine:h1");
    assert!(
        outbox.dispatch(&existing[3].1.request).is_err(),
        "dead-lettered entry must stay terminal on duplicate dispatch"
    );
    assert_eq!(outbox.counts().dispatched, 3);
    assert_eq!(outbox.counts().dead_lettered, 1);
    assert_eq!(outbox.counts().pending, 0);
    assert_eq!(endpoint_hook.calls.lock().unwrap().len(), 1);

    // SyslogForwardAlert fails closed when syslog_output is unconfigured.
    let syslog_req = ActionRequest {
        tenant_id: tenant.clone(),
        alert_id: alert_id.clone(),
        rule_id: "contain".to_owned(),
        action_id: "a-syslog".to_owned(),
        spec: ActionSpec::SyslogForwardAlert {
            destinations: vec![],
        },
        host_id: None,
        process_key: None,
        sha256: None,
        identity: super::actions::SERVICE_IDENTITY,
        summary: json!({ "severity": "high" }),
    };
    let syslog_sink = super::MgmtActionSink::new(state);
    let syslog_res = super::ActionSink::execute(&syslog_sink, &syslog_req).await;
    assert!(syslog_res.is_err());
    assert!(!syslog_res.unwrap_err().retryable);
}

#[derive(Debug)]
struct ScriptedSink {
    results: Mutex<
        std::collections::HashMap<
            String,
            std::collections::VecDeque<Result<String, super::SinkError>>,
        >,
    >,
    executed: Mutex<Vec<(String, String)>>,
}

impl ScriptedSink {
    fn new(scripts: Vec<(&str, Vec<Result<String, super::SinkError>>)>) -> Self {
        let mut map = std::collections::HashMap::new();
        for (id, seq) in scripts {
            map.insert(id.to_owned(), seq.into_iter().collect());
        }
        Self {
            results: Mutex::new(map),
            executed: Mutex::new(Vec::new()),
        }
    }
}

impl super::ActionSink for ScriptedSink {
    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
    ) -> super::SinkFuture<'a, Result<String, super::SinkError>> {
        self.executed
            .lock()
            .unwrap()
            .push((request.tenant_id.clone(), request.action_id.clone()));
        let res = self
            .results
            .lock()
            .unwrap()
            .get_mut(&request.action_id)
            .and_then(|q| q.pop_front())
            .unwrap_or_else(|| Ok(format!("ok:{}", request.action_id)));
        Box::pin(async move { res })
    }
}

#[tokio::test]
async fn outbox_worker_retries_with_backoff_then_dead_letters_and_prunes() {
    let outbox = Arc::new(OutboxDispatcher::default());
    let alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&outbox),
    ));
    let mut r = rule("retry-rule", "true");
    r.actions = vec![
        ActionSpec::Notify {
            channels: vec!["a".into()],
            template: None,
        },
        ActionSpec::Notify {
            channels: vec!["b".into()],
            template: None,
        },
        ActionSpec::Notify {
            channels: vec!["c".into()],
            template: None,
        },
    ];
    alerting.upsert_rule("t1", r).unwrap();
    let s = alerting.ingest("t1", &ev("e1", T0, json!({})), T0);
    let alert_id = s.alerts_created[0].clone();
    let _ = alerting.drain_audits();

    let sink = Arc::new(ScriptedSink::new(vec![
        // a1: fails transiently once, then succeeds on retry.
        (
            "a1",
            vec![
                Err(super::SinkError::retryable("upstream 503")),
                Ok("delivered-a1".into()),
            ],
        ),
        // a2: fails transiently on all 3 attempts -> DeadLettered.
        (
            "a2",
            vec![
                Err(super::SinkError::retryable("timeout 1")),
                Err(super::SinkError::retryable("timeout 2")),
                Err(super::SinkError::retryable("timeout 3")),
            ],
        ),
        // a3: fails permanently on attempt 1 -> immediately DeadLettered.
        (
            "a3",
            vec![Err(super::SinkError::permanent("missing subscription"))],
        ),
    ]));
    let cfg = super::OutboxWorkerConfig {
        max_batch: 16,
        max_attempts: 3,
        retry_base_secs: 30,
        lease_secs: 60,
        terminal_retention_secs: 100,
        ..Default::default()
    };
    let dispatcher =
        super::LiveActionDispatcher::new(Arc::clone(&alerting), Arc::clone(&outbox), sink, cfg);

    // Tick 1 at T0: a1 & a2 fail retryably (+30s backoff), a3 dead-letters immediately.
    let r1 = dispatcher.process_once(T0).await;
    assert_eq!(r1.claimed, 3);
    assert_eq!(r1.failed, 2);
    assert_eq!(r1.dead_lettered, 1);

    // Calling alerting.tick while a1/a2 are retrying in outbox must NOT flip them to Succeeded.
    alerting.tick("t1", T0 + 10);
    let alert = alerting
        .with_book("t1", |b| b.alert(&alert_id).cloned())
        .unwrap();
    assert_eq!(alert.actions[0].status, ActionStatus::Pending);
    assert_eq!(alert.actions[1].status, ActionStatus::Pending);
    assert_eq!(alert.actions[2].status, ActionStatus::Failed);

    // Before backoff expires (T0 + 29), nothing is claimed.
    assert_eq!(dispatcher.process_once(T0 + 29).await.claimed, 0);

    // At T0 + 30: a1 succeeds, a2 fails attempt 2 (+60s backoff -> T0 + 90).
    let r2 = dispatcher.process_once(T0 + 30).await;
    assert_eq!(r2.claimed, 2);
    assert_eq!(r2.dispatched, 1);
    assert_eq!(r2.failed, 1);
    assert_eq!(r2.dead_lettered, 0);

    assert_eq!(dispatcher.process_once(T0 + 89).await.claimed, 0);

    // At T0 + 90: a2 exhausts max_attempts (3) and dead-letters.
    let r3 = dispatcher.process_once(T0 + 90).await;
    assert_eq!(r3.claimed, 1);
    assert_eq!(r3.dead_lettered, 1);
    assert_eq!(outbox.counts().dispatched, 1);
    assert_eq!(outbox.counts().dead_lettered, 2);

    // Further ticks do not retry dead-lettered entries.
    assert_eq!(dispatcher.process_once(T0 + 120).await.claimed, 0);

    // After terminal_retention_secs elapses past T0 + 90, terminal rows are pruned.
    let r4 = dispatcher.process_once(T0 + 200).await;
    assert!(r4.pruned >= 2);
    assert!(outbox.is_empty());
}

#[tokio::test]
async fn outbox_worker_enforces_multi_tenant_fairness_and_per_tenant_cap() {
    let outbox = Arc::new(OutboxDispatcher::default());
    let alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&outbox),
    ));
    let req = |tenant: &str, id: &str| ActionRequest {
        tenant_id: tenant.to_owned(),
        alert_id: format!("alert-{id}"),
        rule_id: "r1".to_owned(),
        action_id: id.to_owned(),
        spec: ActionSpec::Notify {
            channels: vec![],
            template: None,
        },
        host_id: None,
        process_key: None,
        sha256: None,
        identity: super::actions::SERVICE_IDENTITY,
        summary: json!({}),
    };

    // Noisy tenant-b queues 10 items before tenant-a queues 2 items.
    for i in 0..10 {
        outbox
            .dispatch(&req("tenant-b", &format!("b-{i}")))
            .unwrap();
    }
    for i in 0..2 {
        outbox
            .dispatch(&req("tenant-a", &format!("a-{i}")))
            .unwrap();
    }

    let sink = Arc::new(ScriptedSink::new(vec![]));
    let dispatcher = super::LiveActionDispatcher::new(
        alerting,
        Arc::clone(&outbox),
        Arc::clone(&sink) as Arc<dyn super::ActionSink>,
        super::OutboxWorkerConfig {
            max_batch: 4,
            ..Default::default()
        },
    );
    let report = dispatcher.process_once(T0).await;
    assert_eq!(report.claimed, 4);
    assert_eq!(report.dispatched, 4);
    let ran = sink.executed.lock().unwrap().clone();
    let a_count = ran.iter().filter(|(t, _)| t == "tenant-a").count();
    let b_count = ran.iter().filter(|(t, _)| t == "tenant-b").count();
    assert_eq!(a_count, 2, "tenant-a must not be starved: {ran:?}");
    assert_eq!(b_count, 2, "tenant-b shares the batch fairly: {ran:?}");

    // Per-tenant cap isolates tenant-a when tenant-b floods the outbox.
    let isolated = OutboxDispatcher::default();
    for i in 0..super::actions::MAX_OUTBOX_PER_TENANT {
        isolated
            .dispatch(&req("tenant-b", &format!("fill-{i}")))
            .unwrap();
    }
    assert!(
        isolated
            .dispatch(&req("tenant-b", "overflow"))
            .unwrap_err()
            .contains("tenant automation outbox full")
    );
    assert!(isolated.dispatch(&req("tenant-a", "ok-1")).is_ok());

    // Fairness across >max_batch active tenants (40 tenants, max_batch = 8):
    // ordering by oldest due seq guarantees every tenant is served within 5 ticks
    // even when alphabetically earlier tenants hold extra backlog.
    let many_outbox = Arc::new(OutboxDispatcher::default());
    let many_alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&many_outbox),
    ));
    for t in 0..40 {
        let tenant = format!("t-{t:02}");
        many_outbox.dispatch(&req(&tenant, "first")).unwrap();
    }
    // Add extra backlog on the earliest alphabetical tenant.
    for extra in 0..20 {
        many_outbox
            .dispatch(&req("t-00", &format!("extra-{extra}")))
            .unwrap();
    }
    let many_sink = Arc::new(ScriptedSink::new(vec![]));
    let many_dispatcher = super::LiveActionDispatcher::new(
        Arc::clone(&many_alerting),
        Arc::clone(&many_outbox),
        Arc::clone(&many_sink) as Arc<dyn super::ActionSink>,
        super::OutboxWorkerConfig {
            max_batch: 8,
            ..Default::default()
        },
    );
    for tick in 0..5 {
        let r = many_dispatcher.process_once(T0 + tick).await;
        assert_eq!(r.dispatched, 8);
    }
    let served: std::collections::BTreeSet<String> = many_sink
        .executed
        .lock()
        .unwrap()
        .iter()
        .map(|(t, _)| t.clone())
        .collect();
    assert_eq!(
        served.len(),
        40,
        "all 40 tenants must be served without alphabetical starvation"
    );

    // Unknown tenant outcomes must not materialise empty tenant state in AlertingService.
    let ghost_entry = super::OutboxEntry::pending(req("ghost-tenant", "g1"));
    let _ = many_alerting.record_outbox_outcome(&ghost_entry, T0);
    assert!(
        !many_alerting
            .tenants
            .lock()
            .unwrap()
            .contains_key("ghost-tenant"),
        "record_outbox_outcome must not create tenant state for unknown tenants"
    );
}

#[derive(Debug)]
struct SlowAndFastSink {
    slow_tenant: String,
    delay: std::time::Duration,
}

impl super::ActionSink for SlowAndFastSink {
    fn execute<'a>(
        &'a self,
        request: &'a ActionRequest,
    ) -> super::SinkFuture<'a, Result<String, super::SinkError>> {
        let is_slow = request.tenant_id == self.slow_tenant;
        let delay = self.delay;
        let id = request.action_id.clone();
        Box::pin(async move {
            if is_slow {
                tokio::time::sleep(delay).await;
            }
            Ok(format!("done:{id}"))
        })
    }
}

#[tokio::test]
async fn outbox_worker_bounds_hung_sinks_and_avoids_head_of_line_blocking() {
    let outbox = Arc::new(OutboxDispatcher::default());
    let alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&outbox),
    ));
    let mk = |tenant: &str, id: &str| ActionRequest {
        tenant_id: tenant.to_owned(),
        alert_id: format!("alert-{id}"),
        rule_id: "r1".to_owned(),
        action_id: id.to_owned(),
        spec: ActionSpec::Notify {
            channels: vec![],
            template: None,
        },
        host_id: None,
        process_key: None,
        sha256: None,
        identity: super::actions::SERVICE_IDENTITY,
        summary: json!({}),
    };
    outbox.dispatch(&mk("tenant-slow", "s1")).unwrap();
    outbox.dispatch(&mk("tenant-fast", "f1")).unwrap();

    let sink = Arc::new(SlowAndFastSink {
        slow_tenant: "tenant-slow".to_owned(),
        delay: std::time::Duration::from_secs(5),
    });
    let dispatcher = super::LiveActionDispatcher::new(
        Arc::clone(&alerting),
        Arc::clone(&outbox),
        sink,
        super::OutboxWorkerConfig {
            max_batch: 4,
            lease_secs: 2,
            action_timeout: std::time::Duration::from_millis(50),
            max_concurrency: 4,
            ..Default::default()
        },
    );
    assert!(dispatcher.effective_action_timeout() < std::time::Duration::from_secs(2));

    let report = dispatcher.process_once(T0).await;
    assert_eq!(report.claimed, 2);
    assert_eq!(report.dispatched, 1, "fast tenant completes in same batch");
    assert_eq!(
        report.failed, 1,
        "hung sink times out retryably well before lease_secs"
    );

    // Graceful shutdown cancels an in-flight hung sink promptly and releases its lease.
    let cancel_outbox = Arc::new(OutboxDispatcher::default());
    let cancel_alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&cancel_outbox),
    ));
    cancel_outbox.dispatch(&mk("tenant-slow", "s2")).unwrap();
    let cancel_dispatcher = Arc::new(super::LiveActionDispatcher::new(
        cancel_alerting,
        Arc::clone(&cancel_outbox),
        Arc::new(SlowAndFastSink {
            slow_tenant: "tenant-slow".to_owned(),
            delay: std::time::Duration::from_secs(10),
        }),
        super::OutboxWorkerConfig {
            lease_secs: 60,
            action_timeout: std::time::Duration::from_secs(10),
            ..Default::default()
        },
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn({
        let d = Arc::clone(&cancel_dispatcher);
        async move { d.process_once_with_shutdown(T0, Some(&rx)).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    tx.send(true).unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .expect("shutdown must cancel hung batch promptly")
        .expect("batch task must not panic");
    assert_eq!(
        cancel_outbox.counts().pending,
        1,
        "cancelled in-flight entry must release its lease back to Pending"
    );
}

#[tokio::test]
async fn outbox_worker_recovers_expired_leases_legacy_rows_and_shuts_down_gracefully() {
    let outbox = Arc::new(OutboxDispatcher::default());
    let alerting = Arc::new(AlertingService::with_outbox(
        EngineConfig::default(),
        GuardrailConfig::default(),
        Arc::clone(&outbox),
    ));

    // Legacy bare ActionRequest JSON row in `"alert_action"` loads as Pending.
    let legacy_req = ActionRequest {
        tenant_id: "t1".to_owned(),
        alert_id: "alert-legacy".to_owned(),
        rule_id: "r1".to_owned(),
        action_id: "a-legacy".to_owned(),
        spec: ActionSpec::Notify {
            channels: vec![],
            template: None,
        },
        host_id: None,
        process_key: None,
        sha256: None,
        identity: super::actions::SERVICE_IDENTITY,
        summary: json!({ "rule_id": "r1" }),
    };
    let legacy_bytes = serde_json::to_vec(&legacy_req).unwrap();
    outbox
        .parts()
        .pop()
        .unwrap()
        .objects
        .replace(vec![("1".to_owned(), Some(legacy_bytes))])
        .unwrap();
    assert_eq!(outbox.counts().pending, 1);

    // Claim under a 60s lease and abandon (simulating worker crash); must not
    // be re-claimed before T0 + 60, and must recover at T0 + 60.
    let claimed = outbox.claim_due(T0, 10, 60);
    assert_eq!(claimed.len(), 1);
    assert!(outbox.claim_due(T0 + 59, 10, 60).is_empty());

    let sink = Arc::new(ScriptedSink::new(vec![]));
    let dispatcher = Arc::new(super::LiveActionDispatcher::new(
        alerting,
        Arc::clone(&outbox),
        Arc::clone(&sink) as Arc<dyn super::ActionSink>,
        super::OutboxWorkerConfig {
            lease_secs: 60,
            ..Default::default()
        },
    ));

    // Spawn the background worker at T0 + 60 and verify it recovers the lease
    // and exits cleanly when shutdown is signalled.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(super::run_outbox_worker(
        Arc::clone(&dispatcher),
        std::time::Duration::from_millis(10),
        move || T0 + 60,
        shutdown_rx,
    ));

    for _ in 0..50 {
        if outbox.counts().dispatched == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(outbox.counts().dispatched, 1);
    assert_eq!(sink.executed.lock().unwrap().len(), 1);

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("worker must stop promptly on shutdown")
        .expect("worker task must not panic");
}
