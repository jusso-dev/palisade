//! `Decision` construction and stable JSON snapshots (`PALISADE_BLESS=1` regenerates).

use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::model::{
    ContainmentProfileRef, DenyOptions, Effects, ElevationAuth, ElevationCondition,
    ElevationDirective, EventSeverity, LogLevel, Notify, PolicyDocument, TokenProfileRef,
    TrustMode, TrustSourceDirective, Upload,
};

const TRACE: TraceId = TraceId([
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
]);

fn document(kind: &str, mandatory: bool, mut rule: Value) -> PolicyDocument {
    let object = rule.as_object_mut().unwrap();
    object.insert("id".into(), "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61".into());
    object.insert("name".into(), "Rule".into());
    object.entry("match").or_insert(json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}}));
    let json = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Snapshot", "revision": 42, "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "Set", "kind": kind, "mandatory": mandatory, "rules": [rule]}]
    });
    let doc = PolicyDocument::from_json(&json.to_string()).unwrap();
    doc.clone().validate().unwrap();
    doc
}

fn decide(doc: &PolicyDocument) -> Option<Decision> {
    let set = &doc.rule_sets[0];
    Decision::from_rule(&doc.policy, set, &set.rules[0], TRACE)
}

fn snapshot(name: &str, decision: &Decision) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots/decision")
        .join(format!("{name}.json"));
    let mut text = serde_json::to_string_pretty(decision).unwrap();
    text.push('\n');
    if std::env::var_os("PALISADE_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == text,
        "{} differs from the decision:\n{text}\nRegenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-policy decision::",
        path.display()
    );
}

#[test]
fn decision_snapshots() {
    let d = decide(&document(
        "allowlist",
        false,
        json!({"display_id": "R-000123", "action": {"type": "allow"}}),
    ))
    .unwrap();
    assert_eq!(
        (d.outcome(), d.would_have_been(), d.reason_code()),
        (
            Outcome::Allowed,
            Outcome::Allowed,
            ReasonCode::ExplicitAllow
        )
    );
    assert_eq!(
        (
            d.effects().log,
            d.effects().upload,
            d.effects().suppress_duplicates_secs
        ),
        (LogLevel::Summary, Upload::Batched, 86_400)
    );
    let r = d.matched_rule().unwrap();
    assert_eq!(
        (
            r.display_id.unwrap().to_string().as_str(),
            r.policy_revision
        ),
        ("R-000123", 42)
    );
    snapshot("allowed", &d);

    let d = decide(&document("containment", false, json!({
        "object_types": ["executable"],
        "action": {"type": "allow_contained", "profile_id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e80"}
    }))).unwrap();
    assert_eq!(
        (d.outcome(), d.action()),
        (Outcome::Allowed, ActionKind::AllowContained)
    );
    assert_eq!(
        d.directives().containment.as_ref().unwrap().profile_id,
        ContainmentProfileRef("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e80".parse().unwrap())
    );
    snapshot("allowed-contained", &d);

    let d = decide(&document("elevation", false, json!({
        "object_types": ["installer"],
        "action": {
            "type": "allow_elevated", "token_profile": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e81",
            "condition": "if_required", "reason_prompt": "Why do you need this?", "auth": "reauth"
        }
    }))).unwrap();
    let e = d.directives().elevation.as_ref().unwrap();
    assert_eq!(
        e.token_profile,
        TokenProfileRef("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e81".parse().unwrap())
    );
    assert_eq!(
        (e.condition, e.auth, d.effects().log, d.effects().upload),
        (
            ElevationCondition::IfRequired,
            ElevationAuth::Reauth,
            LogLevel::Always,
            Upload::Immediate
        )
    );
    snapshot("allowed-elevated", &d);

    let d = decide(&document("blocklist", false, json!({
        "object_types": ["executable", "script.powershell"],
        "action": {"type": "deny", "kill_running": true, "allow_request": true, "request_template": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e82"},
        "effects": {"notify": "custom", "notification_text": "{file} from {publisher} is blocked by {rule}.", "help_url": "https://help.example/blocked", "severity": "high", "tags": ["lolbin", "mitre:T1218.005"]}
    }))).unwrap();
    assert_eq!(
        (d.outcome(), d.reason_code()),
        (Outcome::Blocked, ReasonCode::ExplicitDeny)
    );
    assert!(d.directives().kill_running && d.directives().request.unwrap().template.is_some());
    assert_eq!(
        (
            d.effects().notify,
            d.effects().severity,
            d.effects().log,
            d.effects().upload,
            d.effects().suppress_duplicates_secs
        ),
        (
            Notify::Custom,
            EventSeverity::High,
            LogLevel::Always,
            Upload::Immediate,
            600
        )
    );
    snapshot("blocked", &d);

    let d = decide(&document(
        "blocklist",
        true,
        json!({"action": {"type": "deny"}}),
    ))
    .unwrap();
    assert_eq!(
        (
            d.outcome(),
            d.reason_code(),
            d.effects().notify,
            d.effects().severity
        ),
        (
            Outcome::Blocked,
            ReasonCode::MandatoryDeny,
            Notify::Default,
            EventSeverity::Medium
        )
    );
    snapshot("blocked-mandatory", &d);

    let d = Decision::implicit_deny(TRACE);
    assert_eq!(
        (
            d.outcome(),
            d.would_have_been(),
            d.action(),
            d.reason_code()
        ),
        (
            Outcome::Blocked,
            Outcome::Blocked,
            ActionKind::Deny,
            ReasonCode::ImplicitDenyUnknown
        )
    );
    assert!(
        d.matched_rule().is_none() && d.effects() == &Effects::default().resolve(ActionKind::Deny)
    );
    snapshot("blocked-implicit", &d);

    let d = decide(&document(
        "mixed",
        false,
        json!({"object_types": ["library"], "action": {"type": "ignore"}}),
    ))
    .unwrap();
    assert_eq!(
        (
            d.outcome(),
            d.reason_code(),
            d.effects().log,
            d.effects().upload,
            d.effects().suppress_duplicates_secs
        ),
        (
            Outcome::Ignored,
            ReasonCode::Exclusion,
            LogLevel::Never,
            Upload::LocalOnly,
            0
        )
    );
    snapshot("ignored", &d);
}

#[test]
fn non_terminal_directives_shape_and_stable_names() {
    for action in [
        json!({"type": "audit"}),
        json!({"type": "defer"}),
        json!({"type": "trust_source", "mode": "direct", "scope_paths": ["C:\\Apps"]}),
    ] {
        assert!(
            decide(&document(
                "mixed",
                false,
                json!({"object_types": ["installer"], "action": action})
            ))
            .is_none(),
            "{action}"
        );
    }
    assert!(
        decide(&document(
            "allowlist",
            false,
            json!({"enabled": false, "action": {"type": "allow"}})
        ))
        .is_none()
    );

    let d = Directives::of(&Action::AllowElevated(ElevationDirective {
        token_profile: TokenProfileRef("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e81".parse().unwrap()),
        condition: ElevationCondition::Always,
        reason_prompt: None,
        auth: ElevationAuth::None,
    }));
    assert_eq!(
        serde_json::to_value(&d).unwrap()["elevation"],
        json!({
            "token_profile": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e81", "condition": "always", "reason_prompt": null, "auth": "none"
        })
    );
    let doc = document(
        "trust",
        false,
        json!({"object_types": ["installer"], "action": {"type": "trust_source", "mode": "direct", "scope_paths": ["C:\\Apps"]}}),
    );
    let (set, rule) = (&doc.rule_sets[0], &doc.rule_sets[0].rules[0]);
    let Action::TrustSource(t) = &rule.action else {
        panic!("not a trust source")
    };
    let v = serde_json::to_value(TrustGrant::new(RuleRef::new(&doc.policy, set, rule), t)).unwrap();
    assert_eq!(
        (
            &v["tag_output"],
            &v["mode"],
            &v["scope_paths"],
            &v["rule"]["display_id"]
        ),
        (
            &json!(false),
            &json!("direct"),
            &json!(["C:\\Apps"]),
            &Value::Null
        )
    );

    let value = serde_json::to_value(Decision::implicit_deny(TRACE)).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut expected = [
        "outcome",
        "would_have_been",
        "action",
        "matched_rule",
        "overridden",
        "annotations",
        "mode",
        "learning_candidate",
        "directives",
        "effects",
        "reason_code",
        "scope_notes",
        "unknown",
        "trace_id",
    ];
    keys.sort_unstable();
    expected.sort_unstable();
    assert_eq!(keys, expected);
    assert!(
        value["matched_rule"].is_null()
            && value["unknown"].is_null()
            && value["trace_id"] == "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    );
    for key in [
        "containment",
        "elevation",
        "trust_sources",
        "kill_running",
        "request",
        "prompt",
    ] {
        assert!(value["directives"].get(key).is_some(), "{key}");
    }

    let as_strs = |vals: Vec<Value>| {
        vals.into_iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        as_strs(
            [
                Outcome::Allowed,
                Outcome::Blocked,
                Outcome::AllowedAudit,
                Outcome::AllowedOverride,
                Outcome::Ignored,
                Outcome::PendingUser
            ]
            .iter()
            .map(|o| serde_json::to_value(o).unwrap())
            .collect()
        ),
        [
            "allowed",
            "blocked",
            "allowed_audit",
            "allowed_override",
            "ignored",
            "pending_user"
        ]
    );
    assert_eq!(
        as_strs(
            [
                ReasonCode::ExplicitAllow,
                ReasonCode::ExplicitDeny,
                ReasonCode::MandatoryDeny,
                ReasonCode::ImplicitDenyUnknown,
                ReasonCode::AuditModeWouldBlock,
                ReasonCode::OverrideSession,
                ReasonCode::Exclusion,
                ReasonCode::UnknownRestricted,
                ReasonCode::UnknownPrompt,
                ReasonCode::UnknownDetected,
                ReasonCode::UnknownAllowed,
                ReasonCode::RestrictUnavailable,
                ReasonCode::SelfAllow,
            ]
            .iter()
            .map(|r| serde_json::to_value(r).unwrap())
            .collect()
        ),
        [
            "explicit_allow",
            "explicit_deny",
            "mandatory_deny",
            "implicit_deny_unknown",
            "audit_mode_would_block",
            "override_session",
            "exclusion",
            "unknown_restricted",
            "unknown_prompt",
            "unknown_detected",
            "unknown_allowed",
            "restrict_unavailable",
            "self_allow",
        ]
    );
    for text in ["R-000001", "R-123456789012", "R-000000"] {
        assert_eq!(DisplayId::parse(text).unwrap().to_string(), text);
    }
    for text in [
        "R-12345",
        "R-1234567890123",
        "r-000001",
        "R-00000a",
        "R-+12345",
        "000001",
    ] {
        assert!(DisplayId::parse(text).is_none(), "{text}");
    }

    fn assert_copy<T: Copy>() {}
    assert_copy::<RuleRef>();
    assert!(core::mem::size_of::<RuleRef>() <= 80);

    let d = Directives::of(&Action::Deny(DenyOptions {
        kill_running: false,
        allow_request: true,
        request_template: None,
        ..DenyOptions::default()
    }));
    assert_eq!(
        (d.request, d.kill_running),
        (Some(RequestDirective { template: None }), false)
    );
    assert_eq!(
        Directives::of(&Action::TrustSource(TrustSourceDirective {
            mode: TrustMode::Direct,
            scope_paths: vec!["C:\\A".to_owned()],
            tag_output: false
        })),
        Directives::default()
    );
    assert_eq!(Directives::of(&Action::Allow {}), Directives::default());
}
