use serde_json::{Value, json};

use super::*;
use palisade_core::ScriptKind;

const ID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70";

fn read(json: Value) -> Result<Action, String> {
    serde_json::from_value(json).map_err(|e| e.to_string())
}
fn id() -> Uuid7 {
    ID.parse().unwrap()
}

fn deny_full() -> Action {
    Action::Deny(DenyOptions {
        kill_running: true,
        allow_request: true,
        request_template: Some(RequestTemplateRef(id())),
        unknown_as: UnknownAs::Match,
        on_unparseable: UnknownAs::Match,
    })
}

#[test]
fn round_trip_option_keys_and_rejection_rules() {
    for (j, action) in [
        (json!({"type": "allow"}), Action::Allow {}),
        (json!({"type": "deny"}), Action::deny()),
        (
            json!({"type": "deny", "kill_running": true, "allow_request": true, "request_template": ID, "unknown_as": "match", "on_unparseable": "match"}),
            deny_full(),
        ),
        (json!({"type": "audit"}), Action::Audit {}),
        (
            json!({"type": "allow_contained", "profile_id": ID}),
            Action::AllowContained(ContainmentDirective {
                profile_id: ContainmentProfileRef(id()),
            }),
        ),
        (
            json!({"type": "allow_elevated", "token_profile": ID, "condition": "if_required"}),
            Action::AllowElevated(ElevationDirective {
                token_profile: TokenProfileRef(id()),
                condition: ElevationCondition::IfRequired,
                reason_prompt: None,
                auth: ElevationAuth::None,
            }),
        ),
        (
            json!({"type": "allow_elevated", "token_profile": ID, "condition": "always", "reason_prompt": "Why?", "auth": "mfa"}),
            Action::AllowElevated(ElevationDirective {
                token_profile: TokenProfileRef(id()),
                condition: ElevationCondition::Always,
                reason_prompt: Some("Why?".to_owned()),
                auth: ElevationAuth::Mfa,
            }),
        ),
        (
            json!({"type": "trust_source", "mode": "chained", "scope_paths": ["C:\\Apps\\"], "tag_output": true}),
            Action::TrustSource(TrustSourceDirective {
                mode: TrustMode::Chained,
                scope_paths: vec!["C:\\Apps\\".to_owned()],
                tag_output: true,
            }),
        ),
        (json!({"type": "ignore"}), Action::Ignore {}),
        (json!({"type": "defer"}), Action::Defer {}),
    ] {
        assert_eq!(
            (
                read(j.clone()).unwrap(),
                serde_json::to_value(&action).unwrap()
            ),
            (action, j)
        );
    }
    assert_eq!(
        read(json!({"profile_id": ID, "type": "allow_contained"}))
            .unwrap()
            .kind(),
        ActionKind::AllowContained
    );

    for action in [
        Action::Allow {},
        deny_full(),
        Action::Audit {},
        Action::AllowContained(ContainmentDirective {
            profile_id: ContainmentProfileRef(id()),
        }),
        Action::AllowElevated(ElevationDirective {
            token_profile: TokenProfileRef(id()),
            condition: ElevationCondition::Always,
            reason_prompt: Some("Why?".to_owned()),
            auth: ElevationAuth::Reauth,
        }),
        Action::TrustSource(TrustSourceDirective {
            mode: TrustMode::Direct,
            scope_paths: vec!["C:\\A".to_owned()],
            tag_output: true,
        }),
        Action::Ignore {},
        Action::Defer {},
    ] {
        let v = serde_json::to_value(&action).unwrap();
        let mut keys: Vec<&str> = v
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "type")
            .collect();
        let mut exp = action.kind().option_keys().to_vec();
        keys.sort_unstable();
        exp.sort_unstable();
        assert_eq!(
            (keys, &v["type"]),
            (exp, &Value::from(action.kind().as_str()))
        );
    }

    for (j, needle) in [
        (
            json!({"type": "allow", "kill_running": true}),
            "unknown field `kill_running`: action `allow` takes no options",
        ),
        (
            json!({"type": "deny", "profile_id": ID}),
            "unknown field `profile_id` for action `deny`, expected one of `kill_running`, `allow_request`, `request_template`, `unknown_as`, `on_unparseable`",
        ),
        (
            json!({"mode": "direct", "type": "deny"}),
            "unknown field `mode` for action `deny`",
        ),
        (
            json!({"type": "deny", "kil_running": true}),
            "unknown field `kil_running`",
        ),
        (
            json!({"type": "allow_contained"}),
            "missing field `profile_id`",
        ),
        (
            json!({"type": "allow_elevated", "condition": "always"}),
            "missing field `token_profile`",
        ),
        (
            json!({"type": "allow_elevated", "token_profile": ID}),
            "missing field `condition`",
        ),
        (
            json!({"type": "trust_source", "scope_paths": ["C:\\A"]}),
            "missing field `mode`",
        ),
        (
            json!({"type": "trust_source", "mode": "direct"}),
            "missing field `scope_paths`",
        ),
    ] {
        let e = read(j.clone()).unwrap_err();
        assert!(e.contains(needle), "{j}: {e}");
    }
    assert!(
        serde_json::from_str::<Action>(
            r#"{"type":"deny","kill_running":true,"kill_running":false}"#
        )
        .unwrap_err()
        .to_string()
        .contains("duplicate field `kill_running`")
    );
    assert_eq!(
        read(json!({"type": "deny", "request_template": null})).unwrap(),
        Action::deny()
    );
    assert!(
        matches!(read(json!({"type": "allow_elevated", "token_profile": ID, "condition": "always", "reason_prompt": null})).unwrap(), Action::AllowElevated(e) if e.reason_prompt.is_none())
    );
    for bad in [
        json!({"type": "deny", "kill_running": "yes"}),
        json!({"type": "deny", "kill_running": 1}),
        json!({"type": "allow_elevated", "token_profile": ID, "condition": "sometimes"}),
        json!({"type": "allow_elevated", "token_profile": ID, "condition": "always", "auth": "password"}),
        json!({"type": "trust_source", "mode": "transitive", "scope_paths": ["C:\\A"]}),
        json!({"type": "trust_source", "mode": "direct", "scope_paths": "C:\\A"}),
        json!({"type": "allow_contained", "profile_id": "01936B2E-8C4A-7B3D-9F21-0A1B2C3D4E70"}),
        json!({"type": "allow_contained", "profile_id": "00000000-0000-4000-8000-000000000000"}),
        json!({"type": "deny", "request_template": 7}),
        json!({"type": "deny", "kill_running": null}),
        json!({"type": "allow_contained", "profile_id": null}),
        json!({"type": "allow_elevated", "token_profile": ID, "condition": "always", "auth": null}),
        json!({"type": 1}),
        json!({"type": "Deny"}),
        json!({"type": "allow-contained"}),
        json!(["deny"]),
        json!("deny"),
        json!({}),
    ] {
        assert!(read(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn kind_properties_validity_matrices_and_arbitrary_coverage() {
    use ActionKind as A;
    use ObjectType as T;
    use RuleSetKind as K;
    for k in A::ALL {
        assert_eq!(
            (serde_json::to_value(k).unwrap(), k.to_string()),
            (Value::from(k.as_str()), k.as_str().to_owned())
        );
    }
    assert_eq!(
        A::ALL
            .into_iter()
            .filter(|k| k.is_terminal())
            .collect::<Vec<_>>(),
        [
            A::Allow,
            A::Deny,
            A::AllowContained,
            A::AllowElevated,
            A::Ignore
        ]
    );
    assert_eq!(
        A::ALL
            .into_iter()
            .filter(|k| k.permits())
            .collect::<Vec<_>>(),
        [A::Allow, A::AllowContained, A::AllowElevated]
    );
    assert_eq!(
        A::ALL
            .into_iter()
            .filter(|k| k.needs_identity())
            .collect::<Vec<_>>(),
        [
            A::Allow,
            A::AllowContained,
            A::AllowElevated,
            A::TrustSource,
            A::Ignore
        ]
    );

    let script = T::Script(ScriptKind::Powershell);
    let obj_cols = [
        T::Executable,
        T::Library,
        T::Driver,
        script,
        T::Installer,
        T::CompiledHtml,
        T::HtmlApplication,
        T::ControlPanelApplet,
        T::PackagedApp,
        T::Command,
        T::ComObject,
    ];
    for (k, row) in [
        (A::Allow, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        (A::Deny, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        (A::Audit, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
        (A::AllowContained, [1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]),
        (A::AllowElevated, [1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0]),
        (A::TrustSource, [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        (A::Ignore, [0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1]),
        (A::Defer, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]),
    ] {
        for (t, want) in obj_cols.iter().zip(row) {
            assert_eq!(k.valid_for_object_type(*t), want == 1, "{k} / {t}");
        }
    }
    for sk in ScriptKind::ALL {
        for a in A::ALL {
            assert_eq!(
                a.valid_for_object_type(T::Script(sk)),
                a.valid_for_object_type(script)
            );
        }
    }
    assert_eq!(
        obj_cols
            .iter()
            .map(|t| A::kill_running_valid_for(*t))
            .collect::<Vec<_>>(),
        [
            true, false, false, true, true, true, true, true, true, true, true
        ]
    );

    let rs_cols = [
        K::Allowlist,
        K::Blocklist,
        K::Baseline,
        K::Trust,
        K::Elevation,
        K::Containment,
        K::Mixed,
    ];
    for (k, row) in [
        (A::Allow, [1, 0, 1, 0, 0, 0, 1]),
        (A::Deny, [0, 1, 0, 0, 0, 0, 1]),
        (A::Audit, [1, 1, 1, 1, 1, 1, 1]),
        (A::AllowContained, [1, 0, 0, 0, 0, 1, 1]),
        (A::AllowElevated, [0, 0, 0, 0, 1, 0, 1]),
        (A::TrustSource, [0, 0, 0, 1, 0, 0, 1]),
        (A::Ignore, [0, 0, 0, 0, 0, 0, 1]),
        (A::Defer, [1, 1, 1, 1, 1, 1, 1]),
    ] {
        for (rs, want) in rs_cols.iter().zip(row) {
            assert_eq!(k.valid_in_rule_set(*rs), want == 1, "{k} / {rs:?}");
        }
    }

    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;
    let (mut runner, mut seen, mut effects) = (
        TestRunner::deterministic(),
        std::collections::BTreeSet::new(),
        false,
    );
    for _ in 0..2000 {
        let doc = crate::model::arbitrary::document()
            .new_tree(&mut runner)
            .unwrap()
            .current();
        for r in doc.rule_sets.iter().flat_map(|s| &s.rules) {
            seen.insert(r.action.kind());
            effects |= !r.effects.is_empty();
        }
        if seen.len() == A::ALL.len() && effects {
            return;
        }
    }
    panic!("only generated {seen:?}, effects: {effects}");
}
