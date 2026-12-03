//! Validation of scopes (#38).

use serde_json::{Value, json};

use crate::model::PolicyDocument;
use crate::validate::{ErrorCode, ValidationError};

const SET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60";

fn rule(action: Value, scope: Value) -> Value {
    json!({
        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61", "name": "Rule",
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}},
        "action": action, "scope": scope,
    })
}

fn doc(rules: Vec<Value>, policy_extra: Value) -> PolicyDocument {
    let mut j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Scopes", "revision": 1, "mode": "enforce", "rule_sets": [SET]},
        "rule_sets": [{"id": SET, "name": "Set", "kind": "mixed", "rules": rules}]
    });
    for (k, v) in policy_extra.as_object().unwrap() {
        j["policy"][k] = v.clone();
    }
    PolicyDocument::from_json(&j.to_string()).unwrap()
}

fn codes(d: PolicyDocument) -> Vec<(ErrorCode, String)> {
    match d.validate() {
        Ok(v) => v
            .warnings()
            .iter()
            .map(|e: &ValidationError| (e.code, e.path.clone()))
            .collect(),
        Err(e) => e.into_iter().map(|e| (e.code, e.path)).collect(),
    }
}

fn rule_codes(action: &str, scope: Value) -> Vec<(ErrorCode, String)> {
    codes(doc(vec![rule(json!({"type": action}), scope)], json!({})))
}

fn short(action: &str, scope: Value) -> Vec<String> {
    rule_codes(action, scope)
        .into_iter()
        .map(|(c, p)| {
            format!(
                "{} {}",
                c.as_str(),
                p.trim_start_matches("/rule_sets/0/rules/0/scope/")
            )
        })
        .collect()
}

fn pattern(list: &str, negate: bool) -> Value {
    json!({"principals": {list: [{"user_pattern": "*\\svc_*"}]}, "negate": negate})
}

#[test]
fn user_patterns_assignment_scopes_and_list_limits() {
    for (name, list, neg, rej) in [
        ("allow", "include", false, true),
        ("allow", "exclude", false, false),
        ("allow", "include", true, false),
        ("allow", "exclude", true, true),
        ("deny", "include", false, false),
        ("deny", "exclude", false, true),
        ("deny", "include", true, true),
        ("deny", "exclude", true, false),
        ("audit", "include", false, false),
        ("audit", "exclude", true, false),
    ] {
        let want = if rej {
            vec![(
                ErrorCode::UserPatternNotAllowed,
                format!("/rule_sets/0/rules/0/scope/principals/{list}/0"),
            )]
        } else {
            vec![]
        };
        assert_eq!(
            rule_codes(name, pattern(list, neg)),
            want,
            "{name} {list} negate={neg}"
        );
    }

    let allow = rule(json!({"type": "allow"}), json!({}));
    assert_eq!(
        codes(doc(
            vec![allow.clone()],
            json!({"scope": pattern("include", false), "rule_set_scopes": [{"rule_set": SET, "scopes": [pattern("include", false)]}]})
        )),
        [
            (
                ErrorCode::UserPatternNotAllowed,
                "/policy/scope/principals/include/0".to_owned()
            ),
            (
                ErrorCode::UserPatternNotAllowed,
                "/policy/rule_set_scopes/0/scopes/0/principals/include/0".to_owned()
            )
        ]
    );
    assert_eq!(
        codes(doc(vec![], json!({"scope": pattern("include", false)}))),
        [(
            ErrorCode::UserPatternNotAllowed,
            "/policy/scope/principals/include/0".to_owned()
        )]
    );
    assert!(
        codes(doc(
            vec![],
            json!({"scope": {"max_instances_per_session": 2}})
        ))
        .is_empty()
    );
    let mut disabled = allow.clone();
    disabled["enabled"] = false.into();
    assert_eq!(
        codes(doc(
            vec![disabled.clone()],
            json!({"scope": pattern("include", false)})
        ))
        .len(),
        1
    );
    assert!(codes(doc(vec![disabled], json!({"rule_set_scopes": [{"rule_set": SET, "scopes": [{"max_instances_per_session": 2}]}]}))).is_empty());
    assert_eq!(
        codes(doc(
            vec![allow],
            json!({"rule_set_scopes": [{"rule_set": SET, "scopes": [{}]}, {"rule_set": SET, "scopes": []}]})
        )),
        [
            (
                ErrorCode::DuplicateRuleSetRef,
                "/policy/rule_set_scopes/1/rule_set".to_owned()
            ),
            (
                ErrorCode::InvalidScope,
                "/policy/rule_set_scopes/1/scopes".to_owned()
            )
        ]
    );

    let tags = |n| {
        (0..n)
            .map(|i| json!({"tag": format!("t{i}")}))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rule_codes("deny", json!({"devices": {"exclude": tags(1001)}})),
        [(
            ErrorCode::InvalidScope,
            "/rule_sets/0/rules/0/scope/devices/exclude".to_owned()
        )]
    );
    assert!(rule_codes("deny", json!({"devices": {"exclude": tags(1000)}})).is_empty());
}

#[test]
fn values_schedules_profiles_options_cache_and_pins() {
    assert_eq!(
        short(
            "deny",
            json!({
                "principals": {"include": [{"sid": "S-1-5-x"}, {"cloud_group": {"tenant_id": "nope", "object_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e"}}, {"local_group": " Users"}, {"directory_group": {"sid": "S-1-5-21-1-2-3-1105", "name": "Finance"}}]},
                "devices": {"include": [{"ou": {"dn": "Finance"}}, {"ou": {"dn": "OU=Fin\u{202e}ance,DC=corp,DC=example"}}, {"ou": {"dn": " OU=Finance,DC=corp"}}, {"hostname_pattern": ""}, {"directory_computer_group": "S-1-5-21-1-2-3-4001"}]},
                "network": {"include": [{"range": "10.0.0.9-10.0.0.1"}, {"gateway_mac": "00-11-22"}, {"dns_suffix": "corp..example"}, {"cidr": "2001:db8::/32"}]},
                "sessions": {"types": ["rdp", "rdp"], "client": {"ip": ["10.0.0.0/33"], "hostname": ["THIN-*"]}}
            })
        ),
        [
            "invalid_scope principals/include/0",
            "invalid_scope principals/include/1",
            "invalid_scope principals/include/2",
            "invalid_scope devices/include/0",
            "invalid_scope devices/include/1",
            "invalid_scope devices/include/2",
            "invalid_scope devices/include/3",
            "invalid_scope network/include/0",
            "invalid_scope network/include/1",
            "invalid_scope network/include/2",
            "invalid_scope sessions/types/1",
            "invalid_scope sessions/client/ip/0",
        ]
    );

    let named = |name: String| json!({"principals": {"include": [{"directory_group": {"sid": "S-1-5-21-1-2-3-1105", "name": name}}]}});
    assert!(rule_codes("deny", named("é".repeat(128))).is_empty());
    for bad in ["x".repeat(129), "Fin\u{202e}ance".to_owned()] {
        let f = rule_codes("deny", named(bad));
        assert_eq!((f.len(), f[0].0), (1, ErrorCode::InvalidScope));
    }

    assert_eq!(
        short(
            "allow",
            json!({
                "schedule": {
                    "windows": [{"days": [], "start": "09:00", "end": "17:00"}, {"days": ["mon"], "start": "24:00", "duration_mins": 60}, {"days": ["mon"], "start": "09:00"}, {"days": ["mon"], "start": "09:00", "duration_mins": 10081}],
                    "dates": [{"from": "2026-02-01", "to": "2026-01-01"}], "grace_secs": 60
                },
                "schedule_set": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e72"}
            })
        ),
        [
            "invalid_scope schedule_set",
            "invalid_schedule schedule/windows/0/days",
            "invalid_schedule schedule/windows/1/start",
            "invalid_schedule schedule/windows/2",
            "invalid_schedule schedule/windows/3",
            "invalid_schedule schedule/dates/0/to",
            "invalid_schedule schedule/grace_secs",
        ]
    );
    for extra in [
        json!({"negate": true}),
        json!({"combine": "any", "principals": {"include": [{"sid": "S-1-5-32-544"}]}}),
    ] {
        let mut s = json!({"schedule": {"windows": [{"days": ["mon"], "start": "09:00", "end": "17:00"}], "on_window_close": "warn"}});
        for (k, v) in extra.as_object().unwrap() {
            s[k] = v.clone();
        }
        assert_eq!(
            rule_codes("allow", s),
            [(
                ErrorCode::InvalidSchedule,
                "/rule_sets/0/rules/0/scope/schedule/on_window_close".to_owned()
            )]
        );
    }

    assert_eq!(
        codes(doc(
            vec![rule(
                json!({"type": "deny"}),
                json!({"network": {"include": [{"location_profile": "CORP"}]}})
            )],
            json!({"location_profiles": [{"name": "corp", "all": [{"server_reachable": true}]}, {"name": "Corp", "all": [{"location_profile": "corp"}]}, {"name": "bad name", "all": []}]}),
        )),
        [
            (
                ErrorCode::DuplicateId,
                "/policy/location_profiles/1/name".to_owned()
            ),
            (
                ErrorCode::InvalidScope,
                "/policy/location_profiles/1/all/0".to_owned()
            ),
            (
                ErrorCode::InvalidScope,
                "/policy/location_profiles/2/name".to_owned()
            ),
            (
                ErrorCode::InvalidScope,
                "/policy/location_profiles/2/all".to_owned()
            ),
        ]
    );

    let f = codes(doc(
        vec![rule(
            json!({"type": "trust_source", "mode": "direct", "scope_paths": ["C:\\Apps"]}),
            json!({"max_instances_per_session": 3, "negate": true}),
        )],
        json!({}),
    ));
    assert!(f.contains(&(
        ErrorCode::InvalidScope,
        "/rule_sets/0/rules/0/scope/max_instances_per_session".to_owned()
    )));
    assert!(f.contains(&(
        ErrorCode::InvalidScope,
        "/rule_sets/0/rules/0/scope/negate".to_owned()
    )));

    for (secs, ok) in [(3599, false), (3600, true), (86_400, true), (86_401, false)] {
        assert_eq!(
            codes(doc(
                vec![],
                json!({"settings": {"group_cache_max_age_secs": secs}})
            ))
            .is_empty(),
            ok,
            "{secs}"
        );
    }
    let with_pin = |pin: Value| {
        serde_json::from_value::<crate::scope::PrincipalRef>(
            json!({"principal_set": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70", "pin": pin}}),
        )
    };
    assert!(with_pin("latest".into()).is_ok() && with_pin(3.into()).is_ok());
    for bad in [json!(0), json!(-1), json!("v3"), json!(1.5)] {
        assert!(with_pin(bad).is_err());
    }
    assert_eq!(
        serde_json::to_value(with_pin(7.into()).unwrap()).unwrap()["principal_set"]["pin"],
        json!(7)
    );
}
