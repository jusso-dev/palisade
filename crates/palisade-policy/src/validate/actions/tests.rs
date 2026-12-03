//! Validation of actions and effect flags (#34).

use serde_json::{Value, json};

use super::{help_url_problem, notification_text_problem, scope_path_key, scope_path_problem};
use crate::model::{ActionKind, PolicyDocument, RuleSetKind};
use crate::validate::{ErrorCode, Severity, ValidationError};

const RULE: &str = "/rule_sets/0/rules/0";
const ID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70";

fn doc(kind: &str, mandatory: bool, rule: &Value) -> PolicyDocument {
    let mut full = json!({
        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61", "name": "Rule",
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["a".repeat(64)]}}
    });
    for (k, v) in rule.as_object().unwrap() {
        full[k] = v.clone();
    }
    let j = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Actions", "revision": 1, "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "Set", "kind": kind, "mandatory": mandatory, "rules": [full]}]
    });
    PolicyDocument::from_json(&j.to_string()).unwrap()
}

fn findings(rule: &Value) -> Vec<(ErrorCode, String)> {
    findings_in("mixed", false, rule)
}

fn findings_in(kind: &str, mandatory: bool, rule: &Value) -> Vec<(ErrorCode, String)> {
    let all: Vec<ValidationError> = match doc(kind, mandatory, rule).validate() {
        Ok(v) => v.warnings().to_vec(),
        Err(e) => e,
    };
    all.into_iter()
        .map(|e| (e.code, e.path.replacen(RULE, "", 1)))
        .collect()
}

fn one(code: ErrorCode, path: &str) -> [(ErrorCode, String); 1] {
    [(code, path.to_owned())]
}
fn elevated() -> Value {
    json!({"type": "allow_elevated", "token_profile": ID, "condition": "always"})
}
fn trust(paths: &[&str]) -> Value {
    json!({"type": "trust_source", "mode": "direct", "scope_paths": paths})
}

#[test]
fn actions_rule_sets_object_types_and_options() {
    for (a, t) in [
        (json!({"type": "allow"}), json!([])),
        (json!({"type": "deny"}), json!([])),
        (json!({"type": "audit"}), json!([])),
        (json!({"type": "defer"}), json!([])),
        (
            json!({"type": "allow_contained", "profile_id": ID}),
            json!(["executable"]),
        ),
        (elevated(), json!(["executable", "script.batch"])),
        (trust(&["C:\\Apps\\"]), json!(["installer"])),
    ] {
        assert!(
            findings(&json!({"action": a, "object_types": t})).is_empty(),
            "{a}"
        );
    }
    for (kind, mand, rule, code, path) in [
        (
            "allowlist",
            false,
            json!({"action": {"type": "deny"}}),
            ErrorCode::ActionNotValidInRuleSet,
            "/action/type",
        ),
        (
            "blocklist",
            false,
            json!({"action": {"type": "allow"}}),
            ErrorCode::ActionNotValidInRuleSet,
            "/action/type",
        ),
        (
            "trust",
            false,
            json!({"action": elevated(), "object_types": ["executable"]}),
            ErrorCode::ActionNotValidInRuleSet,
            "/action/type",
        ),
        (
            "blocklist",
            true,
            json!({"action": {"type": "allow"}}),
            ErrorCode::MandatoryRuleNotDeny,
            "/action",
        ),
        (
            "mixed",
            false,
            json!({"action": {"type": "deny", "request_template": ID}}),
            ErrorCode::InvalidActionOption,
            "/action/request_template",
        ),
        (
            "mixed",
            false,
            json!({"action": {"type": "deny", "allow_request": true}, "effects": {"notify": "none"}}),
            ErrorCode::InvalidActionOption,
            "/action/allow_request",
        ),
        (
            "blocklist",
            true,
            json!({"action": {"type": "deny", "allow_request": true}}),
            ErrorCode::InvalidActionOption,
            "/action/allow_request",
        ),
    ] {
        assert_eq!(
            findings_in(kind, mand, &rule),
            one(code, path),
            "{kind} {rule}"
        );
    }
    assert!(
        findings(
            &json!({"action": {"type": "deny", "allow_request": true, "request_template": ID}})
        )
        .is_empty()
    );

    for kind in [
        "allowlist",
        "blocklist",
        "baseline",
        "trust",
        "elevation",
        "containment",
    ] {
        for a in ["audit", "defer"] {
            assert!(findings_in(kind, false, &json!({"action": {"type": a}})).is_empty());
        }
    }
    for kind in [
        RuleSetKind::Allowlist,
        RuleSetKind::Blocklist,
        RuleSetKind::Baseline,
        RuleSetKind::Trust,
        RuleSetKind::Elevation,
        RuleSetKind::Containment,
        RuleSetKind::Mixed,
    ] {
        assert!(
            ActionKind::ALL
                .into_iter()
                .filter(|a| !matches!(a, ActionKind::Audit | ActionKind::Defer))
                .any(|a| a.valid_in_rule_set(kind))
        );
    }

    assert_eq!(
        findings(
            &json!({"action": elevated(), "object_types": ["executable", "library", "driver"]})
        ),
        [
            (
                ErrorCode::ActionNotValidForObjectType,
                "/object_types/1".to_owned()
            ),
            (
                ErrorCode::ActionNotValidForObjectType,
                "/object_types/2".to_owned()
            )
        ]
    );
    let kill = json!({"type": "deny", "kill_running": true});
    for (r, path) in [
        (
            json!({"action": {"type": "allow_contained", "profile_id": ID}, "object_types": ["driver"]}),
            "/object_types/0",
        ),
        (
            json!({"action": trust(&["C:\\A"]), "object_types": ["script.powershell"]}),
            "/object_types/0",
        ),
        (json!({"action": elevated()}), "/object_types"),
        (json!({"action": trust(&["C:\\A"])}), "/object_types"),
        (
            json!({"action": {"type": "allow_contained", "profile_id": ID}}),
            "/object_types",
        ),
        (
            json!({"action": kill, "object_types": ["executable", "library"]}),
            "/action/kill_running",
        ),
        (json!({"action": kill}), "/action/kill_running"),
    ] {
        assert_eq!(
            findings(&r),
            one(ErrorCode::ActionNotValidForObjectType, path),
            "{r}"
        );
    }
    assert!(
        findings(&json!({"action": kill, "object_types": ["executable", "script.cmd"]})).is_empty()
    );

    // reason_prompt & scope_paths option limits.
    let over = "x".repeat(257);
    for bad in [
        "",
        " padded",
        "a\u{7}b",
        "two\nlines",
        "tab\there",
        "cr\rhere",
        "\u{202e}abc",
        &over,
    ] {
        let mut a = elevated();
        a["reason_prompt"] = bad.into();
        assert_eq!(
            findings(&json!({"action": a, "object_types": ["executable"]})),
            one(ErrorCode::InvalidActionOption, "/action/reason_prompt")
        );
    }
    let mut a = elevated();
    a["reason_prompt"] = "x".repeat(256).into();
    assert!(findings(&json!({"action": a, "object_types": ["executable"]})).is_empty());
    let many_s: Vec<String> = (0..33).map(|i| format!("C:\\P{i}")).collect();
    let many: Vec<&str> = many_s.iter().map(String::as_str).collect();
    for paths in [&[][..], &many[..]] {
        assert_eq!(
            findings(&json!({"action": trust(paths), "object_types": ["installer"]})),
            one(ErrorCode::InvalidActionOption, "/action/scope_paths")
        );
    }
    assert_eq!(
        findings(
            &json!({"action": trust(&["C:\\Apps", "relative\\path", "c:\\APPS\\"]), "object_types": ["installer"]})
        ),
        [
            (
                ErrorCode::InvalidActionOption,
                "/action/scope_paths/1".to_owned()
            ),
            (
                ErrorCode::InvalidActionOption,
                "/action/scope_paths/2".to_owned()
            )
        ]
    );
}

#[test]
fn scope_path_forms_keys_ignore_and_anchors() {
    for ok in [
        "C:\\",
        "C:\\Program Files\\Vendor",
        "d:\\apps\\",
        "\\\\server\\share",
        "\\\\server\\share\\apps\\",
        "%PROGRAMFILES%",
        "%PROGRAMFILES%\\Tools",
        "%ProgramFiles%\\Tools\\",
        "%windir%",
        "%TMP%\\Installers",
    ] {
        assert_eq!(scope_path_problem(ok), None, "{ok}");
    }
    for bad in [
        "",
        "C:",
        "C:relative",
        "relative\\path",
        "\\rooted",
        "C:/Apps",
        "C:\\Apps\\*",
        "C:\\Apps\\?",
        "C:\\Apps\\..\\Windows",
        "C:\\Apps\\.\\x",
        "C:\\Apps\\\\x",
        "\\\\?\\C:\\Apps",
        "\\\\.\\C:\\Apps",
        "\\\\server",
        "\\\\server\\",
        "\\\\\\share",
        "%%\\x",
        "%UNCLOSED\\x",
        "%BAD NAME%\\x",
        "%TEMP%x",
        "%PROGRAMFILES(X86)%\\Tools",
        "%TYPO%\\Apps",
        "%()%",
        "%123%",
        "C:\\Apps\\%TEMP%",
        "C:\\100%\\x",
        "%PROGRAMFILES%\\%WINDIR%",
        "C:\\a<b",
        "C:\\a>b",
        "C:\\a\"b",
        "C:\\a|b",
        "C:\\Apps\u{0}",
        "C:\\Apps.",
        "C:\\Apps \\x",
        "C:\\Apps\\file.txt:stream",
        "\\\\server\\share.\\x",
        "C:\\\u{202e}exe.txt",
    ] {
        assert!(scope_path_problem(bad).is_some(), "{bad:?}");
    }
    assert!(scope_path_problem(&format!("C:\\{}", "a".repeat(1021))).is_none());
    assert!(scope_path_problem(&format!("C:\\{}", "a".repeat(1022))).is_some());
    for (a, b) in [
        ("C:\\Apps", "C:\\Apps\\"),
        ("C:\\Apps", "c:\\APPS"),
        ("%PROGRAMFILES%", "%programfiles%\\"),
        ("C:\\Caf\u{e9}", "C:\\Cafe\u{301}"),
        ("C:\\\u{e9}", "C:\\\u{c9}"),
        ("C:\\\u{1f80}", "C:\\\u{1f88}"),
        ("%TMP%\\Installers", "%temp%\\installers\\"),
    ] {
        assert_eq!(scope_path_key(a), scope_path_key(b), "{a} / {b}");
    }
    for (a, b) in [
        ("C:\\", "C:"),
        ("C:\\Apps", "C:\\Apps2"),
        ("C:\\\u{df}", "C:\\\u{1e9e}"),
        ("C:\\a\u{131}", "C:\\aI"),
        ("C:\\\u{17f}etup", "C:\\SETUP"),
    ] {
        assert_ne!(scope_path_key(a), scope_path_key(b), "{a} / {b}");
    }
    assert_eq!(scope_path_key("C:\\"), "C:\\");

    // Ignore & identity anchors.
    assert_eq!(
        findings(
            &json!({"action": {"type": "ignore"}, "object_types": ["library", "script.python"]})
        ),
        one(ErrorCode::ExclusionNeedsPermission, "/action")
    );
    assert_eq!(
        ErrorCode::ExclusionNeedsPermission.severity(),
        Severity::Warning
    );
    assert!(
        doc(
            "mixed",
            false,
            &json!({"action": {"type": "ignore"}, "object_types": ["library"]})
        )
        .validate()
        .is_ok()
    );
    assert_eq!(
        findings(&json!({"action": {"type": "ignore"}, "object_types": ["executable"]})),
        [
            (
                ErrorCode::ActionNotValidForObjectType,
                "/object_types/0".to_owned()
            ),
            (ErrorCode::ExclusionNeedsPermission, "/action".to_owned())
        ]
    );
    assert_eq!(
        findings(&json!({"action": {"type": "ignore"}}))[0],
        (
            ErrorCode::ActionNotValidForObjectType,
            "/object_types".to_owned()
        )
    );
    assert_eq!(
        findings_in(
            "allowlist",
            false,
            &json!({"action": {"type": "ignore"}, "object_types": ["library"]})
        )[0],
        (
            ErrorCode::ActionNotValidInRuleSet,
            "/action/type".to_owned()
        )
    );

    let neg = json!({"not": {"criterion": {"field": "path.extension", "operator": "equals", "values": ["exe"]}}});
    let sha1 = json!({"criterion": {"field": "hash.sha1", "operator": "equals", "values": ["a".repeat(40)]}});
    for (a, ty) in [
        (
            json!({"type": "allow_contained", "profile_id": ID}),
            "executable",
        ),
        (elevated(), "executable"),
        (trust(&["C:\\A"]), "installer"),
        (json!({"type": "ignore"}), "library"),
    ] {
        assert!(
            findings(&json!({"action": a, "object_types": [ty], "match": neg}))
                .contains(&(ErrorCode::NoIdentityAnchor, "/match".to_owned()))
        );
        assert!(
            findings(&json!({"action": a, "object_types": [ty], "match": sha1}))
                .contains(&(ErrorCode::WeakHashOnlyAllow, "/match".to_owned()))
        );
    }
    for a in ["deny", "audit", "defer"] {
        assert!(findings(&json!({"action": {"type": a}, "match": sha1})).is_empty());
        assert_eq!(
            findings(&json!({"action": {"type": a}, "match": neg})),
            one(ErrorCode::NegationOnly, "/match")
        );
    }
}

#[test]
fn logging_notifications_tags_effects_and_urls() {
    for (a, t) in [
        (json!({"type": "deny"}), json!([])),
        (json!({"type": "audit"}), json!([])),
        (elevated(), json!(["executable"])),
        (trust(&["C:\\Apps"]), json!(["installer"])),
    ] {
        for log in ["never", "summary"] {
            assert_eq!(
                findings(&json!({"action": a, "object_types": t, "effects": {"log": log}})),
                one(ErrorCode::LogLevelNotAllowed, "/effects/log")
            );
        }
        for log in ["always", "sampled"] {
            assert!(
                findings(&json!({"action": a, "object_types": t, "effects": {"log": log}}))
                    .is_empty()
            );
        }
    }
    assert!(
        findings(&json!({"action": {"type": "allow"}, "effects": {"log": "never"}})).is_empty()
    );

    let dfx = |fx: Value| findings(&json!({"action": {"type": "deny"}, "effects": fx}));
    for (fx, code, path) in [
        (
            json!({"notify": "custom"}),
            ErrorCode::InvalidNotification,
            "/effects/notify",
        ),
        (
            json!({"notification_text": "Blocked"}),
            ErrorCode::InvalidNotification,
            "/effects/notification_text",
        ),
        (
            json!({"notify": "custom", "notification_text": "Hi {name}"}),
            ErrorCode::InvalidNotification,
            "/effects/notification_text",
        ),
        (
            json!({"notify": "none", "help_url": "https://help.example"}),
            ErrorCode::InvalidNotification,
            "/effects/help_url",
        ),
        (
            json!({"help_url": "http://help.example"}),
            ErrorCode::InvalidNotification,
            "/effects/help_url",
        ),
        (
            json!({"tags": ["lolbin", "lolbin"]}),
            ErrorCode::InvalidTag,
            "/effects/tags/1",
        ),
        (
            json!({"tags": [" padded"]}),
            ErrorCode::InvalidTag,
            "/effects/tags/0",
        ),
        (
            json!({"tags": (0..65).map(|i| format!("t{i}")).collect::<Vec<_>>()}),
            ErrorCode::InvalidTag,
            "/effects/tags",
        ),
        (
            json!({"suppress_duplicates_secs": 604_801}),
            ErrorCode::InvalidEffect,
            "/effects/suppress_duplicates_secs",
        ),
    ] {
        assert_eq!(dfx(fx), one(code, path));
    }
    assert!(dfx(json!({"notify": "custom", "notification_text": "{file} ({hash}) by {publisher} was blocked for {user} by {rule}. {{literal}}", "help_url": "https://help.example/a?b=c#d"})).is_empty());
    assert!(dfx(json!({"suppress_duplicates_secs": 0, "tags": ["mitre:T1218.005"], "severity": "critical", "upload": "local_only"})).is_empty());
    assert_eq!(
        findings(
            &json!({"action": {"type": "allow"}, "effects": {"help_url": "https://help.example"}})
        ),
        one(ErrorCode::InvalidNotification, "/effects/help_url")
    );
    assert_eq!(
        findings(&json!({"action": {"type": "defer"}, "effects": {"severity": "high"}})),
        one(ErrorCode::EffectsNotApplicable, "/effects")
    );
    assert!(findings(&json!({"action": {"type": "ignore"}, "object_types": ["library"], "effects": {"tags": ["x"]}})).contains(&(ErrorCode::EffectsNotApplicable, "/effects".to_owned())));

    let (ok2048, bad2049) = ("x".repeat(2048), "x".repeat(2049));
    for ok in [
        "Blocked.",
        "{file}",
        "{{}}",
        "Line one\nLine two\tTabbed",
        "{{file}} is literal",
        &ok2048,
    ] {
        assert_eq!(notification_text_problem(ok), None);
    }
    for bad in [
        "",
        "   ",
        "{",
        "}",
        "{file",
        "{ file }",
        "{FILE}",
        "{unknown}",
        "{{file}",
        "{fi{le}",
        "a\u{7}b",
        "\u{202e}",
        &bad2049,
    ] {
        assert!(notification_text_problem(bad).is_some());
    }
    for ok in [
        "https://h",
        "https://help.example:8443/a/b?c=d#e",
        "https://xn--bcher-kva.example/",
        "https://help.example./",
        "https://[2001:db8::1]/",
        "https://[2001:db8::1]:443/x",
        "https://[::1]/",
        "https://[::ffff:192.0.2.1]/",
        "https://h:1",
        "https://h:65535",
    ] {
        assert_eq!(help_url_problem(ok), None, "{ok}");
    }
    for bad in [
        "http://help.example",
        "https://",
        "https:///path",
        "https://:443/",
        "https://user@help.example/",
        "https://user:pw@help.example/",
        "https://help.example/a b",
        "https://h\u{e9}lp.example/",
        "javascript:alert(1)",
        "HTTPS://help.example",
        "https://\\",
        "https://\\evil.example",
        "https://a.example\\b",
        "https://\"",
        "https://<script>",
        "https://h/a{b}",
        "https://h/a|b",
        "https://h/a^b",
        "https://h/a`b",
        "https://[]/",
        "https://[evil.example]/",
        "https://[:]/",
        "https://[:::]/",
        "https://[...:]/",
        "https://[1:2]/",
        "https://[12345::1]/",
        "https://[::ffff:999.999.999.999]/",
        "https://[2001:db8::1/",
        "https://[2001:db8::1]x/",
        "https://host:notaport/",
        "https://host:/",
        "https://host:0/",
        "https://host:65536/",
        "https://host:1:2/",
        "https://-host/",
        "https://host-/",
        "https://a..b/",
        "https://under_score/",
    ] {
        assert!(help_url_problem(bad).is_some(), "{bad}");
    }
    assert!(help_url_problem(&format!("https://h/{}", "a".repeat(2038))).is_none());
    assert!(help_url_problem(&format!("https://h/{}", "a".repeat(2039))).is_some());
}
