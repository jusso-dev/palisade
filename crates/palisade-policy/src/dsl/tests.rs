use proptest::prelude::*;

use super::*;
use crate::model::{Action, AdvancedValue, arbitrary};
use crate::validate::ErrorCode;
use YamlErrorKind as K;

const MINIMAL: &str = "\
schema_version: 1.0.0
policy:
  id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f
  name: Minimal
  revision: 1
  mode: audit
";

const BASELINE_JSON: &str = include_str!("../../tests/fixtures/valid/workstation-baseline.json");

fn minimal_with(extra: &str) -> String {
    format!("{MINIMAL}{extra}")
}
fn desc(val: &str) -> String {
    minimal_with(&format!("  description: {val}\n"))
}
fn rev(val: &str) -> String {
    MINIMAL.replace("revision: 1", &format!("revision: {val}"))
}

fn with_rule_yaml(match_expr: &str, action: &str) -> String {
    format!(
        "{MINIMAL}  rule_sets: [01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60]\nrule_sets:\n  - id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60\n    name: Set\n    kind: mixed\n    rules:\n      - id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61\n        name: R\n        match: {match_expr}\n        action: {action}\n"
    )
}
fn with_action(action: &str) -> String {
    with_rule_yaml(
        "{criterion: {field: path.extension, operator: equals, values: [ps1]}}",
        action,
    )
}

fn err(input: &str) -> YamlError {
    from_str(input).unwrap_err()
}
fn err_all(input: &str) -> YamlError {
    from_str_all(input, &Limits::DEFAULT).unwrap_err()
}
fn jval(input: &str) -> Result<serde_json::Value, YamlError> {
    to_json_value(input, &Limits::DEFAULT)
}
fn at(e: &YamlError) -> (usize, usize) {
    let l = e.location().unwrap();
    (l.line, l.column)
}
fn assert_err_at(input: &str, kind: K, loc: (usize, usize)) -> YamlError {
    let e = err(input);
    assert_eq!((e.kind(), at(&e)), (kind, loc), "{input:?}: {e}");
    e
}
fn assert_fast<R>(max_secs: u64, f: impl FnOnce() -> R) -> R {
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let started = std::time::Instant::now();
    let res = f();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(max_secs),
        "took {:?}",
        started.elapsed()
    );
    res
}

#[test]
fn basic_yaml_json_bom_crlf_and_null_equivalence() {
    let min_json = PolicyDocument::from_json(r#"{"schema_version":"1.0.0","policy":{"id":"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f","name":"Minimal","revision":1,"mode":"audit"}}"#).unwrap();
    assert_eq!(PolicyDocument::from_yaml(MINIMAL).unwrap(), min_json);
    assert_eq!(
        PolicyDocument::from_yaml(BASELINE_JSON).unwrap(),
        PolicyDocument::from_json(BASELINE_JSON).unwrap()
    );
    assert!(from_str(&format!("\u{feff}{MINIMAL}")).is_ok());

    assert_err_at(
        &minimal_with("  colour: red\n").replace('\n', "\r\n"),
        K::Mismatch,
        (7, 3),
    );
    assert_eq!(
        PolicyDocument::from_yaml(&MINIMAL.replace('\n', "\r\n")).unwrap(),
        min_json
    );

    for null in ["null", "~", "", "Null", "NULL"] {
        assert_eq!(
            PolicyDocument::from_yaml(&desc(null)).unwrap_or_else(|e| panic!("{null:?}: {e}")),
            min_json
        );
    }
    assert_eq!(
        jval(BASELINE_JSON).unwrap(),
        serde_json::from_str::<serde_json::Value>(BASELINE_JSON).unwrap()
    );
    assert_eq!(
        jval("a: [1, -2, 0.5, true, null, x]\n").unwrap(),
        serde_json::json!({"a": [1, -2, 0.5, true, null, "x"]})
    );
}

#[test]
fn unsupported_features_anchors_tags_directives_and_streams() {
    for (input, loc) in [
        ("a: &x 1\nb: *x\n", (1, 7)),
        ("&x a: 1\n", (1, 4)),
        ("a: !!str 1\n", (1, 10)),
        ("a: !local x\n", (1, 11)),
        ("--- !!map\na: 1\n", (2, 1)),
        ("a: 1\n<<: {b: 2}\n", (2, 1)),
        ("{\"a\": [&x 1]}\n", (1, 11)),
    ] {
        assert_err_at(input, K::UnsupportedFeature, loc);
    }
    assert!(from_str("a: *x\n").is_err());

    // Billion laughs rejected at first anchor.
    let mut laughs = String::from("l0: &l0 [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
    for i in 1..10 {
        laughs.push_str(&format!(
            "l{i}: &l{i} [{}]\n",
            vec![format!("*l{}", i - 1); 9].join(", ")
        ));
    }
    assert_err_at(&laughs, K::UnsupportedFeature, (1, 9));

    // Directives: only %YAML 1.2 allowed, checked before every document only.
    assert!(from_str(&format!("%YAML 1.2\n---\n{MINIMAL}")).is_ok());
    assert!(from_str(&format!("# c\n%YAML 1.2 # c\n---\n{MINIMAL}")).is_ok());
    for input in [
        format!("%YAML 1.1\n---\n{MINIMAL}"),
        format!("%TAG !e! tag:example.org,2026:\n---\n{MINIMAL}"),
    ] {
        assert_err_at(&input, K::UnsupportedFeature, (1, 1));
    }
    let long = "\u{e9}".repeat(50);
    for (input, line) in [
        (format!("{MINIMAL}...\n%YAML 1.1\n---\n{MINIMAL}"), 8),
        (
            format!("{MINIMAL}...\n# note\n%TAG ! tag:example.org,2026:\n---\n{MINIMAL}"),
            9,
        ),
        (format!("%FOO bar\n---\n{MINIMAL}"), 1),
        (
            format!("{MINIMAL}  description: |\n    {long}\n...\n%YAML 1.1\n---\n{MINIMAL}"),
            10,
        ),
        (
            format!("{MINIMAL}  description: |\n    {long}\n...\r\n%TAG ! x:\r\n---\n{MINIMAL}"),
            10,
        ),
        (
            format!("{MINIMAL}  description: |\n    {long}\n...\n\n%FOO\n--- {MINIMAL}"),
            11,
        ),
    ] {
        let e = err_all(&input);
        assert_eq!(
            (e.kind(), at(&e)),
            (K::UnsupportedFeature, (line, 1)),
            "{input:?}: {e}"
        );
    }
    let mut roots = Vec::new();
    parse::parse(
        &format!("a: |\n  {long}\n--- \"x\n%not a directive\n y\"\n"),
        &Limits::DEFAULT,
        false,
        |r| {
            roots.push(r);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        (roots.len(), &roots[1].value),
        (2, &parse::Value::Str("x %not a directive y".into()))
    );
    assert_eq!(
        jval("--- |\n%not a directive\n").unwrap(),
        serde_json::json!("%not a directive\n")
    );

    for tail in ["\n%", "\n...\n%YAML 1.1\n---\na: 1\n"] {
        let e = err(&format!("{}x{tail}", "- ".repeat(200_000)));
        assert_eq!((e.kind(), at(&e).0), (K::LimitExceeded, 1));
    }

    // Empty, single-document, and multi-document stream order.
    for input in ["", "# only a comment\n", "\u{feff}"] {
        assert_eq!(err(input).kind(), K::Syntax, "{input:?}");
    }
    let two = format!("{MINIMAL}---\n{MINIMAL}");
    assert_err_at(&two, K::UnsupportedFeature, (7, 1));
    let all = from_str_all(&two, &Limits::DEFAULT).unwrap();
    assert_eq!((all.len(), all[0].document()), (2, all[1].document()));
    assert_eq!(
        at(&err_all(&format!(
            "{MINIMAL}---\n{}",
            minimal_with("  colour: red\n")
        ))),
        (14, 3)
    );

    for (input, kind, line) in [
        ("a: 1\n---\na: [\n".into(), K::MissingSchemaVersion, 1),
        (format!("{MINIMAL}---\na: [\n"), K::Syntax, 9),
        (format!("{MINIMAL}---\na: &x 1\n"), K::UnsupportedFeature, 8),
        (format!("a: 1\n---\n{MINIMAL}"), K::MissingSchemaVersion, 1),
    ] {
        let e = err_all(&input);
        assert_eq!((e.kind(), at(&e).0), (kind, line), "{input:?}: {e}");
    }
    let e = err(&format!("{MINIMAL}---\na: [\n"));
    assert_eq!((e.kind(), at(&e).0), (K::UnsupportedFeature, 7));
    let e = err(&format!("a: 1\n---\n{MINIMAL}"));
    assert_eq!((e.kind(), at(&e).0), (K::MissingSchemaVersion, 1));
}

#[test]
fn duplicate_keys_unknown_fields_schema_version_and_syntax_locations() {
    for (input, loc) in [
        (minimal_with("  name: Again\n"), (7, 3)),
        (minimal_with("  \"name\": Again\n"), (7, 3)),
        ("{\"a\": 1, \"a\": 2}".into(), (1, 10)),
        (
            minimal_with(
                "  settings:\n    advanced:\n      a.b: 1\n      a.b: 2\n    allow_unknown_advanced: true\n",
            ),
            (10, 7),
        ),
    ] {
        assert!(
            assert_err_at(&input, K::DuplicateKey, loc)
                .message()
                .contains("first used at line")
        );
    }

    let e = assert_err_at(&minimal_with("  colour: red\n"), K::Mismatch, (7, 3));
    assert!(
        e.pointer() == Some("/policy/colour") && e.message().contains("unknown field `colour`")
    );
    assert_eq!(
        e.to_string(),
        format!(
            "error[model_mismatch] line 7, column 3 /policy/colour: {}",
            e.message()
        )
    );

    let e = assert_err_at(
        &MINIMAL
            .replace("1.0.0", "2.0.0")
            .replace("mode: audit", "mode: future"),
        K::UnsupportedSchemaVersion,
        (1, 17),
    );
    assert_eq!(
        (e.kind().code(), e.pointer()),
        (
            ErrorCode::UnsupportedSchemaVersion.as_str(),
            Some("/schema_version")
        )
    );
    for input in [
        MINIMAL.replace("schema_version: 1.0.0\n", ""),
        MINIMAL.replace("1.0.0", "1"),
        MINIMAL.replace("1.0.0", "[1]"),
    ] {
        assert_eq!(err(&input).kind(), K::MissingSchemaVersion);
    }
    assert_eq!(err("- a\n").kind(), K::Mismatch);
    assert!(from_str(&MINIMAL.replace("1.0.0", "1.7.0")).is_ok());

    assert_err_at("a: [1, 2\n", K::Syntax, (2, 1));
    let e = err("a: b\n c: d\n");
    assert_eq!((e.kind(), at(&e).0), (K::Syntax, 2));
}

#[test]
fn strict_typing_scalars_numbers_keys_and_quote_hints() {
    for word in ["yes", "No", "NO", "on", "OFF", "y", "N"] {
        assert_err_at(&desc(word), K::AmbiguousScalar, (7, 16));
        assert_eq!(
            PolicyDocument::from_yaml(&desc(&format!("'{word}'")))
                .unwrap()
                .policy
                .description
                .as_deref(),
            Some(word)
        );
    }

    for num in [
        "010", "+1", "0x1f", "0o17", "0b11", "1_000", "1:30", ".5", "1.", "-.inf", ".NaN", "0X1F",
        "0O17", "0B11",
    ] {
        assert_eq!(
            (err(&desc(num)).kind(), err(&rev(num)).kind()),
            (K::AmbiguousScalar, K::AmbiguousScalar),
            "{num}"
        );
    }
    for num in [
        "1:30",
        "190:20:30",
        "1:5",
        "-1:30",
        "+1:30",
        "1_0:00",
        "1:30.5",
        "0:30.5",
        "1:30.",
    ] {
        assert_eq!(err(&desc(num)).kind(), K::AmbiguousScalar, "{num}");
    }
    for text in [
        "1.0.0",
        "2027-06-30",
        "1-2",
        "0x",
        "e5",
        "1e",
        "1.2.3.4",
        "R-000001",
        "1:60",
        "1:99",
        "1:300",
        "0:30",
        "01:30",
        "1:3a",
        "1::30",
        "12:30.5.1",
    ] {
        assert_eq!(
            PolicyDocument::from_yaml(&desc(text))
                .unwrap_or_else(|e| panic!("{text}: {e}"))
                .policy
                .description
                .as_deref(),
            Some(text)
        );
    }

    // No type coercion & `-0` parity with JSON.
    let e = err(&desc("12"));
    assert!(
        e.kind() == K::Mismatch
            && e.pointer() == Some("/policy/description")
            && e.message().contains("quote the value")
    );
    let e = err(&rev("\"1\""));
    assert_eq!((e.pointer(), at(&e)), (Some("/policy/revision"), (5, 13)));
    for (text, ptr) in [
        (rev("1.0"), "/policy/revision"),
        (desc("true"), "/policy/description"),
        (rev("18446744073709551616"), "/policy/revision"),
        (rev("-1"), "/policy/revision"),
        (rev("-0"), "/policy/revision"),
    ] {
        assert_eq!(err(&text).pointer(), Some(ptr));
    }
    assert!(PolicyDocument::from_json(r#"{"schema_version":"1.0.0","policy":{"id":"01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f","name":"M","revision":-0,"mode":"audit"}}"#).is_err());
    assert_eq!(
        jval("a: -0\n").unwrap(),
        serde_json::from_str::<serde_json::Value>(r#"{"a": -0}"#).unwrap()
    );

    // Quote hints & text keys.
    for (from, to, hint) in [
        ("name: Minimal", "name: 12", true),
        ("mode: audit", "mode: 1", true),
        ("id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "id: 1", true),
        ("revision: 1", "revision: 1.0", false),
        ("revision: 1", "revision: true", false),
        (
            "mode: audit",
            "mode: audit\n  settings: {capture_command_line: 1}",
            false,
        ),
        ("mode: audit", "mode: audit\n  metadata: {tags: 1}", false),
    ] {
        assert_eq!(
            err(&MINIMAL.replace(from, to))
                .message()
                .contains("quote the value"),
            hint,
            "{to}"
        );
    }
    let e = err(&with_action("{type: deny}")
        .replace("match: {criterion", "match: 1\n        x: {criterion"));
    assert!(
        e.message().contains("expected enum Match") && !e.message().contains("quote the value")
    );

    for input in [
        "1: a\n",
        "true: a\n",
        "? [a]\n: b\n",
        "? {a: 1}\n: b\n",
        "yes: a\n",
    ] {
        let e = err(input);
        assert!(
            matches!(e.kind(), K::Mismatch | K::AmbiguousScalar) && at(&e).0 == 1,
            "{input:?}: {e}"
        );
    }
    assert!(jval("\"1\": a\n'yes': b\n").is_ok());

    // Large numbers match serde_json rounding and bounds.
    for (text, expected) in [
        (
            "{\"n\":18446744073709551616}",
            "{\"n\":18446744073709551616}",
        ),
        (
            "{\"n\":-9223372036854775809}",
            "{\"n\":-9223372036854775809}",
        ),
        (
            "n2: 18446744073709551616\n",
            "{\"n2\":18446744073709551616}",
        ),
        (
            "{\"n\":18446744073709553665}",
            "{\"n\":18446744073709553665}",
        ),
        (
            "n3: 18446744073709553665\n",
            "{\"n3\":18446744073709553665}",
        ),
        (
            "{\"n\":-18446744073709553665}",
            "{\"n\":-18446744073709553665}",
        ),
    ] {
        assert_eq!(
            jval(text).unwrap(),
            serde_json::from_str::<serde_json::Value>(expected).unwrap(),
            "{text}"
        );
    }
    let v = jval("{\"a\":18446744073709551615,\"b\":-9223372036854775808}").unwrap();
    assert_eq!(
        (v["a"].as_u64(), v["b"].as_i64()),
        (Some(u64::MAX), Some(i64::MIN))
    );
    assert!(serde_json::from_str::<serde_json::Value>("{\"n\":1e400}").is_err());
    assert_eq!(jval("{\"n\":1e400}").unwrap_err().pointer(), Some("/n"));
    let e = err(&rev("18446744073709551616"));
    assert!(
        e.kind() == K::Mismatch
            && e.pointer() == Some("/policy/revision")
            && e.message().contains("expected u64")
    );
}

#[test]
fn structs_enums_and_actions_shape_checks() {
    let e = assert_err_at(
        &minimal_with(
            "  settings: [enforce, {}, enforce, enforce, true, 900, 300, [], device_local, 8, {}, false]\n",
        ),
        K::Mismatch,
        (7, 13),
    );
    assert!(
        e.pointer() == Some("/policy/settings") && e.message().contains("invalid type: sequence")
    );
    for (input, ptr) in [
        (
            "schema_version: 1.0.0\npolicy: [01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f, M, null, 1]\n"
                .into(),
            "/policy",
        ),
        (minimal_with("  metadata: [a, b]\n"), "/policy/metadata"),
        (
            minimal_with("  settings:\n    script_control_by_kind: [[powershell, audit]]\n"),
            "/policy/settings/script_control_by_kind",
        ),
    ] {
        assert_eq!(err(&input).pointer(), Some(ptr));
    }
    assert!(
        PolicyDocument::from_yaml(&minimal_with("  settings: {capture_command_line: true}\n"))
            .unwrap()
            .policy
            .settings
            .capture_command_line
    );

    let base = format!(
        "{MINIMAL}  rule_sets: [01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60]\nrule_sets:\n  - id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60\n    name: Set\n    kind: mixed\n    rules:\n      - id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61\n        name: Rule\n        action: {{type: deny}}\n        match:\n"
    ).replace("mode: audit", "mode: enforce");
    assert!(from_str(&format!("{base}          any:\n            - criterion: {{field: path.extension, operator: equals, values: [ps1]}}\n")).unwrap().validate().is_ok());
    assert_eq!(
        assert_err_at(
            &format!("{base}          any: []\n          all: []\n"),
            K::Mismatch,
            (17, 11)
        )
        .pointer(),
        Some("/rule_sets/0/rules/0/match")
    );
    assert_eq!(
        assert_err_at(
            &format!("{base}          some: []\n"),
            K::Mismatch,
            (17, 11)
        )
        .pointer(),
        Some("/rule_sets/0/rules/0/match/some")
    );

    for mode in ["{audit: null}", "{audit: ~}", "{audit: 1}", "{audit: {}}"] {
        let e = err(&MINIMAL.replace("mode: audit", &format!("mode: {mode}")));
        assert!(
            e.kind() == K::Mismatch
                && e.pointer() == Some("/policy/mode/audit")
                && e.message().contains("plain name `audit`"),
            "{mode}: {e}"
        );
    }

    for action in ["[deny]", "[deny, extra]", "deny"] {
        assert_eq!(
            assert_err_at(&with_action(action), K::Mismatch, (16, 17)).pointer(),
            Some("/rule_sets/0/rules/0/action"),
            "{action}"
        );
    }
    assert!(from_str(&with_action("{type: deny}")).is_ok());
    assert!(
        err(&with_action("{type: allow, kill_running: true}"))
            .message()
            .contains("unknown field")
    );
    assert!(
        serde_json::from_value::<Action>(serde_json::json!({"type": "deny"})).is_ok()
            && serde_json::from_value::<Action>(serde_json::json!(["deny"])).is_err()
    );

    for (action, loc) in [
        ("\n          type: deny\n          extra: true", (18, 11)),
        ("\n          extra: true\n          type: deny", (17, 11)),
        ("{type: deny, extra: true}", (16, 30)),
    ] {
        let e = assert_err_at(&with_action(action), K::Mismatch, loc);
        assert!(
            e.pointer() == Some("/rule_sets/0/rules/0/action/extra")
                && e.message().contains("unknown field `extra`")
        );
    }
    let e = err(&with_action("{}"));
    assert!(
        e.message().contains("missing field `type`")
            && e.pointer() == Some("/rule_sets/0/rules/0/action")
    );
    for bad in ["{type: 1}", "{type: nope}", "{type: [deny]}"] {
        assert_eq!(
            err(&with_action(bad)).pointer(),
            Some("/rule_sets/0/rules/0/action/type")
        );
    }
    for (name, action) in [
        ("allow", Action::Allow {}),
        ("deny", Action::deny()),
        ("audit", Action::Audit {}),
    ] {
        assert_eq!(
            from_str(&with_action(&format!("{{type: {name}}}")))
                .unwrap()
                .document()
                .rule_sets[0]
                .rules[0]
                .action,
            action
        );
    }
    for bad in [
        r#"["deny"]"#,
        r#"{"type":1}"#,
        r#"{"type":"deny","extra":1}"#,
        r#"{}"#,
    ] {
        assert!(serde_json::from_str::<Action>(bad).is_err(), "{bad}");
    }
    assert!(
        serde_json::from_str::<Action>(r#"{"type":"deny","type":"allow"}"#)
            .unwrap_err()
            .to_string()
            .contains("duplicate field `type`")
    );
}

#[test]
fn control_characters_disallowed_chars_and_json_surrogates() {
    for (input, loc) in [
        ("schema_version: 1.0.0\0policy: x\n", (1, 22)),
        ("a: b\nc: x\u{7}y\n", (2, 5)),
        ("a: 'x\u{1b}'\n", (1, 6)),
        ("a: b # c\u{85}d: e\n", (1, 9)),
        ("a: b # c\u{2028}d: e\n", (1, 9)),
        ("a: 'x\u{2029}'\n", (1, 6)),
        ("a: \u{feff}x\n", (1, 4)),
        ("\u{feff}\u{feff}a: 1\n", (1, 1)),
    ] {
        assert_err_at(input, K::Syntax, loc);
    }
    let e = err_all(&format!("{MINIMAL}...\n\u{feff}--- b\n"));
    assert_eq!((e.kind(), at(&e)), (K::Syntax, (8, 1)));

    let esc = desc("\"a\\u0007b\"");
    assert_eq!(
        PolicyDocument::from_yaml(&esc)
            .unwrap()
            .policy
            .description
            .as_deref(),
        Some("a\u{7}b")
    );
    let errs = from_str(&esc).unwrap().validate().unwrap_err();
    assert_eq!(
        (errs[0].error.code, errs[0].location),
        (
            ErrorCode::InvalidText,
            Location {
                line: 7,
                column: 16
            }
        )
    );

    // Disallowed characters reported before everything else.
    for bad in ["\0", "\u{7}", "\u{85}", "\u{2028}", "\u{feff}"] {
        for text in [
            format!("a: 1\n---\na: x{bad}y\n"),
            format!("{MINIMAL}---\na: x{bad}y\n"),
        ] {
            let e = err_all(&text);
            assert!(
                e.kind() == K::Syntax && e.message().contains("not allowed unescaped"),
                "{bad:?}: {e}"
            );
            assert_eq!(
                at(&e),
                (text.lines().position(|l| l.contains('x')).unwrap() + 1, 5)
            );
            assert!(err(&text).message().contains("not allowed unescaped"));
        }
    }
    for (text, loc) in [
        ("a: 1\n---\0b\n", (2, 4)),
        (
            "policy:\n  id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\n...\0\nschema_version: \"1.0.0\"\n",
            (3, 4),
        ),
        ("a: 1\nname\u{feff}: x\n", (2, 5)),
        ("a: no\0\n", (1, 6)),
    ] {
        let e = err_all(text);
        assert!(
            e.kind() == K::Syntax && at(&e) == loc && e.message().contains("not allowed unescaped"),
            "{text:?}: {e}"
        );
    }
    let nul_tail = format!("{MINIMAL}\0");
    assert!(from_str(&nul_tail).is_err() && from_str_all(&nul_tail, &Limits::DEFAULT).is_err());
    for bad in ['\0', '\u{7}', '\u{85}', '\u{2028}'] {
        assert!(
            assert_err_at(&format!("{bad}{MINIMAL}"), K::Syntax, (1, 1))
                .message()
                .contains("not allowed unescaped")
        );
    }
    assert!(from_str(&format!("\u{feff}{MINIMAL}")).is_ok());
    assert_eq!(at(&err(&format!("\u{feff}\u{feff}{MINIMAL}"))), (1, 1));

    // JSON surrogate pair escapes.
    let json = |name: &str| {
        format!(
            r#"{{"schema_version": "1.0.0", "policy": {{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "{name}", "revision": 1, "mode": "audit"}}}}"#
        )
    };
    let literal = PolicyDocument::from_yaml(&json("Shield \u{1F6E1} \u{1D11E}")).unwrap();
    for escaped in [
        r"Shield \ud83d\udee1 \uD834\uDD1E",
        r"Shield \uD83D\uDEE1 \ud834\udd1e",
    ] {
        let text = json(escaped);
        assert_eq!(
            (
                PolicyDocument::from_yaml(&text).unwrap(),
                PolicyDocument::from_json(&text).unwrap()
            ),
            (literal.clone(), literal.clone())
        );
    }
    let text = json(r"\ud83d\udee1\ud83d\udee1\ud83d\udee1\nx")
        .replace(", \"mode\"", ",\n\"colour\": 1, \"mode\"");
    let e = err(&text);
    assert_eq!(
        (e.pointer(), at(&e)),
        (
            Some("/policy/colour"),
            (
                2,
                text.lines().nth(1).unwrap().find("\"colour\"").unwrap() + 1
            )
        )
    );
    for bad in [r"\ud83d", r"\udee1", r"\udee1\ud83d", r"\ud83dx"] {
        let text = json(bad);
        assert!(
            PolicyDocument::from_json(&text).is_err() && err(&text).kind() == K::Syntax,
            "{bad}"
        );
    }
    assert_eq!(
        PolicyDocument::from_yaml(&json(r"C:\\ud83d\\udee1"))
            .unwrap()
            .policy
            .name,
        r"C:\ud83d\udee1"
    );
    assert_eq!(err(&desc("\"\\ud83d\\udee1\"")).kind(), K::Syntax);
    assert!(PolicyDocument::from_yaml(&desc("\"\\U0001F6E1\"")).is_ok());
}

#[test]
fn input_size_depth_and_node_count_are_bounded() {
    let e = from_str_with_limits(
        MINIMAL,
        &Limits {
            max_bytes: 64,
            max_depth: 4,
            max_nodes: 10,
            max_lookahead: 1024,
        },
    )
    .unwrap_err();
    assert_eq!((e.kind(), e.location()), (K::LimitExceeded, None));
    let lim4 = Limits {
        max_depth: 4,
        ..Limits::DEFAULT
    };
    assert!(to_json_value("a: [[[x]]]\n", &lim4).is_ok());
    let e = from_str_with_limits("a: [[[[x]]]]\n", &lim4).unwrap_err();
    assert_eq!((e.kind(), at(&e)), (K::LimitExceeded, (1, 7)));
    assert_eq!(
        from_str_with_limits(
            MINIMAL,
            &Limits {
                max_nodes: 10,
                ..Limits::DEFAULT
            }
        )
        .unwrap_err()
        .kind(),
        K::LimitExceeded
    );
}

#[test]
fn limits_depth_lookahead_streaming_and_performance() {
    // Deepest allowed input fits a 512 KiB stack; unbounded nesting stops safely.
    let mut tree = String::from("{criterion: {field: hash.sha256, operator: equals, values: [x]}}");
    for _ in 0..118 {
        tree = format!("{{not: {tree}}}");
    }
    let text = with_rule_yaml(&tree, "{type: deny}");
    let depth = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || from_str(&text).map(|d| d.document().rule_sets[0].rules[0].match_.depth()))
        .unwrap()
        .join()
        .unwrap()
        .unwrap();
    assert_eq!(depth, 119);
    assert_eq!(
        err(&format!("{}x\n", "- ".repeat(100_000))).kind(),
        K::LimitExceeded
    );
    assert!(from_str(&format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))).is_err());
    assert!(
        from_str(&(0..100_000).fold(String::new(), |mut s, i| {
            s.push_str(&" ".repeat(i % 200));
            s.push_str("a:\n");
            s
        }))
        .is_err()
    );

    // Model-too-deep match tree still loads and reports TreeTooDeep with location.
    let mut tree = String::from("criterion: {field: hash.sha256, operator: equals, values: [x]}");
    for _ in 0..20 {
        tree = format!("not: {{{tree}}}");
    }
    let errs = from_str(&with_rule_yaml(&format!("{{{tree}}}"), "{type: deny}"))
        .unwrap()
        .validate()
        .unwrap_err();
    let deep = errs
        .iter()
        .find(|e| e.error.code == ErrorCode::TreeTooDeep)
        .unwrap();
    assert_eq!(
        (deep.error.path.as_str(), deep.location),
        (
            "/rule_sets/0/rules/0/match",
            Location {
                line: 15,
                column: 16
            }
        )
    );

    // Wide flow collections & JSON probe depth limits.
    let lim_la = Limits {
        max_lookahead: 10_000,
        ..Limits::DEFAULT
    };
    let items = vec!["x"; 100_000].join(",");
    let wide_map = format!(
        "{{{}}}",
        (0..20_000)
            .map(|i| format!("k{i}: 1"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for wide in [
        format!("[{items}]"),
        format!("---\n[{items}]"),
        format!("- [{items}]"),
        format!("[[{items}]]"),
        wide_map,
    ] {
        let e = to_json_value(&wide, &lim_la).unwrap_err();
        assert!(
            e.kind() == K::LimitExceeded && e.message().contains("characters to find"),
            "{e}"
        );
    }
    assert!(
        to_json_value(&format!("a: [{items}]\n"), &lim_la).is_ok()
            && to_json_value(&"a".repeat(9_999), &lim_la).is_ok()
    );

    let lim2 = Limits {
        max_depth: 2,
        ..Limits::DEFAULT
    };
    let deep_json = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(!parse::is_json(&deep_json, lim2.max_depth));
    let e = to_json_value(&deep_json, &lim2).unwrap_err();
    assert_eq!((e.kind(), at(&e).0), (K::LimitExceeded, 1));
    let e = to_json_value("[[[1]]]", &lim2).unwrap_err();
    assert_eq!((e.kind(), at(&e)), (K::LimitExceeded, (1, 3)));
    let str_brackets = r#"{"a": "[[[[\"[[[[", "b": [1]}"#;
    assert!(
        parse::is_json(str_brackets, 2)
            && parse::is_json("[[1]]", 2)
            && !parse::is_json("[[[1]]]", 2)
    );
    assert_eq!(
        to_json_value(str_brackets, &lim2).unwrap(),
        serde_json::json!({"a": "[[[[\"[[[[", "b": [1]})
    );

    // Linear source-location scaling (200k findings), lookahead memory bound (32M items), and streaming JSON.
    let keys: String = (0..200_000).map(|i| format!("      k{i}: 1\n")).collect();
    let text = minimal_with(&format!("  settings:\n    advanced:\n{keys}"));
    let errors = assert_fast(60, || from_str(&text).unwrap().validate().unwrap_err());
    assert_eq!(
        (errors.len(), errors.last().unwrap().error.path.as_str()),
        (200_001, "/policy/settings/advanced/k99999")
    );

    let wide = format!("[{}x]", "x,".repeat(31_999_999));
    assert_eq!(
        assert_fast(20, || jval(&wide).unwrap_err()).kind(),
        K::LimitExceeded
    );

    let big = serde_json::to_string(&serde_json::json!({"a": (0..300_000).map(|i| serde_json::json!({"k": i})).collect::<Vec<_>>()})).unwrap();
    assert!(big.len() > Limits::DEFAULT.max_lookahead);
    assert_eq!(
        jval(&big).unwrap(),
        serde_json::from_str::<serde_json::Value>(&big).unwrap()
    );
    let e = jval(&format!("[{}1]", "1,".repeat(31_999_999))).unwrap_err();
    assert!(
        e.kind() == K::LimitExceeded && e.message().contains("nodes"),
        "{e}"
    );
    assert_eq!(
        err(&format!("{}{}", "[".repeat(200), "]".repeat(200))).kind(),
        K::LimitExceeded
    );
    let e = jval("{\n  \"a\": 1,\n  \"a\": 2\n}").unwrap_err();
    assert_eq!((e.kind(), at(&e)), (K::DuplicateKey, (3, 3)));
    assert!(jval("[1, \"x\", 1.5e400]").is_err());
    assert_eq!(
        jval("{\"a\":\t[true, null, -0.5, \"\\u00e9\"]}").unwrap(),
        serde_json::json!({"a": [true, null, -0.5, "\u{e9}"]})
    );
    assert_eq!(jval("[a, b]").unwrap(), serde_json::json!(["a", "b"]));
    assert!(from_str(BASELINE_JSON).unwrap().validate().is_ok());
    let e = err(&BASELINE_JSON.replacen("\"revision\": 42", "\"revision\": 42, \"colour\": 1", 1));
    assert_eq!(
        (e.pointer(), at(&e).0),
        (
            Some("/policy/colour"),
            BASELINE_JSON
                .lines()
                .position(|l| l.contains("\"revision\": 42"))
                .unwrap()
                + 1
        )
    );
}

#[test]
fn source_map_locations_warnings_escaping_and_writer_canonicalisation() {
    let text = include_str!("../../tests/fixtures/invalid/multiple-errors.json");
    let json_errors = PolicyDocument::from_json(text)
        .unwrap()
        .validate()
        .unwrap_err();
    let yaml = to_string(&PolicyDocument::from_json(text).unwrap()).unwrap();
    let loaded = from_str(&yaml).unwrap();
    let source_map = loaded.source_map().clone();
    let located = loaded.validate().unwrap_err();
    assert_eq!(
        located.iter().map(|l| l.error.clone()).collect::<Vec<_>>(),
        json_errors
    );
    for l in &located {
        assert_eq!(source_map.locate(&l.error.path), l.location);
    }
    let line = yaml.lines().nth(located[0].location.line - 1).unwrap();
    assert!(
        located[0].error.path == "/policy/name"
            && line.starts_with("  name: ")
            && located[0].location.column == "  name: ".len() + 1
    );
    assert_eq!(
        located[0].to_string(),
        format!(
            "line {}, column {}: {}",
            located[0].location.line, located[0].location.column, located[0].error
        )
    );

    let loaded = from_str(MINIMAL).unwrap();
    let map = loaded.source_map();
    for (ptr, line, column) in [
        ("", 1, 1),
        ("/policy", 3, 3),
        ("/policy/name", 4, 9),
        ("/policy/settings/advanced", 3, 3),
        ("/policy/name/0", 4, 9),
    ] {
        assert_eq!(map.locate(ptr), Location { line, column }, "{ptr}");
    }
    let doc = loaded.document().clone();
    let mut owned = loaded.into_document();
    owned.policy.name = "Edited".into();
    assert_ne!(owned, doc);

    let errs = from_str(&minimal_with(
        "  settings:\n    allow_unknown_advanced: true\n    advanced:\n      \"a/b~c\": 1\n",
    ))
    .unwrap()
    .validate()
    .unwrap_err();
    assert_eq!(
        (errs[0].error.path.as_str(), errs[0].location),
        (
            "/policy/settings/advanced/a~1b~0c",
            Location {
                line: 10,
                column: 16
            }
        )
    );

    let validated =
        from_str(&MINIMAL.replace("mode: audit", "mode: audit\n  precedence_model: allow_wins"))
            .unwrap()
            .validate()
            .unwrap();
    let w = &validated.warnings()[0];
    assert_eq!(
        (
            validated.warnings().len(),
            w.error.code,
            w.error.path.as_str(),
            w.location
        ),
        (
            1,
            ErrorCode::AllowWinsNotRecommended,
            "/policy/precedence_model",
            Location {
                line: 7,
                column: 21
            }
        )
    );
    assert_eq!(
        validated.policy().warnings(),
        validated
            .warnings()
            .iter()
            .map(|w| w.error.clone())
            .collect::<Vec<_>>()
            .as_slice()
    );
    assert!(
        from_str(MINIMAL)
            .unwrap()
            .validate()
            .unwrap()
            .warnings()
            .is_empty()
    );

    // Canonical writer output, ambiguous string quoting, and long explicit keys.
    let yaml = to_string(&PolicyDocument::from_json(BASELINE_JSON).unwrap()).unwrap();
    let body = yaml.strip_prefix(SCHEMA_HEADER).unwrap();
    assert!(
        body.starts_with(
            "schema_version: \"1.0.0\"\npolicy:\n  id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\n"
        ) && !body.contains('\t')
    );
    for line in body.lines() {
        assert!(
            (line.len() - line.trim_start_matches(' ').len()) % 2 == 0 && !line.ends_with(' '),
            "{line:?}"
        );
    }
    assert_eq!(
        to_string(&PolicyDocument::from_yaml(&yaml).unwrap()).unwrap(),
        yaml
    );

    for s in [
        "",
        " a",
        "a ",
        "yes",
        "No",
        "on",
        "null",
        "~",
        "true",
        "1",
        "-1",
        "1.5",
        "1e3",
        "010",
        "0x1f",
        "0X1F",
        "0B1",
        "1_000",
        "1:30",
        ".inf",
        "1.0.0",
        "2027-06-30",
        "12:30:00",
        "a: b",
        "a #b",
        "- a",
        "[a]",
        "{a}",
        "&a",
        "*a",
        "!a",
        "%a",
        "@a",
        "`a",
        "'a",
        "\"a",
        "a\nb",
        "a\u{85}b",
        "a\u{2028}b",
        "\u{feff}a",
        "a\u{7}b",
        "a\u{7f}b",
        "?a",
        "|a",
        ">a",
        "<<",
        "---",
        "...",
        "é",
        "a,b",
    ] {
        let mut doc = PolicyDocument::from_yaml(MINIMAL).unwrap();
        doc.policy.description = Some(s.into());
        let yaml = to_string(&doc).unwrap();
        assert_eq!(
            PolicyDocument::from_yaml(&yaml)
                .unwrap_or_else(|e| panic!("{s:?}: {e}\n{yaml}"))
                .policy
                .description
                .as_deref(),
            Some(s)
        );
        assert!(
            yaml.lines()
                .find(|l| l.starts_with("  description:"))
                .unwrap()
                .strip_prefix("  description: ")
                .unwrap()
                .starts_with('"'),
            "{s:?}"
        );
    }
    for s in [
        "Example Editor",
        "hash.sha256",
        "Tools\\x.exe",
        "R-000001",
        "a-b_c.d",
    ] {
        let mut doc = PolicyDocument::from_yaml(MINIMAL).unwrap();
        doc.policy.description = Some(s.into());
        assert!(
            to_string(&doc)
                .unwrap()
                .contains(&format!("  description: {s}\n"))
        );
    }

    let mut doc = PolicyDocument::from_yaml(MINIMAL).unwrap();
    doc.policy
        .settings
        .advanced
        .insert(format!("k{}", "\u{e9}".repeat(1500)), AdvancedValue::Int(1));
    let yaml = to_string(&doc).unwrap();
    assert!(yaml.contains("? ") && PolicyDocument::from_yaml(&yaml).unwrap() == doc);
}

fn tree(input: &str, json_fast_path: bool) -> Result<Vec<parse::Node>, YamlError> {
    let mut roots = Vec::new();
    parse::parse_with(input, &Limits::DEFAULT, false, json_fast_path, |r| {
        roots.push(r);
        Ok(())
    })?;
    Ok(roots)
}

fn json_value() -> impl Strategy<Value = serde_json::Value> {
    let leaf = prop_oneof![
        Just(serde_json::Value::Null),
        any::<bool>().prop_map(serde_json::Value::from),
        any::<i64>().prop_map(serde_json::Value::from),
        (-1e6f64..1e6).prop_map(serde_json::Value::from),
        "[a-z0-9 .:\\-\"\\\\\u{e9}\u{1F6E1}]{0,12}".prop_map(serde_json::Value::from),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(serde_json::Value::from),
            proptest::collection::btree_map("[a-z][a-z0-9_.]{0,8}", inner, 0..6)
                .prop_map(|m| serde_json::Value::Object(m.into_iter().collect())),
        ]
    })
}

fn cases(default: u32) -> ProptestConfig {
    ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default),
    )
}

proptest! {
    // #190: 10k random valid policies round-trip losslessly.
    #![proptest_config(cases(10_000))]

    #[test]
    fn yaml_round_trip_is_lossless(doc in arbitrary::document_with_lifecycle()) {
        let yaml = to_string(&doc).unwrap();
        let back = PolicyDocument::from_yaml(&yaml);
        prop_assert!(back.is_ok(), "{}\n{}", back.unwrap_err(), yaml);
        let back = back.unwrap();
        prop_assert_eq!(&back, &doc);
        prop_assert_eq!(to_string(&back).unwrap(), yaml.clone());
        let json = PolicyDocument::from_json(&doc.to_json_pretty().unwrap()).unwrap();
        prop_assert_eq!(&json, &back);
        prop_assert_eq!(jval(&yaml).unwrap(), serde_json::to_value(&doc).unwrap());
    }
}

proptest! {
    #![proptest_config(cases(512))]

    #[test]
    fn json_text_reads_the_same_as_yaml(doc in arbitrary::document_with_lifecycle()) {
        prop_assert_eq!(PolicyDocument::from_yaml(&doc.to_json_pretty().unwrap()).unwrap(), doc.clone());
        prop_assert_eq!(PolicyDocument::from_yaml(&serde_json::to_string(&doc).unwrap()).unwrap(), doc);
    }

    #[test]
    fn from_yaml_never_panics(text in "\\PC{0,200}") {
        let _ = from_str(&text);
    }

    #[test]
    fn from_yaml_never_panics_on_yaml_like_input(text in "([a-z]{0,3}|[-:,'\"&*!%|>#{}\\[\\]?<~ \\n\\t]){0,120}") {
        let _ = from_str(&text);
        let _ = jval(&text);
    }

    #[test]
    fn mutated_documents_fail_with_a_location(doc in arbitrary::document(), cut in 0usize..4000) {
        let yaml = to_string(&doc).unwrap();
        let cut = yaml.char_indices().map(|(i, _)| i).filter(|i| *i == 0 || yaml.as_bytes()[i - 1] == b'\n').nth(cut % 40);
        if let Some(cut) = cut && let Err(e) = from_str(&yaml[..cut]) {
            prop_assert!(e.location().is_some(), "{}", e);
        }
    }

    #[test]
    fn json_reader_and_yaml_parser_agree(doc in arbitrary::scoped_document()) {
        for text in [doc.to_json_pretty().unwrap(), serde_json::to_string(&doc).unwrap()] {
            prop_assert!(parse::is_json(&text, Limits::DEFAULT.max_depth));
            prop_assert_eq!(tree(&text, true).unwrap(), tree(&text, false).unwrap());
        }
    }

    #[test]
    fn json_reader_and_yaml_parser_agree_on_any_json(value in json_value()) {
        let text = serde_json::to_string_pretty(&value).unwrap();
        let (json, yaml) = (tree(&text, true), tree(&text, false));
        match (&json, &yaml) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a, b),
            (Err(a), Err(b)) => { prop_assert_eq!(a.kind(), b.kind()); prop_assert_eq!(a.location(), b.location()); }
            _ => prop_assert!(false, "{:?} vs {:?}\n{}", json, yaml, text),
        }
    }

    #[test]
    fn a_disallowed_character_is_always_the_error_at_its_place(
        doc in arbitrary::document(),
        at_fraction in 0.0f64..1.0,
        bad in proptest::sample::select(vec!['\0', '\u{7}', '\u{1b}', '\u{85}', '\u{2028}', '\u{feff}']),
    ) {
        let yaml = to_string(&doc).unwrap();
        let text = format!("{yaml}---\n{yaml}");
        let chars: Vec<char> = text.chars().collect();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
        let index = (((chars.len() as f64) * at_fraction) as usize).clamp(1, chars.len());
        let before: String = chars[..index].iter().collect();
        let mut broken = before.clone();
        broken.push(bad);
        broken.extend(&chars[index..]);
        let line = before.matches('\n').count() + 1;
        let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
        let e = err_all(&broken);
        prop_assert_eq!(e.kind(), K::Syntax, "{}", e);
        prop_assert!(e.message().contains("not allowed unescaped"), "{}", e);
        prop_assert_eq!(e.location(), Some(Location { line, column }), "{}", e);
    }
}
