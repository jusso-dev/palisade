//! The committed event JSON Schema and cross-field parity tests.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use palisade_proto::events::{CURRENT, Event, schema};
use serde_json::{Value, json};

const SCHEMA_PATH: &str = "../../schemas/events/v1.json";

#[test]
fn committed_schema_is_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(SCHEMA_PATH);
    let generated = schema::generate_pretty().unwrap();
    if std::env::var_os("PALISADE_BLESS").is_some() {
        fs::write(&path, &generated).unwrap();
        return;
    }
    let committed = fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == generated,
        "{} is stale. Regenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-proto --test events_schema",
        path.display()
    );
}

#[test]
fn schema_declares_its_draft_id_and_version() {
    let value = schema::generate();
    assert_eq!(
        value["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(value["$id"], schema::SCHEMA_ID);
    assert_eq!(value["x-schema-version"], CURRENT.to_string());
    assert!(schema::SCHEMA_ID.ends_with(&format!("/v{}.json", CURRENT.major)));
}

struct Validator(boon::Schemas, boon::SchemaIndex);

impl Validator {
    fn new() -> Self {
        let mut schemas = boon::Schemas::new();
        let mut compiler = boon::Compiler::new();
        compiler.enable_format_assertions();
        compiler
            .add_resource(schema::SCHEMA_ID, schema::generate())
            .unwrap();
        let index = compiler.compile(schema::SCHEMA_ID, &mut schemas).unwrap();
        Self(schemas, index)
    }

    fn check(&self, value: &Value) -> (bool, bool) {
        let by_schema = self.0.validate(value, self.1).is_ok();
        let by_rust = serde_json::from_value::<Event>(value.clone())
            .map(|e| e.validate().is_ok())
            .unwrap_or(false);
        (by_schema, by_rust)
    }

    fn assert_both(&self, ok: bool, value: &Value, ctx: &str) {
        assert_eq!(self.check(value), (ok, ok), "{ctx}");
    }
}

fn base() -> Value {
    let id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
    json!({
        "schema_version": "1.0.0", "event_id": id, "event_type": "exec.decision",
        "category": "execution", "action": "execute", "outcome": "blocked",
        "severity": 6, "description": "Blocked.", "ts": "2026-11-24T03:15:22.123456Z",
        "clock_synced": true, "tenant_id": id, "host": { "id": id },
        "seq": 1, "prev_hash": "00".repeat(32), "file": { "path": "C:\\a.exe" }
    })
}

fn with_field(label: &str, key: &str, val: Value) -> Value {
    let mut v = base();
    v["schema_version"] = label.into();
    v[key] = val;
    v
}

#[test]
fn schema_and_validate_agree_on_cross_field_rules() {
    let v = Validator::new();
    v.assert_both(true, &base(), "base");
    for (name, key, val) in [
        ("script path", "script", json!({ "path": "a.ps1" })),
        ("script inline", "script", json!({ "inline": true })),
        (
            "hex authority sid",
            "user",
            json!({ "sid": "S-1-0x000100000000-1" }),
        ),
    ] {
        v.assert_both(true, &with_field("1.0.0", key, val), name);
    }
    let rdp = json!({"session_id": 12, "session": {
        "kind": "remote_desktop", "client_hostname": "CLIENT-12",
        "client_ip": "2001:db8::12", "client_build": 20348
    }});
    v.assert_both(true, &with_field("1.7.0", "user", rdp.clone()), "rdp 1.7");
    v.assert_both(false, &with_field("1.6.0", "user", rdp), "rdp 1.6");
    let diag = json!({"diagnostics": {"passes_reputation": false}});
    v.assert_both(
        true,
        &with_field("1.8.0", "native", diag.clone()),
        "diag 1.8",
    );
    v.assert_both(false, &with_field("1.7.0", "native", diag), "diag 1.7");

    let mut bad: Vec<(&str, Value)> = [
        ("category mismatch", "category", json!("script")),
        ("seq 0 with prev_hash", "seq", json!(0)),
        (
            "script path and inline",
            "script",
            json!({ "path": "a.ps1", "inline": true }),
        ),
        ("unknown type", "event_type", json!("exec.nope")),
        ("severity 11", "severity", json!(11)),
        (
            "timestamp without micros",
            "ts",
            json!("2026-11-24T03:15:22Z"),
        ),
        ("unknown field", "extra", json!(1)),
        ("seq 1 with null prev_hash", "prev_hash", Value::Null),
        ("required field set null", "file", Value::Null),
        ("optional field null", "mode", Value::Null),
        ("script with neither path nor inline", "script", json!({})),
        (
            "script with null path",
            "script",
            json!({ "path": null, "inline": true }),
        ),
        ("leap second", "ts", json!("2026-11-24T23:59:60.000000Z")),
        ("lowercase sid", "user", json!({ "sid": "s-1-5-18" })),
    ]
    .into_iter()
    .map(|(n, k, val)| (n, with_field("1.0.0", k, val)))
    .collect();
    for (name, key) in [
        ("missing required field set", "file"),
        ("seq 1 without prev_hash", "prev_hash"),
    ] {
        let mut e = base();
        e.as_object_mut().unwrap().remove(key);
        bad.push((name, e));
    }
    let mut up = base();
    up["file"]["hashes"] = json!({ "sha256": "AB".repeat(32) });
    bad.push(("uppercase hash", up));
    for ver in ["0.9.0", "1.11.0", "2.0.0"] {
        bad.push(("unreadable version", with_field(ver, "seq", json!(1))));
    }
    for (name, value) in bad {
        v.assert_both(false, &value, name);
    }
}

#[test]
fn schema_and_validate_agree_on_the_pipeline_counts() {
    let v = Validator::new();
    let with = |label: &str, kind: &str, outcome: &str| {
        let mut e = with_field(
            label,
            "aggregate",
            json!({
                "kind": kind, "count": 3,
                "first_seen": "2026-11-24T03:15:22.123456Z",
                "last_seen": "2026-11-24T03:15:23.123456Z",
                "cmdline_samples": ["a.exe"]
            }),
        );
        e["outcome"] = outcome.into();
        e
    };
    for label in ["1.4.0", "1.4.2"] {
        v.assert_both(true, &with(label, "summary", "allowed"), label);
        v.assert_both(true, &with(label, "repeat", "blocked"), label);
        v.assert_both(false, &with(label, "summary", "blocked"), label);
    }
    for label in ["1.0.0", "1.3.0"] {
        v.assert_both(false, &with(label, "repeat", "blocked"), label);
    }
    let mut e = with("1.4.0", "summary", "allowed");
    e["event_type"] = "process.created".into();
    e["category"] = "execution".into();
    e["process"] = json!({ "pid": 4 });
    v.assert_both(false, &e, "unsummarisable type");
    e["aggregate"]["kind"] = "repeat".into();
    v.assert_both(true, &e, "repeat on process.created");
    let mut z = with("1.4.0", "repeat", "blocked");
    z["aggregate"]["count"] = 0.into();
    v.assert_both(false, &z, "count 0");
    let losses = |label: &str| {
        let mut e = with_field(
            label,
            "agent",
            json!({ "losses": [{ "class": "blocked", "reason": "corrupt", "count": 1, "from_seq": 4, "to_seq": 4 }] }),
        );
        e["event_type"] = "agent.dropped".into();
        e["category"] = "agent".into();
        e
    };
    v.assert_both(true, &losses("1.4.0"), "losses 1.4");
    v.assert_both(false, &losses("1.3.0"), "losses 1.3");
}

#[test]
fn schema_and_validate_agree_on_policy_kid() {
    let v = Validator::new();
    let with =
        |label: &str, kid: &str| with_field(label, "policy", json!({ "version": 3, "kid": kid }));
    let kid = "06e3fd8fda29bb60ab59557de61edb0a";
    for label in ["1.3.0", "1.3.4"] {
        v.assert_both(true, &with(label, kid), label);
    }
    for label in ["1.0.0", "1.1.0", "1.2.0", "1.2.9"] {
        v.assert_both(false, &with(label, kid), label);
    }
    for bad in [
        "",
        "06E3FD8FDA29BB60AB59557DE61EDB0A",
        "06e3fd8fda29bb60ab59557de61edb0",
        "06e3fd8fda29bb60ab59557de61edb0a00",
        "06e3fd8fda29bb60ab59557de61edb0g",
    ] {
        v.assert_both(false, &with("1.3.0", bad), bad);
    }
    v.assert_both(
        true,
        &with_field("1.0.0", "policy", json!({ "version": 3 })),
        "no kid",
    );
}

#[test]
fn schema_and_validate_agree_on_the_1_1_rules() {
    let v = Validator::new();
    v.assert_both(true, &base(), "1.0 event, 1.0 label");
    v.assert_both(
        true,
        &with_field("1.1.0", "seq", json!(1)),
        "1.0 event, 1.1 label",
    );
    for (key, val) in [
        ("network", json!({ "remote_port": 1 })),
        ("device", json!({})),
        ("registry", json!({})),
        ("elevation", json!({})),
        ("approval", json!({})),
        ("admin", json!({})),
        ("identity", json!({})),
        ("audit_policy", json!({})),
        ("restriction", json!({})),
        ("probe", json!({})),
        ("fim", json!({})),
        (
            "source",
            json!({ "kind": "third_party", "format": "generic" }),
        ),
        ("source", json!({ "kind": "os_security", "rule_name": "R" })),
        ("script", json!({ "inline": true, "text": "x" })),
    ] {
        for label in ["1.1.0", "1.1.3"] {
            v.assert_both(true, &with_field(label, key, val.clone()), key);
        }
        for label in ["1.0.0", "1.0.9"] {
            v.assert_both(false, &with_field(label, key, val.clone()), key);
        }
    }
    let mut p = with_field("1.0.0", "process", json!({}));
    p["event_type"] = "process.created".into();
    p.as_object_mut().unwrap().remove("file");
    v.assert_both(false, &p, "1.1 type with 1.0 label");
    p["schema_version"] = "1.1.0".into();
    v.assert_both(true, &p, "1.1 type with 1.1 label");

    for (name, key, val) in [
        (
            "third_party without format",
            "source",
            json!({ "kind": "third_party" }),
        ),
        (
            "format on another kind",
            "source",
            json!({ "kind": "os_security", "format": "generic" }),
        ),
        (
            "resolution without hostname",
            "network",
            json!({ "resolution": "dns" }),
        ),
        (
            "value name and default",
            "registry",
            json!({ "value_name": "a", "default_value": true }),
        ),
        (
            "default_value false",
            "registry",
            json!({ "default_value": false }),
        ),
        (
            "truncated without preview",
            "registry",
            json!({ "new": { "truncated": true } }),
        ),
        (
            "add with old",
            "admin",
            json!({ "changes": [{ "op": "add", "path": "/a", "old": 1, "new": 1 }] }),
        ),
        (
            "replace without new",
            "admin",
            json!({ "changes": [{ "op": "replace", "path": "/a", "old": 1 }] }),
        ),
        (
            "null in a JSON value",
            "admin",
            json!({ "before": { "a": null } }),
        ),
        ("float in a JSON value", "admin", json!({ "before": 1.5 })),
        (
            "bad pointer",
            "admin",
            json!({ "changes": [{ "op": "add", "path": "a", "new": 1 }] }),
        ),
        (
            "short root name",
            "registry",
            json!({ "key": "HKLM\\SOFTWARE" }),
        ),
        (
            "uppercase host",
            "network",
            json!({ "remote_hostname": "A.example" }),
        ),
        (
            "port out of range",
            "network",
            json!({ "remote_port": 65536 }),
        ),
        (
            "repeated set member",
            "audit_policy",
            json!({ "changes": ["success_added", "success_added"] }),
        ),
    ] {
        v.assert_both(false, &with_field("1.1.0", key, val), name);
    }
    for (name, key, val) in [
        (
            "hostname and resolution",
            "network",
            json!({ "remote_hostname": "a.example", "resolution": "dns" }),
        ),
        (
            "default value",
            "registry",
            json!({ "key": "HKEY_USERS\\S-1-5-18", "default_value": true }),
        ),
        (
            "truncated with preview",
            "registry",
            json!({ "old": { "preview": "x", "truncated": true } }),
        ),
        (
            "well-formed changes",
            "admin",
            json!({ "changes": [
            { "op": "add", "path": "/a", "new": [1, "x"] },
            { "op": "remove", "path": "/b~1c", "old": { "k": true } },
            { "op": "replace", "path": "/d", "old": 1, "new": 18446744073709551615u64 }
        ] }),
        ),
        (
            "set in order",
            "audit_policy",
            json!({ "changes": ["success_added", "failure_removed"] }),
        ),
    ] {
        v.assert_both(true, &with_field("1.1.0", key, val), name);
    }
}

#[test]
fn every_new_schema_path_has_a_version() {
    let schema = schema::generate();
    let defs = schema["$defs"].as_object().unwrap();
    let mut paths = Vec::new();
    collect_paths(&schema, defs, "", &mut paths, 0);
    let v1_0: BTreeSet<&str> = V1_0_PATHS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    for path in &paths {
        if !v1_0.contains(path.as_str()) {
            assert!(
                palisade_proto::events::pointer_since(path) > palisade_proto::events::V1_0,
                "{path} is not in the 1.0 schema and has no `since` in `ADDED`"
            );
        }
    }
    for path in &v1_0 {
        assert!(paths.iter().any(|p| p == path), "1.0 field {path} is gone");
    }
}

fn collect_paths<'a>(
    mut node: &'a Value,
    defs: &'a serde_json::Map<String, Value>,
    at: &str,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth > 12 {
        return;
    }
    while let Some(r) = node.get("$ref").and_then(Value::as_str) {
        let name = r.trim_start_matches("#/$defs/");
        if name == "JsonValue" {
            return;
        }
        node = &defs[name];
    }
    if let Some(items) = node.get("items") {
        collect_paths(items, defs, at, out, depth + 1);
    }
    if let Some(props) = node.get("properties").and_then(Value::as_object) {
        for (key, child) in props {
            let path = format!("{at}/{key}");
            out.push(path.clone());
            collect_paths(child, defs, &path, out, depth + 1);
        }
    }
}

const V1_0_PATHS: &str = include_str!("fixtures/schema_1_0_paths.txt");
