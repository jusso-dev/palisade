//! Generates `registry_gen.rs` and `events/REGISTRY.md` from `events/registry.yaml`, and checks that the committed copies are current.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::{Category, Description, FieldSet, SchemaVersion, V1_0};

const REGISTRY: &str = include_str!("../../events/registry.yaml");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryDoc {
    schema_version: SchemaVersion,
    types: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(rename = "type")]
    name: String,
    signature_id: u32,
    category: Category,
    severity: u8,
    required: Vec<FieldSet>,
    summarisable: bool,
    since: SchemaVersion,
    description: Description,
}

fn load() -> RegistryDoc {
    let value =
        palisade_policy::dsl::to_json_value(REGISTRY, &palisade_policy::dsl::Limits::DEFAULT)
            .unwrap_or_else(|e| panic!("events/registry.yaml: {e}"));
    let doc: RegistryDoc =
        serde_json::from_value(value).unwrap_or_else(|e| panic!("events/registry.yaml: {e}"));
    assert_eq!(
        doc.schema_version,
        super::CURRENT,
        "the registry's schema_version must be the crate's CURRENT"
    );
    let mut names = BTreeSet::new();
    let mut last_signature_id = 0;
    for entry in &doc.types {
        assert!(
            entry.signature_id > last_signature_id,
            "`{}`: signature_id must be above every earlier one (append new types with the next free number)",
            entry.name
        );
        last_signature_id = entry.signature_id;
        assert!(
            valid_name(&entry.name),
            "`{}` is not a dotted lowercase name",
            entry.name
        );
        assert!(
            names.insert(entry.name.as_str()),
            "`{}` is registered twice",
            entry.name
        );
        assert!(entry.severity <= 10, "`{}`: severity above 10", entry.name);
        assert_eq!(
            entry.required.iter().collect::<BTreeSet<_>>().len(),
            entry.required.len(),
            "`{}`: a field set is listed twice",
            entry.name
        );
        assert!(
            entry.since.major == super::CURRENT.major
                && entry.since.patch == 0
                && entry.since <= super::CURRENT,
            "`{}`: `since` must be a released minor version of this major, no newer than {}",
            entry.name,
            super::CURRENT
        );
        for set in &entry.required {
            assert!(
                set.since() <= entry.since,
                "`{}`: requires `{}`, which is newer than the type",
                entry.name,
                set.as_str()
            );
        }
    }
    assert!(!doc.types.is_empty(), "the registry is empty");
    doc
}

fn valid_name(name: &str) -> bool {
    let words: Vec<&str> = name.split('.').collect();
    words.len() >= 2
        && words.iter().all(|w| {
            let mut b = w.bytes();
            b.next().is_some_and(|c| c.is_ascii_lowercase())
                && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

fn variant(name: &str) -> String {
    name.split(['.', '_'])
        .map(|w| {
            let mut chars = w.chars();
            chars.next().map_or_else(String::new, |c| {
                c.to_ascii_uppercase().to_string() + chars.as_str()
            })
        })
        .collect()
}

fn json_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        other => panic!("not a string enum: {other:?}"),
    }
}

fn generate_rust(doc: &RegistryDoc) -> String {
    let mut out = String::new();
    let w = &mut out;
    let _ = writeln!(
        w,
        "// @generated from `events/registry.yaml` by `src/events/registry.rs`."
    );
    let _ = writeln!(w, "// Do not edit by hand. Regenerate with:");
    let _ = writeln!(
        w,
        "//   PALISADE_BLESS=1 cargo test -p palisade-proto --lib registry"
    );
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "use super::{{Category, FieldSet, SchemaVersion, Severity}};"
    );
    let _ = writeln!(w);
    let _ = writeln!(w, "/// A registered event type. See `events/REGISTRY.md`.");
    let _ = writeln!(
        w,
        "#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]"
    );
    let _ = writeln!(w, "pub enum EventType {{");
    for e in &doc.types {
        let _ = writeln!(
            w,
            "    /// `{}`: {}\n    {},",
            e.name,
            e.description,
            variant(&e.name)
        );
    }
    let _ = writeln!(w, "}}\n\nimpl EventType {{");
    let _ = writeln!(w, "    /// Every registered type, in registry order.");
    let _ = writeln!(w, "    pub const ALL: [Self; {}] = [", doc.types.len());
    for e in &doc.types {
        let _ = writeln!(w, "        Self::{},", variant(&e.name));
    }
    let _ = writeln!(w, "    ];");
    let mut method = |name: &str, doc_line: &str, ret: &str, body: &dyn Fn(&Entry) -> String| {
        let _ = writeln!(
            w,
            "\n    /// {doc_line}\n    #[must_use]\n    pub const fn {name}(self) -> {ret} {{\n        match self {{"
        );
        for e in &doc.types {
            let _ = writeln!(w, "            Self::{} => {},", variant(&e.name), body(e));
        }
        let _ = writeln!(w, "        }}\n    }}");
    };
    method("as_str", "The dotted name.", "&'static str", &|e| {
        format!("{:?}", e.name)
    });
    method(
        "signature_id",
        "The stable numeric ID, used as the CEF signature ID (#198).",
        "u32",
        &|e| e.signature_id.to_string(),
    );
    method(
        "category",
        "The category every event of this type has.",
        "Category",
        &|e| format!("Category::{}", variant(&json_name(&e.category))),
    );
    method(
        "default_severity",
        "The severity used when the producer has no better one.",
        "Severity",
        &|e| format!("Severity::clamped({})", e.severity),
    );
    method(
        "required",
        "The field sets every event of this type carries.",
        "&'static [FieldSet]",
        &|e| {
            format!(
                "&[{}]",
                e.required
                    .iter()
                    .map(|s| format!("FieldSet::{}", variant(&json_name(s))))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
    );
    method(
        "summarisable",
        "Whether allowed events of this type may be summarised (#197).",
        "bool",
        &|e| e.summarisable.to_string(),
    );
    method(
        "since",
        "The schema version the type was added in.",
        "SchemaVersion",
        &|e| {
            format!(
                "SchemaVersion::new({}, {}, {})",
                e.since.major, e.since.minor, e.since.patch
            )
        },
    );
    method(
        "description",
        "One sentence about the type.",
        "&'static str",
        &|e| format!("{:?}", e.description.as_str()),
    );
    let _ = writeln!(w, "}}");
    out
}

fn generate_markdown(doc: &RegistryDoc) -> String {
    let mut out = String::new();
    let w = &mut out;
    let _ = writeln!(
        w,
        "# Event types\n\n<!-- @generated from `registry.yaml`. Do not edit by hand. Regenerate with `PALISADE_BLESS=1 cargo test -p palisade-proto --lib registry`. -->\n\nRegistry schema version {}.\n\n| Type | Signature ID | Category | Default severity | Required field sets | Summarisable | Since | Description |\n|---|---|---|---|---|---|---|---|",
        doc.schema_version
    );
    for e in &doc.types {
        let req = if e.required.is_empty() {
            "none".to_owned()
        } else {
            e.required
                .iter()
                .map(|s| format!("`{}`", s.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            w,
            "| `{}` | {} | `{}` | {} | {} | {} | {} | {} |",
            e.name,
            e.signature_id,
            json_name(&e.category),
            e.severity,
            req,
            if e.summarisable { "yes" } else { "no" },
            e.since,
            e.description
        );
    }
    out
}

fn check_or_bless(relative: &str, generated: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    if std::env::var_os("PALISADE_BLESS").is_some() {
        fs::write(&path, generated).unwrap();
        return;
    }
    let committed = fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == generated,
        "{} is stale. Regenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-proto --lib registry",
        path.display()
    );
}

#[test]
fn registry_generated_files_are_current() {
    let doc = load();
    check_or_bless("src/events/registry_gen.rs", &generate_rust(&doc));
    check_or_bless("events/REGISTRY.md", &generate_markdown(&doc));
}

#[test]
fn registry_matches_generated_enum() {
    let doc = load();
    assert_eq!(doc.types.len(), super::EventType::ALL.len());
    for (entry, ty) in doc.types.iter().zip(super::EventType::ALL) {
        assert_eq!(
            (
                entry.name.as_str(),
                entry.signature_id,
                entry.category,
                entry.severity,
                entry.required.as_slice(),
                entry.summarisable,
                entry.since
            ),
            (
                ty.as_str(),
                ty.signature_id(),
                ty.category(),
                ty.default_severity().get(),
                ty.required(),
                ty.summarisable(),
                ty.since()
            )
        );
    }
}

const RELEASED_1_0: &[(&str, &str, &[&str])] = &[
    ("exec.decision", "execution", &["file"]),
    ("library.decision", "library", &["file"]),
    ("driver.decision", "driver", &["file"]),
    ("script.decision", "script", &["script"]),
    ("installer.decision", "installer", &["file"]),
    ("packaged_app.decision", "packaged_app", &["file"]),
    ("com.decision", "execution", &["native"]),
    ("exec.origin_check", "execution", &["file", "native"]),
    ("policy.applied", "policy", &[]),
    ("policy.failed", "policy", &[]),
    ("policy.activated", "policy", &[]),
    ("agent.started", "agent", &[]),
    ("agent.stopped", "agent", &[]),
    ("agent.health", "agent", &["agent"]),
    ("agent.tamper", "agent", &[]),
    ("agent.throttled", "agent", &["agent"]),
    ("agent.dropped", "agent", &["agent"]),
    ("agent.clock_unsynced", "agent", &[]),
];

/// Signature IDs are part of the syslog output contract (#198): a SIEM rule
/// keyed on one must keep matching. The 1.0 types hold 1001 to 1018.
#[test]
fn released_signature_ids_are_unchanged() {
    let doc = load();
    for (i, (name, _, _)) in RELEASED_1_0.iter().enumerate() {
        let entry = doc.types.iter().find(|e| e.name == *name).unwrap();
        assert_eq!(
            u64::from(entry.signature_id),
            1001 + i as u64,
            "`{name}`: signature_id changed"
        );
    }
}

#[test]
fn released_types_are_unchanged() {
    let doc = load();
    let v1_0: Vec<&Entry> = doc.types.iter().filter(|e| e.since == V1_0).collect();
    assert_eq!(v1_0.len(), RELEASED_1_0.len(), "1.0 types added or removed");
    for (name, category, required) in RELEASED_1_0 {
        let entry = v1_0
            .iter()
            .find(|e| e.name == *name)
            .unwrap_or_else(|| panic!("released type `{name}` is gone or no longer 1.0"));
        assert_eq!(json_name(&entry.category), *category, "{name}");
        assert_eq!(
            entry
                .required
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>(),
            *required,
            "{name}"
        );
    }
    assert!(
        doc.types
            .iter()
            .filter(|e| e.since != V1_0)
            .all(|e| RELEASED_1_0.iter().all(|(n, _, _)| *n != e.name))
    );
}

#[test]
fn field_set_versions_are_consistent() {
    for set in FieldSet::ALL {
        assert_eq!(set.since(), super::pointer_since(set.pointer()), "{set:?}");
        assert_eq!(set.pointer().trim_start_matches('/'), set.as_str());
        assert_eq!(json_name(&set), set.as_str());
    }
}

#[test]
fn registry_has_the_issue_minimum() {
    for name in [
        "exec.decision",
        "library.decision",
        "driver.decision",
        "script.decision",
        "installer.decision",
        "packaged_app.decision",
        "com.decision",
        "policy.applied",
        "policy.failed",
        "policy.activated",
        "agent.health",
        "agent.started",
        "agent.stopped",
        "agent.tamper",
        "agent.throttled",
        "agent.dropped",
        "agent.clock_unsynced",
        "containment.decision",
        "device.attached",
        "device.detached",
        "storage.decision",
        "network.app.decision",
        "network.host.decision",
        "web.decision",
        "elevation.requested",
        "elevation.decision",
        "elevation.ended",
        "approval.requested",
        "approval.decided",
        "exception.created",
        "exception.changed",
        "exception.removed",
        "exception.expired",
        "otp.session.started",
        "otp.session.ended",
        "admin.action",
        "admin.login",
        "admin.login_failed",
        "identity.local_group.changed",
        "identity.group.changed",
        "detection.log_cleared",
        "detection.audit_policy_changed",
        "integrity.fim.changed",
        "compliance.probe.result",
        "policy.signature.invalid",
        "policy.rollback_rejected",
        "policy.target_mismatch",
        "policy.stale",
        "policy.lkg_loaded",
        "policy.emergency_loaded",
        "policy.schema_unsupported",
        "tamper.policy.rollback_suspected",
    ] {
        assert!(
            name.parse::<super::EventType>().is_ok(),
            "`{name}` is not registered"
        );
    }
}

#[test]
fn names_are_checked() {
    for ok in [
        "exec.decision",
        "agent.clock_unsynced",
        "integrity.fim.changed",
    ] {
        assert!(valid_name(ok));
    }
    for bad in [
        "exec",
        "Exec.decision",
        "exec..decision",
        ".exec",
        "exec.decision.",
        "exec.1x",
        "exec-x.y",
    ] {
        assert!(!valid_name(bad), "{bad}");
    }
    assert_eq!(
        (
            variant("agent.clock_unsynced").as_str(),
            variant("packaged_app.decision").as_str()
        ),
        ("AgentClockUnsynced", "PackagedAppDecision")
    );
}
