#![allow(clippy::indexing_slicing)]

use serde_json::{Value, json};

use super::targets::{EVENT_TARGETS, Kind, SIGNER_TARGETS};
use super::*;
use crate::events::{Category, HostId, schema};

const UUID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const GOOD_ENTRY: &str = "  - source_event_id: 1\n    canonical_type: exec.decision\n    action: execute\n    outcome: blocked\n    description: Blocked.\n    field_map:\n      File: /file/path\n      Pid: /process/pid\n";

fn envelope() -> Envelope {
    let id: Uuid7 = UUID.parse().unwrap();
    Envelope {
        event_id: id,
        tenant_id: TenantId(id),
        host: Host {
            id: HostId(id),
            name: None,
            fqdn: None,
            domain: None,
            os: None,
            os_build: None,
            arch: None,
            agent_version: None,
            ips: Default::default(),
            groups: Default::default(),
        },
        seq: 0,
        prev_hash: None,
        clock_synced: true,
        ts_agent_monotonic: None,
        clock_skew_ms: None,
        labels: Labels::default(),
    }
}

fn record(event_id: u32, fields: &[(&str, &str)]) -> Record {
    Record {
        event_id,
        time_created: Timestamp::parse_utc("2026-11-24T03:15:22.1234567Z").unwrap(),
        record_id: Some(7),
        channel: None,
        activity_id: Some("a244370e-44c9-4c06-b551-f6016e563076".parse().unwrap()),
        fields: fields
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn file_with(entry: &str) -> String {
    format!("schema_version: 1.0.0\nsource: os_code_integrity\nentries:\n{entry}")
}

fn file_11(head: &str, entry: &str) -> String {
    format!("schema_version: 1.1.0\nsource: os_security\n{head}entries:\n{entry}")
}

fn load_error(entry: &str) -> String {
    MappingSet::from_yaml("t.yaml", &file_with(entry))
        .unwrap_err()
        .to_string()
}

fn load_error_11(head: &str, entry: &str) -> String {
    MappingSet::from_yaml("t.yaml", &file_11(head, entry))
        .unwrap_err()
        .to_string()
}

fn when_entry(when: &str, ty: &str) -> String {
    format!(
        "  - source_event_id: 1\n    when:\n{when}    canonical_type: {ty}\n    action: load\n    outcome: blocked\n    description: X.\n    field_map:\n      File: /file/path\n      Pid: /process/pid\n"
    )
}

fn sig(index: &str, count: &str, publisher: &str) -> Record {
    record(
        2,
        &[
            ("Index", index),
            ("Count", count),
            ("Publisher", publisher),
            ("Tbs", "AB12"),
        ],
    )
}

fn good_set() -> MappingSet {
    let entry = format!(
        "{GOOD_ENTRY}      Hash: /file/hashes/sha256\n      Level: /native/validated_signing_level\n    signatures:\n      source_event_id: 2\n      count_field: Count\n      index_field: Index\n      field_map:\n        Publisher: publisher\n        Tbs: tbs_hash\n"
    );
    MappingSet::from_yaml("t.yaml", &file_with(&entry)).unwrap()
}

// ---------------------------------------------------------------- targets

fn schema_node<'a>(root: &'a Value, mut node: &'a Value, key: &str) -> Option<&'a Value> {
    loop {
        if let Some(r) = node.get("$ref").and_then(|r| r.as_str()) {
            node = root.pointer(r.strip_prefix('#')?)?;
        } else if let Some(any) = node.get("anyOf").and_then(|a| a.as_array()) {
            node = any.iter().find(|s| s.get("type") != Some(&json!("null")))?;
        } else if node.get("properties").is_none()
            && let Some(items) = node.get("items")
        {
            node = items;
        } else {
            break;
        }
    }
    node.get("properties")?.get(key)
}

fn schema_leaf(pointer: &str) -> Option<Value> {
    let root = schema::generate();
    let mut node = &root;
    for key in pointer.trim_start_matches('/').split('/') {
        if key == "0" {
            if node.get("type") != Some(&json!("array")) {
                return None;
            }
            node = node.get("items")?;
        } else {
            node = schema_node(&root, node, key)?;
        }
    }
    Some(node.clone())
}

fn schema_enum(node: &Value) -> Option<Vec<String>> {
    let root = schema::generate();
    let mut node = node.clone();
    while let Some(r) = node.get("$ref").and_then(|r| r.as_str()) {
        node = root.pointer(r.strip_prefix('#')?)?.clone();
    }
    if let Some(items) = node.get("items") {
        return schema_enum(items);
    }
    node.get("oneOf")?
        .as_array()?
        .iter()
        .map(|o| o.get("const")?.as_str().map(str::to_owned))
        .collect()
}

#[test]
fn enum_targets_match_the_schema() {
    for (pointer, kind) in EVENT_TARGETS {
        let (Kind::Enum(values) | Kind::EnumSet(values)) = kind else {
            continue;
        };
        let leaf = schema_leaf(pointer).unwrap();
        let schema_values = schema_enum(&leaf).unwrap_or_else(|| panic!("{pointer}: not an enum"));
        assert_eq!(*values, schema_values.as_slice(), "{pointer}");
        if matches!(kind, Kind::EnumSet(_)) {
            assert_eq!(leaf.get("uniqueItems"), Some(&json!(true)), "{pointer}");
        }
    }
}

#[test]
fn principals_and_json_values_are_not_targets() {
    for (pointer, _) in EVENT_TARGETS {
        for forbidden in [
            "/admin/",
            "/approval/decided_by",
            "/elevation/approver",
            "/probe/expected",
            "/probe/observed",
        ] {
            assert!(!pointer.starts_with(forbidden), "{pointer}");
        }
    }
}

#[test]
fn every_target_exists_in_the_schema() {
    for (pointer, _) in EVENT_TARGETS {
        assert!(
            schema_leaf(pointer).is_some(),
            "{pointer} is not in the event schema"
        );
    }
    for (field, _) in SIGNER_TARGETS {
        let pointer = format!("{SIGNERS_POINTER}/{field}");
        assert!(
            schema_leaf(&pointer).is_some(),
            "{pointer} is not in the event schema"
        );
    }
    assert!(schema_leaf("/file/no_such_field").is_none());
}

#[test]
fn agent_owned_and_entry_owned_fields_are_not_targets() {
    for pointer in [
        "/event_id",
        "/seq",
        "/prev_hash",
        "/tenant_id",
        "/host/id",
        "/host/name",
        "/clock_synced",
        "/ts",
        "/event_type",
        "/category",
        "/outcome",
        "/mode",
        "/severity",
        "/source/kind",
        "/labels",
        "/schema_version",
    ] {
        assert!(
            targets::event_target(pointer).is_none(),
            "{pointer} is writable"
        );
    }
}

#[test]
fn kinds_normalise_os_spellings() {
    let read = |kind: Kind, raw: &str| kind.read(raw).unwrap().unwrap();
    assert_eq!(
        read(Kind::Sha1, &format!("0x{}", "AB".repeat(20))),
        "ab".repeat(20)
    );
    assert_eq!(
        read(Kind::Guid, "{A244370E-44C9-4C06-B551-F6016E563076}"),
        "a244370e-44c9-4c06-b551-f6016e563076"
    );
    assert_eq!(
        read(Kind::Unsigned(u64::from(u32::MAX)), "0xC0000428"),
        0xc000_0428u32
    );
    assert_eq!(read(Kind::Unsigned(255), "12"), 12);
    assert_eq!(read(Kind::Bool, "True"), true);
    assert_eq!(read(Kind::Bool, "0"), false);
    assert_eq!(Kind::Sha256.read("").unwrap(), None);
    for (kind, bad) in [
        (Kind::Unsigned(255), "256"),
        (Kind::Unsigned(255), "-1"),
        (Kind::Unsigned(255), "0x"),
        (Kind::Sha256, "abcd"),
        (Kind::Bool, "yes"),
        (Kind::Text(3), "abcd"),
        (Kind::Sid, "not-a-sid"),
    ] {
        assert!(kind.read(bad).is_err(), "{kind:?} accepted {bad:?}");
    }
}

// ---------------------------------------------------------------- file lints

#[test]
fn a_good_file_loads() {
    let set = MappingSet::from_yaml("t.yaml", &file_with(GOOD_ENTRY)).unwrap();
    assert_eq!(set.event_ids(SourceKind::OsCodeIntegrity), [1]);
    assert_eq!(
        set.canonical_types(SourceKind::OsCodeIntegrity, 1),
        [EventType::ExecDecision]
    );
}

#[test]
fn unknown_canonical_fields_are_rejected() {
    let e = load_error(&GOOD_ENTRY.replace("/file/path", "/file/nope"));
    assert!(
        e.contains("entries[0].field_map.File")
            && e.contains("`/file/nope` is not a writable canonical field"),
        "{e}"
    );
    assert!(
        load_error(&GOOD_ENTRY.replace("/process/pid", "/seq"))
            .contains("`/seq` is not a writable")
    );
}

#[test]
fn unknown_signer_fields_are_rejected() {
    let entry = format!(
        "{GOOD_ENTRY}    signatures:\n      source_event_id: 2\n      count_field: C\n      index_field: I\n      field_map:\n        P: nope\n"
    );
    let e = load_error(&entry);
    assert!(
        e.contains("signatures.field_map.P") && e.contains("not a writable signer field"),
        "{e}"
    );
}

#[test]
fn unknown_keys_types_and_versions_are_rejected() {
    for (from, to, needle) in [
        ("action:", "verb:", "unknown field"),
        ("exec.decision", "exec.nope", "unknown event type"),
        ("outcome: blocked", "outcome: maybe", "unknown variant"),
    ] {
        assert!(load_error(&GOOD_ENTRY.replace(from, to)).contains(needle));
    }
    let check_yaml = |yaml: &str, needle: &str| {
        let e = MappingSet::from_yaml("t.yaml", yaml)
            .unwrap_err()
            .to_string();
        assert!(e.contains(needle), "{e}");
    };
    check_yaml(
        &file_with(GOOD_ENTRY).replace("1.0.0", "2.0.0"),
        "targets event schema 2.0.0",
    );
    assert!(
        MappingSet::from_yaml("t.yaml", &file_with(GOOD_ENTRY).replace("1.0.0", "1.11.0")).is_err()
    );
    let bare = file_with(GOOD_ENTRY)
        .replace("1.0.0", "1.1.0")
        .replace("os_code_integrity", "third_party");
    check_yaml(&bare, "third_party:<format>");
    assert!(
        MappingSet::from_yaml(
            "t.yaml",
            &bare.replace("third_party", "third_party:Bad-Name")
        )
        .is_err()
    );
    check_yaml(
        &file_with(GOOD_ENTRY).replace("os_code_integrity", "third_party:generic"),
        "need schema version 1.1.0",
    );
}

#[test]
fn strict_yaml_rules_apply() {
    let dup =
        file_with(&GOOD_ENTRY.replace("      Pid: /process/pid\n", "      File: /process/pid\n"));
    assert!(
        MappingSet::from_yaml("t.yaml", &dup)
            .unwrap_err()
            .to_string()
            .to_lowercase()
            .contains("duplicate")
    );
    let alias = file_with(&GOOD_ENTRY.replace("outcome: blocked", "outcome: &x blocked"));
    assert!(MappingSet::from_yaml("t.yaml", &alias).is_err());
}

#[test]
fn required_field_sets_must_be_fillable() {
    let e = load_error(&GOOD_ENTRY.replace(
        "      File: /file/path\n",
        "      Path: /native/policy_name\n",
    ));
    assert!(e.contains("requires the `file` field set"), "{e}");
}

#[test]
fn decisions_need_the_ism_0585_fields() {
    assert!(
        load_error(&GOOD_ENTRY.replace("      Pid: /process/pid\n", ""))
            .contains("must map its subject")
    );
    assert!(
        load_error(&GOOD_ENTRY.replace("/file/path", "/file/hashes/sha256"))
            .contains("the name of its object")
    );
}

#[test]
fn a_target_is_filled_once() {
    assert!(
        load_error(&GOOD_ENTRY.replace(
            "      Pid: /process/pid\n",
            "      Pid: /process/pid\n      Other: /file/path\n"
        ))
        .contains("filled by more than one source field")
    );
    assert!(
        load_error(&GOOD_ENTRY.replace("File: /file/path", "File: [/file/path, /file/path]"))
            .contains("filled by more than one source field")
    );
}

#[test]
fn when_rules_must_leave_every_entry_reachable() {
    assert!(load_error(&format!("{GOOD_ENTRY}{GOOD_ENTRY}")).contains("unreachable"));
    assert!(
        load_error(&GOOD_ENTRY.replace(
            "    canonical_type:",
            "    when:\n      field: X\n    canonical_type:"
        ))
        .contains("at least one")
    );
    assert!(
        load_error(&GOOD_ENTRY.replace(
            "    canonical_type:",
            "    when:\n      field: X\n      present: true\n      equals: [a]\n    canonical_type:"
        ))
        .contains("either `present: true`")
    );
}

#[test]
fn a_source_event_id_is_mapped_by_one_file() {
    let mut set = MappingSet::from_yaml("a.yaml", &file_with(GOOD_ENTRY)).unwrap();
    assert!(
        set.add_yaml("b.yaml", &file_with(GOOD_ENTRY))
            .unwrap_err()
            .to_string()
            .contains("already mapped by another file")
    );
}

#[test]
fn every_builtin_file_loads() {
    let set = MappingSet::builtin().unwrap();
    for source in [
        SourceKind::OsCodeIntegrity,
        SourceKind::OsLegacyRuleCollection,
        SourceKind::OsSecurity,
        SourceKind::OsPowershell,
        SourceKind::OsSystem,
    ] {
        assert!(!set.event_ids(source).is_empty(), "{}", source.as_str());
    }
    assert!(set.event_ids(SourceKind::ThirdParty).is_empty());
    for (format, _, _) in THIRD_PARTY {
        assert!(
            !MappingSet::third_party(format)
                .unwrap()
                .unwrap()
                .event_ids(SourceKind::ThirdParty)
                .is_empty(),
            "{format}"
        );
    }
    assert!(MappingSet::third_party("nope").unwrap().is_none());
}

// ---------------------------------------------------------------- 1.1 lints

#[test]
fn a_file_cannot_use_newer_parts_than_its_version() {
    let e = load_error(&format!(
        "{GOOD_ENTRY}      Host: /network/remote_hostname\n"
    ));
    assert!(
        e.contains("entries[0].field_map.Host") && e.contains("new in schema version 1.1.0"),
        "{e}"
    );
    assert!(
        load_error(
            &GOOD_ENTRY
                .replace("exec.decision", "process.created")
                .replace("File: /file/path", "File: /process/image_path")
        )
        .contains("entries[0].canonical_type")
    );
    assert!(
        load_error(&format!("{GOOD_ENTRY}    set:\n      /script/text: x\n"))
            .contains("entries[0].set./script/text")
    );
    assert!(
        MappingSet::from_yaml(
            "t.yaml",
            &file_11(
                "",
                &format!("{GOOD_ENTRY}      Host: /network/remote_hostname\n")
            )
        )
        .is_ok()
    );
}

#[test]
fn value_tables_are_checked_and_used() {
    let head = "value_maps:\n  lt:\n    \"2\": interactive\n    \"10\": remote_interactive\n";
    let entry =
        format!("{GOOD_ENTRY}      Type:\n        to: /user/logon_type\n        values: lt\n");
    let set = MappingSet::from_yaml("t.yaml", &file_11(head, &entry)).unwrap();
    let map = |t: &str| {
        set.map(
            SourceKind::OsSecurity,
            &record(1, &[("File", "a"), ("Pid", "1"), ("Type", t)]),
            &[],
            &envelope(),
        )
        .unwrap()
    };
    assert_eq!(
        map("10").event.user.unwrap().logon_type,
        Some(crate::events::LogonType::RemoteInteractive)
    );
    let mapped = map("0");
    assert_eq!(mapped.dropped[0].field, "Type");
    assert!(mapped.event.user.is_none());
    assert!(
        load_error_11(&head.replace("remote_interactive", "remote"), &entry)
            .contains("maps `10` to `remote`")
    );
    assert!(
        load_error_11(head, &entry.replace("values: lt", "values: nope"))
            .contains("no value table `nope`")
    );
    assert!(load_error_11(head, GOOD_ENTRY).contains("value_maps.lt: is not used"));
    assert!(load_error_11("value_maps:\n  e: {}\n", GOOD_ENTRY).contains("1 to 256 entries"));
}

#[test]
fn enum_sets_split_and_sort() {
    let head = "value_maps:\n  c:\n    \"%%8448\": success_removed\n    \"%%8449\": success_added\n    \"%%8451\": failure_added\n";
    let entry = format!(
        "{GOOD_ENTRY}      Changes:\n        to: /audit_policy/changes\n        values: c\n        split: \",\"\n"
    );
    let set = MappingSet::from_yaml("t.yaml", &file_11(head, &entry)).unwrap();
    let map = |v: &str| {
        set.map(
            SourceKind::OsSecurity,
            &record(1, &[("File", "a"), ("Pid", "1"), ("Changes", v)]),
            &[],
            &envelope(),
        )
        .unwrap()
    };
    assert_eq!(
        map("%%8451, %%8449,%%8449")
            .event
            .audit_policy
            .unwrap()
            .changes
            .as_slice(),
        [
            crate::events::AuditPolicyChange::SuccessAdded,
            crate::events::AuditPolicyChange::FailureAdded
        ]
    );
    let mapped = map("%%8449, %%8452");
    assert_eq!(mapped.dropped[0].field, "Changes");
    assert!(mapped.event.audit_policy.is_none());
    assert!(
        load_error_11(head, &entry.replace("        split: \",\"\n", ""))
            .contains("is a set exactly when")
    );
    assert!(load_error_11("", &format!("{GOOD_ENTRY}      Kind:\n        to: /process/integrity_level\n        split: \",\"\n")).contains("is a set exactly when"));
}

#[test]
fn constants_are_read_as_their_target() {
    let entry = format!(
        "{GOOD_ENTRY}    set:\n      /script/kind: powershell\n      /script/inline: \"true\"\n      /network/remote_port: \"443\"\n"
    );
    let set = MappingSet::from_yaml("t.yaml", &file_11("", &entry)).unwrap();
    let event = set
        .map(
            SourceKind::OsSecurity,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[],
            &envelope(),
        )
        .unwrap()
        .event;
    assert_eq!(event.network.unwrap().remote_port, Some(443));
    assert_eq!(
        event.script.unwrap().kind,
        Some(crate::events::ScriptKind::Powershell)
    );
    for (constant, why) in [
        ("/script/kind: nope", "not a value"),
        ("/network/remote_port: \"70000\"", "not a value"),
        ("/file/path: x", "filled more than once"),
        ("/seq: \"1\"", "not a writable"),
        ("/script/inline: \"false\"", "not a value"),
    ] {
        let e = load_error_11("", &format!("{GOOD_ENTRY}    set:\n      {constant}\n"));
        assert!(e.contains(why), "{constant}: {e}");
    }
}

#[test]
fn absent_values_are_left_out() {
    let head = "absent_values: [\"-\", \"S-1-0-0\"]\n";
    let entry = format!(
        "{GOOD_ENTRY}      Sid: /user/sid\n      Kind:\n        to: /process/integrity_level\n"
    );
    let set = MappingSet::from_yaml("t.yaml", &file_11(head, &entry)).unwrap();
    let mapped = set
        .map(
            SourceKind::OsSecurity,
            &record(
                1,
                &[
                    ("File", "a"),
                    ("Pid", "1"),
                    ("Sid", "S-1-0-0"),
                    ("Kind", "-"),
                ],
            ),
            &[],
            &envelope(),
        )
        .unwrap();
    assert!(mapped.event.user.is_none() && mapped.dropped.is_empty());
    assert!(load_error_11("absent_values: [\"\"]\n", GOOD_ENTRY).contains("absent_values[0]"));
    assert!(load_error_11("absent_values: [a, a]\n", GOOD_ENTRY).contains("absent_values[1]"));
    assert!(
        load_error_11(
            "absent_values: [\"-\"]\n",
            &format!("{GOOD_ENTRY}    set:\n      /user/name: \"-\"\n")
        )
        .contains("absent values")
    );
}

#[test]
fn when_present_selects_on_a_value() {
    let with_present = GOOD_ENTRY.replace(
        "    canonical_type:",
        "    when:\n      field: Path\n      present: true\n    canonical_type:",
    );
    let entries = format!(
        "{with_present}{}",
        GOOD_ENTRY.replace("exec.decision", "library.decision")
    );
    let set =
        MappingSet::from_yaml("t.yaml", &file_11("absent_values: [\"-\"]\n", &entries)).unwrap();
    let ty = |path: &str| {
        set.map(
            SourceKind::OsSecurity,
            &record(1, &[("File", "a"), ("Pid", "1"), ("Path", path)]),
            &[],
            &envelope(),
        )
        .unwrap()
        .event
        .event_type
    };
    assert_eq!(ty("C:\\a.ps1"), EventType::ExecDecision);
    assert_eq!(ty(""), EventType::LibraryDecision);
    assert_eq!(ty("-"), EventType::LibraryDecision);
    let shadowed = format!(
        "{with_present}{}",
        GOOD_ENTRY.replace(
            "    canonical_type:",
            "    when:\n      field: Path\n      equals: [x]\n    canonical_type:"
        )
    );
    assert!(load_error_11("", &shadowed).contains("every value of `Path`"));
}

#[test]
fn first_signer_targets_fill_one_signer() {
    let entry = format!(
        "{GOOD_ENTRY}      Pub: /file/signers/0/publisher\n      Iss: /file/signers/0/issuer\n"
    );
    let set = MappingSet::from_yaml("t.yaml", &file_11("", &entry)).unwrap();
    let signers = set
        .map(
            SourceKind::OsSecurity,
            &record(
                1,
                &[("File", "a"), ("Pid", "1"), ("Pub", "P"), ("Iss", "I")],
            ),
            &[],
            &envelope(),
        )
        .unwrap()
        .event
        .file
        .unwrap()
        .signers;
    assert_eq!(signers.len(), 1);
    assert_eq!(signers.as_slice()[0].issuer.as_ref().unwrap().as_str(), "I");
    let both = format!(
        "{entry}    signatures:\n      source_event_id: 2\n      count_field: C\n      index_field: I\n      field_map:\n        P: publisher\n"
    );
    assert!(load_error_11("", &both).contains("cannot also fill `/file/signers`"));
}

#[test]
fn third_party_events_carry_their_format() {
    let mut set = MappingSet::from_yaml(
        "t.yaml",
        &file_11("", GOOD_ENTRY).replace("os_security", "third_party:legacy_csv"),
    )
    .unwrap();
    let source = set
        .map(
            SourceKind::ThirdParty,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[],
            &envelope(),
        )
        .unwrap()
        .event
        .source
        .unwrap();
    assert_eq!(
        (source.kind, source.format.unwrap().as_str()),
        (SourceKind::ThirdParty, "legacy_csv")
    );
    let other = file_11(
        "",
        &GOOD_ENTRY.replace("source_event_id: 1", "source_event_id: 2"),
    )
    .replace("os_security", "third_party:other");
    assert!(
        set.add_yaml("u.yaml", &other)
            .unwrap_err()
            .to_string()
            .contains("already translates")
    );
}

#[test]
fn subject_lint_matches_the_ism_0585_checklist() {
    for weak in [
        "/user/logon_id",
        "/user/domain",
        "/process/cmdline",
        "/process/owner_sid",
    ] {
        assert!(
            load_error(&GOOD_ENTRY.replace("/process/pid", weak)).contains("must map its subject"),
            "{weak}"
        );
    }
    for strong in ["/user/sid", "/user/name", "/process/image_path"] {
        assert!(
            MappingSet::from_yaml(
                "t.yaml",
                &file_with(&GOOD_ENTRY.replace("/process/pid", strong))
            )
            .is_ok(),
            "{strong}"
        );
    }
}

#[test]
fn signatures_do_not_fill_the_file_field_set() {
    let entry = "  - source_event_id: 1\n    canonical_type: exec.origin_check\n    action: origin_check\n    outcome: info\n    description: Check.\n    field_map:\n      Policy: /native/policy_name\n    signatures:\n      source_event_id: 2\n      count_field: C\n      index_field: I\n      field_map:\n        P: publisher\n";
    assert!(load_error(entry).contains("requires the `file` field set"));
}

#[test]
fn shadowed_and_empty_when_values_are_rejected() {
    let dll = "      field: Kind\n      equals: [DLL]\n";
    let first = when_entry(dll, "library.decision");
    for second in [
        dll,
        "      field: Kind\n      equals: [dll]\n",
        "      field: Kind\n      equals: [exe, Dll]\n",
    ] {
        let e = MappingSet::from_yaml(
            "t.yaml",
            &file_with(&format!("{first}{}", when_entry(second, "exec.decision"))),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("entries[1].when") && e.contains("already matched"),
            "{second}: {e}"
        );
    }
    let sys = when_entry(
        "      field: File\n      ends_with: [.sys]\n",
        "driver.decision",
    );
    for shadowed in [
        "      field: File\n      ends_with: [driver.SYS]\n",
        "      field: File\n      equals: [a.sys]\n",
    ] {
        assert!(
            MappingSet::from_yaml(
                "t.yaml",
                &file_with(&format!("{sys}{}", when_entry(shadowed, "exec.decision")))
            )
            .is_err()
        );
    }
    let long = when_entry(
        "      field: File\n      ends_with: [x.sys]\n",
        "driver.decision",
    );
    let short = when_entry(
        "      field: File\n      ends_with: [.sys]\n",
        "exec.decision",
    );
    assert!(MappingSet::from_yaml("t.yaml", &file_with(&format!("{long}{short}"))).is_ok());
    let other = when_entry("      field: Other\n      equals: [DLL]\n", "exec.decision");
    assert!(MappingSet::from_yaml("t.yaml", &file_with(&format!("{first}{other}"))).is_ok());
    for bad in [
        "      field: Kind\n      equals: [\"\"]\n",
        "      field: Kind\n      ends_with: [\"\"]\n",
        "      field: Kind\n      equals: [a, A]\n",
    ] {
        assert!(
            load_error(&when_entry(bad, "exec.decision")).contains("entries[0].when"),
            "{bad}"
        );
    }
}

#[test]
fn a_rejected_file_leaves_the_set_unchanged() {
    let e5 = GOOD_ENTRY.replace("source_event_id: 1", "source_event_id: 5");
    let mut set = MappingSet::from_yaml("a.yaml", &file_with(&e5)).unwrap();
    assert!(
        set.add_yaml("b.yaml", &file_with(&format!("{GOOD_ENTRY}{e5}")))
            .is_err()
    );
    assert_eq!(set.event_ids(SourceKind::OsCodeIntegrity), [5]);
}

#[test]
fn an_empty_field_value_never_matches_when() {
    let set = MappingSet::from_yaml(
        "t.yaml",
        &file_with(&when_entry(
            "      field: Kind\n      ends_with: [x]\n",
            "exec.decision",
        )),
    )
    .unwrap();
    assert!(matches!(
        set.map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("Kind", ""), ("File", "a"), ("Pid", "1")]),
            &[],
            &envelope()
        ),
        Err(MapError::Unmapped { .. })
    ));
}

#[test]
fn dropped_signer_fields_name_the_signature_index() {
    let mut second = sig("1", "2", "B");
    second.fields.insert("Tbs".to_owned(), "zz".to_owned());
    let mapped = good_set()
        .map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[second],
            &envelope(),
        )
        .unwrap();
    assert_eq!(
        mapped
            .dropped
            .iter()
            .map(|d| d.field.as_str())
            .collect::<Vec<_>>(),
        ["Tbs[1]"]
    );
}

// ---------------------------------------------------------------- mapping

#[test]
fn a_record_maps_to_a_valid_event() {
    let rec = record(
        1,
        &[
            ("File", "C:\\a.exe"),
            ("Pid", "42"),
            ("Hash", &"AA".repeat(32)),
            ("Ignored", "x"),
        ],
    );
    let mapped = good_set()
        .map(SourceKind::OsCodeIntegrity, &rec, &[], &envelope())
        .unwrap();
    let e = &mapped.event;
    assert_eq!(
        (e.event_type, e.category, e.ts.to_string()),
        (
            EventType::ExecDecision,
            Category::Execution,
            "2026-11-24T03:15:22.123456Z".to_owned()
        )
    );
    assert_eq!(
        e.file.as_ref().unwrap().path.as_ref().unwrap().as_str(),
        "C:\\a.exe"
    );
    assert_eq!(
        e.file.as_ref().unwrap().hashes.sha256.unwrap().to_string(),
        "aa".repeat(32)
    );
    assert_eq!(e.process.as_ref().unwrap().pid, Some(42));
    let source = e.source.as_ref().unwrap();
    assert_eq!(
        (source.kind, source.event_id, source.record_id),
        (SourceKind::OsCodeIntegrity, Some(1), Some(7))
    );
    assert!(
        mapped.dropped.is_empty()
            && mapped.signatures_incomplete.is_none()
            && e.ism_0585_gaps().is_empty()
    );
}

#[test]
fn unusable_values_are_dropped_and_reported() {
    let rec = record(
        1,
        &[
            ("File", "C:\\a.exe"),
            ("Pid", "42"),
            ("Hash", "zz"),
            ("Level", "999"),
        ],
    );
    let mapped = good_set()
        .map(SourceKind::OsCodeIntegrity, &rec, &[], &envelope())
        .unwrap();
    assert_eq!(
        mapped
            .dropped
            .iter()
            .map(|d| d.field.as_str())
            .collect::<Vec<_>>(),
        ["Hash", "Level"]
    );
    assert!(mapped.event.file.as_ref().unwrap().hashes.sha256.is_none());
}

#[test]
fn a_record_without_its_required_fields_is_an_error() {
    let err = good_set()
        .map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("Pid", "42")]),
            &[],
            &envelope(),
        )
        .unwrap_err();
    assert!(
        matches!(err, MapError::Invalid(ref errors) if errors[0].path == "/file"),
        "{err}"
    );
}

#[test]
fn unmapped_ids_and_oversized_records_are_errors() {
    let set = good_set();
    assert_eq!(
        set.map(
            SourceKind::OsCodeIntegrity,
            &record(99, &[]),
            &[],
            &envelope()
        )
        .unwrap_err(),
        MapError::Unmapped {
            source: SourceKind::OsCodeIntegrity,
            event_id: 99
        }
    );
    assert!(matches!(
        set.map(
            SourceKind::OsLegacyRuleCollection,
            &record(1, &[]),
            &[],
            &envelope()
        )
        .unwrap_err(),
        MapError::Unmapped { .. }
    ));
    let mut big = record(1, &[("File", "a"), ("Pid", "1")]);
    for i in 0..MAX_RECORD_FIELDS {
        big.fields.insert(format!("f{i}"), String::new());
    }
    assert_eq!(
        set.map(SourceKind::OsCodeIntegrity, &big, &[], &envelope())
            .unwrap_err(),
        MapError::TooManyFields
    );
}

#[test]
fn the_agent_owns_the_chain_fields() {
    let mut env = envelope();
    (env.seq, env.prev_hash) = (9, Some("11".repeat(32).parse().unwrap()));
    let rec = record(
        1,
        &[("File", "a"), ("Pid", "1"), ("seq", "0"), ("prev_hash", "")],
    );
    let event = good_set()
        .map(SourceKind::OsCodeIntegrity, &rec, &[], &env)
        .unwrap()
        .event;
    assert_eq!((event.seq, event.prev_hash), (9, env.prev_hash));
    env.prev_hash = None;
    assert!(matches!(
        good_set()
            .map(SourceKind::OsCodeIntegrity, &rec, &[], &env)
            .unwrap_err(),
        MapError::Invalid(_)
    ));
}

#[test]
fn signatures_are_ordered_by_index() {
    let mapped = good_set()
        .map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[sig("1", "2", "Second"), sig("0", "2", "First")],
            &envelope(),
        )
        .unwrap();
    let signers = mapped.event.file.unwrap().signers;
    assert_eq!(
        signers
            .as_slice()
            .iter()
            .map(|s| s.publisher.as_ref().unwrap().as_str())
            .collect::<Vec<_>>(),
        ["First", "Second"]
    );
    assert_eq!(
        signers.as_slice()[0].tbs_hash.as_ref().unwrap().to_string(),
        "ab12"
    );
    assert!(mapped.signatures_incomplete.is_none());
}

#[test]
fn missing_signatures_are_reported_not_hidden() {
    let mapped = good_set()
        .map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[sig("0", "3", "Only")],
            &envelope(),
        )
        .unwrap();
    assert_eq!(mapped.signatures_incomplete, Some((1, 3)));
}

#[test]
fn an_unsigned_file_has_no_signers() {
    let unsigned = record(2, &[("Count", "0"), ("Index", "0")]);
    let mapped = good_set()
        .map(
            SourceKind::OsCodeIntegrity,
            &record(1, &[("File", "a"), ("Pid", "1")]),
            &[unsigned],
            &envelope(),
        )
        .unwrap();
    assert!(
        mapped.event.file.unwrap().signers.is_empty() && mapped.signatures_incomplete.is_none()
    );
}

#[test]
fn inconsistent_signatures_are_rejected() {
    let (set, rec) = (good_set(), record(1, &[("File", "a"), ("Pid", "1")]));
    let map = |sigs: &[Record]| set.map(SourceKind::OsCodeIntegrity, &rec, sigs, &envelope());
    let mut wrong_id = sig("1", "1", "A");
    wrong_id.event_id = 3;
    let mut wrong_activity = sig("1", "1", "A");
    wrong_activity.activity_id = Some("00000000-0000-0000-0000-000000000001".parse().unwrap());
    let mut wide = sig("0", "1", "A");
    for i in 0..MAX_RECORD_FIELDS {
        wide.fields.insert(format!("f{i}"), String::new());
    }
    let unsigned = || record(2, &[("Count", "0"), ("Index", "0")]);
    let many: Vec<Record> = (0..65).map(|i| sig(&i.to_string(), "65", "A")).collect();
    for (sigs, why) in [
        (vec![wrong_id], "expected event 2"),
        (vec![wrong_activity], "activity ID"),
        (
            vec![sig("0", "2", "A"), sig("0", "2", "B")],
            "appears twice",
        ),
        (vec![sig("0", "1", "A"), sig("1", "2", "B")], "disagree"),
        (
            vec![sig("0", "1", "A"), sig("1", "1", "B")],
            "not below the count",
        ),
        (vec![sig("5", "2", "A")], "not below the count"),
        (vec![sig("0", "65", "A")], "more than 64"),
        (many, "more than the 64"),
        (vec![sig("x", "1", "A")], "not a number"),
        (vec![unsigned(), unsigned()], "exactly one record"),
        (vec![wide], "more than 256 fields"),
    ] {
        let err = map(&sigs).unwrap_err();
        assert!(
            matches!(&err, MapError::BadSignatures(w) if w.contains(why)),
            "{why}: {err}"
        );
    }
    let mut no_activity = rec;
    no_activity.activity_id = None;
    assert!(matches!(
        set.map(
            SourceKind::OsCodeIntegrity,
            &no_activity,
            &[sig("1", "1", "A")],
            &envelope()
        )
        .unwrap_err(),
        MapError::BadSignatures(_)
    ));
}

#[test]
fn when_selects_the_entry() {
    let text = file_with(&format!(
        "{}{}",
        when_entry(
            "      field: Kind\n      equals: [DLL]\n",
            "library.decision"
        ),
        when_entry(
            "      field: File\n      ends_with: [.SYS]\n",
            "driver.decision"
        ),
    ));
    let set = MappingSet::from_yaml("t.yaml", &text).unwrap();
    let map = |fields: &[(&str, &str)]| {
        set.map(
            SourceKind::OsCodeIntegrity,
            &record(1, fields),
            &[],
            &envelope(),
        )
    };
    assert_eq!(
        map(&[("Kind", "dll"), ("File", "a"), ("Pid", "1")])
            .unwrap()
            .event
            .event_type,
        EventType::LibraryDecision
    );
    assert_eq!(
        map(&[("File", "C:\\x.sys"), ("Pid", "1")])
            .unwrap()
            .event
            .event_type,
        EventType::DriverDecision
    );
    assert!(matches!(
        map(&[("File", "a.exe"), ("Pid", "1")]),
        Err(MapError::Unmapped { .. })
    ));
}

#[test]
fn empty_and_absent_values_are_never_dropped() {
    let head = "absent_values: [\"-\"]\nvalue_maps:\n  lt:\n    \"2\": interactive\n";
    let entry = format!(
        "{GOOD_ENTRY}      Type:\n        to: /user/logon_type\n        values: lt\n    signatures:\n      source_event_id: 2\n      count_field: Count\n      index_field: Index\n      field_map:\n        Publisher: publisher\n        Tbs: tbs_hash\n"
    );
    let set = MappingSet::from_yaml("t.yaml", &file_11(head, &entry)).unwrap();
    for empty in ["", "-"] {
        let rec = record(1, &[("File", "a"), ("Pid", "1"), ("Type", empty)]);
        let signer = record(
            2,
            &[
                ("Count", "1"),
                ("Index", "0"),
                ("Publisher", "P"),
                ("Tbs", empty),
            ],
        );
        let mapped = set
            .map(SourceKind::OsSecurity, &rec, &[signer], &envelope())
            .unwrap();
        assert!(mapped.dropped.is_empty(), "{empty:?}: {:?}", mapped.dropped);
        assert!(mapped.event.user.is_none());
        assert!(
            mapped.event.file.unwrap().signers.as_slice()[0]
                .tbs_hash
                .is_none()
        );
    }
}

#[test]
fn when_values_and_absent_values_are_checked() {
    let when = GOOD_ENTRY.replace(
        "    canonical_type:",
        "    when:\n      field: X\n      equals: [\"-\"]\n    canonical_type:",
    );
    assert!(load_error_11("absent_values: [\"-\"]\n", &when).contains("never matches"));
    let many: Vec<String> = (0..17).map(|i| format!("\"v{i}\"")).collect();
    assert!(
        load_error_11(
            &format!("absent_values: [{}]\n", many.join(", ")),
            GOOD_ENTRY
        )
        .contains("more than 16")
    );
}
