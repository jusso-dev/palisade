//! Golden tests for the shipped mapping files.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use palisade_proto::events::{
    CURRENT, EventType, Host, HostId, Labels, Outcome, SourceKind, TenantId, Timestamp, schema,
};
use palisade_proto::mapping::{Envelope, MappingSet, Record, THIRD_PARTY};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    source: SourceKind,
    record: RecordDoc,
    #[serde(default)]
    signatures: Vec<RecordDoc>,
    #[serde(default)]
    dropped: Vec<String>,
    #[serde(default)]
    signatures_incomplete: Option<(usize, u64)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordDoc {
    event_id: u32,
    time_created: String,
    #[serde(default)]
    record_id: Option<u64>,
    #[serde(default)]
    channel: Option<String>,
    #[serde(default)]
    activity_id: Option<String>,
    fields: BTreeMap<String, String>,
}

impl RecordDoc {
    fn into_record(self) -> Record {
        Record {
            event_id: self.event_id,
            time_created: Timestamp::parse_utc(&self.time_created).unwrap(),
            record_id: self.record_id,
            channel: self.channel,
            activity_id: self.activity_id.map(|a| a.parse().unwrap()),
            fields: self.fields,
        }
    }
}

fn envelope() -> Envelope {
    let host: Host = serde_json::from_value(serde_json::json!({
        "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60", "name": "WS-0001",
        "os": "Windows 11 Enterprise", "os_build": "26100.2314",
        "arch": "x86_64", "agent_version": "0.1.0"
    }))
    .unwrap();
    assert_eq!(
        host.id,
        HostId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60".parse().unwrap())
    );
    Envelope {
        event_id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".parse().unwrap(),
        tenant_id: TenantId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61".parse().unwrap()),
        host,
        seq: 41,
        prev_hash: Some("5e".repeat(32).parse().unwrap()),
        clock_synced: true,
        ts_agent_monotonic: Some(123_456_789),
        clock_skew_ms: Some(-3),
        labels: Labels::default(),
    }
}

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(sub)
}

fn fixtures_in(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(prefix) && n.ends_with(".json") && !n.ends_with(".expected.json")
        })
        .collect();
    paths.sort();
    assert!(
        !paths.is_empty(),
        "no mapping fixtures in {}",
        dir.display()
    );
    paths
}

fn run_golden(set: &MappingSet, paths: &[PathBuf]) -> BTreeSet<(SourceKind, u32, EventType)> {
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler
        .add_resource(schema::SCHEMA_ID, schema::generate())
        .unwrap();
    let index = compiler.compile(schema::SCHEMA_ID, &mut schemas).unwrap();
    let bless = std::env::var_os("PALISADE_BLESS").is_some();
    let mut covered = BTreeSet::new();
    for path in paths {
        let name = path.display().to_string();
        let f: Fixture = serde_json::from_str(&fs::read_to_string(path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let record = f.record.into_record();
        let sigs: Vec<Record> = f
            .signatures
            .into_iter()
            .map(RecordDoc::into_record)
            .collect();
        let mapped = set
            .map(f.source, &record, &sigs, &envelope())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let dropped: Vec<&str> = mapped.dropped.iter().map(|d| d.field.as_str()).collect();
        assert_eq!(dropped, f.dropped, "{name}: dropped fields");
        assert_eq!(
            mapped.signatures_incomplete, f.signatures_incomplete,
            "{name}: signature counts"
        );
        covered.insert((f.source, record.event_id, mapped.event.event_type));
        let event = &mapped.event;
        if let Err(e) = schemas.validate(&serde_json::to_value(event).unwrap(), index) {
            panic!("{name}: the mapped event fails the JSON Schema: {e:#}");
        }
        if event.event_type.as_str().ends_with(".decision") {
            assert!(
                event.ism_0585_gaps().is_empty(),
                "{name}: ISM-0585 gaps {:?}",
                event.ism_0585_gaps()
            );
        }
        assert_eq!(event.schema_version, CURRENT, "{name}");
        let expected_path = path.with_extension("expected.json");
        let text = format!("{}\n", serde_json::to_string_pretty(event).unwrap());
        if bless {
            fs::write(&expected_path, &text).unwrap();
            continue;
        }
        let expected = fs::read_to_string(&expected_path)
            .unwrap_or_else(|_| panic!("{name} has no .expected.json; bless it"))
            .replace("\r\n", "\n");
        assert!(
            expected == text,
            "{name}: differs from {}.\nGot:\n{text}",
            expected_path.display()
        );
    }
    covered
}

fn assert_covered(
    set: &MappingSet,
    covered: &BTreeSet<(SourceKind, u32, EventType)>,
    sources: &[SourceKind],
) {
    for &source in sources {
        let ids = set.event_ids(source);
        assert!(!ids.is_empty(), "{} has no mappings", source.as_str());
        for id in ids {
            for ty in set.canonical_types(source, id) {
                assert!(
                    covered.contains(&(source, id, ty)),
                    "{} event {id} as `{}` has no fixture",
                    source.as_str(),
                    ty.as_str()
                );
            }
        }
    }
}

#[test]
fn golden_fixtures_map_to_expected_events() {
    let set = MappingSet::builtin().unwrap();
    let covered = run_golden(&set, &fixtures_in(&dir("mappings"), ""));
    assert_covered(
        &set,
        &covered,
        &[
            SourceKind::OsCodeIntegrity,
            SourceKind::OsLegacyRuleCollection,
            SourceKind::OsSecurity,
            SourceKind::OsPowershell,
            SourceKind::OsSystem,
        ],
    );
}

#[test]
fn third_party_fixtures_map_to_expected_events() {
    for (format, _, _) in THIRD_PARTY {
        let set = MappingSet::third_party(format).unwrap().unwrap();
        let covered = run_golden(
            &set,
            &fixtures_in(&dir("third_party"), &format!("{format}_")),
        );
        assert_covered(&set, &covered, &[SourceKind::ThirdParty]);
    }
}

#[test]
fn shipped_files_name_no_products() {
    let builtin = palisade_proto::mapping::BUILTIN
        .iter()
        .map(|(n, t)| (*n, *t));
    let third = THIRD_PARTY.iter().map(|(_, n, t)| (*n, *t));
    for (name, text) in builtin.chain(third) {
        for line in text.lines() {
            let lower = line.to_ascii_lowercase();
            for word in [
                "copyright",
                "trademark",
                "(r)",
                "(tm)",
                "\u{ae}",
                "\u{2122}",
            ] {
                assert!(!lower.contains(word), "{name}: {line}");
            }
        }
    }
}

#[test]
fn acceptance_enforced_block_and_script_block() {
    use palisade_proto::eventlog::correlate::{
        CODE_INTEGRITY, Correlator, DEFAULT_WAIT, SCRIPT_HOSTS,
    };
    let set = MappingSet::builtin().unwrap();
    for (file, ty, pairing) in [
        ("ci_3077_exe.json", EventType::ExecDecision, CODE_INTEGRITY),
        (
            "rc_8029_script.json",
            EventType::ScriptDecision,
            SCRIPT_HOSTS,
        ),
    ] {
        let f: Fixture =
            serde_json::from_slice(&fs::read(dir("mappings").join(file)).unwrap()).unwrap();
        let mut corr = Correlator::new(pairing, DEFAULT_WAIT);
        let mut groups = Vec::new();
        for (i, rec) in std::iter::once(f.record).chain(f.signatures).enumerate() {
            groups.extend(corr.push(rec.into_record(), u64::try_from(i).unwrap()));
        }
        let [group] = groups.as_slice() else {
            panic!("expected one completed decision for {file}");
        };
        assert!(!group.incomplete && corr.pending() == 0);
        let event = set
            .map(f.source, &group.record, &group.signatures, &envelope())
            .unwrap()
            .event;
        assert_eq!(
            (event.event_type, event.outcome),
            (ty, Outcome::Blocked),
            "{file}"
        );
        let file_info = event.file.as_ref().unwrap();
        assert!(file_info.path.is_some(), "{file}: file name");
        assert!(
            file_info.hashes.sha256.is_some() || file_info.hashes.authenticode_sha256.is_some(),
            "{file}: hashes"
        );
        assert!(
            !file_info.signers.is_empty() && file_info.signers.as_slice()[0].publisher.is_some(),
            "{file}: signer"
        );
        assert!(
            event.user.as_ref().and_then(|u| u.sid.as_ref()).is_some(),
            "{file}: user"
        );
        assert!(
            event.host.name.is_some()
                && event.ts.to_string().len() == 27
                && event.ism_0585_gaps().is_empty(),
            "{file}"
        );
    }
}

#[test]
fn rendered_rule_collection_field_names_preserve_fixture_decisions() {
    let set = MappingSet::builtin().unwrap();
    for name in [
        "rc_8004_dll.json",
        "rc_8006_msi.json",
        "rc_8025_packaged.json",
    ] {
        let f: Fixture =
            serde_json::from_slice(&fs::read(dir("mappings").join(name)).unwrap()).unwrap();
        let mut rec = f.record.into_record();
        let original = set.map(f.source, &rec, &[], &envelope()).unwrap().event;
        rec.fields = rec
            .fields
            .into_iter()
            .map(|(k, v)| (k.strip_suffix("Buffer").unwrap_or(&k).to_owned(), v))
            .collect();
        assert_eq!(
            set.map(f.source, &rec, &[], &envelope()).unwrap().event,
            original,
            "{name}"
        );
    }
}

#[test]
fn malformed_fixture_values_do_not_stop_the_event() {
    let set = MappingSet::builtin().unwrap();
    let fields = BTreeMap::from([
        ("FileName".into(), "\\Device\\HarddiskVolume3\\x.exe".into()),
        ("SHA256FlatHash".into(), "not hex".into()),
        ("System.UserID".into(), "S-1-5-18".into()),
    ]);
    let record = Record {
        event_id: 3077,
        time_created: Timestamp::parse_utc("2026-11-24T03:15:22Z").unwrap(),
        record_id: None,
        channel: None,
        activity_id: None,
        fields,
    };
    let mapped = set
        .map(SourceKind::OsCodeIntegrity, &record, &[], &envelope())
        .unwrap();
    assert_eq!(mapped.dropped.len(), 1);
    assert!(mapped.event.file.unwrap().hashes.sha256.is_none());
}

#[test]
fn origin_reputation_flags_preserve_false_and_missing_values() {
    use palisade_proto::eventlog::os_ids::{PASSES_REPUTATION, REPUTATION_ENABLED};
    let f: Fixture =
        serde_json::from_slice(include_bytes!("fixtures/mappings/ci_3088_origin.json")).unwrap();
    let mut rec = f.record.into_record();
    let set = MappingSet::builtin().unwrap();
    let map = |r: &Record| {
        set.map(f.source, r, &[], &envelope())
            .unwrap()
            .event
            .native
            .unwrap()
    };
    assert!(map(&rec).diagnostics.is_none());
    rec.fields.insert(REPUTATION_ENABLED.into(), "false".into());
    rec.fields.insert(PASSES_REPUTATION.into(), "true".into());
    let obs = map(&rec).diagnostics.unwrap();
    assert_eq!(
        (obs.reputation_enabled, obs.passes_reputation),
        (Some(false), Some(true))
    );
}

#[test]
fn rule_collection_8029_maps_host_enforced_action_to_context_info() {
    let f: Fixture =
        serde_json::from_slice(include_bytes!("fixtures/mappings/rc_8029_script.json")).unwrap();
    let mut rec = f.record.into_record();
    rec.fields
        .insert("HostEnforcedAction".into(), "ConstrainedLanguage".into());
    let set = MappingSet::builtin().unwrap();
    let mapped = set.map(f.source, &rec, &[], &envelope()).unwrap();
    let diag = mapped.event.native.unwrap().diagnostics.unwrap();
    assert_eq!(
        diag.context_info.as_ref().map(|t| t.as_str()),
        Some("ConstrainedLanguage")
    );
}
