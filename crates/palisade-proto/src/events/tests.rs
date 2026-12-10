#![allow(clippy::indexing_slicing)]

use proptest::prelude::*;
use serde_json::{Value, json};

use super::arbitrary;
use super::*;

const UUID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const TS: &str = "2026-11-24T03:15:22.123456Z";

fn minimal_json() -> Value {
    json!({
        "schema_version": "1.0.0", "event_id": UUID, "event_type": "agent.started",
        "category": "agent", "action": "start", "outcome": "info", "severity": 2,
        "description": "The agent started.", "ts": TS, "clock_synced": true,
        "tenant_id": UUID, "host": { "id": UUID }, "seq": 0
    })
}

fn minimal() -> Event {
    serde_json::from_value(minimal_json()).unwrap()
}

fn with(patch: Value) -> Value {
    let mut value = minimal_json();
    for (k, v) in patch.as_object().unwrap() {
        if v.is_null() {
            value.as_object_mut().unwrap().remove(k);
        } else {
            value[k] = v.clone();
        }
    }
    value
}

fn parse(patch: Value) -> Result<Event, LoadError> {
    Event::from_json(&with(patch).to_string())
}

fn parse_ok(patch: Value) -> Event {
    parse(patch).unwrap()
}

fn v11(patch: Value) -> Event {
    let mut v = with(json!({ "schema_version": "1.1.0" }));
    for (k, val) in patch.as_object().unwrap() {
        v[k] = val.clone();
    }
    Event::from_json(&v.to_string()).unwrap()
}

fn codes(event: &Event) -> Vec<EventErrorCode> {
    event
        .validate()
        .err()
        .unwrap_or_default()
        .into_iter()
        .map(|e| e.code)
        .collect()
}

fn added_at(v: SchemaVersion) -> Vec<&'static str> {
    ADDED
        .iter()
        .filter(|(_, ver)| *ver == v)
        .map(|(p, _)| *p)
        .collect()
}

// ---------------------------------------------------------------- values

#[test]
fn timestamps_have_one_spelling() {
    assert_eq!(TS.parse::<Timestamp>().unwrap().to_string(), TS);
    for bad in [
        "2026-11-24T03:15:22Z",
        "2026-11-24T03:15:22.123Z",
        "2026-11-24T03:15:22.1234567Z",
        "2026-11-24T03:15:22.123456+00:00",
        "2026-11-24t03:15:22.123456Z",
        "2026-11-24 03:15:22.123456Z",
        "2026-02-30T00:00:00.000000Z",
        "2025-02-29T00:00:00.000000Z",
        "2026-11-24T24:00:00.000000Z",
        "2026-11-24T23:59:60.000000Z",
        "0000-01-01T00:00:00.000000Z",
        "+2026-11-24T03:15:22.123456Z",
        "1900-02-29T00:00:00.000000Z",
    ] {
        assert!(bad.parse::<Timestamp>().is_err(), "accepted {bad:?}");
    }
    for ok in ["2024-02-29T00:00:00.000000Z", "2000-02-29T00:00:00.000000Z"] {
        assert!(ok.parse::<Timestamp>().is_ok(), "rejected {ok:?}");
    }
}

#[test]
fn timestamps_from_os_logs_are_truncated_to_microseconds() {
    for (raw, want) in [
        ("2026-11-24T03:15:22.1234567Z", TS),
        ("2026-11-24T03:15:22Z", "2026-11-24T03:15:22.000000Z"),
        ("2026-11-24T03:15:22.5Z", "2026-11-24T03:15:22.500000Z"),
    ] {
        assert_eq!(Timestamp::parse_utc(raw).unwrap().to_string(), want);
    }
    for bad in ["2026-11-24T03:15:22.Z", "2026-11-24T03:15:22.1234567890Z"] {
        assert!(Timestamp::parse_utc(bad).is_err());
    }
}

#[test]
fn timestamp_bounds_and_epoch() {
    assert_eq!(
        Timestamp::from_unix_micros(0).unwrap().to_string(),
        "1970-01-01T00:00:00.000000Z"
    );
    assert_eq!(Timestamp::MIN.to_string(), "0001-01-01T00:00:00.000000Z");
    assert_eq!(Timestamp::MAX.to_string(), "9999-12-31T23:59:59.999999Z");
    assert!(Timestamp::from_unix_micros(Timestamp::MIN.unix_micros() - 1).is_none());
    assert!(Timestamp::from_unix_micros(Timestamp::MAX.unix_micros() + 1).is_none());
    assert_eq!(
        Timestamp::from_unix_micros(-1).unwrap().to_string(),
        "1969-12-31T23:59:59.999999Z"
    );
}

#[test]
fn sids_are_canonical() {
    for good in [
        "S-1-5-18",
        "S-1-0",
        "S-1-5-21-1004336348-1177238915-682003330-512",
        "S-1-4294967295-4294967295",
        "S-1-0x000100000000-1",
        "S-1-0xFFFFFFFFFFFF",
    ] {
        assert_eq!(good.parse::<Sid>().unwrap().as_str(), good);
    }
    for bad in [
        "",
        "S-1",
        "S-1-",
        "s-1-5-18",
        "S-1-0x5-18",
        "S-1-4294967296",
        "S-1-0x000100000000a",
        "S-1-0x00010000000a",
        "S-2-5-18",
        "S-1-05-18",
        "S-1-5-018",
        "S-1-5-4294967296",
        "S-1-0x1000000000000",
        "S-1-5-18-",
        "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        "S-1-5-+1",
    ] {
        assert!(bad.parse::<Sid>().is_err(), "accepted {bad:?}");
    }
}

#[test]
fn sids_normalise_os_spellings() {
    for (raw, canonical) in [
        ("s-1-5-18", "S-1-5-18"),
        ("S-1-0x5-18", "S-1-5-18"),
        ("S-1-0x100000000-1", "S-1-0x000100000000-1"),
        ("S-1-0xabcdefabcdef", "S-1-0xABCDEFABCDEF"),
        ("S-1-4294967296", "S-1-0x000100000000"),
    ] {
        assert_eq!(Sid::normalise(raw).unwrap().as_str(), canonical, "{raw}");
    }
    assert!(Sid::normalise("not a sid").is_err());
}

#[test]
fn sids_agree_with_the_file_identity_parser() {
    use palisade_fileid::fsctx::sid::Sid as FsSid;
    for (auth, subs) in [
        (5u64, vec![18u32]),
        (1 << 32, vec![1]),
        ((1 << 48) - 1, vec![]),
        (0, vec![0; 15]),
    ] {
        let fs = FsSid::new(auth, &subs).unwrap();
        let ours: Sid = fs.to_string().parse().unwrap();
        assert_eq!(ours, Sid::from(fs));
        assert_eq!(ours.as_str().parse::<FsSid>().unwrap(), fs);
    }
}

#[test]
fn hex_values_are_lowercase_and_sized() {
    assert_eq!(
        "ab".repeat(32).parse::<Sha256Hex>().unwrap().to_string(),
        "ab".repeat(32)
    );
    for bad in [
        "AB".repeat(32),
        "ab".repeat(31),
        format!("0x{}", "ab".repeat(32)),
    ] {
        assert!(bad.parse::<Sha256Hex>().is_err());
    }
    assert!("ab".repeat(20).parse::<Sha1Hex>().is_ok());
    assert!("ab".parse::<HexBytes>().is_ok());
    for bad in ["", "abc", &"ab".repeat(65)] {
        assert!(bad.parse::<HexBytes>().is_err());
    }
}

#[test]
fn guids_are_canonical() {
    let g = "a244370e-44c9-4c06-b551-f6016e563076";
    assert_eq!(g.parse::<Guid>().unwrap().to_string(), g);
    for bad in [
        "{a244370e-44c9-4c06-b551-f6016e563076}",
        "A244370E-44C9-4C06-B551-F6016E563076",
        "a244370e44c94c06b551f6016e563076",
        "a244370e-44c9-4c06-b551-f6016e56307",
        "a244370e-44c9-4c06-b551f-6016e563076",
    ] {
        assert!(bad.parse::<Guid>().is_err(), "accepted {bad:?}");
    }
}

#[test]
fn ip_addresses_are_canonical() {
    for good in ["192.0.2.1", "2001:db8::1", "::1", "::ffff:192.0.2.1"] {
        assert!(good.parse::<IpAddress>().is_ok(), "{good}");
    }
    for bad in [
        "192.000.2.1",
        "2001:DB8::1",
        "2001:db8:0:0:0:0:0:1",
        "[::1]",
        "",
    ] {
        assert!(bad.parse::<IpAddress>().is_err(), "accepted {bad:?}");
    }
}

#[test]
fn severity_maps_to_syslog() {
    let codes: Vec<u8> = (0..=10)
        .map(|s| Severity::new(s).unwrap().syslog().code())
        .collect();
    assert_eq!(codes, [7, 6, 6, 6, 5, 5, 4, 4, 3, 2, 1]);
    assert!(Severity::new(11).is_none());
    assert!(serde_json::from_str::<Severity>("11").is_err());
    assert!(serde_json::from_str::<Severity>("-1").is_err());
    assert!((0..=10).all(|s| Severity::new(s).unwrap().syslog() != SyslogSeverity::Emergency));
}

#[test]
fn text_and_lists_are_bounded() {
    assert!(Name::new("").is_err());
    assert!(Name::new("x".repeat(256)).is_ok());
    assert!(Name::new("x".repeat(257)).is_err());
    assert!(Name::new("\u{4e2d}".repeat(256)).is_ok());
    assert!(serde_json::from_value::<Name>(json!("x".repeat(2000))).is_err());
    assert!(serde_json::from_value::<Name>(json!("x".repeat(256))).is_ok());
    let too_many: Vec<String> = (0..33).map(|i| format!("\"10.0.0.{i}\"")).collect();
    assert!(
        serde_json::from_str::<BoundedVec<IpAddress, 32>>(&format!("[{}]", too_many.join(",")))
            .is_err()
    );
}

#[test]
fn labels_reject_duplicates_and_bad_keys() {
    for bad in [
        r#"{"team":"a","team":"b"}"#,
        r#"{"Team":"a"}"#,
        r#"{"team":""}"#,
    ] {
        assert!(serde_json::from_str::<Labels>(bad).is_err());
    }
    assert!(serde_json::from_str::<Labels>(r#"{"app.tier":"web"}"#).is_ok());
}

#[test]
fn event_mode_follows_policy_mode() {
    for (pm, em) in [
        (Mode::Disabled, None),
        (Mode::Enforce, Some(EventMode::Enforce)),
        (Mode::Audit, Some(EventMode::Audit)),
        (Mode::Monitor, Some(EventMode::Monitor)),
        (Mode::Learning, Some(EventMode::Learning)),
    ] {
        assert_eq!(EventMode::from_policy_mode(pm), em);
    }
}

// ---------------------------------------------------------------- envelope

#[test]
fn minimal_event_reads_and_validates() {
    let event = Event::from_json(&minimal_json().to_string()).unwrap();
    assert_eq!(event, minimal());
    event.validate().unwrap();
    assert_eq!(
        event.to_canonical_json().unwrap(),
        format!(
            concat!(
                r#"{{"schema_version":"1.0.0","event_id":"{u}","event_type":"agent.started","#,
                r#""category":"agent","action":"start","outcome":"info","severity":2,"#,
                r#""description":"The agent started.","ts":"{t}","#,
                r#""clock_synced":true,"tenant_id":"{u}","host":{{"id":"{u}"}},"seq":0}}"#
            ),
            u = UUID,
            t = TS
        )
    );
}

#[test]
fn unknown_fields_are_rejected_everywhere() {
    for patch in [
        json!({ "extra": 1 }),
        json!({ "host": { "id": UUID, "extra": 1 } }),
        json!({ "file": { "hashes": { "sha512": "00" } } }),
        json!({ "process": { "parent": { "parent": {} } } }),
    ] {
        assert!(parse(patch.clone()).is_err(), "accepted {patch}");
    }
}

#[test]
fn null_is_never_a_value() {
    for patch in [
        json!({ "prev_hash": Value::Null, "seq": 1 }),
        json!({ "file": Value::Null }),
        json!({ "mode": Value::Null }),
        json!({ "host": { "id": UUID, "name": Value::Null } }),
        json!({ "script": { "path": Value::Null, "inline": true } }),
    ] {
        let mut value = minimal_json();
        for (k, v) in patch.as_object().unwrap() {
            value[k] = v.clone();
        }
        assert!(
            Event::from_json(&value.to_string()).is_err(),
            "accepted {patch}"
        );
    }
}

#[test]
fn version_peek_skips_other_values() {
    for v in [
        json!(1),
        json!([1, 2, 3]),
        json!({ "a": [1, { "b": 2 }] }),
        json!(true),
    ] {
        assert!(
            matches!(
                parse(json!({ "schema_version": v })),
                Err(LoadError::MissingSchemaVersion)
            ),
            "{v}"
        );
    }
}

#[test]
fn versions_are_checked_before_fields() {
    let read = |v: &str| parse(json!({ "schema_version": v, "extra": 1 }));
    for v in ["2.0.0", "0.9.0"] {
        assert!(matches!(
            read(v),
            Err(LoadError::UnsupportedSchemaVersion(_))
        ));
    }
    assert!(matches!(
        read("1.12.0"),
        Err(LoadError::NewerMinorVersion(_))
    ));
    for v in [
        "1.0.0", "1.0.1", "1.1.0", "1.1.7", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0",
        "1.8.0", "1.9.0", "1.10.0", "1.11.0",
    ] {
        assert!(matches!(read(v), Err(LoadError::Json(_))), "{v}");
    }
    for patch in [
        json!({ "schema_version": null }),
        json!({ "schema_version": "1.0" }),
    ] {
        assert!(matches!(parse(patch), Err(LoadError::MissingSchemaVersion)));
    }
}

#[test]
fn validate_reports_every_broken_rule() {
    let mut event = minimal();
    event.event_type = EventType::ExecDecision;
    event.seq = 5;
    event.script = Some(Script {
        path: Some(LongText::new("C:\\a.ps1").unwrap()),
        inline: true,
        ..Script::default()
    });
    let got: Vec<_> = event
        .validate()
        .unwrap_err()
        .iter()
        .map(|e| (e.code, e.path))
        .collect();
    assert_eq!(
        got,
        [
            (EventErrorCode::CategoryMismatch, "/category"),
            (EventErrorCode::MissingFieldSet(FieldSet::File), "/file"),
            (EventErrorCode::ChainLink, "/prev_hash"),
            (EventErrorCode::ScriptPathXorInline, "/script"),
        ]
    );
    let mut empty_script = minimal();
    empty_script.script = Some(Script::default());
    assert_eq!(codes(&empty_script)[0], EventErrorCode::ScriptPathXorInline);
    let mut first = minimal();
    first.prev_hash = Some(Hex::from_bytes([0; 32]));
    assert_eq!(codes(&first)[0], EventErrorCode::ChainLink);
}

#[test]
fn ism_0585_gaps_name_what_is_missing() {
    let mut event = minimal();
    assert_eq!(event.ism_0585_gaps(), ["user or process", "file name"]);
    event.user = Some(User {
        sid: Some("S-1-5-18".parse().unwrap()),
        ..User::default()
    });
    assert_eq!(event.ism_0585_gaps(), ["file name"]);
    event.native = Some(Native {
        clsid: Some(Guid::from_bytes([1; 16])),
        ..Native::default()
    });
    assert!(event.ism_0585_gaps().is_empty());
}

#[test]
fn registry_strings_round_trip() {
    for t in EventType::ALL {
        assert_eq!(t.as_str().parse::<EventType>().unwrap(), t);
        assert_eq!(serde_json::to_value(t).unwrap(), t.as_str());
        assert!(!t.description().is_empty());
    }
    assert!("exec.unknown".parse::<EventType>().is_err());
}

// ---------------------------------------------------------------- properties

fn compiled_schema() -> (boon::Schemas, boon::SchemaIndex) {
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.enable_format_assertions();
    compiler
        .add_resource(schema::SCHEMA_ID, schema::generate())
        .unwrap();
    let index = compiler.compile(schema::SCHEMA_ID, &mut schemas).unwrap();
    (schemas, index)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2_000)
    ))]

    #[test]
    fn generated_events_validate(event in arbitrary::event()) {
        prop_assert_eq!(event.validate(), Ok(()));
    }

    #[test]
    fn json_round_trip_is_lossless(event in arbitrary::event()) {
        let json = event.to_canonical_json().unwrap();
        let again = Event::from_json(&json).unwrap();
        prop_assert_eq!(&again, &event);
        prop_assert_eq!(again.to_canonical_json().unwrap(), json);
    }

    #[test]
    fn generated_events_match_the_json_schema(event in arbitrary::event()) {
        thread_local! {
            static SCHEMA: (boon::Schemas, boon::SchemaIndex) = compiled_schema();
        }
        let value = serde_json::to_value(&event).unwrap();
        SCHEMA.with(|(schemas, index)| {
            if let Err(e) = schemas.validate(&value, *index) {
                panic!("{e:#}\n{value:#}");
            }
        });
    }

    #[test]
    fn timestamp_text_round_trips(micros in Timestamp::MIN.unix_micros()..=Timestamp::MAX.unix_micros()) {
        let t = Timestamp::from_unix_micros(micros).unwrap();
        let text = t.to_string();
        prop_assert_eq!(text.parse::<Timestamp>().unwrap(), t);
        prop_assert_eq!(Timestamp::parse_utc(&text).unwrap(), t);
    }
}

// ---------------------------------------------------------------- 1.1 values

#[test]
fn dns_names_are_canonical() {
    for good in [
        "a",
        "files.example.org",
        "_ldap._tcp.example.org",
        "xn--bcher-kva.example",
        "1.2.3",
    ] {
        assert_eq!(good.parse::<DnsName>().unwrap().as_str(), good);
    }
    let (long_label, at_limit, too_long) =
        ("a".repeat(64), ["a"; 127].join("."), ["a"; 128].join("."));
    assert!(at_limit.parse::<DnsName>().is_ok());
    for bad in [
        "",
        "Files.example.org",
        "files.example.org.",
        "a..b",
        "-a.example",
        "a-.example",
        "a b",
        "b\u{fc}cher.example",
        long_label.as_str(),
        too_long.as_str(),
    ] {
        assert!(bad.parse::<DnsName>().is_err(), "accepted {bad:?}");
    }
    assert_eq!(
        DnsName::normalise("Files.Example.ORG.").unwrap().as_str(),
        "files.example.org"
    );
    assert!(DnsName::normalise("a..b").is_err());
}

#[test]
fn registry_keys_are_canonical() {
    for good in [
        "HKEY_LOCAL_MACHINE",
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies",
        "HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software",
        "HKEY_CURRENT_USER\\a b\\c/d",
    ] {
        assert_eq!(good.parse::<RegistryKey>().unwrap().as_str(), good);
    }
    let long = format!("HKEY_USERS\\{}", "x".repeat(256));
    for bad in [
        "",
        "HKLM\\SOFTWARE",
        "hkey_local_machine\\SOFTWARE",
        "HKEY_LOCAL_MACHINE\\",
        "HKEY_LOCAL_MACHINE\\\\SOFTWARE",
        "HKEY_LOCAL_MACHINEX",
        "\\REGISTRY\\MACHINE\\SOFTWARE",
        long.as_str(),
    ] {
        assert!(bad.parse::<RegistryKey>().is_err(), "accepted {bad:?}");
    }
    for (raw, canonical) in [
        ("HKLM\\SOFTWARE", "HKEY_LOCAL_MACHINE\\SOFTWARE"),
        ("hklm\\SOFTWARE\\", "HKEY_LOCAL_MACHINE\\SOFTWARE"),
        ("\\REGISTRY\\MACHINE\\SYSTEM", "HKEY_LOCAL_MACHINE\\SYSTEM"),
        ("\\Registry\\User\\S-1-5-18", "HKEY_USERS\\S-1-5-18"),
        ("HKCU", "HKEY_CURRENT_USER"),
        ("HKEY_CLASSES_ROOT\\.ps1", "HKEY_CLASSES_ROOT\\.ps1"),
    ] {
        assert_eq!(
            RegistryKey::normalise(raw).unwrap().as_str(),
            canonical,
            "{raw}"
        );
    }
    for bad in [
        "HKLMX\\a",
        "\\REGISTRY\\MACHINEX",
        "SOFTWARE\\x",
        "HKLM\\\\x",
    ] {
        assert!(RegistryKey::normalise(bad).is_err(), "normalised {bad:?}");
    }
}

#[test]
fn json_pointers_are_canonical() {
    for good in ["/a", "/rules/0/name", "/a~0b/c~1d", "/", "//"] {
        assert!(good.parse::<JsonPointer>().is_ok(), "{good}");
    }
    for bad in ["", "a", "/a~", "/a~2", "/~x"] {
        assert!(bad.parse::<JsonPointer>().is_err(), "accepted {bad:?}");
    }
}

#[test]
fn json_values_have_one_form() {
    let read = |s: &str| serde_json::from_str::<JsonValue>(s);
    let v = read(r#"{"b":[1,-2,true,"x"],"a":{"c":18446744073709551615}}"#).unwrap();
    assert_eq!(
        serde_json::to_string(&v).unwrap(),
        r#"{"a":{"c":18446744073709551615},"b":[1,-2,true,"x"]}"#
    );
    assert_eq!(
        JsonValue::new(json!(5u64)).unwrap(),
        JsonValue::new(json!(5i64)).unwrap()
    );
    assert_eq!(read("5").unwrap().to_json(), json!(5));
    assert_eq!(
        read("18446744073709551615").unwrap().to_json(),
        json!(u64::MAX)
    );
    let deep = (0..16).fold(json!(1), |v, _| json!([v]));
    for bad in [
        json!(null),
        json!([1, null]),
        json!(1.5),
        json!("x".repeat(4097)),
        json!({ "k".repeat(257): 1 }),
        Value::Array(vec![json!(1); 1024]),
        deep,
    ] {
        assert!(JsonValue::new(bad.clone()).is_err(), "built {bad}");
    }
    let ok = json!({ "b": [1, "x", true], "a": { "c": -1 } });
    assert_eq!(JsonValue::new(ok.clone()).unwrap().to_json(), ok);
    for bad in [
        "null",
        "[1,null]",
        r#"{"a":null}"#,
        "1.5",
        "1e3",
        r#"{"a":1,"a":2}"#,
        "-9223372036854775809",
    ] {
        assert!(read(bad).is_err(), "accepted {bad}");
    }
    let nest = |n: usize| format!("{}1{}", "[".repeat(n - 1), "]".repeat(n - 1));
    let items = |n: usize| format!("[{}]", vec!["1"; n].join(","));
    assert!(read(&nest(16)).is_ok() && read(&nest(17)).is_err());
    assert!(read(&items(1023)).is_ok() && read(&items(1024)).is_err());
    assert!(read(&format!("\"{}\"", "x".repeat(4096))).is_ok());
    assert!(read(&format!("\"{}\"", "x".repeat(4097))).is_err());
    assert!(read(&format!("{{\"{}\":1}}", "k".repeat(257))).is_err());
}

#[test]
fn sorted_sets_have_one_form() {
    type Set = SortedSet<AuditPolicyChange, 4>;
    let set: Set = serde_json::from_str(r#"["success_added","failure_added"]"#).unwrap();
    assert_eq!(
        set.as_slice(),
        [
            AuditPolicyChange::SuccessAdded,
            AuditPolicyChange::FailureAdded
        ]
    );
    for bad in [
        r#"["failure_added","success_added"]"#,
        r#"["success_added","success_added"]"#,
    ] {
        assert!(serde_json::from_str::<Set>(bad).is_err(), "accepted {bad}");
    }
    let built = Set::new(vec![
        AuditPolicyChange::FailureAdded,
        AuditPolicyChange::SuccessAdded,
        AuditPolicyChange::FailureAdded,
    ])
    .unwrap();
    assert_eq!(built, set);
}

#[test]
fn new_flags_are_written_only_when_set() {
    let reg = |extra: Value| parse(json!({ "schema_version": "1.1.0", "registry": extra }));
    assert!(reg(json!({ "default_value": true })).is_ok());
    assert!(reg(json!({ "default_value": false })).is_err());
    assert!(reg(json!({ "new": { "preview": "x", "truncated": false } })).is_err());
    assert!(parse(json!({ "script": { "path": "a.ps1", "inline": false } })).is_ok());
}

// ---------------------------------------------------------------- version & cross-field rules

#[test]
fn a_version_label_covers_everything_the_event_uses() {
    let old = minimal();
    assert_eq!(old.min_version(), V1_0);
    let mut relabelled = old;
    relabelled.schema_version = V1_1;
    assert_eq!(relabelled.validate(), Ok(()));
    for patch in [
        json!({ "network": {} }),
        json!({ "fim": {} }),
        json!({ "source": { "kind": "third_party", "format": "generic" } }),
        json!({ "source": { "kind": "os_security", "rule_name": "x" } }),
        json!({ "script": { "inline": true, "text": "x" } }),
        json!({ "event_type": "process.created", "category": "execution", "process": {} }),
    ] {
        let mut event = v11(patch.clone());
        assert_eq!(event.min_version(), V1_1, "{patch}");
        assert_eq!(event.validate(), Ok(()), "{patch}");
        event.schema_version = V1_0;
        assert_eq!(codes(&event), [EventErrorCode::NewerThanVersion], "{patch}");
    }
}

#[test]
fn the_1_2_policy_integrity_types_need_a_1_2_label() {
    let v1_2: Vec<&str> = EventType::ALL
        .iter()
        .filter(|t| t.since() == V1_2)
        .map(|t| t.as_str())
        .collect();
    assert_eq!(
        v1_2,
        [
            "policy.signature.invalid",
            "policy.rollback_rejected",
            "policy.target_mismatch",
            "policy.stale",
            "policy.lkg_loaded",
            "policy.emergency_loaded",
            "policy.schema_unsupported",
            "tamper.policy.rollback_suspected",
        ]
    );
    for t in EventType::ALL.iter().filter(|t| t.since() == V1_2) {
        let mut patch = json!({
            "schema_version": "1.2.0",
            "event_type": t.as_str(),
            "category": serde_json::to_value(t.category()).unwrap(),
        });
        if t.required().contains(&FieldSet::Policy) {
            patch["policy"] = json!({ "version": 7 });
        }
        let mut event = parse_ok(patch);
        assert_eq!(event.min_version(), V1_2, "{t}");
        assert_eq!(event.validate(), Ok(()), "{t}");
        event.schema_version = V1_1;
        assert_eq!(codes(&event), [EventErrorCode::NewerThanVersion], "{t}");
    }
}

#[test]
fn policy_kid_needs_a_1_3_label() {
    assert_eq!(added_at(V1_3), ["/policy/kid"]);
    assert!(EventType::ALL.iter().all(|t| t.since() != V1_3));
    let mut event = parse_ok(json!({
        "schema_version": "1.3.0", "event_type": "policy.applied", "category": "policy",
        "policy": { "version": 4, "kid": "06e3fd8fda29bb60ab59557de61edb0a" },
    }));
    assert_eq!(event.min_version(), V1_3);
    assert_eq!(event.validate(), Ok(()));
    assert_eq!(
        event
            .policy
            .as_ref()
            .and_then(|p| p.kid)
            .unwrap()
            .to_string(),
        "06e3fd8fda29bb60ab59557de61edb0a"
    );
    event.schema_version = V1_2;
    assert_eq!(codes(&event), [EventErrorCode::NewerThanVersion]);
    event.policy.as_mut().unwrap().kid = None;
    assert_eq!(event.min_version(), V1_0);
}

#[test]
fn every_1_1_field_set_and_type_is_newer_than_1_0() {
    for set in FieldSet::ALL {
        assert_eq!(set.since() == V1_1, pointer_since(set.pointer()) == V1_1);
    }
    for t in EventType::ALL {
        assert!(
            t.since() <= CURRENT && t.required().iter().all(|s| s.since() <= t.since()),
            "{}",
            t.as_str()
        );
    }
    for kind in SourceKind::ALL {
        assert_eq!(kind.since() == V1_1, kind == SourceKind::ThirdParty);
    }
}

#[test]
fn the_1_1_cross_field_rules_hold() {
    for (patch, code) in [
        (
            json!({ "source": { "kind": "third_party" } }),
            EventErrorCode::SourceFormat,
        ),
        (
            json!({ "source": { "kind": "os_security", "format": "generic" } }),
            EventErrorCode::SourceFormat,
        ),
        (
            json!({ "network": { "resolution": "dns" } }),
            EventErrorCode::ResolutionWithoutHostname,
        ),
        (
            json!({ "registry": { "value_name": "Run", "default_value": true } }),
            EventErrorCode::RegistryValueName,
        ),
        (
            json!({ "registry": { "old": { "truncated": true } } }),
            EventErrorCode::TruncatedWithoutPreview,
        ),
        (
            json!({ "admin": { "changes": [{ "op": "add", "path": "/a" }] } }),
            EventErrorCode::ChangeValues,
        ),
        (
            json!({ "admin": { "changes": [{ "op": "remove", "path": "/a", "old": 1, "new": 2 }] } }),
            EventErrorCode::ChangeValues,
        ),
    ] {
        assert_eq!(codes(&v11(patch.clone())), [code], "{patch}");
    }
    for ok in [
        json!({ "network": { "remote_hostname": "a.example", "resolution": "dns" } }),
        json!({ "registry": { "default_value": true } }),
        json!({ "registry": { "new": { "preview": "x", "truncated": true } } }),
        json!({ "admin": { "changes": [
            { "op": "add", "path": "/a", "new": 1 },
            { "op": "remove", "path": "/b", "old": "x" },
            { "op": "replace", "path": "/c", "old": [], "new": {} }
        ] } }),
    ] {
        assert_eq!(codes(&v11(ok.clone())), [], "{ok}");
    }
}

#[test]
fn ism_0585_accepts_network_device_and_registry_objects() {
    for (mut patch, gaps) in [
        (json!({ "network": { "url": "https://a.example/" } }), 0),
        (json!({ "network": { "remote_ip": "192.0.2.1" } }), 0),
        (json!({ "network": { "remote_port": 443 } }), 1),
        (json!({ "device": { "instance_id": "USB\\VID_1" } }), 0),
        (json!({ "device": { "vendor_id": 1 } }), 1),
        (json!({ "registry": { "key": "HKEY_USERS" } }), 0),
        (json!({ "registry": { "value_name": "Run" } }), 1),
    ] {
        patch["user"] = json!({ "sid": "S-1-5-18" });
        assert_eq!(v11(patch.clone()).ism_0585_gaps().len(), gaps, "{patch}");
    }
}

#[test]
fn every_added_pointer_raises_the_minimum_version() {
    for (pointer, since) in ADDED {
        let keys: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
        let mut value = with(json!({ "schema_version": "1.1.0" }));
        let (k, v): (&str, Value) = match keys.as_slice() {
            ["process", "process_arch"] => ("process", json!({"process_arch": "x64"})),
            ["process", "creator_key"] => ("process", json!({"creator_key": "42-123"})),
            ["process", "emulated"] => ("process", json!({"emulated": true})),
            ["user", "session"] => (
                "user",
                json!({"session_id": 2, "session": {"kind": "console"}}),
            ),
            ["mode_change"] => (
                "mode_change",
                json!({"old": "audit", "new": "enforce", "cause": "policy_changed"}),
            ),
            ["learning"] => (
                "learning",
                json!({"status": "not_learned", "reason": "denied_location", "location": "denied_user_profile", "count": 1, "first_seen": TS}),
            ),
            ["aggregate"] => (
                "aggregate",
                json!({"kind": "repeat", "count": 2, "first_seen": TS, "last_seen": TS}),
            ),
            ["time_source"] => ("time_source", json!("system")),
            ["local_ts"] => {
                value["time_source"] = json!("server_corrected");
                ("local_ts", json!(TS))
            }
            [set] => (*set, json!({})),
            ["source", "rule_name"] => {
                ("source", json!({ "kind": "os_security", "rule_name": "R" }))
            }
            ["source", _] => (
                "source",
                json!({ "kind": "third_party", "format": "generic" }),
            ),
            ["script", "text"] => ("script", json!({ "inline": true, "text": "x" })),
            ["policy", "kid"] => (
                "policy",
                json!({ "kid": "06e3fd8fda29bb60ab59557de61edb0a" }),
            ),
            ["native", "diagnostics"] => {
                ("native", json!({"diagnostics": {"com_approved": false}}))
            }
            ["native", "diagnostics", f] => (
                "native",
                json!({"diagnostics": { *f: if *f == "exit_status" { json!(0) } else { json!("x") } }}),
            ),
            ["identity", "privileges"] => ("identity", json!({"privileges": "SeDebugPrivilege"})),
            ["identity", f @ ("members_before" | "members_after")] => {
                ("identity", json!({ *f: ["S-1-5-21-1-2-3-500"] }))
            }
            ["agent", "losses"] => (
                "agent",
                json!({"losses": [{ "class": "allowed", "reason": "spool_full", "count": 1 }]}),
            ),
            ["agent", "chain_reset"] => (
                "agent",
                json!({"chain_reset": {"reason": "reinstall", "key_spki_sha256": "00".repeat(32), "signature": "00".repeat(96)}}),
            ),
            ["agent", f @ ("ingest_lag_records" | "ingest_queue_depth")] => {
                ("agent", json!({ *f: 42 }))
            }
            ["learning", "trigger"] => (
                "learning",
                json!({"status": "learned", "location": "protected", "count": 1, "first_seen": TS, "trigger": {"at": TS, "index": 0}}),
            ),
            ["learning", "written_by_window_process"] => (
                "learning",
                json!({"status": "learned", "location": "protected", "count": 1, "first_seen": TS, "written_by_window_process": true}),
            ),
            ["learning", "denied_location_exception"] => (
                "learning",
                json!({"status": "learned", "location": "denied_user_profile", "count": 1, "first_seen": TS, "denied_location_exception": "catalogue_entry"}),
            ),
            other => panic!("add a case for {other:?}"),
        };
        value[k] = v;
        let event =
            Event::from_json(&value.to_string()).unwrap_or_else(|e| panic!("{pointer}: {e}"));
        assert_eq!(event.min_version(), *since, "{pointer}");
    }
}

#[test]
fn json_pointer_schema_pattern_is_unambiguous() {
    assert_eq!(
        schema::generate()["$defs"]["JsonPointer"]["pattern"],
        "^(/([^~/]|~[01])*)+$"
    );
}

#[test]
fn the_pipeline_counts_need_a_1_4_label() {
    assert_eq!(added_at(V1_4), ["/aggregate", "/agent/losses"]);
    assert!(EventType::ALL.iter().all(|t| t.since() != V1_4));
    let mut summary = parse_ok(json!({
        "schema_version": "1.4.0", "event_type": "exec.decision", "category": "execution",
        "action": "execute", "outcome": "allowed", "file": { "path": "C:\\a.exe" },
        "aggregate": {
            "kind": "summary", "count": 41, "first_seen": "2026-11-24T03:00:00.000000Z",
            "last_seen": "2026-11-24T03:59:00.000000Z", "window_secs": 3600,
            "partial": true, "cmdline_samples": ["a.exe /x", "a.exe /y"]
        }
    }));
    assert_eq!(summary.min_version(), V1_4);
    assert_eq!(summary.validate(), Ok(()));
    assert_eq!(
        Event::from_json(&summary.to_canonical_json().unwrap()).unwrap(),
        summary
    );
    summary.schema_version = V1_3;
    assert_eq!(codes(&summary), [EventErrorCode::NewerThanVersion]);
    summary.schema_version = V1_4;
    summary.outcome = Outcome::Blocked;
    assert_eq!(codes(&summary), [EventErrorCode::SummaryNotAllowed]);
    assert!(
        summary.validate().unwrap_err()[0]
            .to_string()
            .contains("summarisable")
    );
    summary.aggregate.as_mut().unwrap().kind = AggregateKind::Repeat;
    assert_eq!(summary.validate(), Ok(()));
    summary.aggregate = None;
    assert_eq!(summary.min_version(), V1_0);

    let losses = parse_ok(json!({
        "schema_version": "1.4.0", "event_type": "agent.dropped", "category": "agent", "outcome": "info",
        "agent": { "dropped_count": 7, "losses": [{ "class": "allowed", "reason": "spool_full", "count": 7, "from_seq": 10, "to_seq": 16 }] }
    }));
    assert_eq!(losses.min_version(), V1_4);
    assert_eq!(losses.validate(), Ok(()));
}

#[test]
fn pipeline_counts_reject_bad_values() {
    let aggregate = |patch: Value| {
        let mut a = json!({ "kind": "repeat", "count": 2, "first_seen": TS, "last_seen": TS });
        for (k, v) in patch.as_object().unwrap() {
            a[k] = v.clone();
        }
        parse(json!({ "schema_version": "1.4.0", "aggregate": a }))
    };
    assert!(aggregate(json!({})).is_ok());
    for bad in [
        json!({ "count": 0 }),
        json!({ "partial": false }),
        json!({ "cmdline_samples": ["a", "b", "c", "d"] }),
        json!({ "kind": "rollup" }),
        json!({ "extra": 1 }),
    ] {
        assert!(aggregate(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn learning_needs_a_1_5_label() {
    assert_eq!(added_at(V1_5), ["/learning"]);
    assert_eq!(
        EventType::ALL
            .iter()
            .copied()
            .filter(|t| t.since() == V1_5)
            .collect::<Vec<_>>(),
        [EventType::LearningItem]
    );
    assert_eq!(
        EventType::LearningItem.required(),
        &[FieldSet::File, FieldSet::Learning]
    );
    let item = |version: &str, learning: Value| {
        parse(json!({
            "schema_version": version, "event_type": "learning.item", "category": "policy",
            "action": "learn", "outcome": "info",
            "file": { "path": "C:\\Users\\u\\Downloads\\tool.exe" }, "learning": learning,
        }))
    };
    let good = json!({
        "status": "not_learned", "reason": "denied_location", "location": "denied_user_profile",
        "ancestry": ["C:\\Windows\\explorer.exe"], "count": 3, "first_seen": TS, "window_revision": 7,
    });
    let event = item("1.5.0", good.clone()).unwrap();
    assert_eq!(event.validate(), Ok(()));
    assert_eq!(event.min_version(), V1_5);
    assert_eq!(
        Event::from_json(&event.to_canonical_json().unwrap()).unwrap(),
        event
    );
    let mut old = event.clone();
    old.schema_version = V1_4;
    assert!(old.validate().is_err());
    for (field, value) in [
        ("count", json!(0)),
        ("status", json!("maybe")),
        ("location", json!("Not A Token")),
        ("extra", json!(1)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(item("1.5.0", bad).is_err(), "{field}");
    }
    let mut missing = event;
    missing.learning = None;
    assert!(missing.validate().is_err());
}

#[test]
fn mode_change_needs_a_1_6_label() {
    assert_eq!(added_at(V1_6), ["/mode_change"]);
    assert_eq!(
        EventType::ALL
            .iter()
            .copied()
            .filter(|t| t.since() == V1_6)
            .collect::<Vec<_>>(),
        [EventType::PolicyModeChanged]
    );
    assert_eq!(
        EventType::PolicyModeChanged.required(),
        &[FieldSet::ModeChange]
    );
    let item = |version: &str, mode_change: Value| {
        parse(json!({
            "schema_version": version, "event_type": "policy.mode_changed", "category": "policy",
            "action": "change_mode", "outcome": "info", "policy": { "version": 4 }, "mode_change": mode_change,
        }))
    };
    let good = json!({
        "old": "learning", "new": "enforce", "cause": "time_box_ended",
        "reason": "initial learning window complete", "ticket": "CHG-1234",
        "until": "2026-11-25T03:15:22.000000Z", "learning_ended": true,
    });
    let event = item("1.6.0", good.clone()).unwrap();
    assert_eq!(event.validate(), Ok(()));
    assert_eq!(event.min_version(), V1_6);
    assert_eq!(
        Event::from_json(&event.to_canonical_json().unwrap()).unwrap(),
        event
    );
    let mut old = event.clone();
    old.schema_version = V1_5;
    assert!(old.validate().is_err());
    for (field, value) in [
        ("old", json!("unknown")),
        ("new", json!("maintenance")),
        ("cause", json!("rebooted")),
        ("learning_ended", json!(false)),
        ("extra", json!(1)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(item("1.6.0", bad).is_err(), "{field}");
    }
    let mut missing = event;
    missing.mode_change = None;
    assert!(missing.validate().is_err());
}

#[test]
fn server_corrected_time_and_chain_reset_validate_and_verify() {
    use crate::pki::leaf_key::LeafKey;

    let mut corrected = parse_ok(json!({
        "schema_version": "1.9.0", "time_source": "server_corrected", "local_ts": "2026-11-24T03:20:22.123456Z",
    }));
    assert_eq!(corrected.validate(), Ok(()));
    assert_eq!(corrected.min_version(), V1_9);
    corrected.local_ts = None;
    assert!(corrected.validate().is_err());

    let mut stray = parse_ok(json!({
        "schema_version": "1.9.0", "time_source": "system", "local_ts": "2026-11-24T03:20:22.123456Z",
    }));
    assert!(stray.validate().is_err());
    stray.local_ts = None;
    assert_eq!(stray.validate(), Ok(()));

    let ((key, _), (other_key, _)) = (LeafKey::generate().unwrap(), LeafKey::generate().unwrap());
    let (tenant, host, ts) = (corrected.tenant_id, corrected.host.id, corrected.ts);
    let reset = ChainReset::sign(
        &key,
        tenant,
        host,
        0,
        "reinstall".parse().unwrap(),
        Some(42),
        ts,
    )
    .unwrap();
    assert!(reset.verify(key.public_key(), tenant, host, 0, ts));
    assert!(!reset.verify(other_key.public_key(), tenant, host, 0, ts));
    let mut tampered = reset.clone();
    tampered.previous_seq = Some(43);
    assert!(!tampered.verify(key.public_key(), tenant, host, 0, ts));

    let reset_event = parse_ok(json!({
        "schema_version": "1.9.0", "event_type": "agent.chain_reset", "category": "agent",
        "action": "chain_reset", "outcome": "info", "severity": 7, "agent": { "chain_reset": reset },
    }));
    assert_eq!(reset_event.validate(), Ok(()));
    assert_eq!(reset_event.min_version(), V1_9);
}

#[test]
fn learning_v1_9_fields_require_1_9_label() {
    let added = added_at(V1_9);
    assert!(added.contains(&"/learning/written_by_window_process"));
    assert!(added.contains(&"/learning/denied_location_exception"));
    let make = |version: &str, learning: Value| {
        parse(json!({
            "schema_version": version, "event_type": "learning.item", "category": "policy",
            "action": "learn", "outcome": "info",
            "file": { "path": "C:\\Users\\u\\Downloads\\tool.exe" }, "learning": learning,
        }))
    };
    let good = json!({
        "status": "learned", "learn_as": "hash_or_publisher", "location": "denied_user_profile",
        "ancestry": ["C:\\Windows\\System32\\msiexec.exe"], "count": 1, "first_seen": TS,
        "window_revision": 7, "written_by_window_process": true,
        "denied_location_exception": "catalogue_entry",
    });
    let event = make("1.9.0", good.clone()).unwrap();
    assert_eq!(event.validate(), Ok(()));
    assert_eq!(event.min_version(), V1_9);
    assert_eq!(
        Event::from_json(&event.to_canonical_json().unwrap()).unwrap(),
        event
    );
    let mut old = event;
    old.schema_version = V1_8;
    assert!(old.validate().is_err());

    let mut witnessed = good.clone();
    witnessed["trigger"] = json!({"at": good["first_seen"], "index": 0});
    assert!(
        make("1.9.0", witnessed.clone())
            .unwrap()
            .validate()
            .is_err()
    );
    let witnessed = make("1.10.0", witnessed).unwrap();
    assert_eq!(witnessed.min_version(), V1_10);
    assert_eq!(witnessed.validate(), Ok(()));

    let mut bad_flag = good;
    bad_flag["written_by_window_process"] = json!(false);
    assert!(make("1.9.0", bad_flag).is_err());
}
