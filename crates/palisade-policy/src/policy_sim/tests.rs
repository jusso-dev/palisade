//! Comprehensive tests for `palisade_policy::policy_sim` (#192).

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read};

use crate::analysis::Facts as AnalysisFacts;
use crate::bundle::{self, BundleLimits, Header, PolicyBundle, Source, Target, TargetScope};
use crate::decision::Outcome;
use crate::facts::SignerStatus;
use crate::library::{Catalogue, Visibility};
use crate::model::{Field, Mode, ObjectType, Operator, ScriptKind};
use crate::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, criterion, hash, publisher, sha256_of,
};
use crate::unknown::VolumeKind;
use crate::validate::ValidatedPolicy;

use super::corpus::{
    CorpusError, CorpusEvent, CorpusFormat, CorpusVolume, CsvColumnMap, InventoryFile,
    InventoryHost, deduplicate_corpus, generate_synthetic_inventory_corpus,
    normalize_nt_device_path, parse_code_integrity_xml, parse_csv,
    parse_legacy_rule_collection_xml, parse_native_ndjson,
};
use super::report::{
    format_changed_events_csv, format_diff_html, format_diff_json, format_diff_markdown,
    format_diff_text, format_single_html, format_single_json, format_single_markdown,
    format_single_text,
};
use super::simulate::{
    ChangeKind, SimVerdict, SimulateError, SimulationOptions, SimulationThresholds,
    evaluate_thresholds, simulate_diff, simulate_single,
};
use super::test_suite::{
    FixtureLoader, FsFixtureLoader, MemoryFixtureLoader, TestSuiteError, expand_cases,
    parse_test_suite, run_test_suite, run_test_suite_against_bundle,
};
use super::{
    BuiltEvalInput, EXIT_OK, EXIT_TEST_FAILURE, EXIT_THRESHOLD_EXCEEDED, FactValue,
    default_path_variables, deterministic_trace_id, infer_object_type_from_path, outcome_name,
    parse_event_type, parse_hhmm, parse_integrity_level, parse_mode, parse_rfc3339_time,
    parse_session_override, parse_session_type, parse_signer_status, parse_volume_kind,
    parse_weekday,
};

struct FailingReader;
impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("simulated read error"))
    }
}
impl BufRead for FailingReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Err(io::Error::other("simulated read error"))
    }
    fn consume(&mut self, _amt: usize) {}
}

fn named_rule(
    mut builder: RuleBuilder,
    name: &str,
    display_id: &str,
    all_types: bool,
) -> crate::model::Rule {
    if all_types {
        builder = builder.object_types(&[]);
    }
    let mut r = builder.build();
    r.name = name.to_owned();
    r.display_id = Some(display_id.to_owned());
    r
}

fn sample_policy_v1() -> ValidatedPolicy {
    let mut block_set = RuleSetBuilder::blocklist(1).build();
    block_set.mandatory = true;
    block_set.name = "Mandatory Blocklist".to_owned();
    block_set.rules.push(named_rule(
        RuleBuilder::deny(4, hash('d')),
        "Deny malicious hash",
        "R-000004",
        true,
    ));

    let mut allow_set = RuleSetBuilder::allowlist(2).build();
    allow_set.name = "Corporate Allowlist".to_owned();
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(1, publisher("Acme Software Ltd")),
        "Allow Acme publisher",
        "R-000001",
        true,
    ));
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(2, hash('a')),
        "Allow pinned tool",
        "R-000002",
        true,
    ));
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(3, hash('f')),
        "Unused legacy allow",
        "R-000003",
        true,
    ));

    let mut doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    doc.policy.name = "Workstation Baseline".to_owned();
    doc.policy.revision = 1;
    doc.policy.rule_sets = vec![block_set.id, allow_set.id];
    doc.rule_sets = vec![block_set, allow_set];
    doc.validate().unwrap()
}

fn sample_policy_v2() -> ValidatedPolicy {
    let mut block_set = RuleSetBuilder::blocklist(1).build();
    block_set.mandatory = true;
    block_set.name = "Mandatory Blocklist".to_owned();
    block_set.rules.push(named_rule(
        RuleBuilder::deny(4, hash('d')),
        "Deny malicious hash",
        "R-000004",
        true,
    ));

    let mut allow_set = RuleSetBuilder::allowlist(2).build();
    allow_set.name = "Corporate Allowlist".to_owned();
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(11, publisher("Acme Software Ltd")),
        "Allow Acme publisher v2",
        "R-000011",
        true,
    ));
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(12, hash('b')),
        "Allow unsigned helper B",
        "R-000012",
        true,
    ));
    allow_set.rules.push(named_rule(
        RuleBuilder::allow(3, hash('f')),
        "Unused legacy allow",
        "R-000003",
        true,
    ));

    let mut doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    doc.policy.name = "Workstation Candidate".to_owned();
    doc.policy.revision = 2;
    doc.policy.rule_sets = vec![block_set.id, allow_set.id];
    doc.rule_sets = vec![block_set, allow_set];
    doc.validate().unwrap()
}

#[test]
fn mod_helpers_and_parsers_cover_all_variants() {
    let k = FactValue::Known("abc".to_owned());
    let u: FactValue<String> = FactValue::Unknown;
    assert_eq!(k.as_known(), Some(&"abc".to_owned()));
    assert_eq!(u.as_known(), None);
    assert!(!k.is_unknown());
    assert!(u.is_unknown());
    assert_eq!(FactValue::from_option(Some(1u32)), FactValue::Known(1));
    assert_eq!(FactValue::<u32>::from_option(None), FactValue::Unknown);
    assert_eq!(
        FactValue::from_non_empty(Some("  hi  ")).as_str(),
        Some("hi")
    );
    assert_eq!(FactValue::from_non_empty(Some("   ")).as_str(), None);
    assert_eq!(FactValue::from_non_empty(None).as_str(), None);

    // parse_event_type
    for (s, expected) in [
        ("executable", ObjectType::Executable),
        ("exe", ObjectType::Executable),
        ("library", ObjectType::Library),
        ("dll", ObjectType::Library),
        ("driver", ObjectType::Driver),
        ("installer", ObjectType::Installer),
        ("msi", ObjectType::Installer),
        ("compiled_html", ObjectType::CompiledHtml),
        ("hta", ObjectType::HtmlApplication),
        ("cpl", ObjectType::ControlPanelApplet),
        ("packaged_app", ObjectType::PackagedApp),
        ("command", ObjectType::Command),
        ("com_object", ObjectType::ComObject),
        ("powershell", ObjectType::Script(ScriptKind::Powershell)),
        ("batch", ObjectType::Script(ScriptKind::Batch)),
        ("cmd", ObjectType::Script(ScriptKind::Cmd)),
        ("vbscript", ObjectType::Script(ScriptKind::Vbscript)),
        ("jscript", ObjectType::Script(ScriptKind::Jscript)),
        ("python", ObjectType::Script(ScriptKind::Python)),
    ] {
        assert_eq!(parse_event_type(s).unwrap(), expected);
    }
    assert!(parse_event_type("not_a_real_type").is_err());

    // infer_object_type_from_path
    assert_eq!(infer_object_type_from_path("a.dll"), ObjectType::Library);
    assert_eq!(infer_object_type_from_path("a.sys"), ObjectType::Driver);
    assert_eq!(infer_object_type_from_path("a.msi"), ObjectType::Installer);
    assert_eq!(
        infer_object_type_from_path("a.ps1"),
        ObjectType::Script(ScriptKind::Powershell)
    );
    assert_eq!(
        infer_object_type_from_path("a.bat"),
        ObjectType::Script(ScriptKind::Batch)
    );
    assert_eq!(
        infer_object_type_from_path("a.cmd"),
        ObjectType::Script(ScriptKind::Cmd)
    );
    assert_eq!(
        infer_object_type_from_path("a.vbs"),
        ObjectType::Script(ScriptKind::Vbscript)
    );
    assert_eq!(
        infer_object_type_from_path("a.js"),
        ObjectType::Script(ScriptKind::Jscript)
    );
    assert_eq!(
        infer_object_type_from_path("a.py"),
        ObjectType::Script(ScriptKind::Python)
    );
    assert_eq!(
        infer_object_type_from_path("a.hta"),
        ObjectType::HtmlApplication
    );
    assert_eq!(
        infer_object_type_from_path("a.chm"),
        ObjectType::CompiledHtml
    );
    assert_eq!(
        infer_object_type_from_path("a.cpl"),
        ObjectType::ControlPanelApplet
    );
    assert_eq!(
        infer_object_type_from_path("a.msix"),
        ObjectType::PackagedApp
    );
    assert_eq!(infer_object_type_from_path("a.exe"), ObjectType::Executable);

    // parse_signer_status
    for (s, exp) in [
        ("valid", SignerStatus::Valid),
        ("timestamped", SignerStatus::ValidExpiredTimestamped),
        ("catalog_signed", SignerStatus::CatalogSigned),
        ("expired", SignerStatus::Expired),
        ("revoked", SignerStatus::Revoked),
        ("untrusted_root", SignerStatus::UntrustedRoot),
        ("digest_mismatch", SignerStatus::DigestMismatch),
    ] {
        assert_eq!(parse_signer_status(s).unwrap(), exp);
    }
    assert!(parse_signer_status("bogus").is_err());

    // parse_volume_kind
    assert_eq!(parse_volume_kind("fixed").unwrap(), VolumeKind::Fixed);
    assert_eq!(
        parse_volume_kind("removable").unwrap(),
        VolumeKind::Removable
    );
    assert_eq!(parse_volume_kind("optical").unwrap(), VolumeKind::Optical);
    assert_eq!(parse_volume_kind("network").unwrap(), VolumeKind::Network);
    assert!(parse_volume_kind("cloud").is_err());

    // parse_mode
    assert_eq!(parse_mode("disabled").unwrap(), Mode::Disabled);
    assert_eq!(parse_mode("monitor").unwrap(), Mode::Monitor);
    assert_eq!(parse_mode("audit").unwrap(), Mode::Audit);
    assert_eq!(parse_mode("learning").unwrap(), Mode::Learning);
    assert_eq!(parse_mode("enforce").unwrap(), Mode::Enforce);
    assert!(parse_mode("nope").is_err());

    // parse_session_override
    assert!(parse_session_override("audit").is_ok());
    assert!(parse_session_override("full_bypass").is_ok());
    assert!(parse_session_override("other").is_err());

    // default_path_variables with override
    let mut ov = BTreeMap::new();
    ov.insert(
        "%USERPROFILE%".to_owned(),
        vec!["C:\\Users\\Alice".to_owned()],
    );
    let vars = default_path_variables(&ov);
    assert!(!vars.get(crate::facts::PathVariable::UserProfile).is_empty());

    // deterministic_trace_id
    assert_eq!(
        deterministic_trace_id("ev-1"),
        deterministic_trace_id("ev-1")
    );
    assert_ne!(
        deterministic_trace_id("ev-1"),
        deterministic_trace_id("ev-2")
    );

    // parse_rfc3339_time across all 7 weekdays
    for d in [
        "2026-06-15T10:30:00Z", // Mon
        "2026-06-16T10:30:00Z", // Tue
        "2026-06-17T10:30:00Z", // Wed
        "2026-06-18T10:30:00Z", // Thu
        "2026-06-19T10:30:00Z", // Fri
        "2026-06-20T10:30:00Z", // Sat
        "2026-06-21T10:30:00Z", // Sun
    ] {
        let (secs, tc) = parse_rfc3339_time(d).unwrap();
        assert!(secs > 0);
        assert!(tc.weekday.is_some());
        assert_eq!(tc.minute_of_day, Some(630));
    }
    assert!(parse_rfc3339_time("not-a-timestamp").is_err());

    // outcome_name
    assert_eq!(outcome_name(Outcome::Allowed), "allowed");
    assert_eq!(outcome_name(Outcome::Blocked), "blocked");
    assert_eq!(outcome_name(Outcome::AllowedAudit), "allowed_audit");
    assert_eq!(outcome_name(Outcome::AllowedOverride), "allowed_override");
    assert_eq!(outcome_name(Outcome::Ignored), "ignored");
    assert_eq!(outcome_name(Outcome::PendingUser), "pending_user");

    // internal parsers
    assert!(parse_integrity_level("high").is_ok());
    assert!(parse_integrity_level("nope").is_err());
    assert!(parse_session_type("rdp").is_ok());
    assert!(parse_session_type("nope").is_err());
    for w in [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
        "mon",
    ] {
        assert!(parse_weekday(w).is_ok());
    }
    assert!(parse_weekday("funday").is_err());
    assert_eq!(parse_hhmm("09:15").unwrap(), 555);
    assert!(parse_hhmm("25:00").is_err());
}

#[test]
fn test_suite_full_given_fixture_matrix_coverage_and_reports() {
    let policy = sample_policy_v1();
    let mut loader = MemoryFixtureLoader::default();
    loader.insert(
        "fixtures/acme.json",
        serde_json::json!({
            "path": "C:\\Program Files\\Acme\\app.exe",
            "object_type": "executable",
            "hashes": {
                "sha256": sha256_of('1'),
                "sha1": "1111111111111111111111111111111111111111",
                "md5": "11111111111111111111111111111111",
                "authenticode_sha256": sha256_of('2'),
                "page_sha256": sha256_of('3')
            },
            "signature": {
                "signed": true,
                "status": "valid",
                "publisher": "Acme Software Ltd",
                "issuer": "Example Root CA",
                "leaf_thumbprint_sha256": sha256_of('4'),
                "leaf_tbs_hash": sha256_of('5'),
                "catalog": false
            },
            "version_info": {
                "product_name": "Acme Suite",
                "company_name": "Acme Software Ltd",
                "original_filename": "app.exe",
                "internal_name": "acme_app",
                "file_description": "Acme Application",
                "file_version": "2.1.0.0",
                "product_version": "2.1.0",
                "ignored_key": "x"
            },
            "user_writable": false,
            "volume": "fixed"
        })
        .to_string(),
    );
    loader.insert(
        "fixtures/unsigned.json",
        serde_json::json!({
            "path": "C:\\Temp\\unknown.exe",
            "sha256": sha256_of('9'),
            "signature": { "signed": false }
        })
        .to_string(),
    );

    let yaml = format!(
        r#"
kind: PolicyTest
api_version: v1
metadata:
  name: Workstation Policy Suite
  description: Validates baseline allow and deny rules
spec:
  policy: policies/workstation.yaml
  mode_override: enforce
  cases:
    - name: acme fixture allowed
      given:
        file:
          from: fixtures/acme.json
          requested_path: C:\Program Files\Acme\app.exe
          user_writable: false
          volume: fixed
          sha1: "1111111111111111111111111111111111111111"
          md5: "11111111111111111111111111111111"
          authenticode_sha256: "{auth}"
          page_sha256: "{page}"
          product_name: Acme Suite
          company_name: Acme Software Ltd
          original_filename: app.exe
          internal_name: acme_app
          file_description: Acme Application
          file_version: "2.1.0.0"
          product_version: "2.1.0"
          issuer: Example Root CA
          leaf_thumbprint_sha256: "{thumb}"
          leaf_tbs_hash: "{tbs}"
          catalog_signed: false
          origin: [trusted_source]
          location_class: [program_files]
        process:
          command_line: "app.exe --start"
          parent_path: C:\Windows\explorer.exe
          parent_file_name: explorer.exe
          parent_sha256: "{parent_h}"
          parent_publisher: OS Vendor
          grandparent_path: C:\Windows\System32\userinit.exe
          grandparent_file_name: userinit.exe
        user:
          sid: S-1-5-21-100-1001
          account_name: CORP\alice
          upn: alice@corp.example
          groups: [S-1-5-32-545]
          primary_group: S-1-5-21-100-513
          is_admin: false
          is_elevated: false
          is_service_account: false
          is_system: false
          integrity_level: medium
          dn: CN=alice,OU=Engineering,DC=corp,DC=example
        computer:
          hostname: WS-01
          fqdn: ws-01.corp.example
          domain: corp.example
          ad_site: Sydney
          groups: [engineering]
          tags: [standard]
          os_version: "10.0.22631"
          os_build: 22631
          arch: x64
          is_server: false
          is_domain_controller: false
          is_laptop: true
          dn: CN=WS-01,OU=Workstations,DC=corp,DC=example
          session_type: console
          is_remote: false
          disconnected: false
          lockdown: false
          variables:
            USERPROFILE: [C:\Users\alice]
        time:
          rfc3339: "2026-06-15T10:30:00Z"
          date: "2026-06-15"
          weekday: mon
          time_of_day: "10:30"
      expect:
        decision: allow
        rule: R-000001
        reason_contains: explicit_allow
        not_rule: R-000004

    - name: unsigned fixture blocked
      given:
        file:
          from: fixtures/unsigned.json
      expect:
        decision: blocked
        reason_contains: implicit_deny
        not_rule: R-000001

    - name: matrix cartesian ${{kind}} ${{mode}}
      given:
        event_type: "${{kind}}"
        mode_override: "${{mode}}"
        file:
          path: C:\Temp\evil.exe
          sha256: "{bad_h}"
          unsigned: true
      expect:
        decision: deny
        rule: Deny malicious hash
      matrix:
        kind: [executable, library]
        mode: [enforce, audit]

    - name: matrix rows ${{label}}
      given:
        file:
          path: "${{path}}"
          sha256: "${{h}}"
          signer_status: valid
          publisher: "${{pub}}"
        computer:
          session_override: audit
      expect:
        decision: "${{want}}"
      matrix:
        - label: pinned
          path: C:\Tools\tool.exe
          h: "{hash_a}"
          pub: Unknown
          want: allowed
        - label: override_unknown
          path: C:\Temp\other.exe
          h: "{hash_c}"
          pub: Unknown
          want: override
"#,
        auth = sha256_of('2'),
        page = sha256_of('3'),
        thumb = sha256_of('4'),
        tbs = sha256_of('5'),
        parent_h = sha256_of('6'),
        bad_h = sha256_of('d'),
        hash_a = sha256_of('a'),
        hash_c = sha256_of('c'),
    );

    let suite = parse_test_suite(&yaml).unwrap();
    let report = run_test_suite(&suite, &policy, &loader).unwrap();
    assert_eq!(report.exit_code, EXIT_OK, "{}", report.to_text(true));
    assert_eq!(report.total, 8);
    assert_eq!(report.passed, 8);
    assert_eq!(report.failed, 0);
    // 3 of 4 enabled rules exercised (`R-000003` unexercised)
    assert_eq!(report.coverage.total_enabled_rules, 4);
    assert_eq!(report.coverage.exercised_rules, 3);
    assert_eq!(report.coverage.coverage_bps, 7500);
    assert_eq!(report.coverage.unexercised_rules.len(), 1);
    assert_eq!(
        report.coverage.unexercised_rules[0].display_id.as_deref(),
        Some("R-000003")
    );

    let junit = report.to_junit_xml();
    assert!(junit.contains("<testsuites tests=\"8\" failures=\"0\">"));
    let json = report.to_json();
    assert!(json.contains("Workstation Policy Suite"));
    let text = report.to_text(true);
    assert!(text.contains("Rule coverage: 3/4 (75.00%)"));
    assert!(text.contains("R-000003"));
    let text_no_cov = report.to_text(false);
    assert!(!text_no_cov.contains("Rule coverage:"));
}

#[test]
fn test_suite_failures_produce_diffs_trace_junit_and_exit_12() {
    let policy = sample_policy_v1();
    let yaml = format!(
        r#"
kind: PolicyTest
spec:
  cases:
    - name: "failing <case> & \"quotes\" 'single'"
      given:
        file:
          path: C:\Tools\pinned.exe
          sha256: "{hash_a}"
          catalog_signed: true
          publisher: Acme Software Ltd
      expect:
        decision: blocked
        rule: R-000004
        not_rule: R-000001
        reason_contains: mandatory_deny
    - name: disabled mode
      given:
        mode_override: disabled
        file:
          path: C:\Tools\x.exe
      expect:
        decision: not_evaluated
    - name: audit mode alias
      given:
        mode_override: audit
        file:
          path: C:\Temp\untrusted.exe
          unsigned: true
      expect:
        decision: audit
    - name: ignore and prompt aliases
      given:
        file:
          path: C:\Temp\untrusted2.exe
          unsigned: true
      expect:
        decision: ignore
    - name: prompt alias
      given:
        file:
          path: C:\Temp\untrusted3.exe
          unsigned: true
      expect:
        decision: prompt
    - name: custom decision fallback
      given:
        file:
          path: C:\Temp\untrusted4.exe
          unsigned: true
      expect:
        decision: custom_val
"#,
        hash_a = sha256_of('a')
    );
    let suite = parse_test_suite(&yaml).unwrap();
    let loader = MemoryFixtureLoader::default();
    let report = run_test_suite(&suite, &policy, &loader).unwrap();
    assert_eq!(report.exit_code, EXIT_TEST_FAILURE);
    assert!(report.failed >= 4);

    let first = &report.results[0];
    assert!(!first.passed);
    assert!(first.diffs.len() >= 3);
    assert!(first.explanation.is_some());
    assert!(first.trace.is_some());

    let junit = report.to_junit_xml();
    assert!(junit.contains("&lt;case&gt;"));
    assert!(junit.contains("&amp;"));
    assert!(junit.contains("&quot;quotes&quot;"));
    assert!(junit.contains("&apos;single&apos;"));
    assert!(junit.contains("<failure message="));

    let text = report.to_text(true);
    assert!(text.contains("[FAIL]"));
    assert!(text.contains("diff decision:"));
    assert!(text.contains("trace:"));
}

#[test]
fn test_suite_bundle_execution_and_fs_fixture_loader() {
    let policy = sample_policy_v1();
    let catalogue = Catalogue::default();
    let tid: palisade_core::Uuid7 = "01936b2e-8c4a-7001-9f21-000000000001".parse().unwrap();
    let gid: palisade_core::Uuid7 = "01936b2e-8c4a-7002-9f21-000000000002".parse().unwrap();
    let source = Source {
        policy: &policy,
        catalogue: &catalogue,
        from: Visibility::Global,
        sources: bundle::SourceRevisions {
            policies: vec![(policy.document().policy.id, 1)],
            libraries: Vec::new(),
        },
        facts: AnalysisFacts::default(),
        admin: None,
    };
    let header = Header::new(
        Target {
            tenant: tid,
            scope: TargetScope::Group(gid),
        },
        1,
        1_760_000_000_000_000,
    );
    let compiled = bundle::compile(&source, header, &BundleLimits::DEFAULT).unwrap();
    let bundle_bytes = compiled.bytes;

    // Verify PolicyBundle decodes cleanly and runs against `bundle: true` suite.
    assert!(PolicyBundle::decode(&bundle_bytes, &BundleLimits::DEFAULT).is_ok());

    let dir = std::env::temp_dir().join(format!("palisade-policy-sim-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fx_path = dir.join("pinned.json");
    std::fs::write(
        &fx_path,
        serde_json::json!({
            "path": "C:\\Tools\\pinned.exe",
            "sha256": sha256_of('a')
        })
        .to_string(),
    )
    .unwrap();

    let yaml = format!(
        r#"
kind: PolicyTest
spec:
  bundle: true
  cases:
    - name: relative fixture
      given:
        file:
          from: pinned.json
      expect:
        decision: allowed
        rule: R-000002
    - name: absolute fixture
      given:
        file:
          from: "{}"
      expect:
        decision: allowed
"#,
        fx_path.display().to_string().replace('\\', "\\\\")
    );
    let suite = parse_test_suite(&yaml).unwrap();
    let fs_loader = FsFixtureLoader::new(&dir);
    let report = run_test_suite_against_bundle(&suite, &bundle_bytes, &fs_loader).unwrap();
    assert_eq!(report.exit_code, EXIT_OK);
    assert_eq!(report.passed, 2);

    // Invalid bundle bytes -> Policy error
    let err = run_test_suite_against_bundle(&suite, b"not-a-bundle", &fs_loader).unwrap_err();
    assert!(err.to_string().contains("policy error"));

    // Missing fixture -> Fixture error
    let missing = fs_loader.load("does-not-exist.json").unwrap_err();
    assert!(missing.to_string().contains("fixture error"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_suite_validation_and_error_paths() {
    // 100% coverage & zero-rule policy coverage
    let empty_policy = PolicyBuilder::new().validate();
    let ok_suite = parse_test_suite(
        r#"
kind: PolicyTest
spec:
  cases:
    - name: implicit deny
      given:
        file:
          path: C:\a.exe
      expect:
        decision: blocked
"#,
    )
    .unwrap();
    let rep = run_test_suite(&ok_suite, &empty_policy, &MemoryFixtureLoader::default()).unwrap();
    assert_eq!(rep.coverage.coverage_bps, 10_000);
    assert!(rep.to_text(true).contains("All enabled rules exercised."));

    // Parse & validation errors
    assert!(
        parse_test_suite("[unclosed")
            .unwrap_err()
            .to_string()
            .contains("parse error")
    );
    assert!(
        parse_test_suite(":::bad yaml")
            .unwrap_err()
            .to_string()
            .contains("parse error")
    );
    assert!(
        parse_test_suite("kind: WrongKind\nspec:\n  cases: []\n")
            .unwrap_err()
            .to_string()
            .contains("invalid policy test suite")
    );
    assert!(parse_test_suite("kind: PolicyTest\nspec:\n  cases: []\n").is_err());
    assert!(
        parse_test_suite(
            "kind: PolicyTest\nspec:\n  mode_override: bogus\n  cases:\n    - name: a\n      expect:\n        decision: allowed\n"
        )
        .is_err()
    );

    // Empty expect
    let s =
        parse_test_suite("kind: PolicyTest\nspec:\n  cases:\n    - name: a\n      expect: {}\n")
            .unwrap();
    assert!(expand_cases(&s.spec.cases).is_err());

    // Duplicate case names
    let s = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: dup\n      expect:\n        decision: allowed\n    - name: dup\n      expect:\n        decision: blocked\n",
    )
    .unwrap();
    assert!(expand_cases(&s.spec.cases).is_err());

    // Empty matrix rows / map / variable values
    let s_rows = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: a\n      expect:\n        decision: allowed\n      matrix: []\n",
    )
    .unwrap();
    assert!(expand_cases(&s_rows.spec.cases).is_err());

    let s_map = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: a\n      expect:\n        decision: allowed\n      matrix: {}\n",
    )
    .unwrap();
    assert!(expand_cases(&s_map.spec.cases).is_err());

    let s_empty_var = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: a\n      expect:\n        decision: allowed\n      matrix:\n        x: []\n",
    )
    .unwrap();
    assert!(expand_cases(&s_empty_var.spec.cases).is_err());

    // Huge matrix exceeds MAX_EXPANDED_CASES
    let mut big = BTreeMap::new();
    big.insert("a".to_owned(), (0..101).map(|i| i.to_string()).collect());
    big.insert("b".to_owned(), (0..101).map(|i| i.to_string()).collect());
    let mut big_case = ok_suite.spec.cases[0].clone();
    big_case.matrix = Some(super::test_suite::MatrixSpec::Cartesian(big));
    assert!(expand_cases(&[big_case]).is_err());

    // Fixture errors (unknown ref, bad json)
    let bad_fx_suite = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: badfx\n      given:\n        file:\n          from: missing.json\n      expect:\n        decision: allowed\n",
    )
    .unwrap();
    let mut mem = MemoryFixtureLoader::default();
    assert!(matches!(
        run_test_suite(&bad_fx_suite, &empty_policy, &mem),
        Err(TestSuiteError::Fixture(_))
    ));
    mem.insert("missing.json", "{bad json");
    assert!(matches!(
        run_test_suite(&bad_fx_suite, &empty_policy, &mem),
        Err(TestSuiteError::Fixture(_))
    ));

    // Invalid date in given.time
    let bad_date = parse_test_suite(
        "kind: PolicyTest\nspec:\n  cases:\n    - name: bd\n      given:\n        time:\n          date: not-a-date\n      expect:\n        decision: blocked\n",
    )
    .unwrap();
    assert!(run_test_suite(&bad_date, &empty_policy, &mem).is_err());
}

#[test]
fn corpus_ndjson_xml_csv_synthetic_and_dedup() {
    // 1. Native NDJSON (flat + nested + blank line)
    let ndjson = format!(
        "\n{}\n{}\n",
        serde_json::json!({
            "event_id": "ev-1",
            "host": "WS-01",
            "group": "Engineering",
            "user": "CORP\\alice",
            "user_sid": "S-1-5-21-1-1001",
            "parent_path": "C:\\Windows\\explorer.exe",
            "parent_sha256": sha256_of('9'),
            "file_path": "C:\\Program Files\\Acme\\app.exe",
            "sha256": sha256_of('a'),
            "sha1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "authenticode_sha256": sha256_of('a'),
            "publisher": "Acme Software Ltd",
            "issuer": "Example Root CA",
            "leaf_tbs_hash": sha256_of('1'),
            "signer_status": "valid",
            "product_name": "Acme",
            "original_filename": "app.exe",
            "file_version": "1.0.0.0",
            "command_line": "app.exe /run",
            "user_writable": false,
            "volume": "fixed",
            "outcome": "allowed",
            "timestamp": "2026-06-15T10:30:00Z",
            "execution_count": 3
        }),
        serde_json::json!({
            "device": { "hostname": "WS-02", "group": "Finance" },
            "user": { "name": "CORP\\bob" },
            "process": { "parent_path": "C:\\Windows\\System32\\cmd.exe" },
            "file": {
                "path": "C:\\Temp\\script.ps1",
                "sha256": sha256_of('b'),
                "signer_status": "unsigned",
                "unsigned": true
            }
        })
    );
    let ndjson_events = parse_native_ndjson(ndjson.as_bytes()).unwrap();
    assert_eq!(ndjson_events.len(), 2);
    assert_eq!(ndjson_events[0].execution_count, 3);
    assert_eq!(ndjson_events[0].source_format, CorpusFormat::NativeNdjson);
    assert_eq!(
        ndjson_events[1].object_type,
        ObjectType::Script(ScriptKind::Powershell)
    );
    assert!(ndjson_events[1].unsigned);
    assert!(ndjson_events[1].is_unsigned_or_untrusted());
    assert!(!ndjson_events[0].is_unsigned_or_untrusted());

    // NDJSON error paths
    assert!(parse_native_ndjson("{bad".as_bytes()).is_err());
    assert!(parse_native_ndjson("[1,2]".as_bytes()).is_err());
    assert!(parse_native_ndjson(r#"{"event_type":"bogus"}"#.as_bytes()).is_err());
    assert!(parse_native_ndjson(r#"{"signer_status":"bogus"}"#.as_bytes()).is_err());
    assert!(parse_native_ndjson(r#"{"volume":"bogus"}"#.as_bytes()).is_err());
    assert!(
        parse_native_ndjson(FailingReader)
            .unwrap_err()
            .to_string()
            .contains("I/O error")
    );

    // 2. OS-native CodeIntegrity Operational XML (3076 + 3089 correlated, 3077 unsigned, 3033, 8028, 8029, non-matching 3099)
    let ci_xml = format!(
        r#"<Events>
  <Event>
    <System>
      <EventID>3076</EventID>
      <TimeCreated SystemTime="2026-06-15T11:00:00Z"/>
      <EventRecordID>101</EventRecordID>
      <Correlation ActivityID="{{aaaa-1111}}"/>
      <Computer>WS-CI-01</Computer>
      <Security UserID="S-1-5-21-1-1001"/>
    </System>
    <EventData>
      <Data Name="File Name">\Device\HarddiskVolume3\Program Files\Acme &amp; Co\app.exe</Data>
      <Data Name="Process Name">\Device\HarddiskVolume3\Windows\explorer.exe</Data>
      <Data Name="SHA256 Flat Hash">0x{ha}</Data>
      <Data Name="SHA256 Hash">{ha}</Data>
      <Data Name="SHA1 Hash">1111111111111111111111111111111111111111</Data>
      <Data Name="ProductName">Acme App</Data>
      <Data Name="OriginalFileName">app.exe</Data>
      <Data Name="FileVersion">1.2.3.4</Data>
      <Data Name="UserWriteable">false</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>3089</EventID>
      <Correlation ActivityID="{{AAAA-1111}}"/>
    </System>
    <EventData>
      <Data Name="PublisherName">Acme Software Ltd</Data>
      <Data Name="IssuerName">Example CA</Data>
      <Data Name="PublisherTBSHash">0x{tbs}</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <EventID>3077</EventID>
      <Computer>WS-CI-02</Computer>
    </System>
    <EventData>
      <Data Name="File Name">C:\Temp\blocked.exe</Data>
      <Data Name="UserWriteable">true</Data>
    </EventData>
  </Event>
  <Event>
    <System><EventID>3033</EventID><Computer>WS-CI-03</Computer></System>
    <EventData><Data Name="FileNameBuffer">\Device\HarddiskVolume2\Windows\System32\drivers\mod.sys</Data></EventData>
  </Event>
  <Event>
    <System><EventID>8028</EventID><Computer>WS-CI-04</Computer></System>
    <EventData><Data Name="ScriptPath">C:\Scripts\deploy.ps1</Data></EventData>
  </Event>
  <Event>
    <System><EventID>8029</EventID><Computer>WS-CI-05</Computer></System>
    <EventData><Data Name="File Name">C:\Scripts\raw</Data></EventData>
  </Event>
  <Event>
    <System><EventID>3099</EventID></System>
  </Event>
  <Event>
    <System></System>
  </Event>
</Events>"#,
        ha = sha256_of('a'),
        tbs = sha256_of('7'),
    );
    let ci_events = parse_code_integrity_xml(ci_xml.as_bytes()).unwrap();
    assert_eq!(ci_events.len(), 5);
    assert_eq!(
        ci_events[0].file_path.as_str(),
        Some("C:\\Program Files\\Acme & Co\\app.exe")
    );
    assert_eq!(ci_events[0].publisher.as_str(), Some("Acme Software Ltd"));
    assert_eq!(
        ci_events[0].signer_status,
        FactValue::Known(SignerStatus::Valid)
    );
    assert_eq!(
        ci_events[0].recorded_outcome.as_deref(),
        Some("allowed_audit")
    );
    assert!(ci_events[1].unsigned);
    assert_eq!(ci_events[1].recorded_outcome.as_deref(), Some("blocked"));
    assert_eq!(ci_events[2].object_type, ObjectType::Driver);
    assert_eq!(
        ci_events[3].object_type,
        ObjectType::Script(ScriptKind::Powershell)
    );
    assert_eq!(
        ci_events[4].object_type,
        ObjectType::Script(ScriptKind::Powershell)
    );
    assert_eq!(
        normalize_nt_device_path("\\Device\\HarddiskVolume3\\a.exe"),
        "C:\\a.exe"
    );
    assert_eq!(normalize_nt_device_path("C:\\a.exe"), "C:\\a.exe");

    // XML error paths
    assert!(
        parse_code_integrity_xml(
            "<Event><System><EventID>abc</EventID></System></Event>".as_bytes()
        )
        .is_err()
    );
    assert!(parse_code_integrity_xml("<Event><Unclosed>".as_bytes()).is_err());
    assert!(parse_code_integrity_xml("<Event><Bad></Wrong></Event>".as_bytes()).is_err());

    // 3. Legacy rule-collection XML (8001 skipped, 8002-8004 EXE/DLL, 8005-8007 MSI/Script, 8020-8025 PackagedApp, 8028/8038)
    let rc_xml = format!(
        r#"<Events>
  <Event><System><EventID>8001</EventID></System></Event>
  <Event>
    <System><EventID>8002</EventID><EventRecordID>10</EventRecordID><Computer>WS-RC-1</Computer></System>
    <UserData><RuleAndFileData>
      <FilePath>C:\Program Files\Acme\app.exe</FilePath>
      <FileHash>0x{ha}</FileHash>
      <Fqbn>O=Acme Software Ltd, L=Sydney, C=AU\AcmeSuite\APP.EXE\3.0.1.0</Fqbn>
      <TargetUser>S-1-5-21-1-2001</TargetUser>
    </RuleAndFileData></UserData>
  </Event>
  <Event>
    <System><EventID>8003</EventID><Computer>WS-RC-2</Computer></System>
    <UserData><RuleAndFileData>
      <FilePath>C:\Temp\mod.dll</FilePath>
      <Fqbn>-</Fqbn>
    </RuleAndFileData></UserData>
  </Event>
  <Event>
    <System><EventID>8006</EventID><Computer>WS-RC-3</Computer></System>
    <UserData><RuleAndFileData>
      <FilePath>C:\Temp\setup.msi</FilePath>
    </RuleAndFileData></UserData>
  </Event>
  <Event>
    <System><EventID>8022</EventID><Computer>WS-RC-4</Computer></System>
    <UserData><RuleAndFileData>
      <PackageName>Acme.StoreApp</PackageName>
    </RuleAndFileData></UserData>
  </Event>
  <Event>
    <System><EventID>8038</EventID><Computer>WS-RC-5</Computer></System>
    <UserData><RuleAndFileData>
      <FilePath>C:\Scripts\check.ps1</FilePath>
    </RuleAndFileData></UserData>
  </Event>
  <Event><System></System></Event>
</Events>"#,
        ha = sha256_of('a')
    );
    let rc_events = parse_legacy_rule_collection_xml(rc_xml.as_bytes()).unwrap();
    assert_eq!(rc_events.len(), 5);
    assert_eq!(rc_events[0].publisher.as_str(), Some("Acme Software Ltd"));
    assert_eq!(rc_events[0].product_name.as_str(), Some("AcmeSuite"));
    assert_eq!(rc_events[0].file_version.as_str(), Some("3.0.1.0"));
    assert_eq!(rc_events[0].recorded_outcome.as_deref(), Some("allowed"));
    assert_eq!(rc_events[1].object_type, ObjectType::Library);
    assert!(rc_events[1].unsigned);
    assert_eq!(
        rc_events[1].recorded_outcome.as_deref(),
        Some("allowed_audit")
    );
    assert_eq!(rc_events[2].object_type, ObjectType::Installer);
    assert_eq!(rc_events[3].object_type, ObjectType::PackagedApp);
    assert_eq!(rc_events[3].recorded_outcome.as_deref(), Some("blocked"));
    assert_eq!(
        rc_events[4].object_type,
        ObjectType::Script(ScriptKind::Powershell)
    );

    // 4. CSV with `--map` (quoted commas, escaped quotes, multiline field, missing columns -> Unknown)
    let map = CsvColumnMap::from_specs([
        "host=ComputerName",
        "file_path=ImagePath",
        "file_sha256=Digest",
        "user=Account",
        "group=Dept",
        "command_line=Cmd",
        "signer_status=SigState",
        "user_writable=Writable",
        "volume=Vol",
        "object_type=Kind",
    ])
    .unwrap();
    let csv_data = format!(
        "\nComputerName,ImagePath,Digest,Account,Dept,Cmd,SigState,Writable,Vol,Kind\n\
         WS-CSV-1,\"C:\\Program Files\\Acme, Inc\\app.exe\",{ha},CORP\\alice,Eng,\"app.exe --msg \"\"hi\nthere\"\"\",valid,false,fixed,executable\n\
         WS-CSV-2,C:\\Temp\\partial.exe,,,,\"\",unsigned,true,removable,\n",
        ha = sha256_of('a')
    );
    let csv_events = parse_csv(csv_data.as_bytes(), &map).unwrap();
    assert_eq!(csv_events.len(), 2);
    assert_eq!(
        csv_events[0].file_path.as_str(),
        Some("C:\\Program Files\\Acme, Inc\\app.exe")
    );
    assert_eq!(
        csv_events[0].command_line.as_str(),
        Some("app.exe --msg \"hi\nthere\"")
    );
    assert!(csv_events[0].missing_fields.contains("publisher"));
    assert!(csv_events[0].missing_fields.contains("parent_path"));
    assert!(csv_events[1].file_sha256.is_unknown());
    assert!(csv_events[1].missing_fields.contains("file_sha256"));
    assert!(csv_events[1].unsigned);

    // Empty CSV & CSV errors
    assert!(parse_csv("".as_bytes(), &map).unwrap().is_empty());
    assert!(parse_csv("h\n\"unterminated".as_bytes(), &map).is_err());
    assert!(parse_csv("object_type\nbogus\n".as_bytes(), &CsvColumnMap::default()).is_err());
    assert!(
        parse_csv(
            "signer_status\nbogus\n".as_bytes(),
            &CsvColumnMap::default()
        )
        .is_err()
    );
    assert!(parse_csv("volume\nbogus\n".as_bytes(), &CsvColumnMap::default()).is_err());
    assert!(CsvColumnMap::from_specs(["no_equals"]).is_err());
    assert!(CsvColumnMap::from_specs(["host="]).is_err());
    assert!(CsvColumnMap::from_specs(["unknown_col=X"]).is_err());
    assert!(
        CorpusError::InvalidMapping("bad".to_owned())
            .to_string()
            .contains("invalid CSV")
    );
    assert!(
        CorpusError::Parse {
            line: 2,
            message: "x".to_owned()
        }
        .to_string()
        .contains("line 2")
    );

    // 5. Synthetic inventory corpus generator
    let hosts = vec![
        InventoryHost {
            hostname: "WS-01".to_owned(),
            group: Some("Eng".to_owned()),
            user: Some("CORP\\alice".to_owned()),
        },
        InventoryHost {
            hostname: "WS-02".to_owned(),
            group: Some("Ops".to_owned()),
            user: None,
        },
    ];
    let files = vec![
        InventoryFile {
            path: "C:\\Tools\\a.exe".to_owned(),
            sha256: Some(sha256_of('a')),
            publisher: Some("Acme Software Ltd".to_owned()),
            signer_status: Some(SignerStatus::Valid),
            unsigned: false,
            object_type: None,
            product_name: Some("Tool A".to_owned()),
            user_writable: Some(false),
            volume: Some(CorpusVolume::Fixed),
        },
        InventoryFile {
            path: "C:\\Temp\\b.exe".to_owned(),
            sha256: Some(sha256_of('b')),
            publisher: None,
            signer_status: None,
            unsigned: true,
            object_type: Some(ObjectType::Executable),
            product_name: None,
            user_writable: Some(true),
            volume: Some(CorpusVolume::Fixed),
        },
    ];
    let syn = generate_synthetic_inventory_corpus(&hosts, &files);
    assert_eq!(syn.len(), 4);
    assert_eq!(syn[0].source_format, CorpusFormat::SyntheticInventory);

    // 6. Deduplication collapses identical (host, file, user, parent) preserving counts
    let mut dup1 = syn[0].clone();
    dup1.execution_count = 4;
    let mut dup2 = syn[0].clone();
    dup2.event_id = "dup-2".to_owned();
    dup2.execution_count = 6;
    let mut other = syn[1].clone();
    other.file_sha256 = FactValue::Unknown;
    other.file_path = FactValue::Unknown;
    assert_eq!(other.file_identity_key(), other.event_id);

    let (deduped, summary) = deduplicate_corpus(vec![dup1, dup2, other]);
    assert_eq!(summary.original_events, 3);
    assert_eq!(summary.unique_tuples, 2);
    assert_eq!(summary.collapsed_count, 1);
    assert_eq!(summary.total_executions, 11);
    assert_eq!(deduped[0].execution_count, 10);
}

#[test]
fn simulate_single_diff_indeterminate_thresholds_and_all_reports() {
    let baseline = sample_policy_v1();
    let candidate = sample_policy_v2();

    // Build a corpus that hits every verdict and every diff ChangeKind!
    let mut ev_newly_blocked_1 = CorpusEvent::empty(
        "ev-nb-1",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    ev_newly_blocked_1.host = FactValue::Known("WS-01".to_owned());
    ev_newly_blocked_1.group = Some("Engineering".to_owned());
    ev_newly_blocked_1.user = FactValue::Known("CORP\\alice".to_owned());
    ev_newly_blocked_1.file_path = FactValue::Known("C:\\Tools\\pinned,1.exe".to_owned());
    ev_newly_blocked_1.file_sha256 = FactValue::Known(sha256_of('a'));
    ev_newly_blocked_1.unsigned = true;
    ev_newly_blocked_1.execution_count = 5;

    let mut ev_newly_blocked_2 = ev_newly_blocked_1.clone();
    ev_newly_blocked_2.event_id = "ev-nb-2".to_owned();
    ev_newly_blocked_2.host = FactValue::Known("WS-02".to_owned());
    ev_newly_blocked_2.file_path = FactValue::Known("C:\\Tools\\pinned2.exe".to_owned());
    ev_newly_blocked_2.execution_count = 2;

    let mut ev_newly_allowed_unsigned = CorpusEvent::empty(
        "ev-na-1",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    ev_newly_allowed_unsigned.host = FactValue::Known("WS-03".to_owned());
    ev_newly_allowed_unsigned.group = Some("Finance".to_owned());
    ev_newly_allowed_unsigned.file_path = FactValue::Known("C:\\Tools\\unsigned_b.exe".to_owned());
    ev_newly_allowed_unsigned.file_sha256 = FactValue::Known(sha256_of('b'));
    ev_newly_allowed_unsigned.unsigned = true;
    ev_newly_allowed_unsigned.execution_count = 3;

    let mut ev_rule_changed = CorpusEvent::empty(
        "ev-rc-1",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    ev_rule_changed.host = FactValue::Known("WS-04".to_owned());
    ev_rule_changed.group = Some("Engineering".to_owned());
    ev_rule_changed.file_path = FactValue::Known("C:\\Program Files\\Acme\\app.exe".to_owned());
    ev_rule_changed.file_sha256 = FactValue::Known(sha256_of('1'));
    ev_rule_changed.publisher = FactValue::Known("Acme Software Ltd".to_owned());
    ev_rule_changed.signer_status = FactValue::Known(SignerStatus::Valid);
    ev_rule_changed.timestamp = Some("2026-06-15T10:30:00Z".to_owned());
    ev_rule_changed.execution_count = 4;

    // Missing both sha256 and signature -> Indeterminate (NEVER treated as allowed!)
    let mut ev_indeterminate =
        CorpusEvent::empty("ev-ind-1", CorpusFormat::Csv, ObjectType::Executable);
    ev_indeterminate.host = FactValue::Known("WS-05".to_owned());
    ev_indeterminate.file_path = FactValue::Known("C:\\Temp\\unknown.exe".to_owned());
    ev_indeterminate
        .missing_fields
        .insert("file_sha256".to_owned());
    ev_indeterminate
        .missing_fields
        .insert("publisher".to_owned());

    // Mandatory deny (blocks even if publisher is unknown!)
    let mut ev_mandatory_deny = CorpusEvent::empty(
        "ev-md-1",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    ev_mandatory_deny.host = FactValue::Known("WS-06".to_owned());
    ev_mandatory_deny.file_path = FactValue::Known("C:\\Temp\\malware<x>.exe".to_owned());
    ev_mandatory_deny.file_sha256 = FactValue::Known(sha256_of('d'));

    let corpus = vec![
        ev_newly_blocked_1,
        ev_newly_blocked_2,
        ev_newly_allowed_unsigned,
        ev_rule_changed,
        ev_indeterminate.clone(),
        ev_mandatory_deny,
    ];

    let opts = SimulationOptions::default();

    // Single-policy simulation
    let single = simulate_single(&baseline, &corpus, &opts).unwrap();
    assert_eq!(single.summary.total_executions, 16);
    assert_eq!(single.summary.indeterminate, 1);
    assert_eq!(single.summary.blocked, 4); // ev_newly_allowed_unsigned (3) + ev_mandatory_deny (1)
    assert_eq!(single.summary.allowed, 11); // ev_nb_1 (5) + ev_nb_2 (2) + ev_rc_1 (4)
    // Verify Indeterminate event is NEVER marked allowed!
    let ind_eval = single
        .event_results
        .iter()
        .find(|e| e.event_id == "ev-ind-1")
        .unwrap();
    assert_eq!(ind_eval.verdict, SimVerdict::Indeterminate);
    assert!(!ind_eval.verdict.is_allowed());
    assert!(!ind_eval.verdict.permits_execution());
    assert!(!ind_eval.unknown_fields.is_empty());

    // Disabled & audit mode overrides
    let single_disabled = simulate_single(
        &baseline,
        &corpus[..1],
        &SimulationOptions {
            mode_override: Some(Mode::Disabled),
            ..SimulationOptions::default()
        },
    )
    .unwrap();
    assert_eq!(single_disabled.summary.not_evaluated, 5);
    assert_eq!(SimVerdict::NotEvaluated.as_str(), "not_evaluated");
    assert_eq!(SimVerdict::AllowedAudit.as_str(), "allowed_audit");
    assert_eq!(SimVerdict::AllowedOverride.as_str(), "allowed_override");

    let single_audit = simulate_single(
        &candidate,
        &corpus[..1],
        &SimulationOptions {
            mode_override: Some(Mode::Audit),
            ..SimulationOptions::default()
        },
    )
    .unwrap();
    assert_eq!(single_audit.summary.allowed_audit, 5);

    // Baseline-vs-candidate diff simulation
    let diff = simulate_diff(&baseline, &candidate, &corpus, &opts).unwrap();
    assert_eq!(diff.newly_blocked_executions, 7);
    assert_eq!(diff.newly_blocked_tuples, 2);
    assert_eq!(diff.newly_blocked_hosts, 2);
    assert_eq!(diff.newly_allowed_executions, 3);
    assert_eq!(diff.newly_allowed_unsigned_executions, 3);
    assert_eq!(diff.rule_changed_executions, 4);
    assert_eq!(diff.top_newly_blocked.len(), 1);
    assert_eq!(diff.top_newly_blocked[0].host_count, 2);
    assert_eq!(diff.top_newly_blocked[0].execution_count, 7);
    assert_eq!(diff.top_newly_blocked[0].sample_paths.len(), 2);
    assert_eq!(diff.zero_hit_rules.len(), 1);
    assert_eq!(
        diff.zero_hit_rules[0].display_id.as_deref(),
        Some("R-000003")
    );
    assert_eq!(
        diff.per_group
            .get("Engineering")
            .unwrap()
            .newly_blocked_hosts,
        2
    );

    // CI thresholds: pass case (exit 0)
    let pass_gate = evaluate_thresholds(
        &diff,
        &SimulationThresholds {
            max_newly_blocked: Some(10),
            max_newly_blocked_hosts: Some(5),
            fail_on_newly_allowed_unsigned: false,
        },
    );
    assert!(pass_gate.passed);
    assert_eq!(pass_gate.exit_code, EXIT_OK);

    // CI thresholds: fail all 3 gates (exit 14)
    let fail_gate = evaluate_thresholds(
        &diff,
        &SimulationThresholds {
            max_newly_blocked: Some(5),
            max_newly_blocked_hosts: Some(1),
            fail_on_newly_allowed_unsigned: true,
        },
    );
    assert!(!fail_gate.passed);
    assert_eq!(fail_gate.exit_code, EXIT_THRESHOLD_EXCEEDED);
    assert_eq!(fail_gate.violations.len(), 3);

    // Indeterminate transition variants (BecameIndeterminate, ResolvedFromIndeterminate, OtherTransition)
    let audit_policy = PolicyBuilder::new().mode(Mode::Audit).validate();
    let hash_policy = PolicyBuilder::new()
        .mode(Mode::Enforce)
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
        .validate();
    let d1 = simulate_diff(
        &audit_policy,
        &hash_policy,
        &[ev_indeterminate.clone()],
        &opts,
    )
    .unwrap();
    assert_eq!(
        d1.changed_events[0].change_kind,
        ChangeKind::BecameIndeterminate
    );
    assert_eq!(
        ChangeKind::BecameIndeterminate.as_str(),
        "became_indeterminate"
    );

    let d2 = simulate_diff(&hash_policy, &audit_policy, &[ev_indeterminate], &opts).unwrap();
    assert_eq!(
        d2.changed_events[0].change_kind,
        ChangeKind::ResolvedFromIndeterminate
    );
    assert_eq!(
        ChangeKind::ResolvedFromIndeterminate.as_str(),
        "resolved_from_indeterminate"
    );

    let enforce_allow_pub = PolicyBuilder::new()
        .mode(Mode::Enforce)
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            1,
            criterion(
                Field::SignerPublisher,
                Operator::Equals,
                &["Acme Software Ltd"],
            ),
        )))
        .validate();
    let mut ev_audit_to_allow =
        CorpusEvent::empty("ev-a2a", CorpusFormat::NativeNdjson, ObjectType::Executable);
    ev_audit_to_allow.publisher = FactValue::Known("Acme Software Ltd".to_owned());
    ev_audit_to_allow.signer_status = FactValue::Known(SignerStatus::Valid);
    let d3 = simulate_diff(
        &audit_policy,
        &enforce_allow_pub,
        &[ev_audit_to_allow],
        &opts,
    )
    .unwrap();
    assert_eq!(
        d3.changed_events[0].change_kind,
        ChangeKind::OtherTransition
    );
    assert_eq!(ChangeKind::OtherTransition.as_str(), "other_transition");

    // SimulateError Display
    assert!(
        SimulateError("boom".to_owned())
            .to_string()
            .contains("boom")
    );

    // All 5 report formatters (single & diff)
    let stext = format_single_text(&single);
    assert!(stext.contains("Policy Simulation: Workstation Baseline"));
    assert!(stext.contains("Top blocked files:"));
    assert!(stext.contains("Zero-hit rules:"));

    let dtext_pass = format_diff_text(&diff, Some(&pass_gate));
    assert!(dtext_pass.contains("CI Gate: PASSED (exit=0)"));
    let dtext_fail = format_diff_text(&diff, Some(&fail_gate));
    assert!(dtext_fail.contains("CI Gate: FAILED (exit=14)"));
    assert!(dtext_fail.contains("Top newly blocked files:"));

    let sjson = format_single_json(&single);
    assert!(sjson.contains("\"policy_name\": \"Workstation Baseline\""));
    let djson = format_diff_json(&diff, Some(&fail_gate));
    assert!(djson.contains("\"exit_code\": 14"));

    let smd = format_single_markdown(&single);
    assert!(smd.contains("### Top Blocked Files"));
    let dmd_pass = format_diff_markdown(&diff, Some(&pass_gate));
    assert!(dmd_pass.contains("**CI Gate:** `PASS`"));
    let dmd_fail = format_diff_markdown(&diff, Some(&fail_gate));
    assert!(dmd_fail.contains("**CI Gate:** `FAIL`"));
    assert!(dmd_fail.contains("### Per-Group Breakdown"));
    assert!(dmd_fail.contains("### Zero-Hit Candidate Rules"));

    let csv = format_changed_events_csv(&diff.changed_events);
    assert!(csv.starts_with("event_id,change_kind,host,group,"));
    assert!(csv.contains("\"C:\\Tools\\pinned,1.exe\""));
    assert!(csv.contains("newly_blocked"));
    assert!(csv.contains("newly_allowed"));
    assert!(csv.contains("rule_changed"));

    let shtml = format_single_html(&single);
    assert!(shtml.contains("<!DOCTYPE html>"));
    assert!(shtml.contains("Top Blocked Files"));
    assert!(shtml.contains("malware&lt;x&gt;.exe"));

    let dhtml_pass = format_diff_html(&diff, Some(&pass_gate));
    assert!(dhtml_pass.contains("<strong>PASS</strong>"));
    let dhtml_fail = format_diff_html(&diff, Some(&fail_gate));
    assert!(dhtml_fail.contains("<strong>FAIL</strong>"));
    assert!(dhtml_fail.contains("Per-Group Breakdown"));
    assert!(dhtml_fail.contains("Top Newly Blocked Files"));
}

#[test]
fn coverage_edge_cases_across_all_policy_sim_modules() {
    // 1. mod.rs: unknown PathVariable override is ignored cleanly
    let mut vars_ov = BTreeMap::new();
    vars_ov.insert("NOT_A_VAR".to_owned(), vec!["C:\\X".to_owned()]);
    let _ = default_path_variables(&vars_ov);

    // 2. corpus.rs: CorpusVolume all variants both directions, serde default_one,
    //    file_identity_key via path, is_unsigned_or_untrusted with Unknown and Revoked,
    //    to_eval_input with all hash/meta/parent/publisher-only fields, XML without attr,
    //    CSV without trailing newline and read I/O error
    for (cv, vk) in [
        (CorpusVolume::Fixed, VolumeKind::Fixed),
        (CorpusVolume::Removable, VolumeKind::Removable),
        (CorpusVolume::Optical, VolumeKind::Optical),
        (CorpusVolume::Network, VolumeKind::Network),
    ] {
        assert_eq!(VolumeKind::from(cv), vk);
        assert_eq!(CorpusVolume::from(vk), cv);
    }

    let deserialized_ev: CorpusEvent = serde_json::from_value(serde_json::json!({
        "event_id": "de-1",
        "source_format": "native_ndjson",
        "object_type": "executable"
    }))
    .unwrap();
    assert_eq!(deserialized_ev.execution_count, 1);
    assert!(deserialized_ev.is_unsigned_or_untrusted());

    let mut rich_ev =
        CorpusEvent::empty("rich-1", CorpusFormat::NativeNdjson, ObjectType::Executable);
    rich_ev.file_path = FactValue::Known("C:\\Apps\\Rich.exe".to_owned());
    assert_eq!(rich_ev.file_identity_key(), "c:\\apps\\rich.exe");
    rich_ev.file_sha1 = FactValue::Known("1111111111111111111111111111111111111111".to_owned());
    rich_ev.authenticode_sha256 = FactValue::Known(sha256_of('2'));
    rich_ev.product_name = FactValue::Known("RichApp".to_owned());
    rich_ev.original_filename = FactValue::Known("rich.exe".to_owned());
    rich_ev.file_version = FactValue::Known("1.0.0.0".to_owned());
    rich_ev.publisher = FactValue::Known("Acme Software Ltd".to_owned());
    rich_ev.parent_path = FactValue::Known("C:\\Windows\\explorer.exe".to_owned());
    rich_ev.parent_sha256 = FactValue::Known(sha256_of('8'));
    let built = rich_ev.to_eval_input(Mode::Enforce);
    assert!(built.facts.signers.is_some());
    assert_eq!(
        built.context.process.parent.file_name.as_deref(),
        Some("explorer.exe")
    );

    rich_ev.signer_status = FactValue::Known(SignerStatus::Revoked);
    assert!(rich_ev.is_unsigned_or_untrusted());

    // XML: Start elements with TimeCreated/Correlation/Security, missing attr, comment/decl
    let xml_extra = r#"<?xml version="1.0"?>
<!-- comment -->
<Events><Event><System>
  <EventID>3077</EventID>
  <TimeCreated SystemTime="2026-06-15T10:00:00Z"></TimeCreated>
  <Correlation ActivityID="{1234}"></Correlation>
  <Security UserID="S-1-5-18"></Security>
</System><EventData><Data>no-name</Data><Data Name="File Name">C:\a.exe</Data></EventData></Event></Events>"#;
    let parsed_xml = parse_code_integrity_xml(xml_extra.as_bytes()).unwrap();
    assert_eq!(parsed_xml.len(), 1);
    assert_eq!(parsed_xml[0].user_sid.as_str(), Some("S-1-5-18"));

    // CSV: record without trailing newline + FailingReader I/O error
    let csv_no_nl = "host,file_path\nWS-NO-NL,C:\\a.exe";
    let csv_evs = parse_csv(csv_no_nl.as_bytes(), &CsvColumnMap::default()).unwrap();
    assert_eq!(csv_evs.len(), 1);
    assert_eq!(csv_evs[0].host.as_str(), Some("WS-NO-NL"));
    assert!(parse_csv(FailingReader, &CsvColumnMap::default()).is_err());

    // 3. test_suite.rs: disabled rule & unreferenced rule set in policy, UUID selector,
    //    failing not_rule on winning rule, failing rule on <none>, failing reason_contains on disabled,
    //    matrix total limit across two cases, flat sha1 fixture
    let mut policy_doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    let mut active_set = RuleSetBuilder::allowlist(1).build();
    let active_rule = named_rule(
        RuleBuilder::allow(1, hash('a')),
        "Pinned A",
        "R-000001",
        true,
    );
    let active_uuid = active_rule.id.to_string();
    let mut disabled_rule = named_rule(
        RuleBuilder::allow(2, hash('b')),
        "Disabled B",
        "R-000002",
        true,
    );
    disabled_rule.enabled = false;
    active_set.rules = vec![active_rule, disabled_rule];
    let unref_set = RuleSetBuilder::allowlist(99).build();
    policy_doc.policy.rule_sets = vec![active_set.id];
    policy_doc.rule_sets = vec![active_set, unref_set];
    let pol = policy_doc.validate().unwrap();

    let mut loader = MemoryFixtureLoader::default();
    loader.insert(
        "sha1only.json",
        serde_json::json!({
            "path": "C:\\Tools\\a.exe",
            "sha1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256": sha256_of('a')
        })
        .to_string(),
    );

    let suite_yaml = format!(
        r#"
kind: PolicyTest
spec:
  cases:
    - name: uuid selector pass and not_rule fail
      given:
        file:
          from: sha1only.json
      expect:
        decision: allowed
        rule: "{active_uuid}"
        not_rule: R-000001
    - name: rule fail on implicit deny
      given:
        file:
          path: C:\Temp\none.exe
          unsigned: true
      expect:
        rule: R-000001
    - name: reason_contains fail on disabled
      given:
        mode_override: disabled
        file:
          path: C:\Temp\none.exe
      expect:
        reason_contains: explicit_allow
"#
    );
    let suite = parse_test_suite(&suite_yaml).unwrap();
    let rep = run_test_suite(&suite, &pol, &loader).unwrap();
    assert_eq!(rep.exit_code, EXIT_TEST_FAILURE);
    assert_eq!(rep.failed, 3);
    assert_eq!(rep.results[0].diffs[0].field, "not_rule");
    assert_eq!(rep.results[1].diffs[0].actual, "<none>");
    assert_eq!(rep.results[2].diffs[0].actual, "<none>");

    // Matrix expansion exceeding MAX_EXPANDED_CASES across multiple cases
    let mut rows_case = suite.spec.cases[0].clone();
    rows_case.name = "c1-${i}".to_owned();
    rows_case.matrix = Some(super::test_suite::MatrixSpec::Rows(
        (0..6000)
            .map(|i| {
                let mut m = BTreeMap::new();
                m.insert("i".to_owned(), i.to_string());
                m
            })
            .collect(),
    ));
    let mut rows_case_2 = rows_case.clone();
    rows_case_2.name = "c2-${i}".to_owned();
    assert!(expand_cases(&[rows_case, rows_case_2]).is_err());

    // 4. simulate.rs: From<BuildError>, SimulationOptions serde defaults,
    //    tied top_blocked_files sorting & publisher/no-host/no-path FileImpactAcc,
    //    empty reports in report.rs (all 5 formats) + html_escape quotes/ampersands
    let be = crate::evaluate::BuildError {
        rule_id: crate::test_util::rule_id(1),
        errors: Vec::new(),
    };
    assert!(
        SimulateError::from(be)
            .to_string()
            .contains("simulation error")
    );
    let default_opts: SimulationOptions = serde_json::from_str("{}").unwrap();
    assert_eq!(default_opts, SimulationOptions::default());

    let mut tied_a = CorpusEvent::empty("t-a", CorpusFormat::NativeNdjson, ObjectType::Executable);
    tied_a.file_sha256 = FactValue::Known(sha256_of('9'));
    tied_a.publisher = FactValue::Known("Pub & 'Co' \"Inc\"".to_owned());
    tied_a.unsigned = false;
    tied_a.signer_status = FactValue::Known(SignerStatus::Expired);
    let mut tied_b = tied_a.clone();
    tied_b.event_id = "t-b".to_owned();
    tied_b.file_sha256 = FactValue::Known(sha256_of('8'));
    let sim_tied = simulate_single(&pol, &[tied_a, tied_b], &default_opts).unwrap();
    assert_eq!(sim_tied.top_blocked_files.len(), 2);
    assert!(sim_tied.top_blocked_files[0].file_key < sim_tied.top_blocked_files[1].file_key);

    // Empty corpus -> empty per_group, top_blocked_files, zero_hit_rules check, thresholds = None
    let empty_pol = PolicyBuilder::new().mode(Mode::Enforce).validate();
    let empty_single = simulate_single(&empty_pol, &[], &default_opts).unwrap();
    let empty_diff = simulate_diff(&empty_pol, &empty_pol, &[], &default_opts).unwrap();

    assert!(format_single_text(&empty_single).contains("Events: 0"));
    assert!(format_diff_text(&empty_diff, None).contains("Policy Impact Diff:"));
    assert!(format_single_markdown(&empty_single).contains("Policy Simulation"));
    assert!(format_diff_markdown(&empty_diff, None).contains("Policy Impact Simulation"));
    assert!(format_single_html(&empty_single).contains("<!DOCTYPE html>"));
    assert!(format_diff_html(&empty_diff, None).contains("<!DOCTYPE html>"));

    // Verify HTML escaping of all 5 special chars (`& < > " '`)
    let mut xss_report = empty_single;
    xss_report.policy_name = "A & <B> \"C\" 'D'".to_owned();
    let xss_html = format_single_html(&xss_report);
    assert!(xss_html.contains("A &amp; &lt;B&gt; &quot;C&quot; &#39;D&#39;"));

    // 5. Final branch coverage push (>= 99% on every file in policy_sim/)
    // mod.rs: disconnected = true
    let disc_suite = parse_test_suite(
        r#"
kind: PolicyTest
spec:
  cases:
    - name: disconnected host and minimal user/time/fixture
      given:
        file:
          from: pubonly.json
        user:
          account_name: CORP\bob
        computer:
          hostname: WS-DISC
          disconnected: true
        time:
          rfc3339: "2026-06-15T10:00:00Z"
      expect:
        decision: allowed
        not_rule: NoDisplayRule
"#,
    )
    .unwrap();
    let mut pub_loader = MemoryFixtureLoader::default();
    pub_loader.insert(
        "pubonly.json",
        serde_json::json!({
            "path": "C:\\Tools\\pub.exe",
            "signature": { "publisher": "Acme Software Ltd" }
        })
        .to_string(),
    );
    let mut no_disp_rule = RuleBuilder::allow(5, publisher("Acme Software Ltd"))
        .object_types(&[])
        .build();
    no_disp_rule.name = "NoDisplayRule".to_owned();
    let mut no_disp_set = RuleSetBuilder::allowlist(5).build();
    no_disp_set.rules.push(no_disp_rule);
    let mut no_disp_doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    no_disp_doc.policy.rule_sets = vec![no_disp_set.id];
    no_disp_doc.rule_sets = vec![no_disp_set];
    let no_disp_pol = no_disp_doc.validate().unwrap();
    let disc_rep = run_test_suite(&disc_suite, &no_disp_pol, &pub_loader).unwrap();
    assert_eq!(disc_rep.exit_code, EXIT_TEST_FAILURE);
    assert_eq!(disc_rep.results[0].diffs[0].field, "not_rule");

    // corpus.rs: dedup with user_sid + parent_sha256, CSV trailing blank line, XML bad entity in attr & text
    let mut sid_ev =
        CorpusEvent::empty("sid-1", CorpusFormat::NativeNdjson, ObjectType::Executable);
    sid_ev.user_sid = FactValue::Known("S-1-5-21-1-1001".to_owned());
    sid_ev.parent_sha256 = FactValue::Known(sha256_of('4'));
    let (deduped_sid, dsum) = deduplicate_corpus(vec![sid_ev.clone(), sid_ev]);
    assert_eq!(deduped_sid.len(), 1);
    assert_eq!(dsum.collapsed_count, 1);

    let csv_trail = "host,file_path\nWS-1,C:\\a.exe\n\n";
    assert_eq!(
        parse_csv(csv_trail.as_bytes(), &CsvColumnMap::default())
            .unwrap()
            .len(),
        1
    );
    let xml_unk_ent = "<Event><System><EventID>3077</EventID></System><EventData><Data Name=\"File Name\">C:\\a&unknown;b.exe</Data></EventData></Event>";
    assert_eq!(
        parse_code_integrity_xml(xml_unk_ent.as_bytes())
            .unwrap()
            .len(),
        1
    );

    // simulate.rs: verdict_from_outcome(AllowedOverride), Indeterminate::as_str,
    // newly blocked with host=Unknown, newly allowed SIGNED event, VerdictCounts AllowedOverride
    assert_eq!(
        super::simulate::verdict_from_outcome(Outcome::AllowedOverride),
        SimVerdict::AllowedOverride
    );
    assert_eq!(SimVerdict::Indeterminate.as_str(), "indeterminate");
    let mut vc = super::simulate::VerdictCounts {
        allowed_override: 1,
        ..Default::default()
    };
    assert_eq!(vc.allowed_override, 1);

    let mut nb_no_host = CorpusEvent::empty(
        "nb-no-host",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    nb_no_host.file_sha256 = FactValue::Known(sha256_of('a'));
    nb_no_host.unsigned = true;
    let mut na_signed = CorpusEvent::empty(
        "na-signed",
        CorpusFormat::NativeNdjson,
        ObjectType::Executable,
    );
    na_signed.file_sha256 = FactValue::Known(sha256_of('b'));
    na_signed.publisher = FactValue::Known("Trusted Vendor".to_owned());
    na_signed.signer_status = FactValue::Known(SignerStatus::Valid);
    let diff_extra = simulate_diff(
        &sample_policy_v1(),
        &sample_policy_v2(),
        &[nb_no_host, na_signed],
        &default_opts,
    )
    .unwrap();
    assert_eq!(diff_extra.newly_blocked_hosts, 0);
    assert_eq!(diff_extra.newly_allowed_executions, 1);
    assert_eq!(diff_extra.newly_allowed_unsigned_executions, 0);

    // Exercise VerdictCounts::record(AllowedOverride), derived Debug/Clone/Ord/Eq/Hash,
    // repeated blocked file with publisher + candidate_rule already set, and XML bad char ref in attr
    vc.record(SimVerdict::AllowedOverride, 2);
    assert_eq!(vc.allowed_override, 3);
    assert!(format!("{vc:?}").contains("allowed_override"));

    let bad_attr_xml = "<Event><System><TimeCreated SystemTime=\"&#x99999999;\"/></System></Event>";
    assert!(parse_code_integrity_xml(bad_attr_xml.as_bytes()).is_err());

    let mut dup_deny_1 =
        CorpusEvent::empty("dd-1", CorpusFormat::NativeNdjson, ObjectType::Executable);
    dup_deny_1.file_sha256 = FactValue::Known(sha256_of('d'));
    dup_deny_1.publisher = FactValue::Known("BadPub".to_owned());
    let mut dup_deny_2 = dup_deny_1.clone();
    dup_deny_2.event_id = "dd-2".to_owned();
    let dd_rep = simulate_single(
        &sample_policy_v1(),
        &[dup_deny_1, dup_deny_2],
        &default_opts,
    )
    .unwrap();
    assert_eq!(dd_rep.top_blocked_files.len(), 1);
    assert_eq!(dd_rep.top_blocked_files[0].execution_count, 2);

    // Exercise Debug/Clone/Ord/PartialOrd/Hash on core types
    let fv_a = FactValue::Known("a".to_owned());
    let fv_b = FactValue::Known("b".to_owned());
    assert!(fv_a < fv_b);
    let _ = format!(
        "{:?} {:?} {:?}",
        fv_a.clone(),
        BuiltEvalInput::clone(&built),
        disc_suite.clone()
    );
    let _ = format!("{:?} {:?}", diff_extra.clone(), dd_rep.clone());
    let _ = format!("{:?}", CorpusError::Io("x".to_owned()).clone());
    let _ = format!("{:?}", TestSuiteError::Policy("x".to_owned()).clone());
}
