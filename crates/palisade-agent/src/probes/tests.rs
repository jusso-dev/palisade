//! Compliance probe tests (#210) on mocked registry, identity and audit
//! policy: a hardened device passes every probe, a default device fails
//! with the observed values, and per-user results are reported per SID.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use palisade_core::platform::{AccountName, Hive, RegistryValue, UtcTime};
use palisade_core::test_util::{MockIdentity, MockRegistry};
use palisade_proto::events::{Event, EventType, ProbeStatus};

use super::audit::{AUDIT_PROBES, MockAuditReader, UnsupportedAuditReader};
use super::identity::{ADMINISTRATORS, MemberKind, classify};
use super::registry::{ASR_RULES, Expect};
use super::subsystem::{ComplianceSubsystem, ProbeBackends, ProbeSink};
use super::*;
use crate::profile::os_ids;

const MACHINE: &str = "S-1-5-21-1-2-3";
const ALICE: &str = "S-1-5-21-9-9-9-1104";
const BOB: &str = "S-1-5-21-9-9-9-1105";
const DOMAIN_ADMINS: &str = "S-1-5-21-9-9-9-512";

fn dword(reg: &mut MockRegistry, path: &str, name: &str, value: u32) {
    reg.set_value(Hive::LocalMachine, path, name, RegistryValue::Dword(value));
}

fn string(reg: &mut MockRegistry, path: &str, name: &str, value: &str) {
    reg.set_value(
        Hive::LocalMachine,
        path,
        name,
        RegistryValue::String(value.to_owned()),
    );
}

/// The `F` record of a local account, with the disabled flag as given.
fn account_record(disabled: bool) -> RegistryValue {
    let mut f = vec![0_u8; 0x50];
    f[0x38] = if disabled { 0x11 } else { 0x10 };
    RegistryValue::Binary(f)
}

fn sam(reg: &mut MockRegistry, rid: u32, disabled: bool) {
    reg.set_value(
        Hive::LocalMachine,
        &format!("{}\\{rid:08X}", os_ids::SAM_ACCOUNT_USERS),
        "F",
        account_record(disabled),
    );
}

/// What every device has: the machine SID, a built-in Administrator
/// record, the office suite installed and two signed-in users.
fn base_device() -> MockRegistry {
    let mut reg = MockRegistry::new();
    string(&mut reg, os_ids::ACCOUNT_DOMAIN_SID, "", MACHINE);
    reg.create_key(Hive::LocalMachine, os_ids::OFFICE_INSTALL_ROOT);
    reg.create_key(Hive::Users, ALICE);
    reg.create_key(Hive::Users, &format!("{ALICE}_Classes"));
    reg.create_key(Hive::Users, BOB);
    reg.create_key(Hive::Users, ".DEFAULT");
    reg.create_key(Hive::Users, "S-1-5-18");
    reg
}

fn harden_user(reg: &mut MockRegistry, sid: &str) {
    for key in [
        os_ids::OFFICE_WORD_SECURITY_POLICY,
        os_ids::OFFICE_EXCEL_SECURITY_POLICY,
        os_ids::OFFICE_POWERPOINT_SECURITY_POLICY,
        os_ids::OFFICE_ACCESS_SECURITY_POLICY,
        os_ids::OFFICE_VISIO_SECURITY_POLICY,
    ] {
        let path = format!("{sid}\\{key}");
        reg.set_value(Hive::Users, &path, "VBAWarnings", RegistryValue::Dword(4));
        reg.set_value(
            Hive::Users,
            &path,
            "blockcontentexecutionfrominternet",
            RegistryValue::Dword(1),
        );
        reg.set_value(
            Hive::Users,
            &path,
            "PackagerPrompt",
            RegistryValue::Dword(2),
        );
    }
    reg.set_value(
        Hive::Users,
        &format!("{sid}\\{}", os_ids::OFFICE_COMMON_SECURITY_POLICY),
        "macroruntimescope",
        RegistryValue::Dword(2),
    );
}

/// A device configured as the Essential Eight expects.
fn hardened_registry() -> MockRegistry {
    let mut reg = base_device();
    let sys = os_ids::UAC_POLICY_SYSTEM;
    dword(&mut reg, sys, "EnableLUA", 1);
    dword(&mut reg, sys, "ConsentPromptBehaviorAdmin", 2);
    dword(&mut reg, sys, "PromptOnSecureDesktop", 1);
    dword(&mut reg, sys, "FilterAdministratorToken", 1);
    dword(&mut reg, sys, "ConsentPromptBehaviorUser", 0);
    dword(
        &mut reg,
        os_ids::PS_SCRIPT_BLOCK_LOGGING_POLICY,
        "EnableScriptBlockLogging",
        1,
    );
    dword(
        &mut reg,
        os_ids::PS_MODULE_LOGGING_POLICY,
        "EnableModuleLogging",
        1,
    );
    string(&mut reg, os_ids::PS_MODULE_LOGGING_NAMES_POLICY, "*", "*");
    dword(
        &mut reg,
        os_ids::PS_TRANSCRIPTION_POLICY,
        "EnableTranscripting",
        1,
    );
    dword(
        &mut reg,
        os_ids::PROTECTED_EVENT_LOGGING_POLICY,
        "EnableProtectedEventLogging",
        1,
    );
    string(
        &mut reg,
        os_ids::ENVIRONMENT_MACHINE_KEY,
        "__PSLockdownPolicy",
        "4",
    );
    string(
        &mut reg,
        os_ids::PS_ENGINE_V2_KEY,
        "PowerShellVersion",
        "5.1.0.0",
    );
    dword(&mut reg, os_ids::NETFX3_SETUP_KEY, "Install", 0);
    dword(
        &mut reg,
        os_ids::AUDIT_PROCESS_CREATION_POLICY,
        "ProcessCreationIncludeCmdLine_Enabled",
        1,
    );
    dword(
        &mut reg,
        os_ids::DEVICE_GUARD,
        "EnableVirtualizationBasedSecurity",
        1,
    );
    dword(&mut reg, os_ids::DEVICE_GUARD_HVCI_SCENARIO, "Enabled", 1);
    dword(&mut reg, os_ids::DEVICE_GUARD_HVCI_SCENARIO, "Locked", 1);
    dword(&mut reg, os_ids::LSA, "RunAsPPL", 1);
    dword(&mut reg, os_ids::LSA, "LsaCfgFlags", 1);
    dword(
        &mut reg,
        os_ids::CREDENTIALS_DELEGATION_POLICY,
        "RestrictedRemoteAdministration",
        1,
    );
    dword(
        &mut reg,
        os_ids::CREDENTIALS_DELEGATION_POLICY,
        "RestrictedRemoteAdministrationType",
        2,
    );
    dword(
        &mut reg,
        os_ids::SECURE_BOOT_STATE,
        "UEFISecureBootEnabled",
        1,
    );
    for (_, guid, _, _) in ASR_RULES {
        string(&mut reg, os_ids::ASR_RULES_POLICY, guid, "1");
    }
    harden_user(&mut reg, ALICE);
    harden_user(&mut reg, BOB);
    sam(&mut reg, 500, true);
    reg
}

fn hardened_audit() -> MockAuditReader {
    let mut audit = MockAuditReader::new();
    for p in AUDIT_PROBES {
        audit.set(p.guid, true, true);
    }
    audit
}

fn identity(members: &[&str]) -> MockIdentity {
    let mut id = MockIdentity::new();
    id.set_local_group(
        ADMINISTRATORS,
        members.iter().map(|s| (*s).to_owned()).collect(),
    );
    id.set_account_name(
        DOMAIN_ADMINS,
        AccountName {
            domain: Some("LAB".to_owned()),
            name: "Domain Admins".to_owned(),
        },
    );
    id
}

fn run(
    reg: &MockRegistry,
    id: &MockIdentity,
    audit: &dyn AuditSubcategoryReader,
) -> Vec<ProbeResult> {
    let ctx = ProbeContext {
        registry: reg,
        identity: id,
        audit,
    };
    run_all(&builtin_probes(), &ctx)
}

fn find<'a>(results: &'a [ProbeResult], id: &str, user: Option<&str>) -> &'a ProbeResult {
    results
        .iter()
        .find(|r| r.id == id && r.user_sid.as_deref() == user)
        .unwrap_or_else(|| panic!("no result for {id} / {user:?}"))
}

#[test]
fn every_probe_id_is_a_unique_event_token() {
    let mut seen = BTreeSet::new();
    for probe in builtin_probes() {
        assert!(
            probe.id().parse::<palisade_proto::events::Token>().is_ok(),
            "{} is not a token",
            probe.id()
        );
        assert!(seen.insert(probe.id().to_owned()), "{} twice", probe.id());
    }
    // The controls the issue names are all covered.
    for id in [
        "uac_enabled",
        "powershell_script_block_logging",
        "powershell_constrained_language",
        "memory_integrity",
        "lsa_protection",
        "credential_isolation",
        "remote_credential_protection",
        "secure_boot",
        "local_administrators",
        "audit_process_creation",
        "asr_pdf_reader_child_processes",
        "office_word_processor_packager_prompt",
    ] {
        assert!(seen.contains(id), "{id} is missing");
    }
}

#[test]
fn a_hardened_device_passes_every_probe() {
    let reg = hardened_registry();
    let id = identity(&[&format!("{MACHINE}-500"), DOMAIN_ADMINS]);
    let results = run(&reg, &id, &hardened_audit());
    let failed: Vec<_> = results
        .iter()
        .filter(|r| r.status != ProbeStatus::Pass)
        .map(|r| (&r.id, &r.user_sid, r.status, &r.observed, &r.note))
        .collect();
    assert!(failed.is_empty(), "{failed:#?}");
    // Per-user probes report once per signed-in user, never for service
    // hives or class hives.
    let users: BTreeSet<_> = results.iter().filter_map(|r| r.user_sid.clone()).collect();
    assert_eq!(users, BTreeSet::from([ALICE.to_owned(), BOB.to_owned()]));
}

#[test]
fn a_default_device_fails_with_the_observed_values() {
    let mut reg = base_device();
    sam(&mut reg, 500, false);
    sam(&mut reg, 1001, false);
    let local_admin = format!("{MACHINE}-1001");
    let id = identity(&[&format!("{MACHINE}-500"), &local_admin, DOMAIN_ADMINS]);
    let results = run(&reg, &id, &MockAuditReader::new());

    // UAC defaults pass the "on" check but not the hardened prompt checks.
    assert_eq!(
        find(&results, "uac_enabled", None).status,
        ProbeStatus::Pass
    );
    let prompt = find(&results, "uac_standard_user_prompt", None);
    assert_eq!(prompt.status, ProbeStatus::Fail);
    assert_eq!(
        prompt.observed[&format!(
            "HKLM\\{}\\ConsentPromptBehaviorUser",
            os_ids::UAC_POLICY_SYSTEM
        )],
        serde_json::json!("not_configured")
    );
    for id in [
        "powershell_script_block_logging",
        "memory_integrity",
        "lsa_protection",
        "credential_isolation",
        "remote_credential_protection",
        "secure_boot",
        "asr_office_child_processes",
        "process_creation_command_line",
    ] {
        assert_eq!(find(&results, id, None).status, ProbeStatus::Fail, "{id}");
    }
    let audit = find(&results, "audit_logon", None);
    assert_eq!(audit.status, ProbeStatus::Fail);
    assert_eq!(audit.observed["Logon"], serde_json::json!("no_auditing"));

    let admins = find(&results, "local_administrators", None);
    assert_eq!(admins.status, ProbeStatus::Fail);
    assert_eq!(admins.observed["built_in_administrator"], "enabled");
    assert_eq!(admins.observed["other_local_members"], 1);
    let members = admins.observed["members"].as_array().unwrap();
    let kinds: Vec<_> = members
        .iter()
        .map(|m| (m["sid"].as_str().unwrap(), m["type"].as_str().unwrap()))
        .collect();
    assert_eq!(
        kinds,
        [
            (format!("{MACHINE}-500").as_str(), "built_in"),
            (local_admin.as_str(), "local"),
            (DOMAIN_ADMINS, "domain"),
        ]
    );
    assert_eq!(members[1]["enabled"], true);
    assert_eq!(members[2]["name"], "LAB\\Domain Admins");
}

#[test]
fn a_per_user_macro_setting_is_reported_per_sid() {
    let mut reg = hardened_registry();
    reg.set_value(
        Hive::Users,
        &format!("{BOB}\\{}", os_ids::OFFICE_EXCEL_SECURITY_POLICY),
        "VBAWarnings",
        RegistryValue::Dword(1),
    );
    let id = identity(&[DOMAIN_ADMINS]);
    sam(&mut reg, 500, true);
    let results = run(&reg, &id, &hardened_audit());
    let alice = find(&results, "office_spreadsheet_macros_disabled", Some(ALICE));
    let bob = find(&results, "office_spreadsheet_macros_disabled", Some(BOB));
    assert_eq!(alice.status, ProbeStatus::Pass);
    assert_eq!(bob.status, ProbeStatus::Fail);
    let key = format!(
        "HKU\\{BOB}\\{}\\VBAWarnings",
        os_ids::OFFICE_EXCEL_SECURITY_POLICY
    );
    assert_eq!(bob.observed[&key], 1);
    // And the event carries the user.
    let event = bob
        .to_event(palisade_proto::events::Timestamp::MIN)
        .unwrap();
    assert_eq!(event.user.unwrap().sid.unwrap().to_string(), BOB);
}

#[test]
fn office_probes_do_not_apply_without_the_office_suite() {
    let mut reg = MockRegistry::new();
    string(&mut reg, os_ids::ACCOUNT_DOMAIN_SID, "", MACHINE);
    reg.create_key(Hive::Users, ALICE);
    let results = run(&reg, &identity(&[]), &hardened_audit());
    let r = find(&results, "office_word_processor_macros_disabled", None);
    assert_eq!(r.status, ProbeStatus::NotApplicable);
}

#[test]
fn per_user_probes_without_a_signed_in_user_do_not_apply() {
    let mut reg = MockRegistry::new();
    reg.create_key(Hive::LocalMachine, os_ids::OFFICE_INSTALL_ROOT);
    reg.create_key(Hive::Users, ".DEFAULT");
    let results = run(&reg, &identity(&[]), &hardened_audit());
    let r = find(&results, "office_macro_runtime_scanning", None);
    assert_eq!(r.status, ProbeStatus::NotApplicable);
}

#[test]
fn audit_probes_do_not_apply_off_windows() {
    let reg = hardened_registry();
    let results = run(&reg, &identity(&[]), &UnsupportedAuditReader);
    let r = find(&results, "audit_logon", None);
    assert_eq!(r.status, ProbeStatus::NotApplicable);
}

#[test]
fn audit_probes_require_both_success_and_failure() {
    let mut audit = hardened_audit();
    audit.set("0cce9215-69ae-11d9-bed3-505054503030", true, false);
    audit.set("0cce922b-69ae-11d9-bed3-505054503030", true, false);
    let results = run(&hardened_registry(), &identity(&[]), &audit);
    assert_eq!(
        find(&results, "audit_logon", None).status,
        ProbeStatus::Fail
    );
    assert_eq!(
        find(&results, "audit_logon", None).observed["Logon"],
        "success"
    );
    // Process creation needs success only.
    assert_eq!(
        find(&results, "audit_process_creation", None).status,
        ProbeStatus::Pass
    );
}

#[test]
fn a_failing_registry_read_is_an_error_not_a_fail() {
    struct Denied;
    impl palisade_core::platform::Registry for Denied {
        fn key_exists(&self, _: Hive, _: &str) -> palisade_core::platform::Result<bool> {
            Ok(true)
        }
        fn value(
            &self,
            _: Hive,
            _: &str,
            _: &str,
        ) -> palisade_core::platform::Result<Option<RegistryValue>> {
            Err(palisade_core::platform::PlatformError::new(
                palisade_core::platform::ErrorKind::AccessDenied,
                "denied",
            ))
        }
        fn subkeys(&self, _: Hive, _: &str) -> palisade_core::platform::Result<Vec<String>> {
            Ok(Vec::new())
        }
    }
    let results = run_all(
        &builtin_probes(),
        &ProbeContext {
            registry: &Denied,
            identity: &identity(&[]),
            audit: &hardened_audit(),
        },
    );
    let r = find(&results, "lsa_protection", None);
    assert_eq!(r.status, ProbeStatus::Error);
    assert!(r.note.as_deref().unwrap().contains("denied"));
    // Without the machine SID, local and domain members cannot be told apart.
    assert_eq!(
        find(&results, "local_administrators", None).status,
        ProbeStatus::Error
    );
}

#[test]
fn asr_rule_states_other_than_block_fail() {
    for (state, pass) in [("1", true), ("2", false), ("6", false), ("0", false)] {
        let mut reg = hardened_registry();
        string(&mut reg, os_ids::ASR_RULES_POLICY, ASR_RULES[0].1, state);
        let results = run(&reg, &identity(&[]), &hardened_audit());
        let r = find(&results, ASR_RULES[0].0, None);
        assert_eq!(r.status == ProbeStatus::Pass, pass, "state {state}");
    }
}

#[test]
fn expectations_match_as_documented() {
    let absent_default = Expect::Dword {
        any_of: &[1],
        absent: Some(1),
    };
    assert!(absent_default.matches(None));
    assert!(!absent_default.matches(Some(&RegistryValue::Dword(0))));
    assert!(!absent_default.matches(Some(&RegistryValue::String("1".into()))));
    let text = Expect::Text { any_of: &["4"] };
    assert!(text.matches(Some(&RegistryValue::String(" 4 ".into()))));
    assert!(text.matches(Some(&RegistryValue::Dword(4))));
    assert!(!text.matches(None));
    let not = Expect::NotTextPrefix { prefix: "2." };
    assert!(not.matches(None));
    assert!(!not.matches(Some(&RegistryValue::String("2.0".into()))));
    assert!(Expect::NotDword { bad: &[1] }.matches(Some(&RegistryValue::Dword(0))));
}

#[test]
fn member_kinds_follow_the_machine_sid() {
    assert_eq!(
        classify(&format!("{MACHINE}-500"), Some(MACHINE)),
        MemberKind::BuiltIn
    );
    assert_eq!(
        classify(&format!("{MACHINE}-1001"), Some(MACHINE)),
        MemberKind::Local
    );
    // A longer SID sharing the prefix is not local.
    assert_eq!(
        classify(&format!("{MACHINE}4-1001"), Some(MACHINE)),
        MemberKind::Domain
    );
    assert_eq!(classify(DOMAIN_ADMINS, Some(MACHINE)), MemberKind::Domain);
    assert_eq!(classify("S-1-5-4", Some(MACHINE)), MemberKind::WellKnown);
}

#[test]
fn every_result_becomes_a_valid_event() {
    let reg = base_device();
    let results = run(&reg, &identity(&[DOMAIN_ADMINS]), &MockAuditReader::new());
    let ts = palisade_proto::events::Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap();
    for r in &results {
        let mut event = r
            .to_event(ts)
            .unwrap_or_else(|| panic!("{} has no event", r.id));
        // The pipeline fills in the chain; a first event has none.
        event.seq = 0;
        event.prev_hash = None;
        assert_eq!(event.event_type, EventType::ComplianceProbeResult);
        event
            .validate()
            .unwrap_or_else(|e| panic!("{}: {e:?}", r.id));
        let probe = event.probe.as_ref().unwrap();
        assert_eq!(probe.status, Some(r.status));
        assert!(probe.observed.is_some(), "{}", r.id);
        assert!(probe.expected.is_some(), "{}", r.id);
        assert!(
            probe.detail.as_ref().unwrap().as_str().contains("Source: "),
            "{}",
            r.id
        );
    }
}

#[derive(Default)]
struct Collect(Mutex<Vec<Event>>);

impl ProbeSink for Collect {
    fn offer(&self, event: Event) -> bool {
        self.0.lock().unwrap().push(event);
        true
    }
}

#[test]
fn the_subsystem_runs_every_probe_and_keeps_the_latest_results() {
    let sink = Arc::new(Collect::default());
    let subsystem = ComplianceSubsystem::new(
        ProbeBackends {
            registry: Box::new(hardened_registry()),
            identity: Box::new(identity(&[DOMAIN_ADMINS])),
            audit: Box::new(hardened_audit()),
        },
        Arc::clone(&sink) as Arc<dyn ProbeSink>,
        Arc::new(FixedClock),
        12,
    );
    assert_eq!(subsystem.run_once(), 0);
    let latest = subsystem.latest();
    assert!(!latest.is_empty());
    assert_eq!(sink.0.lock().unwrap().len(), latest.len());
    assert!(latest.iter().all(|r| r.status == ProbeStatus::Pass));
}

/// A clock stopped at one instant.
struct FixedClock;

impl palisade_core::platform::Clock for FixedClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(1_700_000_000_000_000)
    }
    fn monotonic(&self) -> palisade_core::platform::MonotonicTime {
        palisade_core::platform::MonotonicTime(0)
    }
}
