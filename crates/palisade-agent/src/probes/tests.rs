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
use super::registry::{ASR_RULES, CONFIGURATION_ONLY_NOTE, Expect, OFFICE_APPS};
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

/// What every device has: the machine SID, a workstation product type,
/// the office suite with every probed application installed and two
/// signed-in users.
fn base_device() -> MockRegistry {
    let mut reg = MockRegistry::new();
    string(&mut reg, os_ids::ACCOUNT_DOMAIN_SID, "", MACHINE);
    string(&mut reg, os_ids::PRODUCT_OPTIONS, "ProductType", "WinNT");
    reg.create_key(Hive::LocalMachine, os_ids::OFFICE_INSTALL_ROOT);
    for app in &OFFICE_APPS {
        reg.create_key(
            Hive::LocalMachine,
            &format!("{}\\{}\\InstallRoot", os_ids::OFFICE_APP_ROOT, app.key),
        );
    }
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
    dword(&mut reg, os_ids::ASR_POLICY, "ExploitGuard_ASR_Rules", 1);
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
    // Computer account auditing only applies to a domain controller.
    assert_eq!(
        find(&results, "audit_computer_account_management", None).status,
        ProbeStatus::NotApplicable
    );
    let failed: Vec<_> = results
        .iter()
        .filter(|r| r.id != "audit_computer_account_management")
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
    assert!(latest.iter().all(|r| r.status == ProbeStatus::Pass
        || (r.id == "audit_computer_account_management"
            && r.status == ProbeStatus::NotApplicable)));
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

#[test]
fn cloud_only_directory_users_are_probed() {
    const CAROL: &str = "S-1-12-1-111-222-333-444";
    let mut reg = hardened_registry();
    reg.create_key(Hive::Users, CAROL);
    reg.create_key(Hive::Users, &format!("{CAROL}_Classes"));
    let results = run(&reg, &identity(&[DOMAIN_ADMINS]), &hardened_audit());
    let carol = find(
        &results,
        "office_word_processor_macros_disabled",
        Some(CAROL),
    );
    assert_eq!(carol.status, ProbeStatus::Fail);
    harden_user(&mut reg, CAROL);
    let results = run(&reg, &identity(&[DOMAIN_ADMINS]), &hardened_audit());
    let users: BTreeSet<_> = results.iter().filter_map(|r| r.user_sid.clone()).collect();
    assert_eq!(
        users,
        BTreeSet::from([ALICE.to_owned(), BOB.to_owned(), CAROL.to_owned()])
    );
    assert_eq!(
        find(
            &results,
            "office_word_processor_macros_disabled",
            Some(CAROL)
        )
        .status,
        ProbeStatus::Pass
    );
}

#[test]
fn asr_rules_need_the_group_policy_switch_on() {
    for switch in [None, Some(0)] {
        let mut reg = hardened_registry();
        match switch {
            Some(v) => dword(&mut reg, os_ids::ASR_POLICY, "ExploitGuard_ASR_Rules", v),
            None => {
                let mut fresh = base_device();
                for (k, v) in [(os_ids::ASR_RULES_POLICY, "1")] {
                    for (_, guid, _, _) in ASR_RULES {
                        string(&mut fresh, k, guid, v);
                    }
                }
                reg = fresh;
            }
        }
        let results = run(&reg, &identity(&[]), &hardened_audit());
        let r = find(&results, ASR_RULES[0].0, None);
        assert_eq!(r.status, ProbeStatus::Fail, "switch {switch:?}");
        assert!(
            r.expected["all_of"]
                .as_object()
                .unwrap()
                .keys()
                .any(|k| k.ends_with("ExploitGuard_ASR_Rules"))
        );
    }
}

#[test]
fn a_32_bit_msi_office_install_is_detected() {
    let mut reg = MockRegistry::new();
    string(&mut reg, os_ids::ACCOUNT_DOMAIN_SID, "", MACHINE);
    reg.create_key(Hive::LocalMachine, os_ids::OFFICE_INSTALL_ROOT_WOW64);
    reg.create_key(
        Hive::LocalMachine,
        &format!("{}\\Word\\InstallRoot", os_ids::OFFICE_APP_ROOT_WOW64),
    );
    reg.create_key(Hive::Users, ALICE);
    let results = run(&reg, &identity(&[]), &hardened_audit());
    for id in [
        "office_word_processor_macros_disabled",
        "office_macro_runtime_scanning",
    ] {
        assert_eq!(
            find(&results, id, Some(ALICE)).status,
            ProbeStatus::Fail,
            "{id}"
        );
    }
}

#[test]
fn office_application_probes_apply_only_to_installed_applications() {
    // A streaming install with only the word processor.
    let mut reg = MockRegistry::new();
    string(&mut reg, os_ids::ACCOUNT_DOMAIN_SID, "", MACHINE);
    reg.create_key(Hive::LocalMachine, os_ids::OFFICE_STREAMING_INSTALL);
    reg.create_key(
        Hive::LocalMachine,
        &format!("{}\\Word", os_ids::OFFICE_STREAMING_APP_ROOT),
    );
    reg.create_key(Hive::Users, ALICE);
    harden_user(&mut reg, ALICE);
    let results = run(&reg, &identity(&[]), &hardened_audit());
    assert_eq!(
        find(
            &results,
            "office_word_processor_macros_disabled",
            Some(ALICE)
        )
        .status,
        ProbeStatus::Pass
    );
    // Shared settings apply wherever the suite is.
    assert_eq!(
        find(&results, "office_macro_runtime_scanning", Some(ALICE)).status,
        ProbeStatus::Pass
    );
    for id in [
        "office_diagramming_macros_disabled",
        "office_database_internet_macros_blocked",
        "office_spreadsheet_packager_prompt",
    ] {
        let r = find(&results, id, None);
        assert_eq!(r.status, ProbeStatus::NotApplicable, "{id}");
    }
    // A registered executable is evidence on its own.
    reg.create_key(
        Hive::LocalMachine,
        &format!("{}\\visio.exe", os_ids::APP_PATHS),
    );
    let results = run(&reg, &identity(&[]), &hardened_audit());
    assert_eq!(
        find(&results, "office_diagramming_macros_disabled", Some(ALICE)).status,
        ProbeStatus::Pass
    );
}

/// A registry whose user hive disappears after the hives are listed, as at
/// sign-out between enumeration and the per-user reads.
struct UnloadsAfterListing {
    inner: MockRegistry,
    listed: std::sync::atomic::AtomicBool,
}

impl palisade_core::platform::Registry for UnloadsAfterListing {
    fn key_exists(&self, hive: Hive, path: &str) -> palisade_core::platform::Result<bool> {
        if hive == Hive::Users && self.listed.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(false);
        }
        self.inner.key_exists(hive, path)
    }
    fn value(
        &self,
        hive: Hive,
        path: &str,
        name: &str,
    ) -> palisade_core::platform::Result<Option<RegistryValue>> {
        if hive == Hive::Users && self.listed.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.value(hive, path, name)
    }
    fn subkeys(&self, hive: Hive, path: &str) -> palisade_core::platform::Result<Vec<String>> {
        let keys = self.inner.subkeys(hive, path);
        if hive == Hive::Users && path.is_empty() {
            self.listed.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        keys
    }
}

#[test]
fn a_user_hive_unloaded_mid_run_is_not_a_fail() {
    let reg = UnloadsAfterListing {
        inner: base_device(),
        listed: std::sync::atomic::AtomicBool::new(false),
    };
    let results = run_all(
        &builtin_probes(),
        &ProbeContext {
            registry: &reg,
            identity: &identity(&[]),
            audit: &hardened_audit(),
        },
    );
    let r = find(
        &results,
        "office_word_processor_macros_disabled",
        Some(ALICE),
    );
    assert_eq!(r.status, ProbeStatus::NotApplicable);
    assert!(r.note.as_deref().unwrap().contains("unloaded"));
    // A loaded hive without the policy still fails.
    let results = run(&base_device(), &identity(&[]), &hardened_audit());
    assert_eq!(
        find(
            &results,
            "office_word_processor_macros_disabled",
            Some(ALICE)
        )
        .status,
        ProbeStatus::Fail
    );
}

#[test]
fn registry_only_protections_are_labelled_configuration_evidence() {
    let results = run(&hardened_registry(), &identity(&[]), &hardened_audit());
    for id in [
        "powershell_constrained_language",
        "virtualization_based_security",
        "memory_integrity",
    ] {
        let r = find(&results, id, None);
        assert_eq!(r.status, ProbeStatus::Pass, "{id}");
        assert_eq!(r.note.as_deref(), Some(CONFIGURATION_ONLY_NOTE), "{id}");
        let event = r.to_event(palisade_proto::events::Timestamp::MIN).unwrap();
        assert!(
            event
                .probe
                .unwrap()
                .detail
                .unwrap()
                .as_str()
                .contains("Configuration evidence only"),
            "{id}"
        );
    }
    // The language mode probe does not claim the effective mode.
    let r = find(&results, "powershell_constrained_language", None);
    assert!(r.description.contains("not the effective"));
    // Probes that read state rather than a request carry no such note.
    assert_eq!(find(&results, "secure_boot", None).note, None);
}

#[test]
fn audit_descriptions_follow_the_required_flags() {
    let failure_only = audit::AuditProbe {
        id: "audit_test",
        name: "Test",
        guid: "0cce9215-69ae-11d9-bed3-505054503030",
        required: AuditFlags {
            success: false,
            failure: true,
        },
        ism_ids: &[],
        baseline: None,
        domain_controller_only: false,
    };
    let mut reader = MockAuditReader::new();
    reader.set(failure_only.guid, false, true);
    let ctx = ProbeContext {
        registry: &MockRegistry::new(),
        identity: &identity(&[]),
        audit: &reader,
    };
    let r = &failure_only.collect(&ctx)[0];
    assert_eq!(
        r.description,
        "The \"Test\" audit subcategory audits failure."
    );
    assert_eq!(r.expected, "failure");
    assert_eq!(r.status, ProbeStatus::Pass);

    let results = run(&hardened_registry(), &identity(&[]), &hardened_audit());
    assert!(
        find(&results, "audit_process_creation", None)
            .description
            .ends_with("audits success.")
    );
    let special = find(&results, "audit_special_logon", None);
    assert!(special.description.contains("success and failure, as"));
    assert!(special.description.contains("hardening guide"));
}

#[test]
fn computer_account_auditing_applies_to_domain_controllers_only() {
    let id = "audit_computer_account_management";
    let guid = "0cce9236-69ae-11d9-bed3-505054503030";
    let mut nothing = MockAuditReader::new();
    nothing.set(guid, false, false);
    // A workstation or member server: not applicable, whatever the policy.
    for product in ["WinNT", "ServerNT"] {
        let mut reg = hardened_registry();
        string(&mut reg, os_ids::PRODUCT_OPTIONS, "ProductType", product);
        let r = find(&run(&reg, &identity(&[]), &nothing), id, None).clone();
        assert_eq!(r.status, ProbeStatus::NotApplicable, "{product}");
    }
    // A domain controller needs success auditing; failure is not required.
    let mut dc = hardened_registry();
    string(&mut dc, os_ids::PRODUCT_OPTIONS, "ProductType", "LanmanNT");
    assert_eq!(
        find(&run(&dc, &identity(&[]), &nothing), id, None).status,
        ProbeStatus::Fail
    );
    let mut success = MockAuditReader::new();
    success.set(guid, true, false);
    assert_eq!(
        find(&run(&dc, &identity(&[]), &success), id, None).status,
        ProbeStatus::Pass
    );
    // Unknown role: an error, not a guess.
    for product in [None, Some("Unexpected")] {
        let mut reg = MockRegistry::new();
        if let Some(p) = product {
            string(&mut reg, os_ids::PRODUCT_OPTIONS, "ProductType", p);
        }
        let r = find(&run(&reg, &identity(&[]), &success), id, None).clone();
        assert_eq!(r.status, ProbeStatus::Error, "{product:?}");
        assert!(r.note.unwrap().contains("host role"));
    }
}

#[test]
fn oversized_evidence_is_bounded_not_dropped() {
    let mut reg = hardened_registry();
    // A module list longer than an event string allows.
    string(
        &mut reg,
        os_ids::PS_MODULE_LOGGING_NAMES_POLICY,
        "*",
        &"x".repeat(5000),
    );
    let results = run(&reg, &identity(&[]), &hardened_audit());
    let r = find(&results, "powershell_module_logging", None);
    let event = r.to_event(palisade_proto::events::Timestamp::MIN).unwrap();
    let observed = event.probe.unwrap().observed.unwrap().to_json();
    let switch = format!(
        "HKLM\\{}\\EnableModuleLogging",
        os_ids::PS_MODULE_LOGGING_POLICY
    );
    let names = format!("HKLM\\{}\\*", os_ids::PS_MODULE_LOGGING_NAMES_POLICY);
    assert_eq!(observed[&switch], 1);
    assert_eq!(
        observed[&names].as_str().unwrap().chars().count(),
        palisade_proto::events::JsonValue::MAX_STRING
    );
    assert_eq!(observed[TRUNCATED_KEY], serde_json::json!([names]));
}

#[test]
fn a_huge_administrators_list_keeps_the_other_evidence() {
    let members: Vec<String> = (0..2000)
        .map(|i| format!("S-1-5-21-9-9-9-{}", 5000 + i))
        .collect();
    let refs: Vec<&str> = members.iter().map(String::as_str).collect();
    let results = run(&hardened_registry(), &identity(&refs), &hardened_audit());
    let r = find(&results, "local_administrators", None);
    let event = r.to_event(palisade_proto::events::Timestamp::MIN).unwrap();
    let observed = event.probe.unwrap().observed.unwrap().to_json();
    assert_eq!(observed["built_in_administrator"], "disabled");
    assert!(observed["other_local_members"].is_number());
    assert!(observed["members"].as_array().unwrap().len() < members.len());
    assert!(
        observed[TRUNCATED_KEY]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("members"))
            || observed[OMITTED_KEY]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("members"))
    );
}

#[test]
fn bounded_evidence_marks_what_was_left_out() {
    let mut observed = serde_json::Map::new();
    for i in 0..1500 {
        observed.insert(format!("k{i:04}"), serde_json::json!(i));
    }
    observed.insert("z_null".to_owned(), serde_json::Value::Null);
    let bounded = bounded_observed(&observed);
    let value = palisade_proto::events::JsonValue::new(bounded.clone())
        .expect("bounded evidence fits an event");
    let json = value.to_json();
    assert_eq!(json["k0000"], 0);
    let omitted = json[OMITTED_KEY].as_array().unwrap();
    assert_eq!(omitted.len(), 17);
    assert!(
        omitted
            .last()
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with("and ")
    );
    // Small evidence passes through unchanged and unmarked.
    let mut small = serde_json::Map::new();
    small.insert("a".to_owned(), serde_json::json!("b"));
    assert_eq!(bounded_observed(&small), serde_json::Value::Object(small));
}
