//! Agent-side UAC consent and on-demand tests (#155).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::time::Duration;

use palisade_core::platform::{Hive, MonotonicTime, RegistryValue};
use palisade_core::test_util::MockRegistry;
use palisade_policy::uac_consent::{
    LaunchSource, MessageBinding, MessageTemplate, NativeRunAsHandling, OnDemandOutcome,
    OnDemandPolicy, TargetMatcher, UacAction, UacOutcome, UacPolicy, UacRequest, UacRule,
    UacTarget, UnmatchedBehaviour, UserKind, VerbHidden, VerbVisibility, VerbVisibilityMode,
};

use super::consent::*;
use super::shell_verb::*;
use super::uac_health::*;
use crate::profile::os_ids::{EXPLORER_POLICIES, FILE_EXTS_SUFFIX, UAC_POLICY_SYSTEM};

const SID: &str = "S-1-5-21-1-2-3-1001";
const SETUP: &str = r"C:\Users\alice\Downloads\setup.exe";
const MSI: &str = r"C:\Users\alice\Downloads\tool.msi";
const PS1: &str = r"C:\scripts\fix.ps1";

fn file(path: &str) -> TargetMatcher {
    TargetMatcher::FileName {
        value: path.rsplit('\\').next().unwrap().into(),
    }
}

// --- consent ---------------------------------------------------------------

#[derive(Debug, Default)]
struct FakeOs {
    mechanism: Option<ConsentMechanism>,
    launches: Vec<(String, ElevatedToken)>,
    messages: Vec<MessageTemplate>,
    fail_launch: bool,
    fail_message: bool,
}

impl ConsentIntegration for FakeOs {
    fn mechanism(&self) -> ConsentMechanism {
        self.mechanism.unwrap_or(ConsentMechanism::PreLaunchBroker)
    }

    fn launch(
        &mut self,
        request: &UacRequest<'_>,
        token: &ElevatedToken,
    ) -> Result<u32, ConsentError> {
        if self.fail_launch {
            return Err(ConsentError::LaunchFailed("denied".into()));
        }
        self.launches
            .push((request.target.path.to_owned(), token.clone()));
        Ok(4242)
    }

    fn show_message(&mut self, message: &MessageBinding) -> Result<(), ConsentError> {
        if self.fail_message {
            return Err(ConsentError::MessageFailed("no session".into()));
        }
        self.messages.push(message.template);
        Ok(())
    }
}

fn std_req(path: &str) -> UacRequest<'_> {
    UacRequest {
        user: UserKind::Standard,
        target: UacTarget::image(path),
    }
}

#[test]
fn ifeo_redirect_is_rejected() {
    assert_eq!(
        check_mechanism(ConsentMechanism::IfeoConsentRedirect),
        Err(ConsentError::RejectedMechanism)
    );
    check_mechanism(ConsentMechanism::CredentialProvider).unwrap();
    let os = FakeOs {
        mechanism: Some(ConsentMechanism::IfeoConsentRedirect),
        ..FakeOs::default()
    };
    assert_eq!(
        ConsentBroker::new(os, true).unwrap_err(),
        ConsentError::RejectedMechanism
    );
    for (m, s) in [
        (
            ConsentMechanism::IfeoConsentRedirect,
            "ifeo_consent_redirect",
        ),
        (ConsentMechanism::PreLaunchBroker, "pre_launch_broker"),
        (ConsentMechanism::CredentialProvider, "credential_provider"),
    ] {
        assert_eq!(m.as_str(), s);
    }
}

#[test]
fn entry_support() {
    use ElevationEntry::*;
    for e in [
        ManifestedShellExecute,
        RunAsVerb,
        ShieldButton,
        InstallerPackage,
    ] {
        assert_eq!(e.support(), EntrySupport::Brokered);
    }
    assert_eq!(ComElevationMoniker.support(), EntrySupport::ObserveOnly);
    assert_eq!(DirectCreateProcess.support(), EntrySupport::NotApplicable);
    let mut broker = ConsentBroker::new(FakeOs::default(), true).unwrap();
    assert_eq!(
        broker
            .handle(&UacPolicy::default(), ComElevationMoniker, &std_req(SETUP))
            .unwrap_err(),
        ConsentError::Unsupported(ComElevationMoniker)
    );
}

/// Acceptance: a matched `requireAdministrator` app runs elevated with no
/// native prompt; an unmatched one gets the block message and no native
/// credential prompt.
#[test]
fn broker_applies_decisions() {
    let mut reduced = UacRule::new("rp", file(PS1), UacAction::ReducedProfile);
    reduced.reduced_profile = Some("dev_debugger".into());
    let policy = UacPolicy {
        rules: vec![
            UacRule::new("ok", file(SETUP), UacAction::Elevate),
            UacRule::new("ask", file(r"C:\x\ask.exe"), UacAction::Request),
            UacRule::new("mfa", file(r"C:\x\mfa.exe"), UacAction::Challenge),
            reduced,
        ],
        ..UacPolicy::default()
    };
    let mut broker = ConsentBroker::new(FakeOs::default(), true).unwrap();
    let entry = ElevationEntry::ManifestedShellExecute;
    let r = broker.handle(&policy, entry, &std_req(SETUP)).unwrap();
    assert_eq!(
        r.outcome,
        BrokerOutcome::Launched {
            pid: 4242,
            token: ElevatedToken::Full,
            native_after: false
        }
    );
    assert!(suppresses_native(&r.outcome));
    let r = broker.handle(&policy, entry, &std_req(PS1)).unwrap();
    assert!(matches!(
        r.outcome,
        BrokerOutcome::Launched { token: ElevatedToken::Reduced(ref p), .. } if p == "dev_debugger"
    ));
    let r = broker.handle(&policy, entry, &std_req(MSI)).unwrap();
    assert_eq!(r.outcome, BrokerOutcome::Blocked);
    assert!(suppresses_native(&r.outcome));
    assert_eq!(
        broker
            .handle(&policy, entry, &std_req(r"C:\x\ask.exe"))
            .unwrap()
            .outcome,
        BrokerOutcome::PendingApproval
    );
    let r = broker
        .handle(&policy, entry, &std_req(r"C:\x\mfa.exe"))
        .unwrap();
    assert_eq!(r.outcome, BrokerOutcome::PendingChallenge);
    assert!(suppresses_native(&r.outcome));
    assert!(suppresses_native(&BrokerOutcome::PendingApproval));
    assert_eq!(
        broker.integration().messages,
        [
            MessageTemplate::UacReplacedBlock,
            MessageTemplate::UacReplacedRequest,
            MessageTemplate::UacReplacedChallenge
        ]
    );
    assert_eq!(broker.integration().launches.len(), 2);
}

#[test]
fn broker_pass_through_audit_and_errors() {
    let admin = UacRequest {
        user: UserKind::Admin,
        target: UacTarget::image(SETUP),
    };
    let entry = ElevationEntry::RunAsVerb;
    let mut broker = ConsentBroker::new(FakeOs::default(), true).unwrap();
    let r = broker.handle(&UacPolicy::default(), entry, &admin).unwrap();
    assert_eq!(
        r.outcome,
        BrokerOutcome::PassThrough {
            native_credentials_allowed: true
        }
    );
    assert!(!suppresses_native(&r.outcome));

    // `native_after` keeps the native prompt after Palisade's.
    let policy = UacPolicy {
        allow_native_after_palisade: true,
        rules: vec![UacRule::new("ok", file(SETUP), UacAction::Elevate)],
        ..UacPolicy::default()
    };
    let r = broker.handle(&policy, entry, &std_req(SETUP)).unwrap();
    assert!(!suppresses_native(&r.outcome));

    let mut audit = ConsentBroker::new(FakeOs::default(), false).unwrap();
    let r = audit
        .handle(&UacPolicy::default(), entry, &std_req(MSI))
        .unwrap();
    assert_eq!(r.outcome, BrokerOutcome::Audited(UacOutcome::Block));
    assert!(!suppresses_native(&r.outcome));
    assert!(audit.integration().messages.is_empty());

    let mut failing = ConsentBroker::new(
        FakeOs {
            fail_launch: true,
            fail_message: true,
            ..FakeOs::default()
        },
        true,
    )
    .unwrap();
    assert!(matches!(
        failing.handle(&policy, entry, &std_req(SETUP)),
        Err(ConsentError::LaunchFailed(_))
    ));
    assert!(matches!(
        failing.handle(&UacPolicy::default(), entry, &std_req(MSI)),
        Err(ConsentError::MessageFailed(_))
    ));
    // A native outcome shows no Palisade message, so nothing fails.
    let native = UacPolicy {
        unmatched_behaviour: Some(UnmatchedBehaviour::Native),
        ..UacPolicy::default()
    };
    assert!(failing.handle(&native, entry, &std_req(MSI)).is_ok());

    for e in [
        ConsentError::RejectedMechanism,
        ConsentError::Unsupported(ElevationEntry::ComElevationMoniker),
        ConsentError::LaunchFailed("x".into()),
        ConsentError::MessageFailed("y".into()),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

// --- UAC health ------------------------------------------------------------

fn uac_registry(lua: Option<u32>, cpu: Option<u32>) -> MockRegistry {
    let mut reg = MockRegistry::new();
    reg.create_key(Hive::LocalMachine, UAC_POLICY_SYSTEM);
    if let Some(v) = lua {
        reg.set_value(
            Hive::LocalMachine,
            UAC_POLICY_SYSTEM,
            ENABLE_LUA,
            RegistryValue::Dword(v),
        );
    }
    if let Some(v) = cpu {
        reg.set_value(
            Hive::LocalMachine,
            UAC_POLICY_SYSTEM,
            CONSENT_PROMPT_BEHAVIOR_USER,
            RegistryValue::Dword(v),
        );
    }
    reg
}

#[test]
fn uac_compliant_and_drift() {
    let policy = UacPolicy::default();
    let report = check(
        &uac_registry(Some(1), Some(0)),
        &policy,
        UacHealthInput::default(),
    );
    assert_eq!(report.compliance, UacCompliance::Compliant);
    assert!(!report.pending_reboot);
    assert!(report.remediation().is_empty());

    // The OS default for standard users prompts for credentials: drift.
    let report = check(
        &uac_registry(None, None),
        &policy,
        UacHealthInput::default(),
    );
    assert_eq!(report.compliance, UacCompliance::Drift);
    assert_eq!(
        report.remediation(),
        [(CONSENT_PROMPT_BEHAVIOR_USER, CONSENT_USER_AUTO_DENY)]
    );
    let lenient = UacPolicy {
        block_over_the_shoulder_native_credentials: false,
        ..UacPolicy::default()
    };
    assert_eq!(accepted_consent_user(&lenient), [0, 1, 3]);
    let report = check(
        &uac_registry(None, None),
        &lenient,
        UacHealthInput::default(),
    );
    assert_eq!(report.compliance, UacCompliance::Compliant);
}

/// Acceptance: turning UAC off is detected and reported as non-compliant,
/// and the fix waits for a restart.
#[test]
fn uac_off_is_non_compliant_and_pending_reboot() {
    let reg = uac_registry(Some(0), Some(0));
    let report = check(&reg, &UacPolicy::default(), UacHealthInput::default());
    assert_eq!(report.compliance, UacCompliance::NonCompliant);
    let evidence = report.evidence();
    assert_eq!(evidence["compliance"], "non_compliant");
    assert_eq!(evidence["findings"][0]["setting"], "EnableLUA");
    assert_eq!(evidence["findings"][0]["ok"], false);

    struct Writer(Vec<(String, u32)>, bool);
    impl UacSettingsWriter for Writer {
        fn set_dword(&mut self, name: &str, value: u32) -> Result<(), String> {
            if self.1 {
                return Err("access denied".into());
            }
            self.0.push((name.to_owned(), value));
            Ok(())
        }
    }
    let mut w = Writer(Vec::new(), false);
    let input = enforce(&mut w, &report, UacHealthInput::default()).unwrap();
    assert_eq!(w.0, [("EnableLUA".to_owned(), 1)]);
    assert!(input.enable_lua_written);
    let after = check(
        &uac_registry(Some(1), Some(0)),
        &UacPolicy::default(),
        input,
    );
    assert_eq!(after.compliance, UacCompliance::Compliant);
    assert!(after.pending_reboot);
    assert_eq!(after.evidence()["pending_reboot"], true);

    // Drift that needs no reboot.
    let drift = check(
        &uac_registry(Some(1), Some(3)),
        &UacPolicy::default(),
        UacHealthInput::default(),
    );
    let input = enforce(&mut w, &drift, UacHealthInput::default()).unwrap();
    assert!(!input.enable_lua_written);
    assert!(
        enforce(
            &mut Writer(Vec::new(), true),
            &report,
            UacHealthInput::default()
        )
        .is_err()
    );

    // Someone else turned UAC off since boot: pending reboot.
    let changed = check(
        &uac_registry(Some(0), Some(0)),
        &UacPolicy::default(),
        UacHealthInput {
            boot_enable_lua: Some(1),
            enable_lua_written: false,
        },
    );
    assert!(changed.pending_reboot);
    for c in [
        UacCompliance::Compliant,
        UacCompliance::Drift,
        UacCompliance::NonCompliant,
    ] {
        assert!(!c.as_str().is_empty());
    }
}

#[test]
fn uac_unreadable_is_non_compliant() {
    let mut reg = MockRegistry::new();
    // A string where a DWORD belongs reads as missing.
    reg.set_value(
        Hive::LocalMachine,
        UAC_POLICY_SYSTEM,
        ENABLE_LUA,
        RegistryValue::String("1".into()),
    );
    let report = check(&reg, &UacPolicy::default(), UacHealthInput::default());
    assert_eq!(report.findings[0].actual, None);
    assert!(report.findings[0].ok);

    struct Broken;
    impl palisade_core::platform::Registry for Broken {
        fn key_exists(&self, _: Hive, _: &str) -> palisade_core::platform::Result<bool> {
            Ok(false)
        }
        fn value(
            &self,
            _: Hive,
            _: &str,
            _: &str,
        ) -> palisade_core::platform::Result<Option<RegistryValue>> {
            Err(palisade_core::platform::PlatformError::not_found("denied"))
        }
        fn subkeys(&self, _: Hive, _: &str) -> palisade_core::platform::Result<Vec<String>> {
            Ok(Vec::new())
        }
    }
    let report = check(&Broken, &UacPolicy::default(), UacHealthInput::default());
    assert_eq!(report.compliance, UacCompliance::NonCompliant);
    assert!(report.read_error.is_some());
    assert!(report.findings.is_empty());
}

// --- shell verb --------------------------------------------------------------

#[derive(Default)]
struct Files {
    links: BTreeMap<String, String>,
    facts_calls: Cell<usize>,
}

impl TargetResolver for Files {
    fn resolve_link(&self, link: &str) -> Option<String> {
        self.links.get(link).cloned()
    }
    fn facts(&self, path: &str) -> TargetFacts {
        self.facts_calls.set(self.facts_calls.get() + 1);
        TargetFacts {
            signed: path.ends_with(".msi"),
            publisher: path.ends_with(".msi").then(|| "Example Pty Ltd".into()),
            sha256: Some("00".into()),
            program: None,
        }
    }
}

fn associate(reg: &mut MockRegistry, ext: &str, prog_id: &str, command: &str) {
    reg.set_value(
        Hive::LocalMachine,
        &format!(r"SOFTWARE\Classes\{ext}"),
        "",
        RegistryValue::String(prog_id.into()),
    );
    reg.set_value(
        Hive::LocalMachine,
        &format!(r"SOFTWARE\Classes\{prog_id}\shell\open\command"),
        "",
        RegistryValue::ExpandString(command.into()),
    );
}

fn shell_registry() -> MockRegistry {
    let mut reg = MockRegistry::new();
    associate(
        &mut reg,
        ".ps1",
        "PsScript.1",
        r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" "-Command" "if((Get-ExecutionPolicy ) -ne 'AllSigned') { Set-ExecutionPolicy -Scope Process Bypass }; & '%1'""#,
    );
    associate(
        &mut reg,
        ".msi",
        "Msi.Package",
        r#"%SystemRoot%\System32\msiexec.exe /i "%1" %*"#,
    );
    associate(&mut reg, ".bat", "batfile", r#""%1" %*"#);
    reg
}

fn request<'a>(item: &'a str) -> ShellRequest<'a> {
    ShellRequest {
        sid: SID,
        user: UserKind::Standard,
        item,
        locale: "en-AU",
    }
}

#[test]
fn open_command_parsing() {
    use palisade_policy::uac_consent::Association::*;
    assert_eq!(parse_open_command(""), Unknown);
    assert_eq!(parse_open_command(r#""%1" %*"#), SelfExecuting);
    assert_eq!(
        parse_open_command(r#""C:\Program Files\x\pwsh.exe" -File "%1""#),
        Handler(r"C:\Program Files\x\pwsh.exe")
    );
    assert_eq!(
        parse_open_command(r#"C:\Windows\regedit.EXE "%1""#),
        Handler(r"C:\Windows\regedit.EXE")
    );
    assert_eq!(parse_open_command(r"notepad %1"), Handler("notepad"));
}

#[test]
fn association_reading_prefers_user_choice() {
    let mut reg = shell_registry();
    assert!(
        read_association(&reg, SID, ".ps1")
            .unwrap()
            .contains("powershell.exe")
    );
    assert_eq!(read_association(&reg, SID, ".reg"), None);
    // The user re-associates `.ps1` with a text editor.
    reg.set_value(
        Hive::Users,
        &format!(r"{SID}\{FILE_EXTS_SUFFIX}\.ps1\UserChoice"),
        "ProgId",
        RegistryValue::String("txtfile".into()),
    );
    reg.set_value(
        Hive::Users,
        &format!(r"{SID}_Classes\txtfile\shell\open\command"),
        "",
        RegistryValue::String(r"C:\Windows\System32\notepad.exe %1".into()),
    );
    assert!(
        read_association(&reg, SID, ".ps1")
            .unwrap()
            .contains("notepad.exe")
    );
    // An empty or non-string value is ignored.
    reg.set_value(
        Hive::Users,
        &format!(r"{SID}\{FILE_EXTS_SUFFIX}\.msi\UserChoice"),
        "ProgId",
        RegistryValue::String(String::new()),
    );
    reg.set_value(
        Hive::LocalMachine,
        r"SOFTWARE\Classes\.cmd",
        "",
        RegistryValue::Dword(1),
    );
    assert!(read_association(&reg, SID, ".msi").is_some());
    assert_eq!(read_association(&reg, SID, ".cmd"), None);
}

/// Acceptance: re-associating `.ps1` with a text editor removes the verb.
#[test]
fn reassociation_hides_verb_end_to_end() {
    let mut reg = shell_registry();
    let files = Files::default();
    let policy = OnDemandPolicy {
        visibility: VerbVisibilityMode::Always,
        ..OnDemandPolicy::default()
    };
    let mut service = VerbService::new(policy.clone());
    let at = MonotonicTime(0);
    assert!(
        service
            .visibility(&reg, &files, &request(PS1), at)
            .is_shown()
    );
    assert!(
        service
            .visibility(&reg, &files, &request(r"C:\x\run.bat"), at)
            .is_shown()
    );
    reg.set_value(
        Hive::Users,
        &format!(r"{SID}\{FILE_EXTS_SUFFIX}\.ps1\UserChoice"),
        "ProgId",
        RegistryValue::String("txtfile".into()),
    );
    reg.set_value(
        Hive::LocalMachine,
        r"SOFTWARE\Classes\txtfile\shell\open\command",
        "",
        RegistryValue::String(r"%SystemRoot%\System32\NOTEPAD.EXE %1".into()),
    );
    // Cached until the policy changes or the answer expires.
    assert!(
        service
            .visibility(&reg, &files, &request(PS1), at)
            .is_shown()
    );
    let later = MonotonicTime(u64::try_from(VERB_CACHE_TTL_MICROS).unwrap());
    assert_eq!(
        service.visibility(&reg, &files, &request(PS1), later),
        VerbVisibility::Hidden(VerbHidden::AssociationMismatch)
    );
    service.set_policy(policy);
    assert!(service.cache().is_empty());
    assert_eq!(
        service.visibility(&reg, &files, &request(PS1), at),
        VerbVisibility::Hidden(VerbHidden::AssociationMismatch)
    );
    assert_eq!(service.cache().len(), 1);
    assert_eq!(
        service.visibility(&reg, &files, &request(r"C:\x\notes.txt"), at),
        VerbVisibility::Hidden(VerbHidden::NotCovered)
    );
}

const VERB_CACHE_TTL_MICROS: u128 = palisade_policy::uac_consent::VERB_CACHE_TTL.as_micros();

/// Acceptance: right-click on a matched MSI shows the verb, also through a
/// shortcut, whose target is evaluated.
#[test]
fn matched_msi_and_shortcut() {
    let reg = shell_registry();
    let lnk = r"C:\Users\alice\Desktop\Tool.lnk";
    let files = Files {
        links: BTreeMap::from([(lnk.to_owned(), MSI.to_owned())]),
        ..Files::default()
    };
    let policy = OnDemandPolicy {
        rules: vec![UacRule::new(
            "signed-msi",
            TargetMatcher::Publisher {
                value: "Example Pty Ltd".into(),
            },
            UacAction::Elevate,
        )],
        ..OnDemandPolicy::default()
    };
    let mut service = VerbService::new(policy);
    let at = MonotonicTime(0);
    assert!(
        service
            .visibility(&reg, &files, &request(MSI), at)
            .is_shown()
    );
    assert!(
        service
            .visibility(&reg, &files, &request(lnk), at)
            .is_shown()
    );
    let calls = files.facts_calls.get();
    assert!(
        service
            .visibility(&reg, &files, &request(lnk), at)
            .is_shown()
    );
    assert_eq!(files.facts_calls.get(), calls, "served from the cache");
    assert_eq!(
        service.visibility(&reg, &files, &request(r"C:\x\gone.lnk"), at),
        VerbVisibility::Hidden(VerbHidden::UnresolvedLink)
    );
    assert_eq!(
        service.visibility(&reg, &files, &request(SETUP), at),
        VerbVisibility::Hidden(VerbHidden::NotListed)
    );
}

#[test]
fn cache_is_bounded() {
    let reg = MockRegistry::new();
    let files = Files::default();
    let mut service = VerbService::new(OnDemandPolicy::default());
    for i in 0..=VERB_CACHE_MAX {
        let item = format!(r"C:\x\{i}.exe");
        let _ = service.visibility(&reg, &files, &request(&item), MonotonicTime(0));
    }
    assert_eq!(service.cache().len(), 1);
}

#[test]
fn shell_timeout_fails_hidden() {
    let shown = VerbVisibility::Shown { text: "x".into() };
    assert_eq!(
        shell_answer(Duration::from_millis(150), Some(shown.clone())),
        shown
    );
    assert_eq!(
        shell_answer(Duration::from_millis(201), Some(shown)),
        VerbVisibility::fail_closed()
    );
    assert_eq!(
        shell_answer(Duration::from_millis(5), None),
        VerbVisibility::fail_closed()
    );
}

#[test]
fn shell_plan_for_native_runas() {
    let mut policy = OnDemandPolicy::default();
    let plan = shell_plan(&policy);
    assert_eq!(plan.extensions.len(), 14);
    assert_eq!(plan.native_runas, NativeRunAsHandling::Keep);
    assert!(plan.policy_values.is_empty());
    assert!(!plan.elevated_properties);
    policy.override_native_runas = true;
    assert!(shell_plan(&policy).policy_values.is_empty());
    policy.hide_native_runas = true;
    policy.elevated_properties = true;
    policy.file_types = Some([palisade_policy::uac_consent::FileType::Msi].into());
    let plan = shell_plan(&policy);
    assert_eq!(plan.extensions, [".msi"]);
    assert_eq!(
        plan.policy_values,
        [ShellPolicyValue {
            key: EXPLORER_POLICIES,
            name: HIDE_RUNAS_VALUE,
            value: 1
        }]
    );
    assert!(plan.elevated_properties);
}

#[test]
fn pal_elevate_passes_exit_codes_through() {
    struct Launcher(
        Vec<(String, Vec<String>, Option<String>)>,
        Result<i32, String>,
    );
    impl ElevatedLauncher for Launcher {
        fn run(
            &mut self,
            path: &str,
            args: &[String],
            reduced: Option<&str>,
        ) -> Result<i32, String> {
            self.0
                .push((path.into(), args.to_vec(), reduced.map(Into::into)));
            self.1.clone()
        }
    }
    let lnk = r"C:\x\Tool.lnk";
    let files = Files {
        links: BTreeMap::from([(lnk.to_owned(), SETUP.to_owned())]),
        ..Files::default()
    };
    let mut reduced = UacRule::new("rp", file(PS1), UacAction::ReducedProfile);
    reduced.reduced_profile = Some("dev_profiler".into());
    let policy = OnDemandPolicy {
        rules: vec![
            UacRule::new("setup", file(SETUP), UacAction::Elevate),
            UacRule::new("msi", file(MSI), UacAction::Request),
            reduced,
        ],
        ..OnDemandPolicy::default()
    };
    let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(ElevateCommand::parse(&[]).is_err());
    assert!(ElevateCommand::parse(&args(&["  "])).is_err());

    let mut launcher = Launcher(Vec::new(), Ok(17));
    let cmd = ElevateCommand::parse(&args(&[lnk, "/quiet"])).unwrap();
    let result = cmd.run(&policy, UserKind::Standard, &files, &mut launcher);
    assert_eq!(result.exit_code, 17);
    assert_eq!(result.decision.source, LaunchSource::Cli);
    assert_eq!(launcher.0[0], (SETUP.into(), args(&["/quiet"]), None));

    let cmd = ElevateCommand::parse(&args(&[PS1])).unwrap();
    assert_eq!(
        cmd.run(&policy, UserKind::Standard, &files, &mut launcher)
            .exit_code,
        17
    );
    assert_eq!(launcher.0[1].2.as_deref(), Some("dev_profiler"));

    let cmd = ElevateCommand::parse(&args(&[MSI])).unwrap();
    let r = cmd.run(&policy, UserKind::Standard, &files, &mut launcher);
    assert_eq!(r.decision.outcome, OnDemandOutcome::Request);
    assert_eq!(r.exit_code, EXIT_PENDING);

    let cmd = ElevateCommand::parse(&args(&[r"C:\x\other.exe"])).unwrap();
    let r = cmd.run(&policy, UserKind::Standard, &files, &mut launcher);
    assert_eq!(r.exit_code, EXIT_BLOCKED);
    assert_eq!(
        r.decision.message.unwrap().template,
        MessageTemplate::OnDemandBlock
    );

    let mut broken = Launcher(Vec::new(), Err("no".into()));
    let cmd = ElevateCommand::parse(&args(&[SETUP])).unwrap();
    assert_eq!(
        cmd.run(&policy, UserKind::Standard, &files, &mut broken)
            .exit_code,
        EXIT_LAUNCH_FAILED
    );
}

#[test]
fn parse_open_command_blocks_unquoted_exe_prefix_traversal_and_malformed_commands() {
    use palisade_policy::uac_consent::{Association, FileType};

    // Unquoted `.exe` prefix followed by another extension does NOT slice to `wscript.exe`.
    let exe_com = parse_open_command(r#"C:\Windows\System32\wscript.exe.com "%1""#);
    assert_eq!(
        exe_com,
        Association::Handler(r"C:\Windows\System32\wscript.exe.com")
    );
    assert!(!FileType::Vbs.association_ok(exe_com));

    // Unquoted command with preceding attacker binary before `wscript.exe` does NOT match `wscript.exe`.
    let spaced_spoof =
        parse_open_command(r#"C:\Users\Public\evil.bat C:\Windows\System32\wscript.exe "%1""#);
    assert_eq!(
        spaced_spoof,
        Association::Handler(r"C:\Users\Public\evil.bat")
    );
    assert!(!FileType::Vbs.association_ok(spaced_spoof));

    // Traversal, malformed quotes, shell metacharacters, UNC, ADS, and trailing dot fail closed.
    for bad in [
        r#"C:\Windows\System32\wscript.exe\..\..\evil.exe "%1""#,
        r#"C:\Windows\System32\wscript.exe/../../evil.exe "%1""#,
        r#""C:\Windows\System32\wscript.exe\..\..\evil.exe" "%1""#,
        r#""C:\Windows\System32\wscript.exe"#,
        r#""C:\Windows\System32\wscript.exe"evil.com "%1""#,
        r#""%1"evil.exe"#,
        r#"C:\Windows\System32\wscript.exe&calc.exe "%1""#,
        r#"C:\Windows\System32\wscript.exe|evil.exe "%1""#,
        r#"\\attacker\share\wscript.exe "%1""#,
        r#"C:\Windows\System32\wscript.exe:stream "%1""#,
        r#"C:\Windows\System32\wscript.exe. "%1""#,
        r#"C:\Windows\System32\%UNCLOSED\wscript.exe "%1""#,
        "C:\\Windows\\System32\\wscript.exe\0 \"%1\"",
    ] {
        let parsed = parse_open_command(bad);
        assert_eq!(
            parsed,
            Association::Unknown,
            "expected Unknown for crafted command {bad:?}, got {parsed:?}"
        );
        assert!(!FileType::Vbs.association_ok(parsed));
    }

    // End-to-end: HKCU hijacked `.vbs` association using `wscript.exe.com` or
    // `wscript.exe\..\..\evil.exe` hides the verb with AssociationMismatch.
    let policy = OnDemandPolicy {
        visibility: VerbVisibilityMode::Always,
        ..OnDemandPolicy::default()
    };
    let files = Files::default();
    let vbs = r"C:\scripts\deploy.vbs";
    for hijack in [
        r#"C:\Windows\System32\wscript.exe.com "%1""#,
        r#"C:\Windows\System32\wscript.exe\..\..\evil.exe "%1""#,
    ] {
        let mut reg = MockRegistry::new();
        reg.set_value(
            Hive::Users,
            &format!(r"{SID}\{FILE_EXTS_SUFFIX}\.vbs\UserChoice"),
            "ProgId",
            RegistryValue::String("evil.vbs".into()),
        );
        reg.set_value(
            Hive::Users,
            &format!(r"{SID}_Classes\evil.vbs\shell\open\command"),
            "",
            RegistryValue::String(hijack.into()),
        );
        let mut service = VerbService::new(policy.clone());
        assert_eq!(
            service.visibility(&reg, &files, &request(vbs), MonotonicTime(0)),
            VerbVisibility::Hidden(VerbHidden::AssociationMismatch),
            "hijacked open command {hijack:?} must hide verb"
        );
    }
}
