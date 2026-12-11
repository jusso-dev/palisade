//! Unit tests for `palisade_policy::dev_subsystems` (#170).

#![forbid(unsafe_code)]

use crate::dev_subsystems::*;
use crate::exceptions::{ExceptionKind, ExceptionRecord, ExceptionStatus, RiskLevel};
use crate::model::Timestamp;

const NOW: Timestamp = Timestamp(1_800_000_000);
const LATER: Timestamp = Timestamp(1_800_000_000 + 30 * 86_400);

fn blocklist_exception(id: &str, expires_at: Timestamp) -> ExceptionRecord {
    ExceptionRecord {
        id: id.to_owned(),
        kind: ExceptionKind::BlocklistExemption,
        object_ref: "dev.allow_linux_subsystem".to_owned(),
        scope_summary: "group:developers".to_owned(),
        affects_servers: false,
        justification: "Developer workstation requires Linux subsystem".to_owned(),
        compensating_controls: vec![
            "fapolicyd inside Linux".to_owned(),
            "separate dev network segment".to_owned(),
        ],
        risk_before: RiskLevel::Critical,
        risk_after: RiskLevel::Medium,
        caveats: Some("No corporate credentials inside distributions".to_owned()),
        owner: "dev-lead".to_owned(),
        approved_by: vec!["sec-approver-1".to_owned(), "sec-approver-2".to_owned()],
        approved_at: Some(Timestamp(NOW.0 - 3600)),
        created_at: Timestamp(NOW.0 - 7200),
        expires_at,
        next_review_at: Timestamp(NOW.0 + 15 * 86_400),
        ticket_ref: Some("CHG-170".to_owned()),
        status: ExceptionStatus::Active,
        last_used_at: None,
        lightweight: false,
    }
}

fn dev_exception(id: &str, expires_at: Timestamp) -> ExceptionRecord {
    ExceptionRecord {
        id: id.to_owned(),
        kind: ExceptionKind::DeveloperExemption,
        object_ref: format!("dev.{id}"),
        scope_summary: "group:developers".to_owned(),
        affects_servers: false,
        justification: "Approved developer virtualisation tooling".to_owned(),
        compensating_controls: vec!["EDR inside guest".to_owned()],
        risk_before: RiskLevel::High,
        risk_after: RiskLevel::Medium,
        caveats: None,
        owner: "dev-lead".to_owned(),
        approved_by: vec!["sec-approver-1".to_owned()],
        approved_at: Some(Timestamp(NOW.0 - 3600)),
        created_at: Timestamp(NOW.0 - 7200),
        expires_at,
        next_review_at: Timestamp(NOW.0 + 15 * 86_400),
        ticket_ref: Some("CHG-171".to_owned()),
        status: ExceptionStatus::Active,
        last_used_at: None,
        lightweight: false,
    }
}

fn base_req(file_name: &str) -> SubsystemRequest {
    SubsystemRequest {
        device_is_dev: false,
        dev_mode_active: false,
        user_sid: Some("S-1-5-21-1001".to_owned()),
        user_groups: vec!["developers".to_owned()],
        image_path: format!(r"C:\Windows\System32\{file_name}"),
        file_name: file_name.to_owned(),
        original_file_name: None,
        publisher: None,
        product: None,
        signer_trusted: false,
        is_image_load: false,
        parent_file_name: None,
        interop_from_linux_subsystem: false,
        container_id: None,
        component_hint: None,
    }
}

#[test]
fn baseline_denies_linux_subsystem_launchers_hosts_and_manager_dlls() {
    let policy = DevSubsystemPolicy::default();
    assert!(!policy.ignore_container_io);
    assert!(policy.allow_linux_subsystem.require_dev_mode);
    assert!(policy.allow_linux_subsystem.block_interop_exec);
    assert!(
        policy
            .allow_linux_subsystem
            .evaluate_interop_windows_binaries
    );
    assert!(
        policy
            .allow_linux_subsystem
            .drvfs_mount_policy
            .require_metadata
    );
    assert!(
        policy
            .allow_linux_subsystem
            .drvfs_mount_policy
            .require_noexec
    );

    for &launcher in DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS {
        let d = evaluate_subsystem(&policy, &base_req(launcher), &[], NOW);
        assert_eq!(d.verdict, DecisionVerdict::Deny);
        assert_eq!(d.reason, DecisionReason::BaselineBlocklist);
        assert_eq!(d.component, Some(ComponentKind::LinuxLauncher));
        assert_eq!(d.category, Some(SubsystemCategory::LinuxSubsystem));
        assert!(d.message.contains("Palisade blocked"));
    }

    for &host in DEFAULT_LINUX_SUBSYSTEM_HOSTS {
        let d = evaluate_subsystem(&policy, &base_req(host), &[], NOW);
        assert_eq!(d.verdict, DecisionVerdict::Deny);
        assert_eq!(d.component, Some(ComponentKind::LinuxHost));
    }

    for &dll in DEFAULT_LINUX_SUBSYSTEM_MANAGER_DLLS {
        let mut req = base_req(dll);
        req.is_image_load = true;
        let d = evaluate_subsystem(&policy, &req, &[], NOW);
        assert_eq!(d.verdict, DecisionVerdict::Deny);
        assert_eq!(d.reason, DecisionReason::BaselineBlocklist);
        assert_eq!(d.component, Some(ComponentKind::LinuxManagerDll));
    }

    // Renamed launcher caught via PE OriginalFileName.
    let mut renamed = base_req("totally_benign.exe");
    renamed.original_file_name = Some("WSL.EXE".to_owned());
    let d = evaluate_subsystem(&policy, &renamed, &[], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.component, Some(ComponentKind::LinuxLauncher));
}

#[test]
fn baseline_denies_container_clis_and_desktop_hypervisors_on_non_dev() {
    let mut policy = DevSubsystemPolicy::baseline();
    policy
        .extra_blocked_container_clis
        .push("custom-oci-cli.exe".to_owned());
    policy
        .extra_blocked_hypervisor_binaries
        .push("custom-vm-mgr.exe".to_owned());

    for cli in [
        "containerd.exe",
        "ctr.exe",
        "crictl.exe",
        "custom-oci-cli.exe",
    ] {
        let d = evaluate_subsystem(&policy, &base_req(cli), &[], NOW);
        assert_eq!(d.verdict, DecisionVerdict::Deny);
        assert_eq!(d.reason, DecisionReason::BaselineBlocklist);
        assert_eq!(d.category, Some(SubsystemCategory::ContainerRuntime));
    }

    for hv in [
        "vmwp.exe",
        "vmconnect.exe",
        "virtmgmt.msc",
        "custom-vm-mgr.exe",
    ] {
        let d = evaluate_subsystem(&policy, &base_req(hv), &[], NOW);
        assert_eq!(d.verdict, DecisionVerdict::Deny);
        assert_eq!(d.reason, DecisionReason::BaselineBlocklist);
        assert_eq!(d.category, Some(SubsystemCategory::DesktopHypervisor));
    }

    // Ordinary unrelated Windows binary is NotApplicable.
    let d = evaluate_subsystem(&policy, &base_req("notepad.exe"), &[], NOW);
    assert_eq!(d.verdict, DecisionVerdict::NotApplicable);
    assert_eq!(d.reason, DecisionReason::NotASubsystemComponent);
    assert!(!d.interop_host_evaluated);
}

#[test]
fn allow_linux_subsystem_gating_and_containment() {
    let mut policy = DevSubsystemPolicy::baseline();
    let mut req = base_req("wsl.exe");
    req.device_is_dev = true;

    // Disabled on dev device -> SubsystemNotPermitted.
    let d = evaluate_subsystem(&policy, &req, &[], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::SubsystemNotPermitted);

    // Enabled, but require_dev_mode is true and dev_mode_active is false.
    policy.allow_linux_subsystem.enabled = true;
    policy.allow_linux_subsystem.exception_id = Some("exc-linux-1".to_owned());
    policy.allow_linux_subsystem.allowed_principals = vec!["developers".to_owned()];
    let d = evaluate_subsystem(
        &policy,
        &req,
        &[blocklist_exception("exc-linux-1", LATER)],
        NOW,
    );
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::DevModeRequired);

    // Dev mode active, but wrong principal.
    req.dev_mode_active = true;
    req.user_groups = vec!["finance".to_owned()];
    let d = evaluate_subsystem(
        &policy,
        &req,
        &[blocklist_exception("exc-linux-1", LATER)],
        NOW,
    );
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::PrincipalNotAllowed);

    // Correct principal via SID, but missing or non-blocklist or expired exception.
    req.user_groups.clear();
    policy.allow_linux_subsystem.allowed_principals = vec!["S-1-5-21-1001".to_owned()];
    let d = evaluate_subsystem(&policy, &req, &[dev_exception("exc-linux-1", LATER)], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ExceptionRequired);

    let expired = blocklist_exception("exc-linux-1", Timestamp(NOW.0 - 1));
    let d = evaluate_subsystem(&policy, &req, &[expired], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ExceptionRequired);

    // Active BlocklistExemption -> AllowContained with containment & compensating controls.
    let d = evaluate_subsystem(
        &policy,
        &req,
        &[blocklist_exception("exc-linux-1", LATER)],
        NOW,
    );
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);
    assert_eq!(d.reason, DecisionReason::AllowedByDevProfile);
    assert_eq!(d.exception_id.as_deref(), Some("exc-linux-1"));
    let containment = d.containment.as_ref().unwrap();
    assert!(containment.restrict_windows_children);
    assert!(containment.block_credential_stores);
    assert!(containment.block_user_ssh_dir);
    let comp = d.compensating_controls.as_ref().unwrap();
    assert!(comp.linux_allowlisting_recommended);
    assert!(comp.guest_edr_required);
    assert!(comp.no_corporate_credentials);
    assert!(comp.separate_dev_network_segment);
    assert_eq!(comp.coverage_boundary_doc, "docs/coverage-boundaries.md");
}

#[test]
fn windows_binary_started_through_interop_is_still_evaluated_by_windows_policy() {
    let mut policy = DevSubsystemPolicy::baseline();
    policy.allow_linux_subsystem.enabled = true;
    policy.allow_linux_subsystem.exception_id = Some("exc-linux-1".to_owned());
    let exceptions = [blocklist_exception("exc-linux-1", LATER)];

    // Unknown Windows binary spawned with parent wslhost.exe (interop).
    let mut interop_req = base_req("unknown_tool.exe");
    interop_req.device_is_dev = true;
    interop_req.dev_mode_active = true;
    interop_req.parent_file_name = Some("wslhost.exe".to_owned());

    let d = evaluate_subsystem(&policy, &interop_req, &exceptions, NOW);
    assert_eq!(d.verdict, DecisionVerdict::EvaluateWindowsPolicy);
    assert_eq!(d.reason, DecisionReason::InteropBinaryRequiresHostPolicy);
    assert!(d.interop_host_evaluated);
    assert!(d.containment.is_some());

    // Explicit interop flag also routes to Windows policy even without parent name.
    let mut flagged = base_req("calc.exe");
    flagged.interop_from_linux_subsystem = true;
    let d2 = evaluate_subsystem(&policy, &flagged, &exceptions, NOW);
    assert_eq!(d2.verdict, DecisionVerdict::EvaluateWindowsPolicy);
    assert!(d2.interop_host_evaluated);
}

#[test]
fn allow_container_runtime_and_container_silo_context() {
    let mut policy = DevSubsystemPolicy::baseline();
    let matcher = SignedProductMatcher::new(
        "Example Container Labs",
        "Example Container Engine",
        vec![
            ComponentKind::ContainerEngine,
            ComponentKind::ContainerService,
            ComponentKind::ContainerCli,
        ],
    );
    let exc = dev_exception("exc-ctr-1", LATER);

    // Dev device, allow disabled -> SubsystemNotPermitted.
    let mut req = base_req("ctr.exe");
    req.device_is_dev = true;
    req.publisher = Some("Example Container Labs".to_owned());
    req.product = Some("Example Container Engine".to_owned());
    req.signer_trusted = true;
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::SubsystemNotPermitted);

    // Enable allow pattern, check dev mode, principal, exception, signer gates.
    policy.allow_container_runtime.enabled = true;
    policy.allow_container_runtime.exception_id = Some("exc-ctr-1".to_owned());
    policy.allow_container_runtime.allowed_principals = vec!["developers".to_owned()];
    policy.allow_container_runtime.runtimes = vec![matcher];

    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::DevModeRequired);

    req.dev_mode_active = true;
    req.user_groups = vec!["other".to_owned()];
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::PrincipalNotAllowed);

    req.user_groups = vec!["developers".to_owned()];
    let d = evaluate_subsystem(&policy, &req, &[], NOW);
    assert_eq!(d.reason, DecisionReason::ExceptionRequired);

    // Untrusted signer -> denied.
    req.signer_trusted = false;
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::UntrustedOrUnmatchedRuntime);

    // Missing product -> denied.
    req.signer_trusted = true;
    req.product = None;
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::UntrustedOrUnmatchedRuntime);

    // Trusted publisher+product -> AllowContained.
    req.product = Some("Example Container Engine".to_owned());
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);
    assert_eq!(d.exception_id.as_deref(), Some("exc-ctr-1"));
    assert!(d.compensating_controls.is_some());

    // Custom binary name matched by publisher+product via classifier.
    let mut engine_req = base_req("oci-engine-daemon.exe");
    engine_req.device_is_dev = true;
    engine_req.dev_mode_active = true;
    engine_req.publisher = Some("Example Container Labs".to_owned());
    engine_req.product = Some("Example Container Engine".to_owned());
    engine_req.signer_trusted = true;
    let d = evaluate_subsystem(&policy, &engine_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);
    assert_eq!(d.component, Some(ComponentKind::ContainerEngine));

    // Explicit component hint for ContainerService.
    let mut svc_req = base_req("oci-service.exe");
    svc_req.device_is_dev = true;
    svc_req.dev_mode_active = true;
    svc_req.publisher = Some("Example Container Labs".to_owned());
    svc_req.product = Some("Example Container Engine".to_owned());
    svc_req.signer_trusted = true;
    svc_req.component_hint = Some(ComponentKind::ContainerService);
    assert_eq!(
        ComponentKind::ContainerService.category(),
        SubsystemCategory::ContainerRuntime
    );
    let d = evaluate_subsystem(&policy, &svc_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);

    // Process-isolated container silo evaluation.
    let mut silo_req = base_req("app.exe");
    silo_req.container_id = Some("silo-abc-123".to_owned());
    // Non-dev device -> denied.
    let d = evaluate_subsystem(&policy, &silo_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ContainerSiloDenied);
    assert_eq!(d.container_id.as_deref(), Some("silo-abc-123"));

    // Dev device, missing exception -> ExceptionRequired.
    silo_req.device_is_dev = true;
    let d = evaluate_subsystem(&policy, &silo_req, &[], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ExceptionRequired);

    // DenyByDefault without matching publisher -> denied.
    let d = evaluate_subsystem(&policy, &silo_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ContainerSiloDenied);

    // DenyByDefault with matching trusted publisher -> EvaluateContainerRuleSet (Allowed).
    policy
        .allow_container_runtime
        .silo_policy
        .allowed_publishers
        .push("Example Container Labs".to_owned());
    silo_req.signer_trusted = true;
    silo_req.publisher = Some("Example Container Labs".to_owned());
    let d = evaluate_subsystem(&policy, &silo_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::EvaluateContainerRuleSet);
    assert_eq!(d.reason, DecisionReason::ContainerSiloAllowed);
    assert_eq!(
        d.container_rule_set_id.as_deref(),
        Some("dev.container_silo.default")
    );

    // AuditOnly stance.
    policy.allow_container_runtime.silo_policy.stance = SiloStance::AuditOnly;
    let d = evaluate_subsystem(&policy, &silo_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::EvaluateContainerRuleSet);
    assert_eq!(d.reason, DecisionReason::ContainerSiloAudited);

    // AllowSigned stance: signed allowed, unsigned denied.
    policy.allow_container_runtime.silo_policy.stance = SiloStance::AllowSigned;
    let d = evaluate_subsystem(&policy, &silo_req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::EvaluateContainerRuleSet);
    assert_eq!(d.reason, DecisionReason::ContainerSiloAllowed);

    silo_req.signer_trusted = false;
    let d = evaluate_subsystem(&policy, &silo_req, &[exc], NOW);
    assert_eq!(d.verdict, DecisionVerdict::Deny);
    assert_eq!(d.reason, DecisionReason::ContainerSiloDenied);
}

#[test]
fn allow_desktop_hypervisor_gating_and_classification() {
    let mut policy = DevSubsystemPolicy::baseline();
    let exc = dev_exception("exc-hv-1", LATER);

    let mut req = base_req("vmconnect.exe");
    req.device_is_dev = true;
    req.publisher = Some("Example Virtualisation Inc".to_owned());
    req.product = Some("Example VM Workstation".to_owned());
    req.signer_trusted = true;

    // Disabled -> SubsystemNotPermitted.
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::SubsystemNotPermitted);

    policy.allow_desktop_hypervisor.enabled = true;
    policy.allow_desktop_hypervisor.exception_id = Some("exc-hv-1".to_owned());
    policy.allow_desktop_hypervisor.allowed_principals = vec!["developers".to_owned()];
    policy.allow_desktop_hypervisor.hypervisors = vec![SignedProductMatcher::new(
        "Example Virtualisation Inc",
        "Example VM Workstation",
        vec![],
    )];

    // Dev mode required.
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::DevModeRequired);

    // Principal check.
    req.dev_mode_active = true;
    req.user_groups = vec!["sales".to_owned()];
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::PrincipalNotAllowed);

    // Exception check.
    req.user_groups = vec!["developers".to_owned()];
    let d = evaluate_subsystem(&policy, &req, &[], NOW);
    assert_eq!(d.reason, DecisionReason::ExceptionRequired);

    // Untrusted signer check.
    req.signer_trusted = false;
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.reason, DecisionReason::UntrustedOrUnmatchedRuntime);

    // Valid hypervisor binary -> AllowContained.
    req.signer_trusted = true;
    let d = evaluate_subsystem(&policy, &req, std::slice::from_ref(&exc), NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);
    assert_eq!(d.component, Some(ComponentKind::HypervisorManager));
    assert!(d.containment.as_ref().unwrap().restrict_network);

    // Custom hypervisor console binary classified via publisher+product matcher.
    let mut console_req = base_req("vm-console-ui.exe");
    console_req.device_is_dev = true;
    console_req.dev_mode_active = true;
    console_req.publisher = Some("Example Virtualisation Inc".to_owned());
    console_req.product = Some("Example VM Workstation".to_owned());
    console_req.signer_trusted = true;
    let d = evaluate_subsystem(&policy, &console_req, &[exc], NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);
    assert_eq!(
        ComponentKind::VmConsole.category(),
        SubsystemCategory::DesktopHypervisor
    );
}

#[test]
fn wsl_conf_checker_validates_interop_and_drvfs_options() {
    let policy = DrvfsMountPolicy::default();

    let compliant_conf = "\
# Hardened Linux subsystem configuration
[interop]
enabled = false

[automount]
options = \"metadata,noexec,umask=22\"
";
    let res = check_wsl_conf(compliant_conf, true, &policy);
    assert!(res.compliant);
    assert!(res.interop_disabled);
    assert!(res.drvfs_metadata);
    assert!(res.drvfs_noexec);
    assert!(res.issues.is_empty());
    assert!(res.recommended_snippet.contains("[interop]"));
    assert!(res.recommended_snippet.contains("metadata,noexec"));

    // Empty / non-compliant conf reports all three gaps.
    let empty_res = check_wsl_conf("malformed_line_without_equals\n; comment\n", true, &policy);
    assert!(!empty_res.compliant);
    assert_eq!(empty_res.issues.len(), 3);

    // Numeric 0 also disables interop; optional policy relaxes checks.
    let relaxed = DrvfsMountPolicy {
        require_metadata: false,
        require_noexec: false,
    };
    let num_res = check_wsl_conf("[interop]\nenabled = 0\n", false, &relaxed);
    assert!(num_res.compliant);
    assert!(num_res.interop_disabled);
    assert!(num_res.recommended_snippet.is_empty());
}

#[test]
fn validate_policy_checks_exceptions_matchers_and_ignore_container_io() {
    // Baseline is valid with zero findings.
    let baseline = DevSubsystemPolicy::baseline();
    let rep = validate_policy(&baseline, &[], NOW);
    assert!(rep.is_valid());
    assert!(rep.findings.is_empty());

    // Enable everything with bad/missing settings to exercise every lint branch.
    let mut bad = DevSubsystemPolicy::baseline();
    bad.allow_linux_subsystem.enabled = true;
    bad.allow_linux_subsystem.exception_id = Some("wrong-kind".to_owned());
    bad.allow_linux_subsystem.evaluate_interop_windows_binaries = false;
    bad.allow_linux_subsystem.require_dev_mode = false;
    bad.allow_linux_subsystem.block_interop_exec = false;

    bad.allow_container_runtime.enabled = true;
    bad.allow_container_runtime.require_dev_mode = false;

    bad.allow_desktop_hypervisor.enabled = true;
    bad.allow_desktop_hypervisor.require_dev_mode = false;
    bad.allow_desktop_hypervisor.allow_network_bridging = true;
    bad.allow_desktop_hypervisor.hypervisors = vec![SignedProductMatcher::new("", "Prod", vec![])];

    bad.ignore_container_io = true;

    let rep = validate_policy(&bad, &[dev_exception("wrong-kind", LATER)], NOW);
    assert!(!rep.is_valid());
    assert!(rep.has_code(LintCode::InteropEvaluationDisabled));
    assert!(rep.has_code(LintCode::BlocklistExceptionKindRequired));
    assert!(rep.has_code(LintCode::DevModeNotRequired));
    assert!(rep.has_code(LintCode::InteropExecNotBlocked));
    assert!(rep.has_code(LintCode::EmptyContainerMatchers));
    assert!(rep.has_code(LintCode::InvalidSignedProductMatcher));
    assert!(rep.has_code(LintCode::VmNetworkBridgingEnabled));
    assert!(rep.has_code(LintCode::IgnoreContainerIoEnabled));
    assert!(rep.has_code(LintCode::MissingExceptionRecord));

    // Missing exception entirely on allow_linux_subsystem -> MissingExceptionRecord.
    let mut missing_linux_exc = DevSubsystemPolicy::baseline();
    missing_linux_exc.allow_linux_subsystem.enabled = true;
    let rep2 = validate_policy(&missing_linux_exc, &[], NOW);
    assert!(rep2.has_code(LintCode::MissingExceptionRecord));

    // Empty hypervisor matchers check.
    let mut empty_hv = DevSubsystemPolicy::baseline();
    empty_hv.allow_desktop_hypervisor.enabled = true;
    empty_hv.allow_desktop_hypervisor.exception_id = Some("exc-hv".to_owned());
    let rep3 = validate_policy(&empty_hv, &[dev_exception("exc-hv", LATER)], NOW);
    assert!(rep3.has_code(LintCode::EmptyHypervisorMatchers));

    // ignore_container_io with valid exception still emits Warning, but passes validation!
    let mut valid_troubleshoot = DevSubsystemPolicy::baseline();
    valid_troubleshoot.ignore_container_io = true;
    valid_troubleshoot.ignore_container_io_exception_id = Some("exc-io".to_owned());
    let rep4 = validate_policy(&valid_troubleshoot, &[dev_exception("exc-io", LATER)], NOW);
    assert!(rep4.is_valid());
    assert!(rep4.has_code(LintCode::IgnoreContainerIoEnabled));
    assert_eq!(rep4.findings.len(), 1);
    assert_eq!(rep4.findings[0].severity, LintSeverity::Warning);
}

#[test]
fn assess_optional_features_flags_unauthorised_and_approves_governed() {
    let mut policy = DevSubsystemPolicy::baseline();
    let observed = [
        (OptionalFeatureKind::LinuxSubsystem, true),
        (OptionalFeatureKind::HypervisorPlatform, true),
        (OptionalFeatureKind::VirtualMachinePlatform, false),
        (OptionalFeatureKind::Sandbox, true),
        (OptionalFeatureKind::Containers, true),
    ];

    // Non-developer device: every enabled feature is high risk & flagged for brokered revert.
    let non_dev = assess_optional_features(&policy, false, &observed, &[], NOW);
    assert_eq!(non_dev.len(), OptionalFeatureKind::ALL.len());
    assert!(!non_dev[0].authorised);
    assert!(non_dev[0].recommend_brokered_revert);
    assert_eq!(non_dev[0].risk, RiskLevel::High);
    assert!(non_dev[2].authorised);
    assert!(!non_dev[2].recommend_brokered_revert);

    // Developer device without exceptions: medium risk & flagged.
    let ungoverned_dev = assess_optional_features(&policy, true, &observed, &[], NOW);
    assert!(!ungoverned_dev[0].authorised);
    assert_eq!(ungoverned_dev[0].risk, RiskLevel::Medium);

    // Developer device with active allowances + exceptions -> all authorised!
    policy.allow_linux_subsystem.enabled = true;
    policy.allow_linux_subsystem.exception_id = Some("exc-linux".to_owned());
    policy.allow_container_runtime.enabled = true;
    policy.allow_container_runtime.exception_id = Some("exc-ctr".to_owned());
    policy.allow_desktop_hypervisor.enabled = true;
    policy.allow_desktop_hypervisor.exception_id = Some("exc-hv".to_owned());

    let exceptions = [
        blocklist_exception("exc-linux", LATER),
        dev_exception("exc-ctr", LATER),
        dev_exception("exc-hv", LATER),
    ];
    let governed = assess_optional_features(&policy, true, &observed, &exceptions, NOW);
    assert!(
        governed
            .iter()
            .all(|f| f.authorised && !f.recommend_brokered_revert)
    );
}

#[test]
fn policy_and_decision_json_roundtrip() {
    let mut policy = DevSubsystemPolicy::baseline();
    policy.allow_linux_subsystem.enabled = true;
    policy.allow_linux_subsystem.exception_id = Some("exc-1".to_owned());
    policy.allow_container_runtime.enabled = true;
    policy
        .allow_container_runtime
        .runtimes
        .push(SignedProductMatcher::new(
            "Example Container Labs",
            "Example Container Engine",
            vec![ComponentKind::ContainerCli],
        ));
    let json = serde_json::to_string(&policy).unwrap();
    let parsed: DevSubsystemPolicy = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, policy);
    assert!(
        parsed
            .allow_container_runtime
            .registry_guidance
            .image_signing_recommended
    );

    // Deserializing minimal JSON invokes serde `default_true` defaults.
    let minimal_drvfs: DrvfsMountPolicy = serde_json::from_str("{}").unwrap();
    assert!(minimal_drvfs.require_metadata);
    assert!(minimal_drvfs.require_noexec);
    let minimal_reg: ContainerRegistryGuidance = serde_json::from_str("{}").unwrap();
    assert!(minimal_reg.internal_registry_recommended);
    let minimal_policy: DevSubsystemPolicy = serde_json::from_str("{}").unwrap();
    assert_eq!(minimal_policy, DevSubsystemPolicy::baseline());
}

#[test]
fn valid_enabled_policy_empty_principals_and_classifier_fallthrough() {
    let mut policy = DevSubsystemPolicy::baseline();
    policy.allow_linux_subsystem.enabled = true;
    policy.allow_linux_subsystem.exception_id = Some("exc-linux".to_owned());
    policy.allow_container_runtime.enabled = true;
    policy.allow_container_runtime.exception_id = Some("exc-ctr".to_owned());
    policy
        .allow_container_runtime
        .runtimes
        .push(SignedProductMatcher::new(
            "Example Container Labs",
            "Example Container Engine",
            vec![ComponentKind::ContainerCli],
        ));
    policy.allow_desktop_hypervisor.enabled = true;
    policy.allow_desktop_hypervisor.exception_id = Some("exc-hv".to_owned());
    policy
        .allow_desktop_hypervisor
        .hypervisors
        .push(SignedProductMatcher::new(
            "Example Virtualisation Inc",
            "Example VM Workstation",
            vec![ComponentKind::HypervisorManager],
        ));

    let exceptions = [
        blocklist_exception("exc-linux", LATER),
        dev_exception("exc-ctr", LATER),
        dev_exception("exc-hv", LATER),
    ];

    // Fully configured policy passes validation with zero findings.
    let report = validate_policy(&policy, &exceptions, NOW);
    assert!(report.is_valid());
    assert!(report.findings.is_empty());

    // Empty allowed_principals permits any dev-profile user.
    let mut req = base_req("wsl.exe");
    req.device_is_dev = true;
    req.dev_mode_active = true;
    let d = evaluate_subsystem(&policy, &req, &exceptions, NOW);
    assert_eq!(d.verdict, DecisionVerdict::AllowContained);

    // Unrelated signed binary falls through publisher+product classifier to NotApplicable.
    let mut unrelated = base_req("editor.exe");
    unrelated.publisher = Some("Other Publisher".to_owned());
    unrelated.product = Some("Text Editor".to_owned());
    unrelated.signer_trusted = true;
    assert_eq!(classify_component(&policy, &unrelated), None);

    // wsl.conf with unrelated section and block_interop_exec = false.
    let conf = "[boot]\nsystemd = true\n[automount]\noptions = \"metadata,noexec\"\n";
    let chk = check_wsl_conf(conf, false, &DrvfsMountPolicy::default());
    assert!(chk.compliant);
    assert!(chk.recommended_snippet.starts_with("[automount]"));
}
