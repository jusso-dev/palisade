//! Unit tests for `palisade_agent::dev_subsystems` (#170).

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, RegistryValue};
use palisade_core::test_util::MockRegistry;
use palisade_policy::dev_subsystems::{
    ComponentKind, DecisionVerdict, DevSubsystemPolicy, OptionalFeatureKind, SignedProductMatcher,
    SiloStance, SubsystemRequest, evaluate_subsystem,
};
use palisade_policy::exceptions::{ExceptionKind, ExceptionRecord, ExceptionStatus, RiskLevel};
use palisade_policy::model::Timestamp;
use palisade_proto::events::Outcome;

use super::*;

const NOW: Timestamp = Timestamp(1_800_000_000);
const LATER: Timestamp = Timestamp(1_800_000_000 + 30 * 86_400);

fn blocklist_exception(id: &str) -> ExceptionRecord {
    ExceptionRecord {
        id: id.to_owned(),
        kind: ExceptionKind::BlocklistExemption,
        object_ref: "dev.allow_linux_subsystem".to_owned(),
        scope_summary: "group:developers".to_owned(),
        affects_servers: false,
        justification: "Linux subsystem approved for dev workstations".to_owned(),
        compensating_controls: vec!["fapolicyd inside Linux".to_owned()],
        risk_before: RiskLevel::Critical,
        risk_after: RiskLevel::Medium,
        caveats: None,
        owner: "dev-lead".to_owned(),
        approved_by: vec!["sec-1".to_owned(), "sec-2".to_owned()],
        approved_at: Some(Timestamp(NOW.0 - 3600)),
        created_at: Timestamp(NOW.0 - 7200),
        expires_at: LATER,
        next_review_at: Timestamp(NOW.0 + 15 * 86_400),
        ticket_ref: Some("CHG-170".to_owned()),
        status: ExceptionStatus::Active,
        last_used_at: None,
        lightweight: false,
    }
}

fn dev_exception(id: &str) -> ExceptionRecord {
    ExceptionRecord {
        id: id.to_owned(),
        kind: ExceptionKind::DeveloperExemption,
        object_ref: format!("dev.{id}"),
        scope_summary: "group:developers".to_owned(),
        affects_servers: false,
        justification: "Approved container/hypervisor tooling".to_owned(),
        compensating_controls: vec!["guest EDR".to_owned()],
        risk_before: RiskLevel::High,
        risk_after: RiskLevel::Medium,
        caveats: None,
        owner: "dev-lead".to_owned(),
        approved_by: vec!["sec-1".to_owned()],
        approved_at: Some(Timestamp(NOW.0 - 3600)),
        created_at: Timestamp(NOW.0 - 7200),
        expires_at: LATER,
        next_review_at: Timestamp(NOW.0 + 15 * 86_400),
        ticket_ref: Some("CHG-171".to_owned()),
        status: ExceptionStatus::Active,
        last_used_at: None,
        lightweight: false,
    }
}

struct MockProbe {
    features: Vec<OptionalFeatureStatus>,
    distros: Vec<InstalledLinuxDistro>,
    runtimes: Vec<DetectedContainerRuntime>,
    hypervisors: Vec<DetectedDesktopHypervisor>,
    counts: WorkloadCounts,
}

impl SubsystemProbe for MockProbe {
    fn probe_optional_features(&self) -> Result<Vec<OptionalFeatureStatus>, ProbeError> {
        Ok(self.features.clone())
    }
    fn probe_linux_distros(&self) -> Result<Vec<InstalledLinuxDistro>, ProbeError> {
        Ok(self.distros.clone())
    }
    fn probe_container_runtimes(&self) -> Result<Vec<DetectedContainerRuntime>, ProbeError> {
        Ok(self.runtimes.clone())
    }
    fn probe_desktop_hypervisors(&self) -> Result<Vec<DetectedDesktopHypervisor>, ProbeError> {
        Ok(self.hypervisors.clone())
    }
    fn probe_workload_counts(&self) -> Result<WorkloadCounts, ProbeError> {
        Ok(self.counts.clone())
    }
}

struct FailingProbe;

impl SubsystemProbe for FailingProbe {
    fn probe_optional_features(&self) -> Result<Vec<OptionalFeatureStatus>, ProbeError> {
        Err(ProbeError::new("feature query denied"))
    }
    fn probe_linux_distros(&self) -> Result<Vec<InstalledLinuxDistro>, ProbeError> {
        Err(ProbeError::new("hive unreadable"))
    }
    fn probe_container_runtimes(&self) -> Result<Vec<DetectedContainerRuntime>, ProbeError> {
        Err(ProbeError::new("service enum failed"))
    }
    fn probe_desktop_hypervisors(&self) -> Result<Vec<DetectedDesktopHypervisor>, ProbeError> {
        Err(ProbeError::new("inventory failed"))
    }
    fn probe_workload_counts(&self) -> Result<WorkloadCounts, ProbeError> {
        Err(ProbeError::new("runtime api unreachable"))
    }
}

fn sample_probe() -> MockProbe {
    MockProbe {
        features: vec![
            OptionalFeatureStatus {
                feature: OptionalFeatureKind::LinuxSubsystem,
                state: FeatureState::Enabled,
                os_feature_name: Some("LinuxSubsystem".to_owned()),
            },
            OptionalFeatureStatus {
                feature: OptionalFeatureKind::HypervisorPlatform,
                state: FeatureState::Enabled,
                os_feature_name: Some("HypervisorPlatform".to_owned()),
            },
            OptionalFeatureStatus {
                feature: OptionalFeatureKind::VirtualMachinePlatform,
                state: FeatureState::InstalledPendingReboot,
                os_feature_name: Some("VirtualMachinePlatform".to_owned()),
            },
            OptionalFeatureStatus {
                feature: OptionalFeatureKind::Sandbox,
                state: FeatureState::Disabled,
                os_feature_name: Some("Containers-DisposableClientVM".to_owned()),
            },
            OptionalFeatureStatus {
                feature: OptionalFeatureKind::Containers,
                state: FeatureState::Enabled,
                os_feature_name: Some("Containers".to_owned()),
            },
        ],
        distros: vec![InstalledLinuxDistro {
            user_sid: "S-1-5-21-1001".to_owned(),
            username: Some("alice".to_owned()),
            distro_name: "Ubuntu-24.04".to_owned(),
            version: 2,
            base_path: Some(r"C:\Users\alice\AppData\Local\Packages\ubuntu".to_owned()),
            default_distro: true,
            wsl_conf_content: Some(
                "[interop]\nenabled = false\n[automount]\noptions = \"metadata,noexec\"\n"
                    .to_owned(),
            ),
        }],
        runtimes: vec![DetectedContainerRuntime {
            kind: RuntimeBinaryKind::EngineService,
            name: "containerd".to_owned(),
            publisher: "Example Container Labs".to_owned(),
            product: "Example Container Engine".to_owned(),
            version: Some("1.7.0".to_owned()),
            image_path: r"C:\Program Files\ContainerRuntime\containerd.exe".to_owned(),
            signer_trusted: true,
            service_running: true,
        }],
        hypervisors: vec![DetectedDesktopHypervisor {
            name: "vmconnect".to_owned(),
            publisher: "Example Virtualisation Inc".to_owned(),
            product: "Example VM Workstation".to_owned(),
            version: Some("2.1.0".to_owned()),
            image_path: r"C:\Program Files\Virtualisation\vmconnect.exe".to_owned(),
            signer_trusted: true,
            running: true,
        }],
        counts: WorkloadCounts {
            running_containers: 3,
            stopped_containers: 1,
            running_vms: 2,
            running_linux_distros: 1,
            best_effort: true,
            probe_notes: Vec::new(),
        },
    }
}

#[test]
fn inventory_collector_builds_unmanaged_environment_report_non_dev_and_dev() {
    let collector = SubsystemInventoryCollector::new(sample_probe());
    let mut policy = DevSubsystemPolicy::baseline();

    // Non-developer device: all enabled features are unauthorised, all entries are High risk.
    let non_dev = collector.build_report("fin-ws-01", false, &policy, &[], NOW);
    assert_eq!(non_dev.device_id, "fin-ws-01");
    assert!(!non_dev.dev_device);
    assert_eq!(non_dev.coverage_boundary_doc_ref, COVERAGE_BOUNDARY_DOC_REF);
    assert_eq!(non_dev.unauthorised_features.len(), 4);
    assert_eq!(non_dev.entries.len(), 3);
    assert!(
        non_dev
            .entries
            .iter()
            .all(|e| !e.governed && e.risk == RiskLevel::High)
    );
    assert_eq!(non_dev.wsl_conf_audits.len(), 1);
    assert!(non_dev.wsl_conf_audits[0].check.compliant);
    assert_eq!(non_dev.workload_counts.running_containers, 3);
    assert_eq!(non_dev.workload_counts.running_vms, 2);

    // Developer device with active policies & exceptions: all entries become governed (Low risk).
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
            vec![ComponentKind::ContainerEngine, ComponentKind::ContainerCli],
        ));
    policy.allow_desktop_hypervisor.enabled = true;
    policy.allow_desktop_hypervisor.exception_id = Some("exc-hv".to_owned());
    policy
        .allow_desktop_hypervisor
        .hypervisors
        .push(SignedProductMatcher::new(
            "Example Virtualisation Inc",
            "Example VM Workstation",
            vec![ComponentKind::HypervisorManager, ComponentKind::VmConsole],
        ));

    let exceptions = [
        blocklist_exception("exc-linux"),
        dev_exception("exc-ctr"),
        dev_exception("exc-hv"),
    ];
    let dev = collector.build_report("dev-ws-01", true, &policy, &exceptions, NOW);
    assert!(dev.unauthorised_features.is_empty());
    assert!(
        dev.entries
            .iter()
            .all(|e| e.governed && e.risk == RiskLevel::Low)
    );
    assert_eq!(dev.entries[0].owner_user, "alice");
    assert_eq!(dev.entries[0].exception_id.as_deref(), Some("exc-linux"));
    assert_eq!(dev.entries[1].exception_id.as_deref(), Some("exc-ctr"));
    assert_eq!(dev.entries[2].exception_id.as_deref(), Some("exc-hv"));

    // Report round-trips cleanly through JSON.
    let json = serde_json::to_string(&dev).unwrap();
    let decoded: UnmanagedEnvironmentReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, dev);
}

#[test]
fn failing_and_stub_probes_degrade_gracefully() {
    let failing = SubsystemInventoryCollector::new(FailingProbe);
    let snap = failing.collect_snapshot("ws-02", NOW.0);
    assert_eq!(snap.probe_warnings.len(), 5);
    assert!(snap.optional_features.is_empty());
    assert!(snap.linux_distros.is_empty());
    assert!(snap.workload_counts.best_effort);

    let stub = SubsystemInventoryCollector::new(StubSubsystemProbe);
    let stub_snap = stub.collect_snapshot("ws-03", NOW.0);
    assert!(stub_snap.probe_warnings.is_empty());
    assert_eq!(
        stub_snap.optional_features.len(),
        OptionalFeatureKind::ALL.len()
    );
    assert!(
        stub_snap
            .optional_features
            .iter()
            .all(|f| f.state == FeatureState::Unknown)
    );
}

#[test]
fn registry_distro_reader_enumerates_registered_distros() {
    let mut reg = MockRegistry::new();
    let root = r"S-1-5-21-1001\Software\OS\CurrentVersion\Lxss";
    reg.set_value(
        Hive::Users,
        root,
        "DefaultDistribution",
        RegistryValue::String("{guid-ubuntu}".to_owned()),
    );
    let d1 = format!(r"{root}\{{guid-ubuntu}}");
    reg.set_value(
        Hive::Users,
        &d1,
        "DistributionName",
        RegistryValue::String("Ubuntu-24.04".to_owned()),
    );
    reg.set_value(Hive::Users, &d1, "Version", RegistryValue::Dword(2));
    reg.set_value(
        Hive::Users,
        &d1,
        "BasePath",
        RegistryValue::ExpandString(r"%LOCALAPPDATA%\Ubuntu".to_owned()),
    );

    let d2 = format!(r"{root}\{{guid-debian}}");
    reg.set_value(
        Hive::Users,
        &d2,
        "DistributionName",
        RegistryValue::String("Debian".to_owned()),
    );

    let mut distros =
        read_linux_distros_from_registry(&reg, Hive::Users, root, "S-1-5-21-1001", Some("alice"));
    distros.sort_by(|a, b| a.distro_name.cmp(&b.distro_name));
    assert_eq!(distros.len(), 2);
    assert_eq!(distros[0].distro_name, "Debian");
    assert_eq!(distros[0].version, 1);
    assert!(!distros[0].default_distro);
    assert_eq!(distros[1].distro_name, "Ubuntu-24.04");
    assert_eq!(distros[1].version, 2);
    assert!(distros[1].default_distro);
    assert_eq!(
        distros[1].base_path.as_deref(),
        Some(r"%LOCALAPPDATA%\Ubuntu")
    );
}

#[test]
fn events_match_canonical_names_and_carry_silo_tags() {
    assert_eq!(
        ALL_EVENT_TYPES,
        &[
            "devenv.subsystem_launched",
            "devenv.container_runtime_started",
            "devenv.vm_started"
        ]
    );

    let ev1 = DevSubsystemEvent::subsystem_launched(
        NOW.0,
        Outcome::Blocked,
        Some("alice".to_owned()),
        Some(4242),
        r"C:\Windows\System32\wsl.exe",
        Some("Ubuntu-24.04".to_owned()),
        None,
        Some("Blocked on non-dev workstation".to_owned()),
    );
    assert_eq!(ev1.event_type, EVENT_SUBSYSTEM_LAUNCHED);
    assert_eq!(
        ev1.labels.get("devenv.distro").map(String::as_str),
        Some("Ubuntu-24.04")
    );

    let mut ev2 = DevSubsystemEvent::container_runtime_started(
        NOW.0,
        Outcome::Allowed,
        Some("alice".to_owned()),
        Some(5150),
        r"C:\Program Files\ContainerRuntime\ctr.exe",
        Some("Example Container Labs".to_owned()),
        Some("Example Container Engine".to_owned()),
        Some("exc-ctr".to_owned()),
        None,
    );
    assert_eq!(ev2.event_type, EVENT_CONTAINER_RUNTIME_STARTED);
    let silo = SiloContext {
        container_id: "ctr-99a8b7".to_owned(),
        silo_id: Some(77),
        isolation_mode: ContainerIsolationMode::ProcessIsolated,
        source: SiloSource::Combined,
    };
    ev2.attach_silo(&silo);
    assert_eq!(ev2.container_id.as_deref(), Some("ctr-99a8b7"));
    assert_eq!(
        ev2.labels.get("container.id").map(String::as_str),
        Some("ctr-99a8b7")
    );
    assert_eq!(
        ev2.labels.get("container.silo_id").map(String::as_str),
        Some("77")
    );

    let ev3 = DevSubsystemEvent::vm_started(
        NOW.0,
        Outcome::Allowed,
        Some("alice".to_owned()),
        Some(6161),
        r"C:\Program Files\Virtualisation\vmconnect.exe",
        Some("Example Virtualisation Inc".to_owned()),
        Some("Example VM Workstation".to_owned()),
        Some("linux-build-vm".to_owned()),
        Some("exc-hv".to_owned()),
        None,
    );
    assert_eq!(ev3.event_type, EVENT_VM_STARTED);
    assert_eq!(ev3.vm_name.as_deref(), Some("linux-build-vm"));
}

struct MockSiloProbe {
    result: Result<Option<RawSiloInfo>, SiloProbeError>,
}

impl SiloProbe for MockSiloProbe {
    fn query_process_silo(&self, _pid: u32) -> Result<Option<RawSiloInfo>, SiloProbeError> {
        self.result.clone()
    }
}

#[test]
fn silo_detector_tags_evaluation_context_and_routes_to_container_ruleset() {
    // Combined probe + ETW hint.
    let detector = SiloDetector::new(MockSiloProbe {
        result: Ok(Some(RawSiloInfo {
            container_id: "silo-win-01".to_owned(),
            silo_id: Some(12),
            isolation_mode: ContainerIsolationMode::ProcessIsolated,
        })),
    });
    let ctx = detector.detect(100, Some("silo-win-01")).unwrap().unwrap();
    assert_eq!(ctx.source, SiloSource::Combined);
    assert_eq!(ctx.container_id, "silo-win-01");

    // Probe-only detection.
    let ctx_probe = detector.detect(100, None).unwrap().unwrap();
    assert_eq!(ctx_probe.source, SiloSource::ServerSiloJob);

    // ETW fallback when probe returns None or fails.
    let stub_det = SiloDetector::new(StubSiloProbe);
    assert!(stub_det.detect(100, None).unwrap().is_none());
    let etw_only = stub_det.detect(100, Some("etw-cid-9")).unwrap().unwrap();
    assert_eq!(etw_only.source, SiloSource::EtwContainerId);

    let err_det = SiloDetector::new(MockSiloProbe {
        result: Err(SiloProbeError::new("access denied")),
    });
    assert!(err_det.detect(100, None).is_err());
    let etw_fallback = err_det.detect(100, Some("etw-fallback")).unwrap().unwrap();
    assert_eq!(etw_fallback.container_id, "etw-fallback");
    assert_eq!(etw_fallback.isolation_mode, ContainerIsolationMode::Unknown);

    // Wire SiloContext into palisade-policy SubsystemRequest and verify container rule set routing.
    let mut policy = DevSubsystemPolicy::baseline();
    policy.allow_container_runtime.enabled = true;
    policy.allow_container_runtime.exception_id = Some("exc-ctr".to_owned());
    policy.allow_container_runtime.silo_policy.stance = SiloStance::AllowSigned;

    let mut req = SubsystemRequest {
        device_is_dev: true,
        dev_mode_active: true,
        image_path: r"C:\app\worker.exe".to_owned(),
        file_name: "worker.exe".to_owned(),
        signer_trusted: true,
        ..SubsystemRequest::default()
    };
    tag_request_with_silo(&mut req, Some(&ctx));
    let d = evaluate_subsystem(&policy, &req, &[dev_exception("exc-ctr")], NOW);
    assert_eq!(d.verdict, DecisionVerdict::EvaluateContainerRuleSet);
    assert_eq!(d.container_id.as_deref(), Some("silo-win-01"));
}

#[test]
fn container_layer_perf_exclusion_skips_tracking_but_always_evaluates_host_executions() {
    let cfg = ContainerLayerExclusionConfig::default();
    let layer_file = r"C:\ProgramData\containerd\windowsfilter\abc123\Files\app.exe";
    let normal_file = r"C:\Users\alice\Downloads\app.exe";

    // Default perf exclusions on windowsfilter: skip origin tagging and background hashing.
    assert!(is_container_layer_path(&cfg, layer_file));
    assert!(!is_container_layer_path(&cfg, normal_file));
    assert_eq!(
        evaluate_layer_io(&cfg, layer_file, LayerIoOperation::OriginTagging),
        ContainerPerfDecision::SkipForLayerPerf
    );
    assert_eq!(
        evaluate_layer_io(&cfg, layer_file, LayerIoOperation::BackgroundHashing),
        ContainerPerfDecision::SkipForLayerPerf
    );
    // FileWrite still evaluated unless ignore_container_io is turned on.
    assert_eq!(
        evaluate_layer_io(&cfg, layer_file, LayerIoOperation::FileWrite),
        ContainerPerfDecision::Evaluate
    );
    // Host executions from container layers are ALWAYS evaluated!
    assert_eq!(
        evaluate_layer_io(&cfg, layer_file, LayerIoOperation::HostExecution),
        ContainerPerfDecision::Evaluate
    );

    // Non-layer paths are always evaluated for every operation.
    assert_eq!(
        evaluate_layer_io(&cfg, normal_file, LayerIoOperation::OriginTagging),
        ContainerPerfDecision::Evaluate
    );

    // Troubleshooting switch ignore_container_io skips FileWrite on layer folders,
    // but NEVER skips HostExecution!
    let mut troubleshoot = ContainerLayerExclusionConfig {
        exclude_layer_tracking: false,
        ignore_container_io: true,
        extra_layer_segments: vec!["/custom-layers/".to_owned()],
    };
    assert_eq!(
        evaluate_layer_io(&troubleshoot, layer_file, LayerIoOperation::FileWrite),
        ContainerPerfDecision::SkipForTroubleshootingIo
    );
    assert_eq!(
        evaluate_layer_io(&troubleshoot, layer_file, LayerIoOperation::HostExecution),
        ContainerPerfDecision::Evaluate
    );
    assert_eq!(
        evaluate_layer_io(&troubleshoot, layer_file, LayerIoOperation::OriginTagging),
        ContainerPerfDecision::Evaluate
    );
    troubleshoot.exclude_layer_tracking = true;
    assert_eq!(
        evaluate_layer_io(
            &troubleshoot,
            r"D:\custom-layers\layer1\bin.dll",
            LayerIoOperation::BackgroundHashing
        ),
        ContainerPerfDecision::SkipForLayerPerf
    );
}
