//! Scenario tests for #108, one per acceptance criterion where it can run
//! without a VM, plus the registry, launch and never-kill seams.

use std::collections::BTreeSet;

use palisade_policy::memory::flags::{
    BOTTOM_UP_ASLR_ALWAYS_ON, DEP_ENABLE, FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS,
    PROHIBIT_DYNAMIC_CODE_ALWAYS_ON,
};
use palisade_policy::memory::{
    BypassOrigin, CallerRegion, CompatibilityEntry, PageProtection, ProcessOverride, SensitiveApi,
    plan_registry_images,
};

use super::*;

const NOW: Timestamp = Timestamp(1_800_000_000);
const DAY: i64 = 86_400;
const AGENT_PID: u32 = 900;
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn guard() -> NeverKillGuard {
    NeverKillGuard::new(
        r"C:\Windows\",
        AGENT_PID,
        vec![ImageMatcher::FileName {
            name: "backup-agent.exe".into(),
        }],
    )
}

fn proc(pid: u32, path: &str) -> RunningProcess {
    RunningProcess {
        pid,
        image: ImageRef::path(path),
        user: Some("S-1-5-21-1-2-3-1001".into()),
        ..RunningProcess::default()
    }
}

fn modes(list: &[(MemoryFeature, FeatureMode)]) -> MemoryProtectionSettings {
    MemoryProtectionSettings {
        features: list.iter().copied().collect(),
        ..MemoryProtectionSettings::default()
    }
}

fn runtime(settings: MemoryProtectionSettings, bypasses: Vec<MemoryBypass>) -> MemoryRuntime {
    MemoryRuntime::new(settings, bypasses, MemoryCapabilities::FULL, guard())
}

fn ban_hash(rule: &str, hash: &str) -> BannedImage {
    BannedImage {
        rule_id: rule.into(),
        matcher: ImageMatcher::Sha256 {
            digest: hash.into(),
        },
    }
}

fn terminated(e: &MemoryEvent) -> (bool, Option<&str>) {
    match e {
        MemoryEvent::ProcessTerminated {
            terminated, spared, ..
        } => (*terminated, spared.as_deref()),
        other => panic!("not a termination event: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Acceptance: nx_enforce terminates heap execution, or logs it in audit
// ---------------------------------------------------------------------------

#[test]
fn nx_heap_execution_is_terminated_when_enforcing_and_logged_in_audit() {
    let fixture = proc(1234, r"C:\fixtures\heap_exec.exe");
    let enforce = runtime(
        modes(&[(MemoryFeature::NxEnforce, FeatureMode::Enforce)]),
        Vec::new(),
    );
    let v = enforce.on_nx_violation(&fixture, NOW).unwrap();
    assert_eq!(v.action, RuntimeAction::Terminate(1234));
    assert_eq!(v.events[0].name(), "memory.nx_violation");
    assert_eq!(terminated(&v.events[1]), (true, None));

    let audit = runtime(
        modes(&[(MemoryFeature::NxEnforce, FeatureMode::Audit)]),
        Vec::new(),
    );
    let v = audit.on_nx_violation(&fixture, NOW).unwrap();
    assert_eq!(v.action, RuntimeAction::Report);
    assert_eq!(
        v.events,
        vec![MemoryEvent::NxViolation {
            image: fixture.image.path.clone(),
            mode: FeatureMode::Audit
        }]
    );

    let off = runtime(MemoryProtectionSettings::default(), Vec::new());
    assert!(off.on_nx_violation(&fixture, NOW).is_none());

    // The launch-time attribute carries the DEP bit.
    let plan = enforce.plan(&fixture, NOW);
    assert_eq!(
        CreationMitigations::from_plan(&plan)
            .mitigation_policy
            .policy1,
        DEP_ENABLE
    );
}

// ---------------------------------------------------------------------------
// Acceptance: force_relocate_images rebases a non-randomised DLL
// ---------------------------------------------------------------------------

#[test]
fn force_relocate_sets_the_os_bits_and_flags_unrelocatable_libraries() {
    let settings = modes(&[(MemoryFeature::ForceRelocateImages, FeatureMode::Enforce)]);
    let rt = runtime(settings.clone(), Vec::new());
    let host = proc(10, r"C:\fixtures\host.exe");

    // The OS rebases a non-randomised DLL that has relocations: the plan
    // must carry the mandatory-relocation bits.
    let plan = rt.plan(&host, NOW);
    assert_eq!(plan.enforce.policy1, FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS);
    let fixed_base = LibraryLoad {
        library: ImageRef::path(r"C:\fixtures\fixed_base.dll"),
        dynamic_base: false,
        has_relocations: true,
    };
    assert!(rt.on_library_load(&host, &fixed_base, NOW).is_none());

    // A stripped DLL cannot be rebased: blocked and reported.
    let stripped = LibraryLoad {
        library: ImageRef::path(r"C:\fixtures\stripped.dll"),
        dynamic_base: false,
        has_relocations: false,
    };
    let v = rt.on_library_load(&host, &stripped, NOW).unwrap();
    assert_eq!(v.action, RuntimeAction::Block);
    assert_eq!(v.events[0].name(), "memory.relocation_violation");

    // The driver-absent registry plan carries the same bits.
    let plans = plan_registry_images(&settings, &[], std::slice::from_ref(&host.image), NOW);
    let mut reg = InMemoryMitigationRegistry::default();
    let report = apply_registry_plan(&mut reg, &plans);
    assert_eq!(report.applied.len(), 1);
    assert_eq!(
        reg.read("HOST.EXE").unwrap().enforce,
        Some(MitigationMask::from_policy1(
            FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS
        ))
    );
}

#[test]
fn library_scoped_relocation_bypass_exempts_only_that_library() {
    let settings = modes(&[(MemoryFeature::ForceRelocateImages, FeatureMode::Enforce)]);
    let mut host = proc(11, r"C:\lob\lob.exe");
    host.image.sha256 = Some(HASH_A.into());
    let bypass = MemoryBypass {
        id: "reloc-legacy".into(),
        process: ImageMatcher::Sha256 {
            digest: HASH_A.into(),
        },
        features: [MemoryFeature::ForceRelocateImages].into(),
        include_children: false,
        libraries: vec![ImageMatcher::FileName {
            name: "legacy.dll".into(),
        }],
        justification: "vendor DLL has no relocations".into(),
        requested_by: "alice".into(),
        approved_by: vec!["bob".into()],
        origin: BypassOrigin::Administrator,
        created_at: NOW,
        expires_at: Timestamp(NOW.0 + 30 * DAY),
    };
    let rt = runtime(settings, vec![bypass]);
    let load = |path: &str| LibraryLoad {
        library: ImageRef::path(path),
        dynamic_base: false,
        has_relocations: false,
    };
    assert!(
        rt.on_library_load(&host, &load(r"C:\lob\legacy.dll"), NOW)
            .is_none()
    );
    let v = rt
        .on_library_load(&host, &load(r"C:\lob\other.dll"), NOW)
        .unwrap();
    // The process-wide OS bit is withheld, so the driver audits the rest.
    assert_eq!(v.action, RuntimeAction::Report);
    assert!(rt.plan(&host, NOW).enforce.is_empty());
}

// ---------------------------------------------------------------------------
// Acceptance: a hollowed child is detected and terminated
// ---------------------------------------------------------------------------

fn hollowing_observation() -> ChildImageObservation {
    ChildImageObservation {
        parent: ImageRef::path(r"C:\fixtures\hollow_poc.exe"),
        requested_path: r"C:\Windows\System32\notepad.exe".into(),
        requested_sha256: Some(HASH_A.into()),
        mapped_path: r"C:\Windows\System32\notepad.exe".into(),
        mapped_sha256: Some(HASH_A.into()),
        main_image_remapped: true,
        backing_file_transacted: false,
        backing_file_deleted: false,
        entry_outside_image: true,
    }
}

#[test]
fn hollowed_child_is_detected_and_terminated() {
    let rt = runtime(
        modes(&[(MemoryFeature::ImageHijackDetect, FeatureMode::Enforce)]),
        Vec::new(),
    );
    let child = proc(2222, r"C:\Windows\System32\notepad.exe");
    let v = rt
        .on_child_created(&child, &hollowing_observation(), NOW)
        .unwrap();
    assert_eq!(v.action, RuntimeAction::Terminate(2222));
    match &v.events[0] {
        MemoryEvent::ImageHijack {
            parent,
            requested_image,
            indicators,
            ..
        } => {
            assert!(parent.ends_with("hollow_poc.exe"));
            assert!(requested_image.ends_with("notepad.exe"));
            assert!(!indicators.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(terminated(&v.events[1]), (true, None));

    // A clean child raises nothing.
    let mut clean = hollowing_observation();
    clean.main_image_remapped = false;
    clean.entry_outside_image = false;
    assert!(rt.on_child_created(&child, &clean, NOW).is_none());

    // Without the driver the same detection only reports.
    let degraded = MemoryRuntime::new(
        modes(&[(MemoryFeature::ImageHijackDetect, FeatureMode::Enforce)]),
        Vec::new(),
        MemoryCapabilities::NO_DRIVER,
        guard(),
    );
    let v = degraded
        .on_child_created(&child, &hollowing_observation(), NOW)
        .unwrap();
    assert_eq!(v.action, RuntimeAction::Report);
}

#[test]
fn hijack_detection_only_watches_listed_parents() {
    let mut settings = modes(&[(MemoryFeature::ImageHijackDetect, FeatureMode::Enforce)]);
    settings.hijack_parents = vec![ImageMatcher::FileName {
        name: "word.exe".into(),
    }];
    let rt = runtime(settings, Vec::new());
    let child = proc(5, r"C:\x.exe");
    assert!(
        rt.on_child_created(&child, &hollowing_observation(), NOW)
            .is_none()
    );
    let mut obs = hollowing_observation();
    obs.parent = ImageRef::path(r"C:\Office\WORD.EXE");
    assert!(rt.on_child_created(&child, &obs, NOW).is_some());
}

// ---------------------------------------------------------------------------
// Acceptance: kill_on_ban terminates, and never a critical process
// ---------------------------------------------------------------------------

#[test]
fn kill_on_ban_terminates_banned_processes_and_never_critical_ones() {
    let mut settings = MemoryProtectionSettings::default();
    settings.enable_kill_on_ban();
    settings
        .features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Enforce);
    let planner = KillOnBanPlanner::new(&settings, MemoryCapabilities::FULL, guard());
    assert_eq!(planner.mode(), FeatureMode::Enforce);

    let mut banned = proc(3001, r"C:\Users\u\Downloads\tool.exe");
    banned.image.sha256 = Some(HASH_A.into());
    let mut loaded = proc(3002, r"C:\Apps\app.exe");
    loaded.modules = vec![
        ImageRef::path(r"C:\Apps\fine.dll"),
        ImageRef {
            path: r"C:\Apps\bad.dll".into(),
            sha256: Some(HASH_B.into()),
            ..ImageRef::default()
        },
    ];
    let mut lsass = proc(600, r"C:\Windows\System32\lsass.exe");
    lsass.modules = loaded.modules.clone();
    let mut critical = proc(601, r"C:\Apps\svc.exe");
    critical.image.sha256 = Some(HASH_A.into());
    critical.critical = true;
    let mut protected = proc(602, r"C:\Apps\av.exe");
    protected.image.sha256 = Some(HASH_A.into());
    protected.protected = true;
    let mut listed = proc(603, r"D:\Backup\backup-agent.exe");
    listed.image.sha256 = Some(HASH_A.into());
    let mut agent = proc(AGENT_PID, r"C:\Program Files\Palisade\agent.exe");
    agent.image.sha256 = Some(HASH_A.into());
    let mut system = proc(4, "System");
    system.image.sha256 = Some(HASH_A.into());
    let untouched = proc(3003, r"C:\Apps\other.exe");

    let processes = vec![
        banned, loaded, lsass, critical, protected, listed, agent, system, untouched,
    ];
    let bans = [ban_hash("rule-tool", HASH_A), ban_hash("rule-dll", HASH_B)];
    let decisions = planner.plan(&processes, &bans);
    let by_pid = |pid: u32| decisions.iter().find(|d| d.pid == pid).unwrap();

    assert!(by_pid(3001).terminate);
    assert!(by_pid(3002).terminate);
    match &by_pid(3002).event {
        MemoryEvent::ProcessTerminated {
            modules,
            rule,
            reason,
            user,
            ..
        } => {
            assert_eq!(modules, &vec![r"C:\Apps\bad.dll".to_owned()]);
            assert_eq!(rule, "rule-dll");
            assert_eq!(*reason, TerminationReason::BannedModule);
            assert!(user.is_some());
        }
        other => panic!("{other:?}"),
    }
    for (pid, why) in [
        (600, "builtin_never_kill"),
        (601, "critical_process"),
        (602, "protected_process"),
        (603, "never_kill_list"),
        (AGENT_PID, "agent"),
        (4, "system_process"),
    ] {
        let d = by_pid(pid);
        assert!(!d.terminate, "pid {pid} must never be terminated");
        assert_eq!(terminated(&d.event), (false, Some(why)), "pid {pid}");
    }
    assert!(decisions.iter().all(|d| d.pid != 3003));

    let mut term = RecordingTerminator::default();
    let mut sink = Vec::new();
    let errors = execute_kills(decisions, &mut term, &mut sink);
    assert!(errors.is_empty());
    assert_eq!(term.terminated, vec![3001, 3002]);
    // Every process acted on, spared or not, was recorded first.
    assert_eq!(sink.len(), 8);
    assert!(sink.iter().all(|e| e.name() == "memory.process_terminated"));
}

#[test]
fn kill_on_ban_is_off_by_default_report_only_when_enabled_and_without_driver() {
    let mut running = proc(3001, r"C:\x.exe");
    running.image.sha256 = Some(HASH_A.into());
    let bans = [ban_hash("r", HASH_A)];
    let processes = [running];

    let off = KillOnBanPlanner::new(
        &MemoryProtectionSettings::default(),
        MemoryCapabilities::FULL,
        guard(),
    );
    assert!(off.plan(&processes, &bans).is_empty());

    let mut settings = MemoryProtectionSettings::default();
    settings.enable_kill_on_ban();
    let report_only = KillOnBanPlanner::new(&settings, MemoryCapabilities::FULL, guard());
    let d = report_only.plan(&processes, &bans);
    assert_eq!(d.len(), 1);
    assert!(!d[0].terminate);
    assert_eq!(terminated(&d[0].event), (false, Some("report_only")));

    settings
        .features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Enforce);
    let no_driver = KillOnBanPlanner::new(&settings, MemoryCapabilities::NO_DRIVER, guard());
    assert_eq!(no_driver.mode(), FeatureMode::Audit);
    assert!(!no_driver.plan(&processes, &bans)[0].terminate);
    assert!(off.plan(&processes, &[]).is_empty());
}

#[test]
fn failed_termination_is_recorded() {
    let mut settings = MemoryProtectionSettings::default();
    settings
        .features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Enforce);
    let planner = KillOnBanPlanner::new(&settings, MemoryCapabilities::FULL, guard());
    let mut p = proc(77, r"C:\x.exe");
    p.image.sha256 = Some(HASH_A.into());
    let decisions = planner.plan(&[p], &[ban_hash("r", HASH_A)]);
    let mut term = RecordingTerminator {
        failing: BTreeSet::from([77]),
        ..RecordingTerminator::default()
    };
    let mut sink = Vec::new();
    let errors = execute_kills(decisions, &mut term, &mut sink);
    assert_eq!(errors.len(), 1);
    assert_eq!(sink.len(), 2);
    let (done, why) = terminated(&sink[1]);
    assert!(!done);
    assert!(why.unwrap().starts_with("terminate_failed"));
}

#[test]
fn never_kill_guard_only_trusts_the_real_system_directory() {
    let g = guard();
    assert_eq!(
        g.spared(&proc(50, r"c:/windows/system32/CSRSS.EXE")),
        Some("builtin_never_kill")
    );
    // The same name elsewhere is not protected.
    assert_eq!(g.spared(&proc(51, r"C:\Users\u\csrss.exe")), None);
    assert_eq!(
        g.spared(&proc(52, r"C:\Windows\System32\sub\lsass.exe")),
        None
    );
}

// ---------------------------------------------------------------------------
// Acceptance: bypasses stop applying when they expire
// ---------------------------------------------------------------------------

#[test]
fn expired_bypass_stops_applying() {
    let settings = modes(&[(MemoryFeature::ShellcodeApiGuard, FeatureMode::Enforce)]);
    let mut jit = proc(4000, r"C:\Apps\jit.exe");
    jit.image.sha256 = Some(HASH_A.into());
    let (bypass, audit) = palisade_policy::memory::TriageBypassRequest {
        event_id: "evt-1".into(),
        process: ImageMatcher::Sha256 {
            digest: HASH_A.into(),
        },
        feature: MemoryFeature::ShellcodeApiGuard,
        include_children: false,
        justification: "JIT false positive".into(),
        requested_by: "analyst".into(),
        approved_by: vec!["lead".into()],
        duration_secs: DAY,
    }
    .into_bypass("byp-jit", NOW)
    .unwrap();
    assert_eq!(audit.bypass_id, "byp-jit");
    let rt = runtime(settings, vec![bypass]);
    let call = ApiCallOrigin {
        api: SensitiveApi::RemoteThreadCreate,
        start_region: CallerRegion::Private,
        stack_regions: Vec::new(),
        protection: PageProtection::ExecuteReadWrite,
    };
    assert!(
        rt.on_api_call(&jit, &call, Timestamp(NOW.0 + DAY / 2))
            .is_none()
    );
    let v = rt.on_api_call(&jit, &call, Timestamp(NOW.0 + DAY)).unwrap();
    assert_eq!(v.action, RuntimeAction::Terminate(4000));
    assert_eq!(v.events[0].name(), "memory.shellcode_api_call");
}

#[test]
fn shellcode_guard_blocks_without_terminating_a_protected_process() {
    let rt = runtime(
        modes(&[(MemoryFeature::ShellcodeApiGuard, FeatureMode::Enforce)]),
        Vec::new(),
    );
    let mut p = proc(4100, r"C:\Apps\svc.exe");
    p.critical = true;
    let call = ApiCallOrigin {
        api: SensitiveApi::ProcessCreate,
        start_region: CallerRegion::Image,
        stack_regions: vec![CallerRegion::Private],
        protection: PageProtection::ExecuteRead,
    };
    let v = rt.on_api_call(&p, &call, NOW).unwrap();
    assert_eq!(v.action, RuntimeAction::Block);
    assert_eq!(terminated(&v.events[1]), (false, Some("critical_process")));

    let audit = runtime(
        modes(&[(MemoryFeature::ShellcodeApiGuard, FeatureMode::Audit)]),
        Vec::new(),
    );
    assert_eq!(
        audit.on_api_call(&p, &call, NOW).unwrap().action,
        RuntimeAction::Report
    );
    let benign = ApiCallOrigin {
        stack_regions: vec![CallerRegion::Image],
        ..call
    };
    assert!(rt.on_api_call(&p, &benign, NOW).is_none());
}

// ---------------------------------------------------------------------------
// Registry fallback
// ---------------------------------------------------------------------------

#[test]
fn registry_apply_is_idempotent_respects_foreign_values_and_uninstalls() {
    let mut settings = modes(&[
        (MemoryFeature::NxEnforce, FeatureMode::Enforce),
        (MemoryFeature::BottomUpRandomisation, FeatureMode::Enforce),
    ]);
    settings.overrides.push(ProcessOverride {
        id: "script-host".into(),
        matcher: ImageMatcher::FileName {
            name: "host.exe".into(),
        },
        features: [(MemoryFeature::DynamicCodeProhibit, FeatureMode::Enforce)].into(),
    });
    settings.compatibility.push(CompatibilityEntry {
        id: "jit".into(),
        matcher: ImageMatcher::Sha256 {
            digest: HASH_B.into(),
        },
        features: BTreeSet::new(),
        reason: "JIT".into(),
    });
    let images = vec![
        ImageRef::path(r"C:\a\host.exe"),
        ImageRef::path(r"C:\a\plain.exe"),
        ImageRef::path(r"C:\a\foreign.exe"),
        ImageRef {
            path: r"C:\a\jit.exe".into(),
            sha256: Some(HASH_B.into()),
            ..ImageRef::default()
        },
    ];
    let plans = plan_registry_images(&settings, &[], &images, NOW);
    assert!(plans.iter().all(|p| p.image_name != "jit.exe"));

    let mut reg = InMemoryMitigationRegistry::default();
    reg.set_foreign("foreign.exe", MitigationMask::from_policy1(DEP_ENABLE));
    reg.images.insert(
        "stale.exe".into(),
        ImageMitigationValues {
            enforce: Some(MitigationMask::from_policy1(DEP_ENABLE)),
            audit: Some(MitigationMask::EMPTY),
            owned: true,
        },
    );

    let report = apply_registry_plan(&mut reg, &plans);
    assert_eq!(report.applied.len(), 2, "{report:?}");
    assert_eq!(report.managed_elsewhere, vec!["foreign.exe".to_owned()]);
    assert_eq!(report.removed, vec!["stale.exe".to_owned()]);
    assert!(report.errors.is_empty());
    assert_eq!(
        reg.read("host.exe").unwrap().enforce,
        Some(MitigationMask::from_policy1(
            DEP_ENABLE | BOTTOM_UP_ASLR_ALWAYS_ON | PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
        ))
    );
    // The foreign values are untouched.
    assert!(!reg.read("foreign.exe").unwrap().owned);

    let again = apply_registry_plan(&mut reg, &plans);
    assert!(again.applied.is_empty());
    assert_eq!(again.unchanged.len(), 2);

    let removed = uninstall_registry_mitigations(&mut reg).unwrap();
    assert_eq!(removed, vec!["host.exe".to_owned(), "plain.exe".to_owned()]);
    assert_eq!(reg.owned_images().unwrap(), Vec::<String>::new());
    assert!(reg.read("foreign.exe").unwrap().enforce.is_some());
}

#[test]
fn registry_apply_reports_errors_and_rejects_unsafe_names() {
    let plans = vec![
        RegistryImagePlan {
            image_name: r"..\evil.exe".into(),
            enforce: MitigationMask::from_policy1(DEP_ENABLE),
            ..RegistryImagePlan::default()
        },
        RegistryImagePlan {
            image_name: "broken.exe".into(),
            enforce: MitigationMask::from_policy1(DEP_ENABLE),
            ..RegistryImagePlan::default()
        },
    ];
    let mut reg = InMemoryMitigationRegistry::default();
    reg.failing.insert("broken.exe".into());
    let report = apply_registry_plan(&mut reg, &plans);
    assert_eq!(report.errors.len(), 2);
    assert!(report.applied.is_empty());
    for bad in ["", ".", "..", "a/b.exe", "a\\b.exe"] {
        assert!(!valid_image_name(bad), "{bad:?}");
    }
    assert!(valid_image_name("app.exe"));
}

#[test]
fn creation_mitigations_follow_the_plan() {
    let mut settings = modes(&[(MemoryFeature::NxEnforce, FeatureMode::Enforce)]);
    settings.overrides.push(ProcessOverride {
        id: "office".into(),
        matcher: ImageMatcher::FileName {
            name: "word.exe".into(),
        },
        features: [(MemoryFeature::ChildProcessBlock, FeatureMode::Enforce)].into(),
    });
    let target = ProcessTarget {
        image: ImageRef::path(r"C:\Office\word.exe"),
        launched_by_palisade: true,
        ..ProcessTarget::default()
    };
    let plan = plan_process(&settings, &[], MemoryCapabilities::NO_DRIVER, &target, NOW);
    let attrs = CreationMitigations::from_plan(&plan);
    assert_eq!(attrs.mitigation_policy.policy1, DEP_ENABLE);
    assert_eq!(attrs.child_process_policy, Some(CHILD_PROCESS_RESTRICTED));
    assert!(!attrs.is_empty());
    assert!(CreationMitigations::default().is_empty());
}
