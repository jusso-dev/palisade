//! #111 agent-side scenarios.

use std::collections::BTreeMap;

use palisade_core::driver_abi::{
    IMAGE_FLAG_HAS_SECTION_VERDICT, IMAGE_FLAG_MAIN_IMAGE_MISMATCH, IMAGE_FLAG_SECTION_SYNC_OFF,
    IMAGE_FLAG_SYSTEM_MODE, MAX_MEMORY_ACCESS_RULES, MemoryAccessAction, PROCESS_FLAG_SUBSYSTEM,
    ProcessSelector, RULE_OBJECT_PROCESS, RegistryOperation, THREAD_FLAG_IMAGE_BACKED,
    THREAD_FLAG_INJECTION_ORIGIN, THREAD_FLAG_REMOTE, access,
};
use palisade_policy::model::ControlLevel;

use super::*;

fn decider(subsystem: SubsystemProcessMode) -> ProcessCreateDecider {
    let guard = LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Enforce, Vec::new())
        .expect("guard compiles");
    ProcessCreateDecider::new(guard, subsystem)
}

fn create(
    request_id: u64,
    pid: u32,
    start_key: u64,
    parent: (u32, u64),
    creator: (u32, u64),
    image: &str,
    cmdline: &str,
) -> Box<ProcessCreateMsg> {
    let mut msg = Box::new(ProcessCreateMsg::new(request_id, pid, parent.0, creator.0));
    msg.start_key = start_key;
    msg.parent_start_key = parent.1;
    msg.creator_start_key = creator.1;
    msg.integrity_level = 0x2000;
    assert!(msg.set_image_path(image));
    msg.set_cmdline_truncating(cmdline);
    assert!(msg.set_user_sid("S-1-5-21-1-2-3-1001"));
    msg
}

fn word_facts() -> ImageFacts {
    ImageFacts {
        original_filename: Some("WinWord.exe".to_owned()),
        ..ImageFacts::default()
    }
}

#[test]
fn acceptance_word_processor_spawning_cmd_is_denied_with_lineage() {
    let mut d = decider(SubsystemProcessMode::Allow);
    d.set_policy_generation(7);
    d.record_existing(
        DriverProcessKey {
            pid: 1000,
            start_key: 10,
        },
        r"C:\Windows\explorer.exe",
        &ImageFacts::default(),
    );
    let word = create(
        1,
        2000,
        20,
        (1000, 10),
        (1000, 10),
        r"C:\Program Files\Office\WINWORD.EXE",
        r#""WINWORD.EXE" /n report.docx"#,
    );
    let allowed = d.decide(&word, &word_facts(), 1_000, TraceId([1; 16]));
    assert_eq!(allowed.reply.verdict_action(), Some(VerdictAction::Allow));

    // cmd.exe created by the word processor, with explorer.exe spoofed as parent.
    let cmd = create(
        2,
        3000,
        30,
        (1000, 10),
        (2000, 20),
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe /c whoami",
    );
    let denied = d.decide(&cmd, &ImageFacts::default(), 2_000, TraceId([2; 16]));
    assert_eq!(denied.reply.verdict_action(), Some(VerdictAction::Deny));
    assert_eq!(denied.reply.request_id, 2);
    assert_eq!(denied.reply.policy_generation, 7);
    assert_eq!(denied.reply.reason_code, REASON_PROCESS_RULE);
    // The event shows the parent, the creator and the spoof.
    let lineage = &denied.verdict.lineage;
    assert_eq!(lineage.declared_parent.as_deref(), Some("explorer.exe"));
    assert_eq!(lineage.creator.as_deref(), Some("WINWORD.EXE"));
    assert!(lineage.parent_spoof_detected);
    assert!(
        denied
            .verdict
            .blocked_by
            .as_deref()
            .is_some_and(|b| b.starts_with("child_process_rule/"))
    );
    assert!(!denied.command_line_truncated);
}

#[test]
fn unresolved_creator_never_falls_back_to_spoofed_parent() {
    let mut d = decider(SubsystemProcessMode::Allow);
    d.record_existing(
        DriverProcessKey {
            pid: 1000,
            start_key: 10,
        },
        r"C:\Windows\explorer.exe",
        &ImageFacts::default(),
    );

    // Creator PID 9999 was started before the driver (or evicted from tracker)
    // and spoofs explorer.exe (1000, 10) as parent_pid.
    let spoofed = create(
        10,
        3001,
        31,
        (1000, 10),
        (9999, 99),
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe /c whoami",
    );
    let decision = d.decide(&spoofed, &ImageFacts::default(), 3_000, TraceId([3; 16]));
    let lineage = &decision.verdict.lineage;
    assert_eq!(lineage.declared_parent.as_deref(), Some("explorer.exe"));
    assert_eq!(
        lineage.creator, None,
        "unresolved creator must not be replaced by spoofed declared_parent"
    );
    assert!(lineage.unresolved_creator);
    assert!(lineage.parent_spoof_detected);

    // PID-reuse mismatch (same PID 1000, different start_key 99) also flags spoof.
    let reused_spoof = create(
        11,
        3002,
        32,
        (1000, 10),
        (1000, 99),
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe /c whoami",
    );
    let reused_decision = d.decide(
        &reused_spoof,
        &ImageFacts::default(),
        3_100,
        TraceId([4; 16]),
    );
    assert!(reused_decision.verdict.lineage.unresolved_creator);
    assert!(reused_decision.verdict.lineage.parent_spoof_detected);

    // When creator_pid == 0 (no creator supplied), declared_parent is used without false spoof.
    let no_creator = create(
        12,
        3003,
        33,
        (1000, 10),
        (0, 0),
        r"C:\Windows\System32\notepad.exe",
        "notepad.exe",
    );
    let clean = d.decide(&no_creator, &ImageFacts::default(), 3_200, TraceId([5; 16]));
    assert!(!clean.verdict.lineage.parent_spoof_detected);
    assert!(!clean.verdict.lineage.unresolved_creator);
    assert_eq!(
        clean.verdict.lineage.creator.as_deref(),
        Some("explorer.exe")
    );
}

#[test]
fn acceptance_subsystem_process_policy() {
    let mut pico = create(9, 4000, 40, (1000, 10), (1000, 10), "", "");
    pico.flags |= PROCESS_FLAG_SUBSYSTEM;
    let native = create(10, 4004, 41, (1000, 10), (1000, 10), r"C:\a.exe", "a.exe");

    let mut deny = decider(SubsystemProcessMode::Deny);
    let d = deny.decide(&pico, &ImageFacts::default(), 1, TraceId([0; 16]));
    assert_eq!(d.reply.verdict_action(), Some(VerdictAction::Deny));
    assert_eq!(d.reply.reason_code, REASON_SUBSYSTEM_POLICY);
    assert_eq!(d.subsystem_policy, Some(SubsystemProcessMode::Deny));
    let n = deny.decide(&native, &ImageFacts::default(), 2, TraceId([0; 16]));
    assert_eq!(n.reply.verdict_action(), Some(VerdictAction::Allow));
    assert_eq!(n.subsystem_policy, None);

    let mut audit = decider(SubsystemProcessMode::Audit);
    let a = audit.decide(&pico, &ImageFacts::default(), 1, TraceId([0; 16]));
    assert_eq!(a.reply.verdict_action(), Some(VerdictAction::AuditAllow));

    let mut allow = decider(SubsystemProcessMode::Allow);
    let a = allow.decide(&pico, &ImageFacts::default(), 1, TraceId([0; 16]));
    assert_eq!(a.reply.verdict_action(), Some(VerdictAction::Allow));
}

#[test]
fn exit_and_pid_reuse_resolve_the_right_instance() {
    let mut d = decider(SubsystemProcessMode::Allow);
    let word = create(1, 2000, 20, (4, 0), (4, 0), r"C:\Office\WINWORD.EXE", "w");
    d.decide(&word, &word_facts(), 1, TraceId([0; 16]));
    let mut exit = ProcessExitMsg::new(1, 2000, 20);
    exit.exit_status = 0;
    d.on_exit(&exit, 2);
    // PID 2000 is reused by a harmless process.
    let reused = create(2, 2000, 21, (4, 0), (4, 0), r"C:\notepad.exe", "n");
    d.decide(&reused, &ImageFacts::default(), 3, TraceId([0; 16]));
    // A child naming the new instance is not attributed to the word processor.
    let cmd = create(
        3,
        3000,
        30,
        (2000, 21),
        (2000, 21),
        r"C:\Windows\System32\cmd.exe",
        "cmd",
    );
    let v = d.decide(&cmd, &ImageFacts::default(), 4, TraceId([0; 16]));
    assert_eq!(v.reply.verdict_action(), Some(VerdictAction::Allow));
    assert_eq!(v.verdict.lineage.creator.as_deref(), Some("notepad.exe"));
}

#[test]
fn fallback_reply_follows_failure_mode() {
    let safe = fallback_reply(5, DriverFailureMode::FailSafe);
    assert_eq!(safe.verdict_action(), Some(VerdictAction::AuditAllow));
    assert_ne!(safe.flags & REPLY_FLAG_FALLBACK, 0);
    let secure = fallback_reply(5, DriverFailureMode::FailSecure);
    assert_eq!(secure.verdict_action(), Some(VerdictAction::Deny));
}

fn image(seq: u64, flags: u32, path: &str, file_id: [u8; 16]) -> ImageLoadMsg {
    let mut m = ImageLoadMsg::new(seq, 1100, 0x7ff6_0000_0000, 0x1000);
    m.start_key = 110;
    m.flags = flags;
    m.file_id = file_id;
    assert!(m.set_path(path));
    m
}

#[test]
fn acceptance_image_load_findings() {
    let mut mon = CallbackMonitor::new();
    // Attributed libraries with verdicts: nothing to report.
    assert!(
        mon.on_image_load(&image(
            1,
            IMAGE_FLAG_HAS_SECTION_VERDICT,
            r"C:\Windows\System32\ntdll.dll",
            [1; 16]
        ))
        .is_empty()
    );
    // Uncached load under fault injection.
    let f = mon.on_image_load(&image(2, 0, r"C:\evil.dll", [2; 16]));
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].name(), "image_loaded_without_verdict");
    assert_eq!(f[0].event_type(), "agent.tamper");
    // Section-sync not enforcing: no gap.
    assert!(
        mon.on_image_load(&image(3, IMAGE_FLAG_SECTION_SYNC_OFF, r"C:\x.dll", [3; 16]))
            .is_empty()
    );
    // Hollowing.
    let f = mon.on_image_load(&image(
        4,
        IMAGE_FLAG_HAS_SECTION_VERDICT | IMAGE_FLAG_MAIN_IMAGE_MISMATCH,
        r"C:\payload.exe",
        [4; 16],
    ));
    assert_eq!(f[0].name(), "main_image_mismatch");
    // Pending-reboot driver.
    mon.set_blocked_drivers([[5; 16]]);
    let f = mon.on_image_load(&image(
        5,
        IMAGE_FLAG_SYSTEM_MODE | IMAGE_FLAG_HAS_SECTION_VERDICT,
        r"\SystemRoot\System32\drivers\vuln.sys",
        [5; 16],
    ));
    assert_eq!(f[0].name(), "pending_reboot_driver");
    assert_eq!(mon.ring.received, 5);
    assert_eq!(mon.ring.gaps, 0);
}

#[test]
fn acceptance_ring_overflow_is_accounted() {
    let mut mon = CallbackMonitor::new();
    for seq in [1, 2, 3, 50, 51] {
        mon.on_image_load(&image(
            seq,
            IMAGE_FLAG_HAS_SECTION_VERDICT,
            r"C:\a.dll",
            [1; 16],
        ));
    }
    assert_eq!(mon.ring.gaps, 46);
    let status = RingStatusMsg {
        abi_version: palisade_core::driver_abi::ABI_VERSION,
        queued: 0,
        capacity: 512,
        reserved: 0,
        dropped_total: 46,
        next_sequence: 52,
    };
    assert_eq!(mon.ring.status(&status), 46);
    assert_eq!(mon.ring.status(&status), 0);
    assert_eq!(mon.ring.driver_dropped, mon.ring.gaps);
}

#[test]
fn acceptance_remote_thread_injection_origin() {
    let mut mon = CallbackMonitor::new();
    let mut t = ThreadCreateMsg {
        abi_version: palisade_core::driver_abi::ABI_VERSION,
        flags: THREAD_FLAG_REMOTE | THREAD_FLAG_INJECTION_ORIGIN,
        sequence: 1,
        creator_pid: 1400,
        creator_tid: 1408,
        target_pid: 1500,
        tid: 1512,
        creator_start_key: 140,
        target_start_key: 150,
        start_address: 0x01a0_0000_0000,
    };
    let f = mon.on_thread_create(&t).expect("injection detected");
    assert_eq!(f.name(), "injection_origin");
    assert_eq!(
        f,
        CallbackFinding::InjectionOrigin {
            creator: DriverProcessKey {
                pid: 1400,
                start_key: 140
            },
            target: DriverProcessKey {
                pid: 1500,
                start_key: 150
            },
            start_address: 0x01a0_0000_0000,
        }
    );
    t.flags = THREAD_FLAG_REMOTE | THREAD_FLAG_IMAGE_BACKED;
    t.sequence = 2;
    assert!(mon.on_thread_create(&t).is_none());
}

#[test]
fn acceptance_handle_strip_and_registry_tamper_are_logged() {
    let mut mon = CallbackMonitor::new();
    let rec = HandleAccessMsg {
        abi_version: palisade_core::driver_abi::ABI_VERSION,
        flags: 0,
        sequence: 1,
        caller_pid: 1600,
        target_pid: 900,
        desired_access: access::PROCESS_TERMINATE,
        granted_access: 0,
        stripped_access: access::PROCESS_TERMINATE,
        suppressed: 4,
        caller_start_key: 160,
        target_start_key: 90,
        rule_index: u32::MAX,
        reserved: 0,
    };
    let f = mon.on_handle_access(&rec);
    assert_eq!(f.name(), "handle_access_stripped");
    assert!(matches!(
        f,
        CallbackFinding::HandleAccessStripped {
            report_only: false,
            break_glass: false,
            suppressed: 4,
            ..
        }
    ));
    assert_eq!(mon.handle_attempts(1600, 900), 5);
    let mut glass = rec;
    glass.sequence = 2;
    glass.flags = HANDLE_FLAG_BREAK_GLASS | HANDLE_FLAG_REPORT_ONLY;
    glass.suppressed = 0;
    assert!(matches!(
        mon.on_handle_access(&glass),
        CallbackFinding::HandleAccessStripped {
            report_only: true,
            break_glass: true,
            ..
        }
    ));
    mon.on_process_exit(&ProcessExitMsg::new(3, 1600, 160));
    assert_eq!(mon.handle_attempts(1600, 900), 0);

    let mut reg = RegistryAccessMsg::new(4, 1600, RegistryOperation::SetValue);
    reg.flags = REGISTRY_FLAG_BLOCKED;
    reg.set_key_path_truncating(r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent");
    reg.set_value_name_truncating("Mode");
    let f = mon.on_registry(&reg);
    assert_eq!(f.name(), "registry_tamper");
    assert!(matches!(
        f,
        CallbackFinding::RegistryTamper { blocked: true, .. }
    ));
    assert_eq!(mon.ring.gaps, 0);
}

#[test]
fn callback_config_carries_policy() {
    let rule = MemoryAccessRule {
        source: ProcessSelector::ANY,
        target: ProcessSelector::image([3; 16]),
        objects: RULE_OBJECT_PROCESS,
        rights_mask: access::PROCESS_VM_WRITE,
        action: MemoryAccessAction::Strip as u32,
        reserved: 0,
    };
    let policy = CallbackPolicy {
        subsystem_processes: SubsystemProcessMode::Deny,
        failure_mode: DriverFailureMode::FailSecure,
        verdict_timeout_ms: Some(2_000),
        memory_access_rules: vec![rule],
        protect_agent_keys: true,
    };
    let cfg = callback_config(&policy).unwrap();
    assert_eq!(cfg.subsystem(), SubsystemProcessMode::Deny);
    assert_eq!(cfg.failure(), DriverFailureMode::FailSecure);
    assert_eq!(cfg.verdict_timeout_ms, 2_000);
    assert_eq!(cfg.active_rules(), [rule]);
    assert_ne!(
        cfg.flags & palisade_core::driver_abi::CONFIG_FLAG_REGISTRY_PROTECTION,
        0
    );
    let too_many = CallbackPolicy {
        memory_access_rules: vec![rule; MAX_MEMORY_ACCESS_RULES + 1],
        ..CallbackPolicy::default()
    };
    assert_eq!(
        callback_config(&too_many),
        Err(CallbackConfigError::TooManyRules {
            given: MAX_MEMORY_ACCESS_RULES + 1
        })
    );
    let off = callback_config(&CallbackPolicy::default()).unwrap();
    assert_eq!(
        off.flags & palisade_core::driver_abi::CONFIG_FLAG_REGISTRY_PROTECTION,
        0
    );
}
