//! Engine unit tests and the #111 acceptance scenarios, with the agent
//! simulated by its verdict replies.

use std::boxed::Box;

use palisade_core::driver_abi::{
    CONFIG_FLAG_REPORT_IFEO, HANDLE_FLAG_BREAK_GLASS, MemoryAccessAction, MemoryAccessRule,
    PROCESS_FLAG_REPARENTED, PROCESS_TAG_POLICY_PROTECTED, PROCESS_TAG_PROTECTED,
    PROCESS_TAG_TRUSTED, ProcessSelector, REGISTRY_FLAG_BLOCKED, RULE_OBJECT_PROCESS, access,
};

use palisade_core::driver_abi::RegistryOperation;

use super::*;

type Engine = CallbackEngine<64, 32>;

const EXPLORER: (u32, u64) = (1000, 10);
const WORD: (u32, u64) = (2000, 20);
const AGENT: (u32, u64) = (900, 9);

fn engine() -> Box<Engine> {
    let mut e = Box::new(Engine::new());
    e.set_agent_connected(true);
    e.set_section_sync_active(true);
    e
}

fn info<'a>(
    pid: u32,
    key: u64,
    parent: u32,
    creator: u32,
    image: &'a str,
) -> ProcessCreateInfo<'a> {
    let mut file_id = [0; 16];
    file_id[..4].copy_from_slice(&pid.to_le_bytes());
    ProcessCreateInfo {
        pid,
        start_key: key,
        parent_pid: parent,
        creator_pid: creator,
        creator_tid: creator + 1,
        file_object_present: true,
        volume_serial: 0xC0FFEE,
        image_file_id: file_id,
        image_path: image,
        image_path_truncated: false,
        command_line: None,
        command_line_truncated: false,
        is_subsystem_process: false,
        session_id: 1,
        integrity_level: 0x2000,
        token_elevation: 3,
        user_sid: "S-1-5-21-1-2-3-1001",
        app_container: false,
        package_family: "",
    }
}

fn file_id(pid: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&pid.to_le_bytes());
    id
}

/// Starts a process and allows it, as the agent would.
fn start(e: &mut Engine, pid: u32, key: u64, parent: u32, image: &str) {
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    match e.begin_process_create(&info(pid, key, parent, parent, image), &mut msg) {
        CreateStep::AskAgent { request_id } => {
            let reply = VerdictReply::new(request_id, VerdictAction::Allow, 1, 1);
            assert!(
                e.finish_process_create(pid, key, request_id, Some(&reply))
                    .allow
            );
        }
        CreateStep::Decided(o) => assert!(o.allow),
    }
}

/// The agent's parent/child rule: deny `cmd.exe` when the creator is the word processor.
fn agent_rule(msg: &ProcessCreateMsg) -> VerdictAction {
    let child = msg.image_path_str().unwrap_or("");
    let creator_is_word = msg.creator_image_file_id == file_id(WORD.0);
    if creator_is_word && child.to_ascii_lowercase().ends_with(r"\cmd.exe") {
        VerdictAction::Deny
    } else {
        VerdictAction::Allow
    }
}

fn drain(e: &mut Engine) -> std::vec::Vec<AsyncRecord> {
    core::iter::from_fn(|| e.ring_mut().pop()).collect()
}

#[test]
fn acceptance_parent_child_rule_blocks_and_event_carries_lineage() {
    let mut e = engine();
    start(
        &mut e,
        EXPLORER.0,
        EXPLORER.1,
        4,
        r"C:\Windows\explorer.exe",
    );
    start(
        &mut e,
        WORD.0,
        WORD.1,
        EXPLORER.0,
        r"C:\Program Files\Office\WINWORD.EXE",
    );

    // The word processor spawns cmd.exe while spoofing explorer.exe as the parent.
    let mut child = info(3000, 30, EXPLORER.0, WORD.0, r"C:\Windows\System32\cmd.exe");
    child.command_line = Some(r"cmd.exe /c whoami");
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    let CreateStep::AskAgent { request_id } = e.begin_process_create(&child, &mut msg) else {
        panic!("agent must be asked");
    };
    // The event shows the parent, the creator and the command line.
    assert_eq!(msg.parent_pid, EXPLORER.0);
    assert_eq!(msg.parent_start_key, EXPLORER.1);
    assert_eq!(msg.creator_pid, WORD.0);
    assert_eq!(msg.creator_start_key, WORD.1);
    assert_eq!(msg.creator_tid, WORD.0 + 1);
    assert_ne!(msg.flags & PROCESS_FLAG_REPARENTED, 0);
    assert_eq!(msg.cmdline_str(), Some(r"cmd.exe /c whoami"));
    assert_eq!(msg.user_sid_str(), Some("S-1-5-21-1-2-3-1001"));
    assert_eq!(msg.integrity_level, 0x2000);

    let mut reply = VerdictReply::new(request_id, agent_rule(&msg), 1, 1);
    reply.rule_id = [0xAB; 16];
    let outcome = e.finish_process_create(child.pid, child.start_key, request_id, Some(&reply));
    assert_eq!(
        outcome,
        CreateOutcome {
            allow: false,
            fallback: false,
            reason: CreateReason::AgentVerdict
        }
    );
    // A denied process leaves no context behind.
    assert!(e.contexts().get(3000).is_none());
    assert_eq!(e.counters().processes_denied, 1);

    // The same child from explorer itself is allowed and keeps the rule ID.
    let ok = info(
        3004,
        31,
        EXPLORER.0,
        EXPLORER.0,
        r"C:\Windows\System32\cmd.exe",
    );
    let CreateStep::AskAgent { request_id } = e.begin_process_create(&ok, &mut msg) else {
        panic!("agent must be asked");
    };
    let mut reply = VerdictReply::new(request_id, agent_rule(&msg), 1, 1);
    reply.rule_id = [0xCD; 16];
    assert!(
        e.finish_process_create(ok.pid, ok.start_key, request_id, Some(&reply))
            .allow
    );
    assert_eq!(
        e.contexts().get(3004).map(|c| c.verdict_rule),
        Some([0xCD; 16])
    );
}

#[test]
fn command_line_and_token_capture() {
    let mut e = engine();
    let long = "x".repeat(2_000);
    let mut i = info(500, 5, 4, 4, r"C:\a.exe");
    i.command_line = Some(&long);
    i.package_family = "Example.App_1234567890abc";
    i.file_object_present = false;
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    let _ = e.begin_process_create(&i, &mut msg);
    assert!(msg.cmdline_truncated());
    assert_ne!(msg.flags & PROCESS_FLAG_APPCONTAINER, 0);
    assert_ne!(msg.flags & PROCESS_FLAG_FILE_OBJECT_MISSING, 0);
    // The OS can also report a truncated command line that fits the frame.
    i.command_line = Some("short");
    i.command_line_truncated = true;
    let _ = e.begin_process_create(&i, &mut msg);
    assert!(msg.cmdline_truncated());
}

#[test]
fn timeout_and_bad_replies_use_the_failure_mode() {
    let mut e = engine();
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    let i = info(600, 6, 4, 4, r"C:\a.exe");
    let CreateStep::AskAgent { request_id } = e.begin_process_create(&i, &mut msg) else {
        panic!()
    };
    // fail_safe: a timeout allows.
    let o = e.finish_process_create(600, 6, request_id, None);
    assert_eq!(
        (o.allow, o.fallback, o.reason),
        (true, true, CreateReason::Timeout)
    );

    let mut cfg = CallbackConfigMsg::new();
    cfg.failure_mode = DriverFailureMode::FailSecure as u32;
    assert!(e.apply_config(&cfg));
    let CreateStep::AskAgent { request_id } = e.begin_process_create(&i, &mut msg) else {
        panic!()
    };
    // A reply for another request is ignored, so the timeout path decides.
    let stale = VerdictReply::new(request_id + 1, VerdictAction::Allow, 1, 1);
    let o = e.finish_process_create(600, 6, request_id, Some(&stale));
    assert!(!o.allow && o.fallback);

    // A disconnected agent decides immediately.
    e.set_agent_connected(false);
    assert_eq!(
        e.begin_process_create(&i, &mut msg),
        CreateStep::Decided(CreateOutcome {
            allow: false,
            fallback: true,
            reason: CreateReason::AgentUnavailable
        })
    );
    assert_eq!(e.counters().fallback_decisions, 3);

    // A config for another ABI major version is ignored.
    let mut foreign = CallbackConfigMsg::new();
    foreign.abi_version = palisade_core::driver_abi::pack_abi_version(9, 0);
    assert!(!e.apply_config(&foreign));
}

#[test]
fn acceptance_subsystem_process_denied_under_deny() {
    let mut e = engine();
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    let mut pico = info(700, 7, 4, 4, "");
    pico.is_subsystem_process = true;
    pico.file_object_present = false;

    // Default `allow`: asked like any process, flagged as a subsystem process.
    assert!(matches!(
        e.begin_process_create(&pico, &mut msg),
        CreateStep::AskAgent { .. }
    ));
    assert!(msg.is_subsystem_process());
    assert_ne!(
        e.contexts().get(700).map_or(0, |c| c.tags) & PROCESS_TAG_SUBSYSTEM,
        0
    );

    let mut cfg = CallbackConfigMsg::new();
    cfg.subsystem_mode = SubsystemProcessMode::Deny as u32;
    assert!(e.apply_config(&cfg));
    assert_eq!(
        e.begin_process_create(&pico, &mut msg),
        CreateStep::Decided(CreateOutcome {
            allow: false,
            fallback: false,
            reason: CreateReason::SubsystemDenied
        })
    );
    // A native process is unaffected.
    assert!(matches!(
        e.begin_process_create(&info(704, 8, 4, 4, r"C:\a.exe"), &mut msg),
        CreateStep::AskAgent { .. }
    ));
}

#[test]
fn process_exit_cleans_up_and_respects_pid_reuse() {
    let mut e = engine();
    start(&mut e, 800, 80, 4, r"C:\old.exe");
    // The PID is reused before the old instance's exit is seen.
    start(&mut e, 800, 81, 4, r"C:\new.exe");
    e.on_process_exit(800, 80, 0);
    assert_eq!(e.contexts().get(800).map(|c| c.start_key), Some(81));
    e.on_process_exit(800, 81, 1);
    assert!(e.contexts().get(800).is_none());
    let exits: std::vec::Vec<_> = drain(&mut e)
        .into_iter()
        .filter_map(|r| match r {
            AsyncRecord::ProcessExit(m) => Some((m.start_key, m.image_file_id, m.exit_status)),
            _ => None,
        })
        .collect();
    assert_eq!(exits, [(80, [0; 16], 0), (81, file_id(800), 1)]);
}

fn image<'a>(pid: u32, file: [u8; 16], path: &'a str, verdict: bool) -> ImageLoadInfo<'a> {
    ImageLoadInfo {
        pid,
        image_base: 0x7ff6_0000_0000,
        image_size: 0x1000,
        system_mode: false,
        signature_level: 0,
        signature_type: 0,
        volume_serial: 0xC0FFEE,
        file_id: file,
        path,
        path_truncated: false,
        conflicting_architecture: false,
        section_verdict_seen: verdict,
    }
}

fn image_records(e: &mut Engine) -> std::vec::Vec<ImageLoadMsg> {
    drain(e)
        .into_iter()
        .filter_map(|r| match r {
            AsyncRecord::ImageLoad(m) => Some(m),
            _ => None,
        })
        .collect()
}

#[test]
fn acceptance_every_library_attributed_and_uncached_load_flagged() {
    let mut e = engine();
    start(&mut e, 1100, 110, 4, r"C:\app.exe");
    drain(&mut e);
    e.on_image_load(&image(1100, file_id(1100), r"C:\app.exe", true));
    e.on_image_load(&image(
        1100,
        [2; 16],
        r"C:\Windows\System32\ntdll.dll",
        true,
    ));
    e.on_image_load(&image(
        1100,
        [3; 16],
        r"C:\Windows\System32\kernel32.dll",
        true,
    ));
    // Fault injection: the section-sync cache has no verdict for this load.
    e.on_image_load(&image(1100, [4; 16], r"C:\Users\u\AppData\evil.dll", false));
    let recs = image_records(&mut e);
    assert_eq!(recs.len(), 4);
    // Every library is attributed to the process instance.
    assert!(recs.iter().all(|r| r.pid == 1100 && r.start_key == 110));
    assert!(recs.iter().all(|r| r.flags & IMAGE_FLAG_UNATTRIBUTED == 0));
    let primary = recs.first().unwrap();
    assert_ne!(primary.flags & IMAGE_FLAG_PRIMARY_IMAGE, 0);
    assert!(!primary.main_image_mismatch());
    let gaps: std::vec::Vec<_> = recs.iter().filter(|r| r.verdict_gap()).collect();
    assert_eq!(gaps.len(), 1);
    assert_eq!(
        gaps.first().and_then(|r| r.path_str()),
        Some(r"C:\Users\u\AppData\evil.dll")
    );

    // Without section-sync enforcement a missing verdict is not a gap.
    e.set_section_sync_active(false);
    e.on_image_load(&image(1100, [5; 16], r"C:\x.dll", false));
    let recs = image_records(&mut e);
    assert!(
        recs.iter()
            .all(|r| r.loaded_without_verdict() && !r.verdict_gap())
    );
}

#[test]
fn hollowing_and_unattributed_and_driver_loads() {
    let mut e = engine();
    start(&mut e, 1200, 120, 4, r"C:\Windows\System32\svchost.exe");
    drain(&mut e);
    // The main image mapped is not the file the process was created from.
    e.on_image_load(&image(1200, [0xEE; 16], r"C:\Users\u\payload.exe", true));
    // An unknown process.
    e.on_image_load(&image(4242, [1; 16], r"C:\x.dll", true));
    // A driver: system mode, never attributed to a process.
    let mut drv = image(0, [6; 16], r"\SystemRoot\System32\drivers\demo.sys", false);
    drv.system_mode = true;
    drv.conflicting_architecture = true;
    e.on_image_load(&drv);
    let recs = image_records(&mut e);
    assert!(recs.first().unwrap().main_image_mismatch());
    assert_ne!(recs.get(1).unwrap().flags & IMAGE_FLAG_UNATTRIBUTED, 0);
    let d = recs.get(2).unwrap();
    assert!(d.is_system_mode_image());
    assert_eq!(d.flags & IMAGE_FLAG_UNATTRIBUTED, 0);
    assert_ne!(d.flags & IMAGE_FLAG_CONFLICTING_ARCH, 0);
}

#[test]
fn acceptance_ring_overflow_counts_dropped_events() {
    let mut e = engine();
    start(&mut e, 1300, 130, 4, r"C:\app.exe");
    drain(&mut e);
    let mut accepted = 0u64;
    for _ in 0..1_000 {
        if e.on_image_load(&image(1300, [1; 16], r"C:\flood.dll", true))
            .is_some()
        {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 32);
    assert_eq!(e.ring().dropped(), 1_000 - 32);
    assert_eq!(e.ring().status().dropped_total, 968);
    // Callbacks never block on a full ring: the exit record is just dropped too.
    assert!(e.on_process_exit(1300, 130, 0).is_none());
    assert_eq!(e.ring().dropped(), 969);
}

#[test]
fn acceptance_remote_thread_with_non_image_start_detected() {
    let mut e = engine();
    start(&mut e, 1400, 140, EXPLORER.0, r"C:\injector.exe");
    start(&mut e, 1500, 150, EXPLORER.0, r"C:\victim.exe");
    drain(&mut e);
    let initial = ThreadCreateInfo {
        creator_pid: EXPLORER.0,
        creator_tid: 1,
        target_pid: 1500,
        tid: 1504,
        start_address: 0x7ff6_0000_1000,
        start_address_is_image_backed: Some(true),
    };
    // The initial thread, created by the parent, is not remote.
    assert!(e.on_thread_create(&initial).is_none());
    // A local thread is not remote.
    let local = ThreadCreateInfo {
        creator_pid: 1500,
        ..initial
    };
    assert!(e.on_thread_create(&local).is_none());
    // A remote thread at a private (non-image) address is an injection origin.
    let injected = ThreadCreateInfo {
        creator_pid: 1400,
        creator_tid: 1408,
        tid: 1512,
        start_address: 0x0000_01a0_0000_0000,
        start_address_is_image_backed: Some(false),
        ..initial
    };
    assert!(e.on_thread_create(&injected).is_some());
    // A remote thread at an image address is recorded but not an injection origin.
    let remote_image = ThreadCreateInfo {
        start_address_is_image_backed: Some(true),
        tid: 1516,
        ..injected
    };
    assert!(e.on_thread_create(&remote_image).is_some());
    let threads: std::vec::Vec<_> = drain(&mut e)
        .into_iter()
        .filter_map(|r| match r {
            AsyncRecord::ThreadCreate(m) => Some(m),
            _ => None,
        })
        .collect();
    // An unreadable start address is remote but not called an injection.
    let unknown = ThreadCreateInfo {
        start_address_is_image_backed: None,
        tid: 1520,
        ..injected
    };
    assert!(e.on_thread_create(&unknown).is_some());
    assert_eq!(
        threads_len_flags(&mut e),
        (1, THREAD_FLAG_REMOTE | THREAD_FLAG_START_UNKNOWN)
    );
    assert_eq!(threads.len(), 2);
    let first = threads.first().unwrap();
    assert!(first.is_injection_origin());
    assert!(!first.start_address_is_image_backed());
    assert_eq!((first.creator_pid, first.target_pid), (1400, 1500));
    assert_eq!(
        (first.creator_start_key, first.target_start_key),
        (140, 150)
    );
    let second = threads.get(1).unwrap();
    assert!(!second.is_injection_origin());
    assert_ne!(second.flags & THREAD_FLAG_REMOTE, 0);
}

fn threads_len_flags(e: &mut Engine) -> (usize, u32) {
    let recs = drain(e);
    let flags = match recs.first() {
        Some(AsyncRecord::ThreadCreate(m)) => m.flags,
        _ => 0,
    };
    (recs.len(), flags)
}

fn write<'a>(
    pid: u32,
    key: u64,
    operation: RegistryOperation,
    key_path: &'a str,
    value_name: &'a str,
) -> RegistryWrite<'a> {
    RegistryWrite {
        caller_pid: pid,
        caller_start_key: key,
        operation,
        key_path,
        value_name,
    }
}

fn protect_agent(e: &mut Engine) {
    assert!(e.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: AGENT.0,
        start_key: AGENT.1,
        add_tags: PROCESS_TAG_PROTECTED | PROCESS_TAG_TRUSTED,
        remove_tags: 0,
    }));
}

/// What `taskkill /f` does: open the process for `PROCESS_TERMINATE`.
fn taskkill(e: &mut Engine, caller: u32, target: u32, now_ms: u64) -> bool {
    let d = e.on_handle(
        &HandleOp {
            caller_pid: caller,
            caller_start_key: 0,
            duplicate_target_pid: 0,
            duplicate_target_start_key: 0,
            target_pid: target,
            target_start_key: 0,
            thread_object: false,
            duplicate: false,
            kernel_handle: false,
            desired_access: access::PROCESS_TERMINATE,
        },
        now_ms,
    );
    d.granted_access & access::PROCESS_TERMINATE != 0
}

#[test]
fn acceptance_admin_cannot_terminate_agent_but_break_glass_can() {
    let mut e = engine();
    // The agent started before the driver: the agent registers itself.
    protect_agent(&mut e);
    start(
        &mut e,
        1600,
        160,
        EXPLORER.0,
        r"C:\Windows\System32\taskkill.exe",
    );
    drain(&mut e);

    // A standard admin's taskkill /f gets a handle without PROCESS_TERMINATE.
    assert!(!taskkill(&mut e, 1600, AGENT.0, 1_000));
    // Duplicating a handle (handle-utility style) is stripped too.
    let dup = e.on_handle(
        &HandleOp {
            caller_pid: 1600,
            caller_start_key: 0,
            duplicate_target_pid: 1600,
            duplicate_target_start_key: 0,
            target_pid: AGENT.0,
            target_start_key: 0,
            thread_object: false,
            duplicate: true,
            kernel_handle: false,
            desired_access: access::PROCESS_VM_WRITE | access::PROCESS_CREATE_THREAD,
        },
        1_001,
    );
    assert_eq!(dup.granted_access, 0);
    // Even if a trusted or self process duplicates a handle into an untrusted recipient,
    // protected rights are stripped.
    let dup_to_untrusted = e.on_handle(
        &HandleOp {
            caller_pid: AGENT.0,
            caller_start_key: AGENT.1,
            duplicate_target_pid: 1600,
            duplicate_target_start_key: 160,
            target_pid: AGENT.0,
            target_start_key: AGENT.1,
            thread_object: false,
            duplicate: true,
            kernel_handle: false,
            desired_access: access::PROCESS_TERMINATE | access::PROCESS_QUERY_LIMITED_INFORMATION,
        },
        1_001,
    );
    assert_eq!(
        dup_to_untrusted.granted_access,
        access::PROCESS_QUERY_LIMITED_INFORMATION
    );
    // A new instance reusing the agent's PID is not protected once the
    // caller supplies its start key.
    let reused = e.on_handle(
        &HandleOp {
            caller_pid: 1600,
            caller_start_key: 160,
            duplicate_target_pid: 0,
            duplicate_target_start_key: 0,
            target_pid: AGENT.0,
            target_start_key: AGENT.1 + 1,
            thread_object: false,
            duplicate: false,
            kernel_handle: false,
            desired_access: access::PROCESS_TERMINATE,
        },
        1_001,
    );
    assert_eq!(reused.granted_access, access::PROCESS_TERMINATE);
    // The agent itself, and other processes, are unaffected.
    assert!(taskkill(&mut e, AGENT.0, AGENT.0, 1_002));
    assert!(taskkill(&mut e, 1600, EXPLORER.0, 1_003));

    // The event is logged.
    let handles: std::vec::Vec<_> = drain(&mut e)
        .into_iter()
        .filter_map(|r| match r {
            AsyncRecord::HandleAccess(m) => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(handles.len(), 3);
    let first = handles.first().unwrap();
    assert_eq!((first.caller_pid, first.target_pid), (1600, AGENT.0));
    assert_eq!(first.stripped_access, access::PROCESS_TERMINATE);
    assert_eq!(first.target_start_key, AGENT.1);
    assert_eq!(e.counters().handles_stripped, 3);

    // E09 break-glass: maintenance may stop the agent while the window is open.
    e.break_glass(
        &BreakGlassMsg {
            abi_version: ABI_VERSION,
            active: 1,
            duration_ms: 60_000,
            reserved: 0,
            grant_id: 42,
        },
        2_000,
    );
    assert!(taskkill(&mut e, 1600, AGENT.0, 3_000));
    let rec = drain(&mut e);
    assert!(matches!(
        rec.first(),
        Some(AsyncRecord::HandleAccess(m)) if m.flags & HANDLE_FLAG_BREAK_GLASS != 0
    ));
    // The window expires.
    assert!(!taskkill(&mut e, 1600, AGENT.0, 62_001));
    // And can be closed early.
    e.break_glass(
        &BreakGlassMsg {
            abi_version: ABI_VERSION,
            active: 0,
            duration_ms: 0,
            reserved: 0,
            grant_id: 42,
        },
        62_002,
    );
    assert!(!e.break_glass_active(62_003));
    // An over-long window is capped.
    e.break_glass(
        &BreakGlassMsg {
            abi_version: ABI_VERSION,
            active: 1,
            duration_ms: u32::MAX,
            reserved: 0,
            grant_id: 43,
        },
        0,
    );
    assert!(!e.break_glass_active(MAX_BREAK_GLASS_MS));
}

#[test]
fn handle_records_are_rate_limited() {
    let mut e = engine();
    protect_agent(&mut e);
    let mut cfg = CallbackConfigMsg::new();
    cfg.handle_events_per_window = 3;
    cfg.handle_event_window_ms = 1_000;
    assert!(e.apply_config(&cfg));
    for t in 0..10 {
        assert!(!taskkill(&mut e, 1700, AGENT.0, 100 + t));
    }
    assert_eq!(drain(&mut e).len(), 3);
    assert_eq!(e.counters().handle_records_suppressed, 7);
    assert_eq!(e.counters().handles_stripped, 10);
    assert!(!taskkill(&mut e, 1700, AGENT.0, 1_200));
    match drain(&mut e).first() {
        Some(AsyncRecord::HandleAccess(m)) => assert_eq!(m.suppressed, 7),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn policy_rules_protect_other_processes() {
    let mut e = engine();
    start(&mut e, 1800, 180, EXPLORER.0, r"C:\browser.exe");
    start(&mut e, 1900, 190, EXPLORER.0, r"C:\tool.exe");
    drain(&mut e);
    let mut cfg = CallbackConfigMsg::new();
    assert!(cfg.push_rule(MemoryAccessRule {
        source: ProcessSelector::ANY,
        target: ProcessSelector::image(file_id(1800)),
        objects: RULE_OBJECT_PROCESS,
        rights_mask: access::PROCESS_VM_WRITE | access::PROCESS_VM_READ,
        action: MemoryAccessAction::Strip as u32,
        reserved: 0,
    }));
    assert!(e.apply_config(&cfg));
    let d = e.on_handle(
        &HandleOp {
            caller_pid: 1900,
            caller_start_key: 0,
            duplicate_target_pid: 0,
            duplicate_target_start_key: 0,
            target_pid: 1800,
            target_start_key: 0,
            thread_object: false,
            duplicate: false,
            kernel_handle: false,
            desired_access: access::PROCESS_VM_READ | access::PROCESS_QUERY_LIMITED_INFORMATION,
        },
        5,
    );
    assert_eq!(d.granted_access, access::PROCESS_QUERY_LIMITED_INFORMATION);
    assert_eq!(d.rule_index, Some(0));
    // Policy-protected tag via the protect message.
    assert!(e.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: 1900,
        start_key: 190,
        add_tags: PROCESS_TAG_POLICY_PROTECTED,
        remove_tags: 0,
    }));
    assert!(!taskkill(&mut e, 1800, 1900, 6));
    // A stale start key is rejected and must not overwrite or strip protection
    // from the live instance.
    assert!(!e.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: 1900,
        start_key: 189,
        add_tags: 0,
        remove_tags: PROCESS_TAG_POLICY_PROTECTED,
    }));
    assert_eq!(e.contexts().get(1900).map(|c| c.start_key), Some(190));
    assert!(!taskkill(&mut e, 1800, 1900, 7));
}

#[test]
fn registry_agent_keys_protected_and_ifeo_reported() {
    let mut e = engine();
    protect_agent(&mut e);
    let key = r"\REGISTRY\MACHINE\SOFTWARE\Palisade\Agent";
    assert_eq!(
        e.on_registry(&write(2100, 0, RegistryOperation::SetValue, key, "Mode"), 1),
        RegistryVerdict::Deny
    );
    assert_eq!(
        e.on_registry(
            &write(AGENT.0, AGENT.1, RegistryOperation::SetValue, key, "Mode"),
            2
        ),
        RegistryVerdict::Allow
    );
    let ifeo = r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe";
    assert_eq!(
        e.on_registry(
            &write(2100, 0, RegistryOperation::SetValue, ifeo, "Debugger"),
            3
        ),
        RegistryVerdict::Report
    );
    let recs = drain(&mut e);
    assert_eq!(recs.len(), 2);
    assert!(matches!(
        recs.first(),
        Some(AsyncRecord::RegistryAccess(m)) if m.flags & REGISTRY_FLAG_BLOCKED != 0
    ));
    assert_eq!(e.counters().registry_denied, 1);

    let mut cfg = CallbackConfigMsg::new();
    cfg.flags &= !(CONFIG_FLAG_REPORT_IFEO | CONFIG_FLAG_REGISTRY_PROTECTION);
    assert!(e.apply_config(&cfg));
    assert_eq!(
        e.on_registry(
            &write(2100, 0, RegistryOperation::SetValue, ifeo, "Debugger"),
            4
        ),
        RegistryVerdict::Allow
    );
    assert_eq!(
        e.on_registry(&write(2100, 0, RegistryOperation::DeleteKey, key, ""), 5),
        RegistryVerdict::Allow
    );
    assert!(drain(&mut e).is_empty());
}

#[test]
fn stress_many_concurrent_creates_stay_bounded() {
    // 1k creates against a 64-entry table: attribution degrades, launches never block.
    let mut e = engine();
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    for n in 0..1_000u32 {
        let pid = 10_000 + n * 4;
        match e.begin_process_create(&info(pid, u64::from(n), 4, 4, r"C:\a.exe"), &mut msg) {
            CreateStep::AskAgent { request_id } => {
                let reply = VerdictReply::new(request_id, VerdictAction::Allow, 1, 1);
                assert!(
                    e.finish_process_create(pid, u64::from(n), request_id, Some(&reply))
                        .allow
                );
            }
            CreateStep::Decided(_) => panic!("agent connected"),
        }
    }
    assert_eq!(e.contexts().len(), 64);
    assert_eq!(e.contexts().rejected(), 1_000 - 64);
}

#[test]
fn registry_subtree_rename_and_unresolvable_fail_closed() {
    let mut e = engine();
    protect_agent(&mut e);

    // Whole-subtree operations (RestoreKey/ReplaceKey/UnLoadKey) on ancestors of
    // protected keys are denied to untrusted callers, even with duplicate/trailing slashes.
    for ancestor in [
        r"\REGISTRY\MACHINE\SOFTWARE",
        r"\REGISTRY\MACHINE\SOFTWARE\\",
        r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services",
        r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\",
    ] {
        assert_eq!(
            e.on_registry_subtree(
                &write(2100, 0, RegistryOperation::SetValue, ancestor, ""),
                1
            ),
            RegistryVerdict::Deny,
            "ancestor {ancestor} must be denied"
        );
        // Trusted agent and System remain allowed.
        assert_eq!(
            e.on_registry_subtree(
                &write(AGENT.0, AGENT.1, RegistryOperation::SetValue, ancestor, ""),
                2
            ),
            RegistryVerdict::Allow
        );
        assert_eq!(
            e.on_registry_subtree(&write(4, 0, RegistryOperation::DeleteKey, ancestor, ""), 3),
            RegistryVerdict::Allow
        );
    }
    // Unrelated subtrees are still allowed.
    assert_eq!(
        e.on_registry_subtree(
            &write(
                2100,
                0,
                RegistryOperation::SetValue,
                r"\REGISTRY\MACHINE\SOFTWARE\OtherVendor",
                ""
            ),
            4
        ),
        RegistryVerdict::Allow
    );

    // RenameKey checks both source and destination (parent + NewName), plus ancestors.
    assert_eq!(
        e.on_registry_rename(
            &write(
                2100,
                0,
                RegistryOperation::RenameKey,
                r"\REGISTRY\MACHINE\SOFTWARE\TempKey",
                ""
            ),
            "Palisade",
            5
        ),
        RegistryVerdict::Deny
    );
    assert_eq!(
        e.on_registry_rename(
            &write(
                2100,
                0,
                RegistryOperation::RenameKey,
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\TmpSvc",
                ""
            ),
            "PalisadeDriver",
            6
        ),
        RegistryVerdict::Deny
    );
    assert_eq!(
        e.on_registry_rename(
            &write(
                2100,
                0,
                RegistryOperation::RenameKey,
                r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services",
                ""
            ),
            "ServicesOld",
            7
        ),
        RegistryVerdict::Deny
    );
    assert_eq!(
        e.on_registry_rename(
            &write(
                2100,
                0,
                RegistryOperation::RenameKey,
                r"\REGISTRY\MACHINE\SOFTWARE\Vendor\Windows NT\CurrentVersion\Tmp",
                ""
            ),
            "Image File Execution Options",
            8
        ),
        RegistryVerdict::Report
    );

    // Unresolvable key name lookup fails closed for untrusted callers while allowing
    // System, trusted callers, break-glass, and disabled protection.
    assert_eq!(
        e.on_registry_unresolvable(2100, 0, RegistryOperation::SetValue, 9),
        RegistryVerdict::Deny
    );
    assert_eq!(
        e.on_registry_unresolvable(4, 0, RegistryOperation::SetValue, 10),
        RegistryVerdict::Allow
    );
    assert_eq!(
        e.on_registry_unresolvable(AGENT.0, AGENT.1, RegistryOperation::SetValue, 11),
        RegistryVerdict::Allow
    );
    e.break_glass(
        &BreakGlassMsg {
            abi_version: ABI_VERSION,
            active: 1,
            duration_ms: 10_000,
            reserved: 0,
            grant_id: 99,
        },
        12,
    );
    assert_eq!(
        e.on_registry_unresolvable(2100, 0, RegistryOperation::SetValue, 13),
        RegistryVerdict::Report
    );
}

#[test]
fn context_table_exhaustion_evicts_untagged_slots_for_protected_and_rule_matched_processes() {
    let mut e = engine();
    let mut cfg = CallbackConfigMsg::new();
    let target_img = file_id(99_000);
    assert!(cfg.push_rule(MemoryAccessRule {
        source: ProcessSelector::ANY,
        target: ProcessSelector::image(target_img),
        objects: RULE_OBJECT_PROCESS,
        rights_mask: access::PROCESS_VM_READ,
        action: MemoryAccessAction::Strip as u32,
        reserved: 0,
    }));
    assert!(e.apply_config(&cfg));

    // Fill all 64 slots with untrusted, untagged processes.
    for n in 0..64u32 {
        let pid = 10_000 + n * 4;
        start(&mut e, pid, u64::from(n + 1), 4, r"C:\untrusted.exe");
    }
    assert_eq!(e.contexts().len(), 64);

    // 1. E18 protect_process must evict an untagged slot and succeed.
    assert!(e.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: AGENT.0,
        start_key: AGENT.1,
        add_tags: PROCESS_TAG_PROTECTED | PROCESS_TAG_TRUSTED,
        remove_tags: 0,
    }));
    assert!(!taskkill(&mut e, 10_200, AGENT.0, 100));

    // 2. A newly started E14 image-ID rule target must also evict an untagged
    // non-rule-matched slot so its image_file_id is tracked and rules still strip.
    start(&mut e, 99_000, 99_000, 4, r"C:\browser.exe");
    assert!(e.contexts().get_instance(99_000, 99_000).is_some());
    let d = e.on_handle(
        &HandleOp {
            caller_pid: 10_200,
            caller_start_key: 0,
            duplicate_target_pid: 0,
            duplicate_target_start_key: 0,
            target_pid: 99_000,
            target_start_key: 99_000,
            thread_object: false,
            duplicate: false,
            kernel_handle: false,
            desired_access: access::PROCESS_VM_READ | access::PROCESS_QUERY_LIMITED_INFORMATION,
        },
        101,
    );
    assert_eq!(d.granted_access, access::PROCESS_QUERY_LIMITED_INFORMATION);

    // 3. Untrusted subsystem-tagged PIDs (`PROCESS_TAG_SUBSYSTEM` alone) must NOT
    // block `protect_process` from evicting a slot when the table is full.
    let mut subsys_full = engine();
    let mut msg = Box::new(ProcessCreateMsg::new(0, 0, 0, 0));
    for n in 0..64u32 {
        let pid = 30_000 + n * 4;
        let mut p = info(pid, u64::from(n + 1), 4, 4, r"/bin/sh");
        p.is_subsystem_process = true;
        if let CreateStep::AskAgent { request_id } = subsys_full.begin_process_create(&p, &mut msg)
        {
            let reply = VerdictReply::new(request_id, VerdictAction::Allow, 1, 1);
            assert!(
                subsys_full
                    .finish_process_create(pid, u64::from(n + 1), request_id, Some(&reply))
                    .allow
            );
        }
    }
    assert_eq!(subsys_full.contexts().len(), 64);
    assert!(subsys_full.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: AGENT.0,
        start_key: AGENT.1,
        add_tags: PROCESS_TAG_PROTECTED | PROCESS_TAG_TRUSTED,
        remove_tags: 0,
    }));
    assert!(!taskkill(&mut subsys_full, 30_200, AGENT.0, 200));

    // 4. When every slot is occupied by a protected/trusted process, protect_process
    // never evicts existing protected entries.
    let mut full_protected = engine();
    for n in 0..64u32 {
        assert!(full_protected.protect_process(&ProtectProcessMsg {
            abi_version: ABI_VERSION,
            pid: 20_000 + n * 4,
            start_key: u64::from(n + 1),
            add_tags: PROCESS_TAG_PROTECTED,
            remove_tags: 0,
        }));
    }
    assert!(!full_protected.protect_process(&ProtectProcessMsg {
        abi_version: ABI_VERSION,
        pid: 99_996,
        start_key: 999,
        add_tags: PROCESS_TAG_PROTECTED,
        remove_tags: 0,
    }));
    assert_eq!(full_protected.contexts().len(), 64);
}
