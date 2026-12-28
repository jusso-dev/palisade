#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::boxed::Box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::vec::Vec;

use palisade_core::driver_abi::{
    ABI_VERSION, AccessKind, DriverFailureMode, REPLY_FLAG_CACHEABLE, VerdictAction, VerdictReply,
    pack_abi_version,
};

use super::cache::{
    CacheLookup, CacheMissReason, DEFAULT_SECOND_LOOK_WINDOW_SECS, InvalidationReason,
    SecondLookReason, StreamKey, fnv1a_ascii_ci,
};
use super::callbacks::{
    AdsPolicy, BlockedExeUx, CallerIdentity, CleanupEvent, CreateEvent, DataExecPolicy,
    DecisionSource, FILE_EXECUTE, MinifilterConfig, MinifilterEngine, NameResolutionKind,
    NetworkExecutionPolicy, PAGE_EXECUTE_READ, PageProtection, RemovableExecutionPolicy,
    STATUS_ACCESS_DENIED, STATUS_SUCCESS, SectionSyncRequest, SectionSyncStep, SectionSyncType,
    SetInfoEvent, SetInfoKind, VolumeContext, VolumeKind, WriteEvent,
};
use super::exclusions::{
    ExclusionError, MAX_BREAK_GLASS_WINDOW_MS, POOL_FLAG_NON_PAGED_NX, POOL_TAG_CACHE,
    POOL_TAG_DRIVER, PROCESS_EXCLUSION_WARNING, PoolTagSpec, STATUS_FLT_DO_NOT_DETACH,
    TrustedAgentEntry, TrustedAgentList, UnloadDecision, UnloadDenyReason, UnloadPolicy,
    wildcard_match_ascii_ci,
};
use super::port::{
    AllowedClient, ClientCredentials, ConnectionError, DEFAULT_MAX_IN_FLIGHT,
    DEFAULT_VERDICT_TIMEOUT_MS, EnqueueOutcome, FallbackReason, LOCAL_SYSTEM_SID,
    PortSecurityPolicy, SignerLevel,
};

const AGENT_PATH: &str = r"\Device\HarddiskVolume3\Program Files\Palisade\palisade-agent.exe";
const AGENT_SIGNER_THUMB: [u8; 32] = [0x42; 32];
const AGENT_SHA256: [u8; 32] = [0x99; 32];
const FIXED_VOL: u64 = 0x1001;
const REMOVABLE_VOL: u64 = 0x2002;
const NETWORK_VOL: u64 = 0x3003;
const OPTICAL_VOL: u64 = 0x4004;
const VIRTUAL_VOL: u64 = 0x5005;

fn make_security_policy() -> PortSecurityPolicy {
    let mut policy = PortSecurityPolicy::new();
    policy.min_signer_level = SignerLevel::ProtectedSigner;
    assert!(policy.add_allowed_client(
        AllowedClient::new(AGENT_PATH, AGENT_SIGNER_THUMB, Some(AGENT_SHA256)).unwrap()
    ));
    policy
}

fn valid_agent_creds() -> ClientCredentials<'static> {
    ClientCredentials {
        pid: 900,
        start_key: 9001,
        caller_sid: LOCAL_SYSTEM_SID,
        port_acl_system_only: true,
        signer_level: SignerLevel::ProtectedSigner,
        signer_thumbprint: AGENT_SIGNER_THUMB,
        image_path: AGENT_PATH,
        image_sha256: Some(AGENT_SHA256),
        abi_version: ABI_VERSION,
    }
}

fn make_connected_engine(config: MinifilterConfig) -> Box<MinifilterEngine> {
    let mut engine = Box::new(MinifilterEngine::new(config, make_security_policy()));
    engine
        .port_mut()
        .connect(&valid_agent_creds(), 1_000)
        .unwrap();
    for (serial, kind) in [
        (FIXED_VOL, VolumeKind::Fixed),
        (REMOVABLE_VOL, VolumeKind::Removable),
        (NETWORK_VOL, VolumeKind::Network),
        (OPTICAL_VOL, VolumeKind::Optical),
        (VIRTUAL_VOL, VolumeKind::Virtual),
    ] {
        assert!(engine.on_instance_setup(VolumeContext {
            volume_serial: serial,
            volume_guid: [u8::try_from(serial & 0xff).unwrap(); 16],
            kind,
            supports_file_ids: kind != VolumeKind::Network,
            supports_usn: kind == VolumeKind::Fixed,
        }));
    }
    engine
}

fn standard_caller() -> CallerIdentity<'static> {
    CallerIdentity {
        pid: 4100,
        tid: 4104,
        parent_pid: 1200,
        start_key: 41_000,
        session_id: 1,
        integrity_level: 0x2000,
        token_elevation: 0,
        is_admin: false,
        is_system: false,
        user_sid: "S-1-5-21-1000-2000-3000-1001",
        process_image_file_id: [0x10; 16],
        process_image_path: r"\Device\HarddiskVolume3\Windows\explorer.exe",
        process_signer: Some("CN=OS Vendor"),
        creation_time: 133_800_000_000_000_000,
    }
}

fn make_request<'a>(
    volume_serial: u64,
    file_id: [u8; 16],
    access_kind: AccessKind,
    opened_path: &'a str,
    normalized_path: &'a str,
    stream_name: Option<&'a str>,
) -> SectionSyncRequest<'a> {
    SectionSyncRequest {
        volume_serial,
        volume_guid: [0x01; 16],
        file_id,
        usn_or_last_write: 100,
        opened_path,
        normalized_path,
        stream_name,
        sync_type: SectionSyncType::SyncTypeCreateSection,
        page_protection: PageProtection(PAGE_EXECUTE_READ),
        access_kind,
        is_signed_for_removable: false,
        is_os_signed_or_boot_cached: false,
        caller: standard_caller(),
    }
}

fn reply_for(
    request_id: u64,
    action: VerdictAction,
    generation: u64,
    ttl_secs: u32,
    rule_id: [u8; 16],
) -> VerdictReply {
    let mut r = VerdictReply::new(request_id, action, generation, 1);
    r.cache_ttl_secs = ttl_secs;
    r.rule_id = rule_id;
    r.flags = if ttl_secs > 0 {
        REPLY_FLAG_CACHEABLE
    } else {
        0
    };
    r
}

/// Simulates a kernel loader sequence: section sync gate runs BEFORE image entry point.
/// Only if section sync returns `STATUS_SUCCESS` does the simulated payload run and set `marker`.
fn simulate_launch_with_marker(
    engine: &mut MinifilterEngine,
    req: &SectionSyncRequest<'_>,
    now_ms: u64,
    agent_action: VerdictAction,
    marker_written: &AtomicBool,
) -> super::callbacks::SectionSyncDecision {
    let generation = engine.cache().policy_generation();
    let decision = engine.evaluate_section_sync(req, now_ms, |q| {
        Some((
            reply_for(q.request_id, agent_action, generation, 60, [0xde; 16]),
            Some([0xaa; 32]),
        ))
    });
    if decision.ntstatus == STATUS_SUCCESS {
        // Payload entry point executes only if section creation succeeded.
        marker_written.store(true, Ordering::SeqCst);
    }
    decision
}

#[test]
fn pre_execution_blocking_marker_never_written_exe_dll_sys_cpl_and_ux_modes() {
    for (access_kind, path) in [
        (
            AccessKind::ProcessImage,
            r"\Device\HarddiskVolume3\Temp\evil.exe",
        ),
        (
            AccessKind::Library,
            r"\Device\HarddiskVolume3\Temp\evil.dll",
        ),
        (
            AccessKind::Library,
            r"\Device\HarddiskVolume3\Temp\evil.cpl",
        ),
        (AccessKind::Driver, r"\Device\HarddiskVolume3\Temp\evil.sys"),
    ] {
        // Default UX: BlockedExeUx::Fail
        let mut engine = make_connected_engine(MinifilterConfig::default());
        let marker = AtomicBool::new(false);
        let req = make_request(FIXED_VOL, [0x01; 16], access_kind, path, path, None);

        let decision =
            simulate_launch_with_marker(&mut engine, &req, 2_000, VerdictAction::Deny, &marker);
        assert_eq!(decision.ntstatus, STATUS_ACCESS_DENIED);
        assert!(decision.is_blocked());
        assert_eq!(decision.verdict, VerdictAction::Deny);
        assert!(decision.notifier.is_none());
        assert!(
            !marker.load(Ordering::SeqCst),
            "pre-execution block failed: payload marker was written for {path}"
        );
    }

    // BlockedExeUx::MessageStub: still fails process creation with STATUS_ACCESS_DENIED,
    // does NOT redirect the image, and asks agent to launch notifier in caller's session.
    let cfg = MinifilterConfig {
        blocked_exe_ux: BlockedExeUx::MessageStub,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);
    let marker = AtomicBool::new(false);
    let path = r"\Device\HarddiskVolume3\Temp\blocked_app.exe";
    let req = make_request(
        FIXED_VOL,
        [0x02; 16],
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    let decision =
        simulate_launch_with_marker(&mut engine, &req, 2_500, VerdictAction::Deny, &marker);

    assert_eq!(decision.ntstatus, STATUS_ACCESS_DENIED);
    assert!(!marker.load(Ordering::SeqCst));
    let notifier = decision
        .notifier
        .expect("MessageStub must request user-session notifier");
    assert_eq!(notifier.session_id, 1);
    assert_eq!(notifier.pid, 4100);
    assert!(!notifier.redirected_image);
    assert_eq!(engine.metrics().notifier_requests_emitted, 1);

    // Non-executable or SyncTypeOther passes through without blocking.
    let mut non_exec = make_request(
        FIXED_VOL,
        [0x03; 16],
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    non_exec.page_protection = PageProtection(0x02); // PAGE_READONLY
    let pass = engine.on_pre_acquire_for_section_sync(&non_exec, 2_600);
    assert!(matches!(
        pass,
        SectionSyncStep::Decided(d) if d.ntstatus == STATUS_SUCCESS && d.source == DecisionSource::PassThrough
    ));

    let mut other_sync = make_request(
        FIXED_VOL,
        [0x03; 16],
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    other_sync.sync_type = SectionSyncType::SyncTypeOther;
    let pass2 = engine.on_pre_acquire_for_section_sync(&other_sync, 2_700);
    assert!(matches!(
        pass2,
        SectionSyncStep::Decided(d) if d.ntstatus == STATUS_SUCCESS && d.source == DecisionSource::PassThrough
    ));
}

#[test]
fn ads_execution_denied_by_default_and_isolated_from_default_stream_cache() {
    let mut engine = make_connected_engine(MinifilterConfig::default());
    let file_id = [0x0a; 16];
    let path = r"\Device\HarddiskVolume3\Users\alice\notes.txt";

    // Allow default stream and cache it.
    let default_req = make_request(
        FIXED_VOL,
        file_id,
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    let d1 = engine.evaluate_section_sync(&default_req, 2_000, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x11; 16]),
            None,
        ))
    });
    assert_eq!(d1.ntstatus, STATUS_SUCCESS);

    // Executing an ADS on the exact same file_id is blocked pre-execution by default!
    let marker = AtomicBool::new(false);
    let ads_req = make_request(
        FIXED_VOL,
        file_id,
        AccessKind::ProcessImage,
        path,
        path,
        Some("hidden.exe"),
    );
    let d2 =
        simulate_launch_with_marker(&mut engine, &ads_req, 2_100, VerdictAction::Allow, &marker);
    assert_eq!(d2.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d2.source, DecisionSource::AdsBlocked);
    assert!(!marker.load(Ordering::SeqCst));
    assert_eq!(engine.metrics().ads_blocked, 1);

    // Even when AdsPolicy::Evaluate is selected, ADS does NOT hit the default stream's cache!
    let mut cfg = *engine.config();
    cfg.ads_policy = AdsPolicy::Evaluate;
    engine.set_config(cfg);
    let mut agent_called = false;
    let d3 = engine.evaluate_section_sync(&ads_req, 2_200, |q| {
        agent_called = true;
        assert!(q.is_ads);
        assert_eq!(q.stream_name(), Some("hidden.exe"));
        Some((
            reply_for(q.request_id, VerdictAction::Deny, 1, 60, [0x22; 16]),
            None,
        ))
    });
    assert!(agent_called);
    assert_eq!(d3.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d3.source, DecisionSource::AgentVerdict);
}

#[test]
fn cache_hit_lazy_normalization_and_all_invalidation_paths() {
    let mut engine = make_connected_engine(MinifilterConfig::default());
    let file_id = [0x0b; 16];
    let opened = r"\Device\HarddiskVolume3\PROGRA~1\App\tool.exe";
    let normalized = r"\Device\HarddiskVolume3\Program Files\App\tool.exe";
    let mut req = make_request(
        FIXED_VOL,
        file_id,
        AccessKind::ProcessImage,
        opened,
        normalized,
        None,
    );

    // 1. Cold miss -> lazy Normalized name resolution, populates cache.
    let mut agent_calls = 0u32;
    let d1 = engine.evaluate_section_sync(&req, 2_000, |q| {
        agent_calls += 1;
        assert_eq!(q.name_resolution, NameResolutionKind::Normalized);
        assert_eq!(q.normalized_path(), normalized);
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            Some([0x55; 32]),
        ))
    });
    assert_eq!(d1.ntstatus, STATUS_SUCCESS);
    assert_eq!(d1.name_resolution, NameResolutionKind::Normalized);
    assert_eq!(agent_calls, 1);
    assert_eq!(engine.metrics().normalized_name_queries, 1);

    // 2. Warm hit -> fast Opened name resolution, zero agent calls!
    let d2 = engine.evaluate_section_sync(&req, 3_000, |_| {
        agent_calls += 1;
        None
    });
    assert_eq!(d2.ntstatus, STATUS_SUCCESS);
    assert_eq!(d2.source, DecisionSource::CacheHit);
    assert_eq!(d2.name_resolution, NameResolutionKind::Opened);
    assert_eq!(agent_calls, 1);
    assert_eq!(engine.cache().stats().hits, 1);

    // 3. IRP_MJ_WRITE invalidates cache, wipes cached hash, and tracks origin/owner.
    let removed = engine.on_write(WriteEvent {
        volume_serial: FIXED_VOL,
        file_id,
        writer_pid: 7777,
        owner_sid: "S-1-5-21-999-1001",
        now_ms: 4_000,
    });
    assert_eq!(removed, 1);
    let origin = engine.cache().latest_origin(FIXED_VOL, file_id).unwrap();
    assert_eq!(origin.origin_pid, 7777);
    assert_eq!(origin.owner_sid_hash, fnv1a_ascii_ci("S-1-5-21-999-1001"));

    // Next execution must be a miss (and cached_sha256 must be None after write!).
    let _ = engine.evaluate_section_sync(&req, 4_500, |q| {
        agent_calls += 1;
        assert!(q.cached_sha256.is_none());
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            Some([0x66; 32]),
        ))
    });
    assert_eq!(agent_calls, 2);

    // 4. Rename invalidation.
    assert_eq!(
        engine.on_set_information(SetInfoEvent {
            volume_serial: FIXED_VOL,
            file_id,
            kind: SetInfoKind::Rename,
        }),
        1
    );
    assert_eq!(engine.cache().stats().invalidations_rename, 1);

    // Re-populate, then HardLink invalidation.
    let _ = engine.evaluate_section_sync(&req, 5_000, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            None,
        ))
    });
    assert_eq!(
        engine.on_set_information(SetInfoEvent {
            volume_serial: FIXED_VOL,
            file_id,
            kind: SetInfoKind::HardLink,
        }),
        1
    );
    assert_eq!(engine.cache().stats().invalidations_link, 1);

    // Re-populate, then Disposition invalidation.
    let _ = engine.evaluate_section_sync(&req, 5_500, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            None,
        ))
    });
    assert_eq!(
        engine.on_set_information(SetInfoEvent {
            volume_serial: FIXED_VOL,
            file_id,
            kind: SetInfoKind::Disposition,
        }),
        1
    );
    assert_eq!(engine.cache().stats().invalidations_disposition, 1);

    // Re-populate, then Cleanup after write invalidation.
    let _ = engine.evaluate_section_sync(&req, 6_000, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            None,
        ))
    });
    assert_eq!(
        engine.on_cleanup(CleanupEvent {
            volume_serial: FIXED_VOL,
            file_id,
            was_written: false,
            pid: 8888,
            owner_sid: "S-1-5-21-999-1002",
            now_ms: 6_100,
        }),
        0
    );
    assert_eq!(
        engine.on_cleanup(CleanupEvent {
            volume_serial: FIXED_VOL,
            file_id,
            was_written: true,
            pid: 8888,
            owner_sid: "S-1-5-21-999-1002",
            now_ms: 6_200,
        }),
        1
    );
    assert_eq!(engine.cache().stats().invalidations_cleanup, 1);

    // Re-populate, then USN change invalidates on lookup.
    let _ = engine.evaluate_section_sync(&req, 7_000, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            None,
        ))
    });
    req.usn_or_last_write = 101;
    let mut usn_miss_called = false;
    let _ = engine.evaluate_section_sync(&req, 7_500, |q| {
        usn_miss_called = true;
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 5, [0x33; 16]),
            None,
        ))
    });
    assert!(usn_miss_called);
    assert_eq!(engine.cache().stats().invalidations_usn, 1);

    // TTL expiry (5s TTL cached at 7_500 -> expired at 13_000).
    let mut ttl_miss_called = false;
    let _ = engine.evaluate_section_sync(&req, 13_000, |q| {
        ttl_miss_called = true;
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 60, [0x33; 16]),
            None,
        ))
    });
    assert!(ttl_miss_called);
    assert_eq!(engine.cache().stats().invalidations_ttl, 1);
}

#[test]
fn second_look_reevaluation_on_generation_change_and_update_in_progress() {
    assert_eq!(DEFAULT_SECOND_LOOK_WINDOW_SECS, 10);
    let mut engine = make_connected_engine(MinifilterConfig::default());
    let file_id = [0x0c; 16];
    let path = r"\Device\HarddiskVolume3\Apps\tool.exe";
    let req = make_request(
        FIXED_VOL,
        file_id,
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    let digest = [0xee; 32];

    // Cache an Allow at generation 1 with cached SHA-256.
    let d1 = engine.evaluate_section_sync(&req, 10_000, |q| {
        assert!(!q.second_look);
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x01; 16]),
            Some(digest),
        ))
    });
    assert_eq!(d1.ntstatus, STATUS_SUCCESS);

    // While a policy update is in progress, lookup forces a Second Look preserving cached_sha256.
    engine.begin_policy_update(12_000);
    let mut saw_update_second_look = false;
    let d_in_prog = engine.evaluate_section_sync(&req, 12_500, |q| {
        saw_update_second_look = q.second_look;
        assert_eq!(q.cached_sha256, Some(digest));
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x01; 16]),
            Some(digest),
        ))
    });
    assert!(saw_update_second_look);
    assert!(d_in_prog.second_look);

    // Policy update finishes and bumps generation to 2 at t = 15_000 (10s window -> up to 25_000).
    engine.end_policy_update(2, 15_000);

    // At t = 20_000 (within 10s window), Second Look re-evaluates and now denies!
    let mut saw_gen_second_look = false;
    let d2 = engine.evaluate_section_sync(&req, 20_000, |q| {
        saw_gen_second_look = q.second_look;
        assert_eq!(q.cached_sha256, Some(digest));
        Some((
            reply_for(q.request_id, VerdictAction::Deny, 2, 300, [0x02; 16]),
            Some(digest),
        ))
    });
    assert!(saw_gen_second_look);
    assert!(d2.second_look);
    assert_eq!(d2.ntstatus, STATUS_ACCESS_DENIED);

    // Subsequent call at t = 21_000 hits cached Deny at generation 2 without waking agent!
    let d3 = engine.evaluate_section_sync(&req, 21_000, |_| {
        panic!("agent must not be called after second-look cache refresh");
    });
    assert_eq!(d3.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d3.source, DecisionSource::CacheHit);

    // Another file cached at generation 2, then generation bumps to 3 at t = 30_000;
    // accessing at t = 45_000 (> 10s window) is a full cache miss (not second-look).
    engine.on_policy_generation_change(3, 30_000);
    let mut past_window_second_look = true;
    let _ = engine.evaluate_section_sync(&req, 45_000, |q| {
        past_window_second_look = q.second_look;
        assert!(q.cached_sha256.is_none());
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 3, 300, [0x03; 16]),
            None,
        ))
    });
    assert!(!past_window_second_look);
    assert_eq!(engine.cache().stats().invalidations_generation, 1);
}

#[test]
fn port_security_agent_crash_fail_safe_fail_secure_timeout_and_reconnect_recovery() {
    assert_eq!(DEFAULT_VERDICT_TIMEOUT_MS, 5_000);

    let mut engine = Box::new(MinifilterEngine::<128, 256>::new(
        MinifilterConfig::default(),
        make_security_policy(),
    ));

    // Reject non-SYSTEM ACL.
    let mut bad = valid_agent_creds();
    bad.port_acl_system_only = false;
    assert_eq!(
        engine.port_mut().connect(&bad, 100),
        Err(ConnectionError::AclNotSystemOnly)
    );

    // Reject non-SYSTEM caller SID.
    let mut bad = valid_agent_creds();
    bad.caller_sid = "S-1-5-21-1000-2000-3000-500";
    assert_eq!(
        engine.port_mut().connect(&bad, 100),
        Err(ConnectionError::CallerNotSystem)
    );

    // Reject insufficient signer level.
    let mut bad = valid_agent_creds();
    bad.signer_level = SignerLevel::Authenticode;
    assert_eq!(
        engine.port_mut().connect(&bad, 100),
        Err(ConnectionError::InsufficientSignerLevel)
    );

    // Reject unlisted client binary.
    let mut bad = valid_agent_creds();
    bad.image_path = r"\Device\HarddiskVolume3\Temp\impostor.exe";
    assert_eq!(
        engine.port_mut().connect(&bad, 100),
        Err(ConnectionError::ClientNotAllowed)
    );

    // Reject major ABI mismatch.
    let mut bad = valid_agent_creds();
    bad.abi_version = pack_abi_version(2, 0);
    assert!(matches!(
        engine.port_mut().connect(&bad, 100),
        Err(ConnectionError::AbiIncompatible(_))
    ));

    // Accept N-1 minor ABI (1.0 with driver 1.1).
    let mut n_minus_1 = valid_agent_creds();
    n_minus_1.abi_version = pack_abi_version(1, 0);
    assert!(engine.port_mut().connect(&n_minus_1, 200).is_ok());

    // Single-connection enforcement: second client rejected while active.
    assert_eq!(
        engine.port_mut().connect(&valid_agent_creds(), 250),
        Err(ConnectionError::AlreadyConnected)
    );

    // Enqueue one pending request, then simulate agent crash!
    let path = r"\Device\HarddiskVolume3\Apps\unknown.exe";
    let req = make_request(
        FIXED_VOL,
        [0x0d; 16],
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    let step = engine.on_pre_acquire_for_section_sync(&req, 1_000);
    assert!(matches!(step, SectionSyncStep::AskAgent(_)));
    assert_eq!(engine.port().in_flight_count(), 1);

    let drained = engine.port_mut().on_disconnect();
    assert_eq!(drained, 1);
    assert!(!engine.port().is_connected());
    assert_eq!(engine.port().in_flight_count(), 0);

    // While disconnected under FailSafe -> AuditAllow.
    let d_fail_safe = engine.evaluate_section_sync(&req, 2_000, |_| panic!("disconnected"));
    assert_eq!(d_fail_safe.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_fail_safe.verdict, VerdictAction::AuditAllow);
    assert_eq!(
        d_fail_safe.source,
        DecisionSource::Fallback(FallbackReason::AgentDisconnected)
    );

    // Switch to FailSecure: unverified image is Denied, OS-signed/boot-cached is Allowed!
    let mut cfg = *engine.config();
    cfg.failure_mode = DriverFailureMode::FailSecure;
    engine.set_config(cfg);

    let d_fail_sec_deny = engine.evaluate_section_sync(&req, 3_000, |_| panic!("disconnected"));
    assert_eq!(d_fail_sec_deny.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d_fail_sec_deny.verdict, VerdictAction::Deny);

    let mut os_req = req;
    os_req.is_os_signed_or_boot_cached = true;
    let d_fail_sec_allow = engine.evaluate_section_sync(&os_req, 3_100, |_| panic!("disconnected"));
    assert_eq!(d_fail_sec_allow.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_fail_sec_allow.verdict, VerdictAction::Allow);

    // Agent reconnects -> automatic recovery!
    assert!(
        engine
            .port_mut()
            .connect(&valid_agent_creds(), 4_000)
            .is_ok()
    );
    assert_eq!(engine.port().metrics().reconnects, 1);

    // Live verdict works immediately after reconnect.
    let d_live = engine.evaluate_section_sync(&req, 4_500, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 0, [0x44; 16]),
            None,
        ))
    });
    assert_eq!(d_live.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_live.source, DecisionSource::AgentVerdict);

    // 5-second timeout while connected under FailSecure denies unverified image.
    let d_timeout = engine.evaluate_section_sync(&req, 5_000, |_| None);
    assert_eq!(d_timeout.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(
        d_timeout.source,
        DecisionSource::Fallback(FallbackReason::Timeout)
    );
    assert_eq!(engine.port().metrics().timeouts_total, 1);

    // Batch poll_timeouts check.
    let s1 = engine.on_pre_acquire_for_section_sync(&req, 20_000);
    assert!(matches!(s1, SectionSyncStep::AskAgent(_)));
    assert_eq!(engine.poll_timeouts(24_999).timed_out_count, 0);
    let batch = engine.poll_timeouts(25_000);
    assert_eq!(batch.timed_out_count, 1);
    assert_eq!(batch.fail_secure_denies, 1);
}

#[test]
fn backpressure_at_over_256_in_flight_requests() {
    assert_eq!(DEFAULT_MAX_IN_FLIGHT, 256);
    let cfg = MinifilterConfig {
        failure_mode: DriverFailureMode::FailSecure,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);
    let mut queued_ids = Vec::with_capacity(DEFAULT_MAX_IN_FLIGHT);

    for i in 0..DEFAULT_MAX_IN_FLIGHT {
        let mut fid = [0u8; 16];
        fid[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        let outcome = engine.port_mut().enqueue_verdict(
            FIXED_VOL,
            fid,
            0,
            1,
            false,
            false,
            1,
            4000,
            AccessKind::ProcessImage,
            10_000,
        );
        match outcome {
            EnqueueOutcome::Queued { request_id } => queued_ids.push(request_id),
            EnqueueOutcome::Fallback(fb) => panic!("slot {i} unexpectedly fell back: {fb:?}"),
        }
    }
    assert_eq!(engine.port().in_flight_count(), 256);
    assert_eq!(engine.port().metrics().max_in_flight_observed, 256);

    // 257th request triggers back-pressure cleanly!
    let overflow = engine.port_mut().enqueue_verdict(
        FIXED_VOL,
        [0xff; 16],
        0,
        1,
        false,
        false,
        1,
        4000,
        AccessKind::ProcessImage,
        10_000,
    );
    match overflow {
        EnqueueOutcome::Fallback(fb) => {
            assert_eq!(fb.reason, FallbackReason::BackPressure);
            assert_eq!(fb.action, VerdictAction::Deny);
        }
        EnqueueOutcome::Queued { .. } => panic!("257th request must hit back-pressure"),
    }
    assert_eq!(engine.port().metrics().backpressure_rejections, 1);

    // Complete one in-flight request -> slot immediately reopens.
    let first_id = queued_ids[0];
    let done = engine.port_mut().complete_reply(&reply_for(
        first_id,
        VerdictAction::Allow,
        1,
        60,
        [0; 16],
    ));
    assert!(done.is_some());
    assert_eq!(engine.port().in_flight_count(), 255);

    let reused = engine.port_mut().enqueue_verdict(
        FIXED_VOL,
        [0xfe; 16],
        0,
        1,
        false,
        false,
        1,
        4000,
        AccessKind::ProcessImage,
        10_001,
    );
    assert!(matches!(reused, EnqueueOutcome::Queued { .. }));
    assert_eq!(engine.port().in_flight_count(), 256);
}

#[test]
fn volume_policies_data_exec_create_intent_no_admin_exemption_exclusions_and_unload_guard() {
    let mut cfg = MinifilterConfig {
        network_execution: NetworkExecutionPolicy::DenyAll,
        removable_execution: RemovableExecutionPolicy::SignatureRulesOnly,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);

    // VolumeTable tracks all 5 volume kinds and supports teardown.
    assert_eq!(engine.volumes().len(), 5);
    assert_eq!(
        engine.volumes().get(OPTICAL_VOL).unwrap().kind,
        VolumeKind::Optical
    );
    assert_eq!(
        engine.volumes().get(VIRTUAL_VOL).unwrap().kind,
        VolumeKind::Virtual
    );
    assert!(engine.on_instance_teardown(VIRTUAL_VOL));
    assert_eq!(engine.volumes().len(), 4);

    // IRP_MJ_CREATE execute-intent tracking.
    let fid = [0x12; 16];
    assert!(engine.on_post_create(CreateEvent {
        volume_serial: FIXED_VOL,
        file_id: fid,
        desired_access: FILE_EXECUTE,
        pid: 4100,
        session_id: 1,
        user_sid: "S-1-5-21-1000-2000-3000-1001",
        now_ms: 1_500,
    }));
    assert!(engine.has_execute_intent(FIXED_VOL, fid, 4100));
    assert_eq!(engine.metrics().execute_intent_opens, 1);

    // Network DenyAll blocks pre-execution.
    let net_req = make_request(
        NETWORK_VOL,
        [0x13; 16],
        AccessKind::ProcessImage,
        r"\Device\Mup\fileserver\share\run.exe",
        r"\Device\Mup\fileserver\share\run.exe",
        None,
    );
    let d_net = engine.evaluate_section_sync(&net_req, 2_000, |_| panic!("must deny in kernel"));
    assert_eq!(d_net.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d_net.source, DecisionSource::NetworkDenied);

    // Removable SignatureRulesOnly denies unsigned, forwards signed with flag set.
    let mut rem_req = make_request(
        REMOVABLE_VOL,
        [0x14; 16],
        AccessKind::ProcessImage,
        r"\Device\HarddiskVolume9\usb_tool.exe",
        r"\Device\HarddiskVolume9\usb_tool.exe",
        None,
    );
    rem_req.is_signed_for_removable = false;
    let d_rem_unsigned =
        engine.evaluate_section_sync(&rem_req, 2_100, |_| panic!("unsigned denied"));
    assert_eq!(d_rem_unsigned.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(
        d_rem_unsigned.source,
        DecisionSource::RemovableUnsignedDenied
    );

    rem_req.is_signed_for_removable = true;
    let mut saw_sig_only = false;
    let d_rem_signed = engine.evaluate_section_sync(&rem_req, 2_200, |q| {
        saw_sig_only = q.removable_signature_only;
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 0, [0; 16]),
            None,
        ))
    });
    assert!(saw_sig_only);
    assert_eq!(d_rem_signed.ntstatus, STATUS_SUCCESS);

    // Removable DenyAll blocks even signed binaries.
    cfg.removable_execution = RemovableExecutionPolicy::DenyAll;
    engine.set_config(cfg);
    let d_rem_all = engine.evaluate_section_sync(&rem_req, 2_300, |_| panic!("deny all"));
    assert_eq!(d_rem_all.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d_rem_all.source, DecisionSource::RemovableDenied);

    // Unregistered (unknown) volumes fail closed under restrictive network/removable policies
    // instead of silently falling back to VolumeKind::Fixed.
    let unk_req = make_request(
        0xDEAD_BEEF,
        [0x15; 16],
        AccessKind::ProcessImage,
        r"\Device\HarddiskVolume99\untracked.exe",
        r"\Device\HarddiskVolume99\untracked.exe",
        None,
    );
    let d_unk = engine.evaluate_section_sync(&unk_req, 2_350, |_| panic!("must fail closed"));
    assert_eq!(d_unk.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d_unk.source, DecisionSource::NetworkDenied);

    // Incompatible major ABI version on a VerdictReply is rejected and does not complete
    // the pending in-flight request.
    let abi_req = make_request(
        FIXED_VOL,
        [0x17; 16],
        AccessKind::ProcessImage,
        r"\Device\HarddiskVolume3\Temp\abi_check.exe",
        r"\Device\HarddiskVolume3\Temp\abi_check.exe",
        None,
    );
    let SectionSyncStep::AskAgent(q) = engine.on_pre_acquire_for_section_sync(&abi_req, 2_360)
    else {
        panic!("expected AskAgent");
    };
    let mut bad_reply = reply_for(q.request_id, VerdictAction::Allow, 1, 0, [0; 16]);
    bad_reply.abi_version = pack_abi_version(9, 0);
    assert!(
        engine
            .complete_agent_verdict(&bad_reply, None, 2_361)
            .is_none()
    );
    assert_eq!(engine.port().in_flight_count(), 1);
    let good_reply = reply_for(q.request_id, VerdictAction::Allow, 1, 0, [0; 16]);
    assert!(
        engine
            .complete_agent_verdict(&good_reply, None, 2_362)
            .is_some()
    );
    assert_eq!(engine.port().in_flight_count(), 0);

    // DataExec is audited by default, blocked when Enforce.
    let data_req = make_request(
        FIXED_VOL,
        [0x15; 16],
        AccessKind::DataExec,
        r"\Device\HarddiskVolume3\Temp\jit.bin",
        r"\Device\HarddiskVolume3\Temp\jit.bin",
        None,
    );
    let d_data_audit =
        engine.evaluate_section_sync(&data_req, 2_400, |_| panic!("audited in kernel"));
    assert_eq!(d_data_audit.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_data_audit.verdict, VerdictAction::AuditAllow);
    assert_eq!(d_data_audit.source, DecisionSource::DataExecAudited);
    assert_eq!(engine.metrics().data_exec_audited, 1);

    cfg.data_exec_policy = DataExecPolicy::Enforce;
    engine.set_config(cfg);
    let d_data_deny = engine.evaluate_section_sync(&data_req, 2_500, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Deny, 1, 0, [0; 16]),
            None,
        ))
    });
    assert_eq!(d_data_deny.ntstatus, STATUS_ACCESS_DENIED);

    // NO implicit admin or SYSTEM exemption!
    let mut sys_req = make_request(
        FIXED_VOL,
        [0x16; 16],
        AccessKind::ProcessImage,
        r"\Device\HarddiskVolume3\Temp\admin_tool.exe",
        r"\Device\HarddiskVolume3\Temp\admin_tool.exe",
        None,
    );
    sys_req.caller.is_admin = true;
    sys_req.caller.is_system = true;
    sys_req.caller.integrity_level = 0x4000;
    sys_req.caller.user_sid = LOCAL_SYSTEM_SID;

    let d_sys_denied = engine.evaluate_section_sync(&sys_req, 2_600, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Deny, 1, 0, [0; 16]),
            None,
        ))
    });
    assert_eq!(
        d_sys_denied.ntstatus, STATUS_ACCESS_DENIED,
        "admin/SYSTEM must NOT be implicitly exempted"
    );

    // Explicit TrustedAgentList allows the registered agent process.
    let agent_entry = TrustedAgentEntry::new(
        sys_req.caller.pid,
        sys_req.caller.start_key,
        sys_req.caller.process_image_file_id,
        "CN=OS Vendor",
    )
    .unwrap();
    assert!(engine.trusted_agents_mut().add(agent_entry));
    let d_trusted = engine.evaluate_section_sync(&sys_req, 2_700, |_| panic!("trusted agent"));
    assert_eq!(d_trusted.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_trusted.source, DecisionSource::TrustedAgent);
    engine.trusted_agents_mut().clear();

    // Break-glass allows within clamped window, then stops after expiry.
    engine
        .break_glass_mut()
        .activate(3_000, MAX_BREAK_GLASS_WINDOW_MS + 60_000);
    let d_bg = engine.evaluate_section_sync(&sys_req, 3_500, |_| panic!("break-glass active"));
    assert_eq!(d_bg.source, DecisionSource::BreakGlass);
    let d_after_bg =
        engine.evaluate_section_sync(&sys_req, 3_000 + MAX_BREAK_GLASS_WINDOW_MS, |q| {
            Some((
                reply_for(q.request_id, VerdictAction::Deny, 1, 0, [0; 16]),
                None,
            ))
        });
    assert_eq!(d_after_bg.ntstatus, STATUS_ACCESS_DENIED);

    // Exclusions validation & audited prominent warning.
    assert_eq!(
        engine
            .exclusions_mut()
            .add_process_exclusion(r"\Device\HarddiskVolume3\Tools\*.exe", ""),
        Err(ExclusionError::MissingSigner)
    );
    assert_eq!(
        engine
            .exclusions_mut()
            .add_path_interop_exclusion(r"\Device\HarddiskVolume3\Backup\*", "   "),
        Err(ExclusionError::MissingJustification)
    );

    let reg = engine
        .exclusions_mut()
        .add_process_exclusion(r"\Device\HarddiskVolume3\Windows\expl*.exe", "CN=OS Vendor")
        .unwrap();
    assert_eq!(reg.warning, PROCESS_EXCLUSION_WARNING);
    assert!(wildcard_match_ascii_ci(r"C:\App\*.exe", r"c:\app\TOOL.EXE"));

    let d_proc_excl =
        engine.evaluate_section_sync(&sys_req, 3_000 + MAX_BREAK_GLASS_WINDOW_MS + 1, |_| {
            panic!("process exclusion should short-circuit with audited warning");
        });
    assert_eq!(d_proc_excl.ntstatus, STATUS_SUCCESS);
    assert_eq!(d_proc_excl.verdict, VerdictAction::AuditAllow);
    assert_eq!(
        d_proc_excl.exclusion_warning,
        Some(PROCESS_EXCLUSION_WARNING)
    );
    assert!(matches!(
        d_proc_excl.source,
        DecisionSource::ProcessExclusion { .. }
    ));

    // Path interop exclusion with justification.
    let mut engine2 = make_connected_engine(MinifilterConfig::default());
    let interop_id = engine2
        .exclusions_mut()
        .add_path_interop_exclusion(
            r"\Device\HarddiskVolume3\InteropCache\*",
            "Legacy backup filter deadlock workaround (ticket #4201)",
        )
        .unwrap();
    let interop_req = make_request(
        FIXED_VOL,
        [0x19; 16],
        AccessKind::Library,
        r"\Device\HarddiskVolume3\InteropCache\helper.dll",
        r"\Device\HarddiskVolume3\InteropCache\helper.dll",
        None,
    );
    let d_interop = engine2.evaluate_section_sync(&interop_req, 1_500, |_| panic!("path interop"));
    assert_eq!(d_interop.ntstatus, STATUS_SUCCESS);
    assert_eq!(
        d_interop.source,
        DecisionSource::PathInteropExclusion {
            exclusion_id: interop_id
        }
    );

    // NX pool tags & dev-only unload guard.
    assert_eq!(PoolTagSpec::DRIVER.tag, POOL_TAG_DRIVER);
    assert_eq!(PoolTagSpec::CACHE.tag, POOL_TAG_CACHE);
    assert_eq!(PoolTagSpec::DRIVER.pool_flags, POOL_FLAG_NON_PAGED_NX);
    const {
        assert!(PoolTagSpec::DRIVER.non_executable);
        assert!(PoolTagSpec::CACHE.non_executable);
    }

    let prod_policy = UnloadPolicy {
        allow_unload_dev_only: false,
    };
    assert_eq!(
        prod_policy.evaluate(false, false),
        UnloadDecision::Deny {
            reason: UnloadDenyReason::ProductionBuildProtected,
            ntstatus: STATUS_FLT_DO_NOT_DETACH,
        }
    );
    assert_eq!(
        prod_policy.evaluate(true, false),
        UnloadDecision::Deny {
            reason: UnloadDenyReason::DevUnloadDisabled,
            ntstatus: STATUS_FLT_DO_NOT_DETACH,
        }
    );
    assert_eq!(prod_policy.evaluate(false, true), UnloadDecision::Allow);

    let dev_policy = UnloadPolicy {
        allow_unload_dev_only: true,
    };
    assert_eq!(
        dev_policy.evaluate(false, false),
        UnloadDecision::Deny {
            reason: UnloadDenyReason::ProductionBuildProtected,
            ntstatus: STATUS_FLT_DO_NOT_DETACH,
        }
    );
    assert_eq!(dev_policy.evaluate(true, false), UnloadDecision::Allow);

    // StreamKey sanity: default stream vs ADS never collide.
    let k_default = StreamKey::new(FIXED_VOL, [0x01; 16], None);
    let k_data = StreamKey::new(FIXED_VOL, [0x01; 16], Some("$DATA"));
    let k_ads = StreamKey::new(FIXED_VOL, [0x01; 16], Some("payload.exe"));
    assert_eq!(k_default, k_data);
    assert_ne!(k_default, k_ads);
    let _ = InvalidationReason::ManualFlush;
}

#[test]
fn stress_check_10k_mixed_events() {
    let cfg = MinifilterConfig {
        network_execution: NetworkExecutionPolicy::DenyAll,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);

    let mut allowed = 0u64;
    let mut blocked = 0u64;

    for i in 0u64..10_000 {
        let now_ms = 10_000 + i * 2;
        let bucket = i % 64; // 64 working-set files -> mix of hits, misses, invalidations
        let mut fid = [0u8; 16];
        fid[0..8].copy_from_slice(&bucket.to_le_bytes());

        match i % 20 {
            0 => {
                // Periodic write invalidation
                let _ = engine.on_write(WriteEvent {
                    volume_serial: FIXED_VOL,
                    file_id: fid,
                    writer_pid: 5000,
                    owner_sid: "S-1-5-21-1-2-3-1001",
                    now_ms,
                });
            }
            1 => {
                // Periodic rename invalidation
                let _ = engine.on_set_information(SetInfoEvent {
                    volume_serial: FIXED_VOL,
                    file_id: fid,
                    kind: SetInfoKind::Rename,
                });
            }
            2 => {
                // Periodic ADS attempt (blocked by default)
                let req = make_request(
                    FIXED_VOL,
                    fid,
                    AccessKind::ProcessImage,
                    r"\Device\HarddiskVolume3\Temp\doc.txt",
                    r"\Device\HarddiskVolume3\Temp\doc.txt",
                    Some("evil.exe"),
                );
                let d = engine.evaluate_section_sync(&req, now_ms, |_| None);
                assert_eq!(d.ntstatus, STATUS_ACCESS_DENIED);
                blocked += 1;
            }
            3 => {
                // Periodic network execution (blocked by DenyAll)
                let req = make_request(
                    NETWORK_VOL,
                    fid,
                    AccessKind::ProcessImage,
                    r"\Device\Mup\srv\share\a.exe",
                    r"\Device\Mup\srv\share\a.exe",
                    None,
                );
                let d = engine.evaluate_section_sync(&req, now_ms, |_| None);
                assert_eq!(d.ntstatus, STATUS_ACCESS_DENIED);
                blocked += 1;
            }
            _ => {
                // Every 2,000 events bump policy generation to exercise Second Look.
                if i > 0 && i % 2_000 == 4 {
                    let next_gen = engine.cache().policy_generation() + 1;
                    engine.on_policy_generation_change(next_gen, now_ms);
                }

                let req = make_request(
                    FIXED_VOL,
                    fid,
                    if i % 3 == 0 {
                        AccessKind::Library
                    } else {
                        AccessKind::ProcessImage
                    },
                    r"\Device\HarddiskVolume3\Apps\bin.exe",
                    r"\Device\HarddiskVolume3\Apps\bin.exe",
                    None,
                );
                let generation = engine.cache().policy_generation();
                let verdict = if bucket % 16 == 0 {
                    VerdictAction::Deny
                } else {
                    VerdictAction::Allow
                };
                let d = engine.evaluate_section_sync(&req, now_ms, |q| {
                    Some((
                        reply_for(q.request_id, verdict, generation, 120, [0x5a; 16]),
                        Some([0xbc; 32]),
                    ))
                });
                if d.is_blocked() {
                    blocked += 1;
                } else {
                    allowed += 1;
                }
            }
        }
    }

    assert_eq!(engine.port().in_flight_count(), 0);
    assert!(engine.cache().len() <= 512);
    assert_eq!(engine.metrics().blocked_total, blocked);
    assert_eq!(engine.metrics().allowed_total, allowed);
    assert!(
        engine.cache().stats().hits > 5_000,
        "expected high cache hit rate"
    );
    assert!(
        engine.cache().stats().second_looks > 0,
        "expected second-look re-evaluations"
    );
    assert!(engine.metrics().ads_blocked == 500);
    assert!(engine.metrics().network_denied == 500);
}

#[test]
fn set_config_propagates_verdict_timeout_and_second_look_window() {
    let mut cfg = MinifilterConfig {
        failure_mode: DriverFailureMode::FailSecure,
        verdict_timeout_ms: 5_000,
        second_look_window_secs: 10,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);
    assert_eq!(engine.port().verdict_timeout_ms(), 5_000);
    assert_eq!(engine.cache().second_look_window_ms(), 10_000);

    // Update timeout and second-look window via set_config.
    cfg.failure_mode = DriverFailureMode::FailSafe;
    cfg.verdict_timeout_ms = 1_500;
    cfg.second_look_window_secs = 30;
    engine.set_config(cfg);

    assert_eq!(engine.port().failure_mode(), DriverFailureMode::FailSafe);
    assert_eq!(engine.port().verdict_timeout_ms(), 1_500);
    assert_eq!(engine.cache().second_look_window_ms(), 30_000);

    // Verify the updated verdict_timeout_ms actually governs port timeouts.
    let req = make_request(
        FIXED_VOL,
        [0x77; 16],
        AccessKind::ProcessImage,
        r"\Device\HarddiskVolume3\Apps\slow.exe",
        r"\Device\HarddiskVolume3\Apps\slow.exe",
        None,
    );
    let SectionSyncStep::AskAgent(q) = engine.on_pre_acquire_for_section_sync(&req, 10_000) else {
        panic!("expected AskAgent");
    };
    assert_eq!(engine.poll_timeouts(11_499).timed_out_count, 0);
    assert_eq!(engine.port().in_flight_count(), 1);
    let batch = engine.poll_timeouts(11_500);
    assert_eq!(batch.timed_out_count, 1);
    assert_eq!(batch.fail_safe_allows, 1);
    assert_eq!(engine.port().in_flight_count(), 0);
    let _ = q.request_id;

    // Populate cache at generation 1, then advance to generation 2 at t = 20_000.
    // With the updated 30s window, t = 45_000 (25s later) must still trigger SecondLook
    // rather than expiring at the old 10s window.
    let d = engine.evaluate_section_sync(&req, 20_000, |q| {
        Some((
            reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x11; 16]),
            Some([0xAB; 32]),
        ))
    });
    assert_eq!(d.ntstatus, STATUS_SUCCESS);
    engine.on_policy_generation_change(2, 20_000);

    let key = StreamKey::new(FIXED_VOL, [0x77; 16], None);
    let lookup_in_window = engine
        .cache_mut()
        .lookup(key, req.usn_or_last_write, 45_000);
    assert!(
        matches!(
            lookup_in_window,
            CacheLookup::SecondLookRequired {
                reason: SecondLookReason::PolicyGenerationWindow,
                ..
            }
        ),
        "expected SecondLookRequired within updated 30s window, got {lookup_in_window:?}"
    );

    // Past the updated 30s window (t = 50_001), lookup must miss.
    let lookup_past_window = engine
        .cache_mut()
        .lookup(key, req.usn_or_last_write, 50_001);
    assert_eq!(
        lookup_past_window,
        CacheLookup::Miss(CacheMissReason::PolicyGenerationChanged)
    );
}

#[test]
fn trusted_agent_entry_rejects_signer_only_wildcard() {
    // Reject all-zero (pid == 0 && image_file_id == [0; 16]) even with a valid signer or start_key.
    assert!(TrustedAgentEntry::new(0, 0, [0u8; 16], "CN=Palisade Agent").is_none());
    assert!(TrustedAgentEntry::new(0, 999, [0u8; 16], "CN=Palisade Agent").is_none());

    // Specific PID + start_key with zero image_file_id is permitted.
    let pid_only = TrustedAgentEntry::new(4242, 777, [0u8; 16], "CN=Palisade Agent").unwrap();
    assert!(pid_only.matches(4242, 777, [0xAA; 16], Some("CN=Palisade Agent")));
    assert!(!pid_only.matches(4243, 777, [0xAA; 16], Some("CN=Palisade Agent")));

    // Specific image_file_id with zero PID is permitted.
    let file_only = TrustedAgentEntry::new(0, 0, [0x55; 16], "CN=Palisade Agent").unwrap();
    assert!(file_only.matches(9999, 123, [0x55; 16], Some("CN=Palisade Agent")));
    assert!(!file_only.matches(9999, 123, [0x66; 16], Some("CN=Palisade Agent")));

    // Defense-in-depth: mutating fields back to an all-zero wildcard must fail both add() and matches().
    let mut mutated = file_only;
    mutated.pid = 0;
    mutated.image_file_id = [0u8; 16];
    assert!(!mutated.matches(9999, 123, [0x55; 16], Some("CN=Palisade Agent")));
    let mut list = TrustedAgentList::new();
    assert!(!list.add(mutated));
    assert!(!list.is_trusted(9999, 123, [0x55; 16], Some("CN=Palisade Agent")));
}

#[test]
fn data_exec_cannot_bypass_ads_network_or_removable_deny_policies() {
    for data_exec_policy in [DataExecPolicy::AuditDefault, DataExecPolicy::Ignore] {
        let cfg = MinifilterConfig {
            data_exec_policy,
            ads_policy: AdsPolicy::DenyByDefault,
            network_execution: NetworkExecutionPolicy::DenyAll,
            removable_execution: RemovableExecutionPolicy::DenyAll,
            ..MinifilterConfig::default()
        };
        let mut engine = make_connected_engine(cfg);

        // DataExec on ADS must be denied, never audited/ignored through.
        let ads_req = make_request(
            FIXED_VOL,
            [0xA1; 16],
            AccessKind::DataExec,
            r"\Device\HarddiskVolume3\Users\alice\doc.txt",
            r"\Device\HarddiskVolume3\Users\alice\doc.txt",
            Some(":payload:$DATA"),
        );
        let d_ads = engine.evaluate_section_sync(&ads_req, 1_000, |_| None);
        assert_eq!(d_ads.ntstatus, STATUS_ACCESS_DENIED);
        assert_eq!(d_ads.source, DecisionSource::AdsBlocked);

        // DataExec on Network volume under DenyAll must be denied.
        let net_req = make_request(
            NETWORK_VOL,
            [0xA2; 16],
            AccessKind::DataExec,
            r"\Device\Mup\srv\share\blob.dat",
            r"\Device\Mup\srv\share\blob.dat",
            None,
        );
        let d_net = engine.evaluate_section_sync(&net_req, 1_100, |_| None);
        assert_eq!(d_net.ntstatus, STATUS_ACCESS_DENIED);
        assert_eq!(d_net.source, DecisionSource::NetworkDenied);

        // DataExec on Removable volume under DenyAll must be denied.
        let rem_req = make_request(
            REMOVABLE_VOL,
            [0xA3; 16],
            AccessKind::DataExec,
            r"\Device\HarddiskVolume9\blob.dat",
            r"\Device\HarddiskVolume9\blob.dat",
            None,
        );
        let d_rem = engine.evaluate_section_sync(&rem_req, 1_200, |_| None);
        assert_eq!(d_rem.ntstatus, STATUS_ACCESS_DENIED);
        assert_eq!(d_rem.source, DecisionSource::RemovableDenied);

        // DataExec on unsigned Removable file under SignatureRulesOnly must be denied.
        let mut sig_cfg = cfg;
        sig_cfg.removable_execution = RemovableExecutionPolicy::SignatureRulesOnly;
        engine.set_config(sig_cfg);
        let d_rem_unsigned = engine.evaluate_section_sync(&rem_req, 1_300, |_| None);
        assert_eq!(d_rem_unsigned.ntstatus, STATUS_ACCESS_DENIED);
        assert_eq!(
            d_rem_unsigned.source,
            DecisionSource::RemovableUnsignedDenied
        );
    }
}

#[test]
fn in_flight_verdict_tainted_by_mutation_refuses_caching_and_forces_reeval() {
    enum Mutation {
        Write,
        Rename,
        HardLink,
        Disposition,
        CleanupWritten,
    }

    for mutation in [
        Mutation::Write,
        Mutation::Rename,
        Mutation::HardLink,
        Mutation::Disposition,
        Mutation::CleanupWritten,
    ] {
        let mut engine = make_connected_engine(MinifilterConfig::default());
        let file_id = [0xB1; 16];
        let path = r"\Device\HarddiskVolume3\Temp\race.exe";
        let req = make_request(
            FIXED_VOL,
            file_id,
            AccessKind::ProcessImage,
            path,
            path,
            None,
        );

        let SectionSyncStep::AskAgent(q) = engine.on_pre_acquire_for_section_sync(&req, 2_000)
        else {
            panic!("expected AskAgent");
        };

        // Mutate the file while the verdict query is still in flight.
        match mutation {
            Mutation::Write => {
                let _ = engine.on_write(WriteEvent {
                    volume_serial: FIXED_VOL,
                    file_id,
                    writer_pid: 5555,
                    owner_sid: "S-1-5-21-1-2-3-1001",
                    now_ms: 2_010,
                });
            }
            Mutation::Rename => {
                let _ = engine.on_set_information(SetInfoEvent {
                    volume_serial: FIXED_VOL,
                    file_id,
                    kind: SetInfoKind::Rename,
                });
            }
            Mutation::HardLink => {
                let _ = engine.on_set_information(SetInfoEvent {
                    volume_serial: FIXED_VOL,
                    file_id,
                    kind: SetInfoKind::HardLink,
                });
            }
            Mutation::Disposition => {
                let _ = engine.on_set_information(SetInfoEvent {
                    volume_serial: FIXED_VOL,
                    file_id,
                    kind: SetInfoKind::Disposition,
                });
            }
            Mutation::CleanupWritten => {
                let _ = engine.on_cleanup(CleanupEvent {
                    volume_serial: FIXED_VOL,
                    file_id,
                    was_written: true,
                    pid: 5555,
                    owner_sid: "S-1-5-21-1-2-3-1001",
                    now_ms: 2_010,
                });
            }
        }

        // Pre-mutation cacheable Allow arrives after invalidation: must be rejected and NOT cached.
        let stale_reply = reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x44; 16]);
        assert!(
            engine
                .complete_agent_verdict(&stale_reply, Some([0x77; 32]), 2_020)
                .is_none()
        );
        assert!(engine.cache().is_empty());

        // Subsequent execution must force a fresh AskAgent (never a stale CacheHit).
        assert!(matches!(
            engine.on_pre_acquire_for_section_sync(&req, 2_030),
            SectionSyncStep::AskAgent(_)
        ));
    }

    // Non-mutating events (Cleanup with was_written=false, SetInfoKind::Other) do NOT taint.
    let mut engine = make_connected_engine(MinifilterConfig::default());
    let file_id = [0xB2; 16];
    let path = r"\Device\HarddiskVolume3\Temp\clean.exe";
    let req = make_request(
        FIXED_VOL,
        file_id,
        AccessKind::ProcessImage,
        path,
        path,
        None,
    );
    let SectionSyncStep::AskAgent(q) = engine.on_pre_acquire_for_section_sync(&req, 2_000) else {
        panic!("expected AskAgent");
    };
    let _ = engine.on_cleanup(CleanupEvent {
        volume_serial: FIXED_VOL,
        file_id,
        was_written: false,
        pid: 5555,
        owner_sid: "S-1-5-21-1-2-3-1001",
        now_ms: 2_010,
    });
    let _ = engine.on_set_information(SetInfoEvent {
        volume_serial: FIXED_VOL,
        file_id,
        kind: SetInfoKind::Other,
    });
    let reply = reply_for(q.request_id, VerdictAction::Allow, 1, 300, [0x44; 16]);
    let decided = engine
        .complete_agent_verdict(&reply, Some([0x88; 32]), 2_020)
        .expect("untainted reply must complete");
    assert_eq!(decided.ntstatus, STATUS_SUCCESS);
    assert_eq!(engine.cache().len(), 1);
}

#[test]
fn stream_name_normalization_and_path_interop_skips_ads() {
    let fid = [0xC1; 16];
    let default_key = StreamKey::new(FIXED_VOL, fid, None);
    assert_eq!(default_key.stream_hash, 0);
    for default_form in [
        Some(""),
        Some("$DATA"),
        Some(":$DATA"),
        Some("::$DATA"),
        Some("::$data"),
    ] {
        assert_eq!(
            StreamKey::new(FIXED_VOL, fid, default_form),
            default_key,
            "{default_form:?}"
        );
        let req = make_request(
            FIXED_VOL,
            fid,
            AccessKind::ProcessImage,
            r"\Device\HarddiskVolume3\Apps\app.exe",
            r"\Device\HarddiskVolume3\Apps\app.exe",
            default_form,
        );
        assert!(!req.is_ads(), "{default_form:?} must not be ADS");
    }

    let ads_key = StreamKey::new(FIXED_VOL, fid, Some("payload.exe"));
    assert_ne!(ads_key.stream_hash, 0);
    for ads_form in [
        Some(":payload.exe"),
        Some("payload.exe:$DATA"),
        Some(":payload.exe:$DATA"),
        Some(":PAYLOAD.EXE:$data"),
    ] {
        assert_eq!(
            StreamKey::new(FIXED_VOL, fid, ads_form),
            ads_key,
            "{ads_form:?}"
        );
        let req = make_request(
            FIXED_VOL,
            fid,
            AccessKind::ProcessImage,
            r"\Device\HarddiskVolume3\Apps\app.exe",
            r"\Device\HarddiskVolume3\Apps\app.exe",
            ads_form,
        );
        assert!(req.is_ads(), "{ads_form:?} must be ADS");
    }

    // Cached ADS Deny cannot be bypassed via `:$DATA` or leading `:` aliasing,
    // and PathInteropExclusion must NOT exempt an ADS under AdsPolicy::Evaluate.
    let cfg = MinifilterConfig {
        ads_policy: AdsPolicy::Evaluate,
        ..MinifilterConfig::default()
    };
    let mut engine = make_connected_engine(cfg);
    let path = r"\Device\HarddiskVolume3\InteropDir\tool.exe";
    let excl_id = engine
        .exclusions_mut()
        .add_path_interop_exclusion(r"\Device\HarddiskVolume3\InteropDir\*", "interop test")
        .unwrap();

    // Default stream matches PathInteropExclusion (including `::$DATA` form).
    let default_req = make_request(
        FIXED_VOL,
        fid,
        AccessKind::ProcessImage,
        path,
        path,
        Some("::$DATA"),
    );
    let d_default = engine.evaluate_section_sync(&default_req, 3_000, |_| None);
    assert_eq!(
        d_default.source,
        DecisionSource::PathInteropExclusion {
            exclusion_id: excl_id
        }
    );

    // ADS under the same excluded path must NOT match PathInteropExclusion and must ask the agent.
    let ads_req = make_request(
        FIXED_VOL,
        fid,
        AccessKind::ProcessImage,
        path,
        path,
        Some(":hidden.exe:$DATA"),
    );
    let mut asked = false;
    let d_ads = engine.evaluate_section_sync(&ads_req, 3_100, |q| {
        asked = true;
        assert!(q.is_ads);
        assert_eq!(q.stream_name(), Some("hidden.exe"));
        Some((
            reply_for(q.request_id, VerdictAction::Deny, 1, 300, [0x99; 16]),
            None,
        ))
    });
    assert!(asked);
    assert_eq!(d_ads.ntstatus, STATUS_ACCESS_DENIED);

    // Re-requesting the same ADS using unprefixed name hits the cached Deny!
    let ads_alias = make_request(
        FIXED_VOL,
        fid,
        AccessKind::ProcessImage,
        path,
        path,
        Some("hidden.exe"),
    );
    let d_alias = engine.evaluate_section_sync(&ads_alias, 3_200, |_| {
        panic!("expected cached ADS Deny hit");
    });
    assert_eq!(d_alias.ntstatus, STATUS_ACCESS_DENIED);
    assert_eq!(d_alias.source, DecisionSource::CacheHit);
}
