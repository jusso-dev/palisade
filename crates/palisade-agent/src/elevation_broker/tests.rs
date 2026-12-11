//! Comprehensive deterministic tests for the elevation broker, all 3 launch
//! interception paths, TOCTOU pinning, token modification plans, post-creation
//! suspended verification, active session registry, and fail-closed error
//! handling (#149).

use std::sync::Mutex;

use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, SessionKind, UtcTime};
use palisade_policy::context::IntegrityLevel;
use palisade_policy::elevation::{
    ADMINISTRATORS_SID, ChildPolicy, PERFORMANCE_LOG_USERS_SID, Privilege, PrivilegeState,
    ProfileSet,
};

use super::*;

// ---------------------------------------------------------------------------
// Deterministic test clock and fixture helpers
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TestClock {
    utc: Mutex<UtcTime>,
    mono: Mutex<MonotonicTime>,
}

impl TestClock {
    fn new(utc_secs: i64, mono_secs: u64) -> Self {
        Self {
            utc: Mutex::new(UtcTime(utc_secs * 1_000_000)),
            mono: Mutex::new(MonotonicTime(mono_secs * 1_000_000)),
        }
    }

    fn advance_secs(&self, secs: u64) {
        let micros_u64 = secs * 1_000_000;
        let micros_i64 = i64::try_from(micros_u64).unwrap();
        let mut utc = self.utc.lock().unwrap();
        let mut mono = self.mono.lock().unwrap();
        *utc = utc.saturating_add_micros(micros_i64);
        *mono = MonotonicTime(mono.0.saturating_add(micros_u64));
    }

    fn rollback_wall_clock_secs(&self, secs: i64) {
        let mut utc = self.utc.lock().unwrap();
        *utc = UtcTime(utc.0 - secs * 1_000_000);
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> UtcTime {
        *self.utc.lock().unwrap()
    }

    fn monotonic(&self) -> MonotonicTime {
        *self.mono.lock().unwrap()
    }
}

const VALID_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SWAPPED_SHA256: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const USER_SID: &str = "S-1-5-21-1000-2000-3000-1001";
const LOGON_SID: &str = "S-1-5-5-0-424242";
const USERS_GROUP_SID: &str = "S-1-5-32-545";
const TARGET_PATH: &str = r"C:\Program Files\Tools\installer.exe";

fn sample_identity(sha256: &str) -> FileIdentity {
    FileIdentity {
        volume_serial: 0xDEAD_BEEF,
        file_id: 0x0001_0002_0003_0004,
        usn: Some(9001),
        last_write_utc: Some(UtcTime(1_700_000_000_000_000)),
        sha256: sha256.to_owned(),
    }
}

fn sample_target_snapshot() -> TargetFileSnapshot {
    TargetFileSnapshot {
        canonical_path: TARGET_PATH.to_owned(),
        identity: sample_identity(VALID_SHA256),
        opened_deny_write: true,
        staged_copy_path: None,
        user_writable: false,
        has_user_controlled_reparse: false,
        reparse_kind: None,
    }
}

fn sample_requester(session_id: u32) -> SessionUser {
    SessionUser {
        user_sid: USER_SID.to_owned(),
        logon_sid: Some(LOGON_SID.to_owned()),
        logon_id: Some(0xABCD_1234),
        session_id,
        session_kind: SessionKind::Console,
        session_connected: true,
        user_groups: vec![USERS_GROUP_SID.to_owned()],
        is_currently_admin: false,
    }
}

fn sample_parent(pid: u32) -> ProcRef {
    ProcRef {
        key: ProcessKey {
            pid,
            created: UtcTime(1_700_000_100_000_000),
        },
        image_path: r"C:\Windows\explorer.exe".to_owned(),
        is_console: false,
        has_create_process_handle: true,
    }
}

fn sample_file_ref() -> FileRef {
    FileRef {
        path: TARGET_PATH.to_owned(),
        canonical_path: TARGET_PATH.to_owned(),
        identity: sample_identity(VALID_SHA256),
        user_writable: false,
        has_user_controlled_reparse: false,
        reparse_kind: None,
        authenticode_signed: true,
        publisher: Some("Contoso Tools".to_owned()),
        product: Some("Installer".to_owned()),
    }
}

fn sample_request(path: InterceptionPath, submitted_mono_secs: u64) -> ElevationRequest {
    ElevationRequest {
        request_id: "req-0001".to_owned(),
        path,
        target: sample_file_ref(),
        cmdline: r#""C:\Program Files\Tools\installer.exe" /quiet /norestart"#.to_owned(),
        cwd: r"C:\Users\alice\Downloads".to_owned(),
        desktop: DEFAULT_DESKTOP.to_owned(),
        show_window: 1,
        requester: sample_requester(1),
        parent: sample_parent(1200),
        submitted_at_mono: MonotonicTime(submitted_mono_secs * 1_000_000),
    }
}

fn sample_decision(profile_name: &str) -> ElevationDecision {
    let profiles = ProfileSet::builtin();
    let profile = profiles.get(profile_name).cloned().unwrap();
    ElevationDecision {
        rule_id: "rule-elevate-installer".to_owned(),
        action: ElevationAction::Elevate,
        token_profile: Some(profile),
        include_optional_groups: false,
        fallback_on_error: FallbackOutcome::Block,
        allow_user_writable_target: false,
        matched_by_hash_or_signature: true,
        allow_user_reparse: false,
        run_duration_limit_secs: Some(3600),
        grace_period_secs: 30,
        shell_guard: true,
        child_policy: ChildPolicy::reevaluate(),
        require_connected_session: true,
        expected_file_identity: sample_identity(VALID_SHA256),
    }
}

fn make_broker()
-> ElevationBroker<TestClock, MockTargetFileInspector, MockTokenBuilder, MockProcessLauncher> {
    let clock = TestClock::new(1_700_001_000, 100);
    let inspector = MockTargetFileInspector::new();
    inspector.insert_snapshot(TARGET_PATH, sample_target_snapshot());
    ElevationBroker::new(
        BrokerConfig::default(),
        clock,
        inspector,
        MockTokenBuilder::new(),
        MockProcessLauncher::new(),
    )
}

fn path_a_context() -> InterceptionPath {
    InterceptionPath::PathA(PolicyPreLaunchContext {
        original_process: ProcessKey {
            pid: 4100,
            created: UtcTime(1_700_000_999_000_000),
        },
        original_held_suspended: true,
        source: PreLaunchSource::KernelDriver,
        notification_sequence: 77,
    })
}

fn path_b_context(nonce: &str) -> InterceptionPath {
    InterceptionPath::PathB(UacConsentContext {
        appinfo_request_id: "appinfo-991".to_owned(),
        consent_nonce: nonce.to_owned(),
        manifest_level: UacManifestLevel::RequireAdministrator,
        caller_hwnd: Some(0x000A_0124),
        consent_desktop: DEFAULT_DESKTOP.to_owned(),
    })
}

fn path_c_context(nonce: &str, client_pid: u32, session_id: u32) -> InterceptionPath {
    InterceptionPath::PathC(IpcElevationContext {
        origin: ExplicitRequestOrigin::Cli,
        nonce: nonce.to_owned(),
        pipe_client_pid: client_pid,
        impersonated_user_sid: USER_SID.to_owned(),
        impersonated_session_id: session_id,
        wait_for_exit: false,
        keep_console_open: false,
        justification: Some("Install signed developer tool".to_owned()),
        raw_payload_bytes: 512,
        requested_profile_override: None,
    })
}

// ---------------------------------------------------------------------------
// 1. All 3 launch interception paths (PathA, PathB, PathC)
// ---------------------------------------------------------------------------

#[test]
fn path_a_policy_prelaunch_elevates_reparents_and_cancels_original() {
    let mut broker = make_broker();
    let req = sample_request(path_a_context(), 100);
    let dec = sample_decision("reduced_admin");

    let outcome = broker.process_request(&req, &dec);
    let BrokerOutcome::Launched {
        elevation_id,
        process,
        parent_pid,
        profile_id,
        mode,
        exit_code,
        expires_at,
    } = outcome
    else {
        panic!("expected Launched, got {outcome:?}");
    };

    assert_eq!(profile_id, "reduced_admin");
    assert_eq!(mode, TokenMintMode::Elevate);
    assert_eq!(parent_pid, 1200);
    assert_eq!(exit_code, None);
    assert!(expires_at.is_some());

    // Original unprivileged process was cancelled.
    let cancelled = broker.launcher().cancelled_originals();
    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].pid, 4100);

    // Minted token handle was immediately closed after CreateProcessAsUserW.
    assert!(broker.token_builder().all_handles_closed());
    assert_eq!(broker.token_builder().minted_handles().len(), 1);

    // Suspended process was hardened, verified, and resumed with exact cmdline.
    let state = broker.launcher().process(process).unwrap();
    assert!(state.hardened);
    assert!(state.resumed);
    assert_eq!(state.exact_cmdline, req.cmdline);
    assert_eq!(state.cwd, req.cwd);
    assert_eq!(state.desktop, DEFAULT_DESKTOP);
    assert_eq!(state.token_snapshot.user_sid, USER_SID);
    assert_eq!(state.token_snapshot.session_id, 1);
    assert_eq!(state.token_snapshot.integrity, IntegrityLevel::High);
    assert!(
        state
            .token_snapshot
            .groups
            .iter()
            .any(|g| g.sid == ADMINISTRATORS_SID && g.is_active_grant())
    );
    // reduced_admin strips SeDebugPrivilege and SeLoadDriverPrivilege.
    assert!(
        !state
            .token_snapshot
            .privileges
            .contains_key(&Privilege::SeDebugPrivilege)
    );
    assert!(
        !state
            .token_snapshot
            .privileges
            .contains_key(&Privilege::SeLoadDriverPrivilege)
    );

    // Active session is registered with linked-token caveat.
    let session = broker.sessions().get(process).unwrap();
    assert_eq!(session.elevation_id, elevation_id);
    assert_eq!(session.rule_id, "rule-elevate-installer");
    assert_eq!(session.profile_id, "reduced_admin");
    assert_eq!(session.user_sid, USER_SID);
    assert!(session.linked_token_caveat.post_logon_minted);
    assert!(
        session
            .linked_token_caveat
            .distinct_from_original_logon_token
    );

    // Audit events record original cancellation and ProcessElevated.
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::OriginalProcessCancelled { success: true, .. }
    )));
    assert!(
        broker
            .audit_events()
            .iter()
            .any(|e| matches!(e, BrokerAuditEvent::ProcessElevated { .. }))
    );
}

#[test]
fn path_b_uac_consent_elevates_and_rejects_nonce_replay() {
    let mut broker = make_broker();
    let nonce = "uac-consent-nonce-0001";
    let req = sample_request(path_b_context(nonce), 100);
    let dec = sample_decision("full_admin");

    let first = broker.process_request(&req, &dec);
    assert!(matches!(first, BrokerOutcome::Launched { .. }));

    // Replaying the exact same UAC consent nonce fails closed.
    let replay = broker.process_request(&req, &dec);
    assert!(matches!(
        replay,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::ReplayedNonce,
            ..
        }
    )));
}

#[test]
fn path_c_ipc_cli_wait_preserves_exit_code_and_console_inheritance() {
    let mut broker = make_broker();
    broker.launcher().set_faults(MockLaunchFaults {
        default_exit_code: Some(42),
        ..Default::default()
    });

    let mut path = path_c_context("ipc-cli-nonce-000001", 1200, 1);
    if let InterceptionPath::PathC(ref mut ctx) = path {
        ctx.wait_for_exit = true;
        ctx.keep_console_open = true;
    }
    let mut req = sample_request(path, 100);
    req.parent.is_console = true;
    let dec = sample_decision("reduced_admin");

    let outcome = broker.process_request(&req, &dec);
    match outcome {
        BrokerOutcome::Launched {
            exit_code, process, ..
        } => {
            assert_eq!(exit_code, Some(42));
            let state = broker.launcher().process(process).unwrap();
            assert!(
                state
                    .token_snapshot
                    .process_dacl
                    .allow_parent_sync_and_query_limited
            );
        }
        other => panic!("expected Launched, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 2. Strict IPC / caller / session / nonce / rate-limit validation
// ---------------------------------------------------------------------------

#[test]
fn ipc_request_naming_token_profile_override_is_rejected() {
    let mut broker = make_broker();
    let mut path = path_c_context("ipc-nonce-override-01", 1200, 1);
    if let InterceptionPath::PathC(ref mut ctx) = path {
        ctx.requested_profile_override = Some("full_admin".to_owned());
    }
    let req = sample_request(path, 100);
    let dec = sample_decision("reduced_admin");

    let outcome = broker.process_request(&req, &dec);
    assert!(matches!(
        outcome,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::ProfileOverrideForbidden(_),
            ..
        }
    )));
    assert!(broker.token_builder().minted_handles().is_empty());
}

#[test]
fn rds_cross_session_request_is_denied() {
    let mut broker = make_broker();
    // Caller pipe impersonation says session 2, but request targets session 1.
    let req = sample_request(path_c_context("ipc-rds-session-nonce-1", 1200, 2), 100);
    let dec = sample_decision("reduced_admin");

    let outcome = broker.process_request(&req, &dec);
    assert!(matches!(
        outcome,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::SessionMismatch {
                caller_session_id: 2,
                target_session_id: 1,
            },
            ..
        }
    )));
}

#[test]
fn session_zero_and_system_requester_are_forbidden() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // Session 0 forbidden.
    let mut req_s0 = sample_request(path_a_context(), 100);
    req_s0.requester.session_id = 0;
    let out_s0 = broker.process_request(&req_s0, &dec);
    assert!(matches!(out_s0, BrokerOutcome::Fallback { .. }));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::SessionZeroForbidden,
            ..
        }
    )));

    // SYSTEM requester forbidden.
    let mut req_sys = sample_request(path_a_context(), 100);
    req_sys.requester.user_sid = LOCAL_SYSTEM_SID.to_owned();
    let out_sys = broker.process_request(&req_sys, &dec);
    assert!(matches!(out_sys, BrokerOutcome::Fallback { .. }));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::SystemRequesterForbidden,
            ..
        }
    )));
}

#[test]
fn ipc_caller_pid_and_sid_impersonation_mismatches_are_rejected() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // Pipe client PID != parent PID.
    let req_pid = sample_request(path_c_context("ipc-pid-mismatch-001", 9999, 1), 100);
    let out_pid = broker.process_request(&req_pid, &dec);
    assert!(matches!(out_pid, BrokerOutcome::Fallback { .. }));

    // Pipe impersonated user SID != requester user SID.
    let mut path_sid = path_c_context("ipc-sid-mismatch-001", 1200, 1);
    if let InterceptionPath::PathC(ref mut ctx) = path_sid {
        ctx.impersonated_user_sid = "S-1-5-21-1000-2000-3000-9999".to_owned();
    }
    let req_sid = sample_request(path_sid, 100);
    let out_sid = broker.process_request(&req_sid, &dec);
    assert!(matches!(out_sid, BrokerOutcome::Fallback { .. }));

    let mismatch_count = broker
        .audit_events()
        .iter()
        .filter(|e| {
            matches!(
                e,
                BrokerAuditEvent::RequestRejected {
                    error: RequestValidationError::CallerIdentityMismatch(_),
                    ..
                }
            )
        })
        .count();
    assert_eq!(mismatch_count, 2);
}

#[test]
fn oversized_ipc_payload_malformed_nonce_and_bidi_cmdline_rejected() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // Oversized IPC payload.
    let mut oversized_path = path_c_context("ipc-oversized-nonce-01", 1200, 1);
    if let InterceptionPath::PathC(ref mut ctx) = oversized_path {
        ctx.raw_payload_bytes = MAX_IPC_PAYLOAD_BYTES + 1;
    }
    let req_big = sample_request(oversized_path, 100);
    assert!(matches!(
        broker.process_request(&req_big, &dec),
        BrokerOutcome::Fallback { .. }
    ));

    // Short / invalid nonce.
    let req_short_nonce = sample_request(path_c_context("short", 1200, 1), 100);
    assert!(matches!(
        broker.process_request(&req_short_nonce, &dec),
        BrokerOutcome::Fallback { .. }
    ));

    // Bidirectional override character in cmdline.
    let mut req_bidi = sample_request(path_a_context(), 100);
    req_bidi.cmdline = "installer.exe \u{202E}txt.exe".to_owned();
    assert!(matches!(
        broker.process_request(&req_bidi, &dec),
        BrokerOutcome::Fallback { .. }
    ));

    // Embedded NUL byte in target path.
    let mut req_nul = sample_request(path_a_context(), 100);
    req_nul.target.path = "C:\\Tools\\a\0b.exe".to_owned();
    assert!(matches!(
        broker.process_request(&req_nul, &dec),
        BrokerOutcome::Fallback { .. }
    ));
}

#[test]
fn per_session_rate_limit_enforced_and_isolated_across_sessions() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // 10 requests in session 1 succeed.
    for i in 0..DEFAULT_RATE_LIMIT_PER_MINUTE {
        let nonce = format!("session1-nonce-val-{i:04}");
        let req = sample_request(path_c_context(&nonce, 1200, 1), 100);
        assert!(
            matches!(
                broker.process_request(&req, &dec),
                BrokerOutcome::Launched { .. }
            ),
            "request {i} should succeed"
        );
    }

    // 11th request in session 1 is rate-limited.
    let req_11 = sample_request(path_c_context("session1-nonce-val-0011", 1200, 1), 100);
    let out_11 = broker.process_request(&req_11, &dec);
    assert!(matches!(out_11, BrokerOutcome::Fallback { .. }));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::RateLimitExceeded { session_id: 1, .. },
            ..
        }
    )));

    // Session 2 has its own independent quota and succeeds immediately.
    let mut req_s2 = sample_request(path_c_context("session2-nonce-val-0001", 1200, 2), 100);
    req_s2.requester.session_id = 2;
    assert!(matches!(
        broker.process_request(&req_s2, &dec),
        BrokerOutcome::Launched { .. }
    ));

    // After 61 seconds, session 1's sliding window clears.
    broker.clock().advance_secs(61);
    let req_after = sample_request(path_c_context("session1-nonce-val-0012", 1200, 1), 161);
    assert!(matches!(
        broker.process_request(&req_after, &dec),
        BrokerOutcome::Launched { .. }
    ));
}

#[test]
fn disconnected_session_rejected_when_connected_required() {
    let mut broker = make_broker();
    let mut req = sample_request(path_a_context(), 100);
    req.requester.session_kind = SessionKind::RemoteDesktop;
    req.requester.session_connected = false;
    let dec = sample_decision("reduced_admin");

    let out = broker.process_request(&req, &dec);
    assert!(matches!(out, BrokerOutcome::Fallback { .. }));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::DisconnectedSession { session_id: 1 },
            ..
        }
    )));
}

// ---------------------------------------------------------------------------
// 3. TOCTOU hash/identity recheck & user-writable / reparse-point defenses
// ---------------------------------------------------------------------------

#[test]
fn toctou_file_hash_swap_between_decision_and_launch_always_blocks() {
    let clock = TestClock::new(1_700_001_000, 100);
    let inspector = MockTargetFileInspector::new();
    let mut swapped = sample_target_snapshot();
    swapped.identity.sha256 = SWAPPED_SHA256.to_owned();
    inspector.insert_snapshot(TARGET_PATH, swapped);

    let mut broker = ElevationBroker::new(
        BrokerConfig::default(),
        clock,
        inspector,
        MockTokenBuilder::new(),
        MockProcessLauncher::new(),
    );

    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("reduced_admin");
    // Even if rule sets general error fallback to RunAsUser, TOCTOU tampering MUST block!
    dec.fallback_on_error = FallbackOutcome::RunAsUser;

    let outcome = broker.process_request(&req, &dec);
    assert!(matches!(
        outcome,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.token_builder().minted_handles().is_empty());
    assert!(broker.launcher().all_processes().is_empty());
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::ToctouViolation {
            fallback: FallbackOutcome::Block,
            ..
        }
    )));
}

#[test]
fn toctou_file_id_usn_or_unpinned_handle_blocks() {
    // Swapped file_id (hardlink/rename swap).
    let clock = TestClock::new(1_700_001_000, 100);
    let inspector = MockTargetFileInspector::new();
    let mut swapped_id = sample_target_snapshot();
    swapped_id.identity.file_id = 0x9999_8888;
    inspector.insert_snapshot(TARGET_PATH, swapped_id);

    let mut broker = ElevationBroker::new(
        BrokerConfig::default(),
        clock,
        inspector,
        MockTokenBuilder::new(),
        MockProcessLauncher::new(),
    );
    let req = sample_request(path_a_context(), 100);
    let dec = sample_decision("reduced_admin");
    assert!(matches!(
        broker.process_request(&req, &dec),
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));

    // Unpinned file without deny-write OR staging copy is rejected.
    let clock2 = TestClock::new(1_700_001_000, 100);
    let inspector2 = MockTargetFileInspector::new();
    let mut unpinned = sample_target_snapshot();
    unpinned.opened_deny_write = false;
    unpinned.staged_copy_path = None;
    inspector2.insert_snapshot(TARGET_PATH, unpinned);

    let mut broker2 = ElevationBroker::new(
        BrokerConfig::default(),
        clock2,
        inspector2,
        MockTokenBuilder::new(),
        MockProcessLauncher::new(),
    );
    assert!(matches!(
        broker2.process_request(&req, &dec),
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
}

#[test]
fn user_writable_path_and_reparse_point_rules_enforced() {
    let mut broker = make_broker();
    let mut req = sample_request(path_a_context(), 100);
    req.target.user_writable = true;
    let mut dec = sample_decision("reduced_admin");

    // Rejected when rule does not allow user-writable targets.
    assert!(matches!(
        broker.process_request(&req, &dec),
        BrokerOutcome::Fallback { .. }
    ));

    // Still rejected when allowed by rule WITHOUT hash/signature match.
    dec.allow_user_writable_target = true;
    dec.matched_by_hash_or_signature = false;
    assert!(matches!(
        broker.process_request(&req, &dec),
        BrokerOutcome::Fallback { .. }
    ));

    // User-controlled junction rejected unless explicitly allowed.
    req.target.user_writable = false;
    req.target.has_user_controlled_reparse = true;
    req.target.reparse_kind = Some(ReparseKind::Junction);
    dec.matched_by_hash_or_signature = true;
    assert!(matches!(
        broker.process_request(&req, &dec),
        BrokerOutcome::Fallback { .. }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::RequestRejected {
            error: RequestValidationError::UserReparsePointRejected {
                kind: Some(ReparseKind::Junction),
                ..
            },
            ..
        }
    )));
}

// ---------------------------------------------------------------------------
// 4. Token modification & de-elevation architecture
// ---------------------------------------------------------------------------

#[test]
fn de_elevation_marks_administrators_deny_only_and_medium_integrity() {
    let mut broker = make_broker();
    let mut req = sample_request(path_a_context(), 100);
    req.requester.is_currently_admin = true;
    req.requester
        .user_groups
        .push(ADMINISTRATORS_SID.to_owned());

    let mut dec = sample_decision("standard");
    dec.action = ElevationAction::DeElevate;
    dec.token_profile = None;

    let outcome = broker.process_request(&req, &dec);
    let BrokerOutcome::Launched {
        process,
        mode,
        profile_id,
        ..
    } = outcome
    else {
        panic!("expected Launched, got {outcome:?}");
    };

    assert_eq!(mode, TokenMintMode::DeElevate);
    assert_eq!(profile_id, "de_elevated_standard");

    let state = broker.launcher().process(process).unwrap();
    assert_eq!(state.token_snapshot.user_sid, USER_SID);
    assert_eq!(state.token_snapshot.integrity, IntegrityLevel::Medium);
    assert!(
        !state
            .token_snapshot
            .groups
            .iter()
            .any(|g| g.sid == ADMINISTRATORS_SID && g.is_active_grant())
    );
    assert!(
        state
            .token_snapshot
            .groups
            .iter()
            .any(|g| g.sid == ADMINISTRATORS_SID && g.is_deny_only())
    );
    assert!(
        !state
            .token_snapshot
            .privileges
            .contains_key(&Privilege::SeDebugPrivilege)
    );
    assert_eq!(
        state
            .token_snapshot
            .privileges
            .get(&Privilege::SeChangeNotifyPrivilege),
        Some(&PrivilegeState::Enabled)
    );
}

#[test]
fn dev_profiler_profile_includes_optional_group_and_keeps_medium_integrity() {
    let mut broker = make_broker();
    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("dev_profiler");
    dec.include_optional_groups = true;

    let outcome = broker.process_request(&req, &dec);
    let BrokerOutcome::Launched { process, .. } = outcome else {
        panic!("expected Launched, got {outcome:?}");
    };

    let state = broker.launcher().process(process).unwrap();
    assert_eq!(state.token_snapshot.integrity, IntegrityLevel::Medium);
    assert!(
        !state
            .token_snapshot
            .groups
            .iter()
            .any(|g| g.sid == ADMINISTRATORS_SID && g.is_active_grant())
    );
    assert!(
        state
            .token_snapshot
            .groups
            .iter()
            .any(|g| g.sid == PERFORMANCE_LOG_USERS_SID && g.is_active_grant())
    );
    assert_eq!(
        state
            .token_snapshot
            .privileges
            .get(&Privilege::SeSystemProfilePrivilege),
        Some(&PrivilegeState::Enabled)
    );
    assert_eq!(
        state
            .token_snapshot
            .privileges
            .get(&Privilege::SeProfileSingleProcessPrivilege),
        Some(&PrivilegeState::Enabled)
    );
}

#[test]
fn token_mint_plan_rejects_missing_parent_create_process_handle() {
    let mut broker = make_broker();
    let mut req = sample_request(path_a_context(), 100);
    req.parent.has_create_process_handle = false;
    let dec = sample_decision("reduced_admin");

    let out = broker.process_request(&req, &dec);
    assert!(matches!(out, BrokerOutcome::Fallback { .. }));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::TokenMintFailed {
            error_code: TokenBuildErrorCode::InvalidPlan,
            ..
        }
    )));
}

// ---------------------------------------------------------------------------
// 5. Post-creation suspended-process verification (fail closed before resume!)
// ---------------------------------------------------------------------------

fn assert_verification_fails_closed(
    fault: MockTokenFault,
    expected_check: impl Fn(&[TokenMismatch]) -> bool,
) {
    let mut broker = make_broker();
    broker.token_builder().set_fault(fault);
    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("reduced_admin");
    dec.fallback_on_error = FallbackOutcome::RunAsUser;

    let outcome = broker.process_request(&req, &dec);
    assert!(matches!(
        outcome,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::RunAsUser,
            ..
        }
    ));

    // Token handle must be closed immediately even on failure.
    assert!(broker.token_builder().all_handles_closed());

    // Process was created suspended, NEVER resumed, and force-terminated before resume!
    let procs = broker.launcher().all_processes();
    assert_eq!(procs.len(), 1);
    assert!(
        !procs[0].resumed,
        "mismatched process must NEVER be resumed"
    );
    assert_eq!(
        procs[0].force_terminate_calls, 1,
        "mismatched suspended process must be force-terminated"
    );

    // Must not appear in active sessions.
    assert_eq!(broker.sessions().active_count(), 0);

    // Must emit structured TokenVerificationFailed audit event with expected mismatch.
    let ev = broker
        .audit_events()
        .iter()
        .find_map(|e| match e {
            BrokerAuditEvent::TokenVerificationFailed {
                mismatches,
                terminated_before_resume,
                ..
            } => Some((mismatches, *terminated_before_resume)),
            _ => None,
        })
        .expect("TokenVerificationFailed event must be emitted");
    assert!(ev.1, "terminated_before_resume must be true");
    assert!(expected_check(ev.0), "unexpected mismatch list: {:?}", ev.0);
}

#[test]
fn post_create_verify_kills_suspended_process_on_system_sid_leak() {
    assert_verification_fails_closed(
        MockTokenFault::TamperUserSid(LOCAL_SYSTEM_SID.to_owned()),
        |m| {
            m.iter()
                .any(|x| matches!(x, TokenMismatch::SystemUserSidForbidden))
        },
    );
}

#[test]
fn post_create_verify_kills_suspended_process_on_cross_session_leak() {
    assert_verification_fails_closed(MockTokenFault::TamperSessionId(2), |m| {
        m.iter().any(|x| {
            matches!(
                x,
                TokenMismatch::SessionIdMismatch {
                    expected: 1,
                    actual: 2
                }
            )
        })
    });
}

#[test]
fn post_create_verify_kills_suspended_process_on_unexpected_debug_privilege() {
    assert_verification_fails_closed(
        MockTokenFault::InjectPrivilege(Privilege::SeDebugPrivilege, PrivilegeState::Enabled),
        |m| {
            m.iter().any(|x| {
                matches!(
                    x,
                    TokenMismatch::UnexpectedPrivilege {
                        privilege: Privilege::SeDebugPrivilege,
                        actual_state: PrivilegeState::Enabled,
                    }
                )
            })
        },
    );
}

#[test]
fn post_create_verify_kills_suspended_process_on_wrong_integrity_and_missing_admins() {
    assert_verification_fails_closed(
        MockTokenFault::TamperIntegrity(IntegrityLevel::System),
        |m| {
            m.iter().any(|x| {
                matches!(
                    x,
                    TokenMismatch::IntegrityMismatch {
                        expected: IntegrityLevel::High,
                        actual: IntegrityLevel::System,
                    }
                )
            })
        },
    );

    assert_verification_fails_closed(MockTokenFault::DropAdministrators, |m| {
        m.iter().any(|x| {
            matches!(
                x,
                TokenMismatch::AdministratorsEnabledMismatch {
                    expected: true,
                    actual: false,
                }
            )
        })
    });
}

#[test]
fn post_create_verify_kills_suspended_process_on_weak_dacls_owner_or_parent() {
    assert_verification_fails_closed(MockTokenFault::WeakenDefaultDacl, |m| {
        m.iter()
            .any(|x| matches!(x, TokenMismatch::DefaultDaclMismatch { .. }))
    });
    assert_verification_fails_closed(MockTokenFault::WeakenMandatoryPolicy, |m| {
        m.iter()
            .any(|x| matches!(x, TokenMismatch::MandatoryPolicyMismatch { .. }))
    });
    assert_verification_fails_closed(MockTokenFault::WeakenAntiInjectionDacl, |m| {
        m.iter()
            .any(|x| matches!(x, TokenMismatch::AntiInjectionDaclMismatch { .. }))
    });
    assert_verification_fails_closed(
        MockTokenFault::TamperOwnerSid("S-1-5-21-9-9-9-999".to_owned()),
        |m| {
            m.iter()
                .any(|x| matches!(x, TokenMismatch::OwnerSidMismatch { .. }))
        },
    );
    assert_verification_fails_closed(MockTokenFault::TamperParentPid(9999), |m| {
        m.iter().any(|x| {
            matches!(
                x,
                TokenMismatch::ParentPidMismatch {
                    expected: 1200,
                    actual: 9999
                }
            )
        })
    });
}

#[test]
fn post_create_verify_kills_de_elevated_process_if_administrators_enabled() {
    let mut broker = make_broker();
    broker
        .token_builder()
        .set_fault(MockTokenFault::InjectAdministratorsEnabled);

    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("standard");
    dec.action = ElevationAction::DeElevate;
    dec.token_profile = None;

    let outcome = broker.process_request(&req, &dec);
    assert!(matches!(
        outcome,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    let procs = broker.launcher().all_processes();
    assert_eq!(procs.len(), 1);
    assert!(!procs[0].resumed);
    assert_eq!(procs[0].force_terminate_calls, 1);
}

// ---------------------------------------------------------------------------
// 6. Active elevation session registry, PID-reuse safety & expiry teardown
// ---------------------------------------------------------------------------

#[test]
fn active_session_graceful_then_forced_expiry_teardown_resists_wall_clock_rollback() {
    let mut broker = make_broker();
    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("reduced_admin");
    dec.run_duration_limit_secs = Some(60);
    dec.grace_period_secs = 15;

    let BrokerOutcome::Launched { process, .. } = broker.process_request(&req, &dec) else {
        panic!("expected launch");
    };
    assert_eq!(broker.sessions().active_count(), 1);

    // Before expiry: nothing torn down.
    broker.clock().advance_secs(59);
    assert!(broker.sweep_expired().is_empty());

    // Even if an attacker rolls back the wall clock by 10 minutes, monotonic
    // expiry still triggers at t+60s!
    broker.clock().rollback_wall_clock_secs(600);
    broker.clock().advance_secs(1);

    let phase1 = broker.sweep_expired();
    assert_eq!(phase1.len(), 1);
    assert!(!phase1[0].forced);
    assert_eq!(phase1[0].key, process);
    assert_eq!(broker.sessions().active_count(), 1);
    assert!(matches!(
        broker.sessions().get(process).unwrap().state,
        SessionState::GracefulTeardownPending { .. }
    ));
    assert_eq!(
        broker
            .launcher()
            .process(process)
            .unwrap()
            .graceful_terminate_calls,
        1
    );
    assert_eq!(
        broker
            .launcher()
            .process(process)
            .unwrap()
            .force_terminate_calls,
        0
    );

    // Still within 15s grace window: no forced kill yet.
    broker.clock().advance_secs(14);
    assert!(broker.sweep_expired().is_empty());

    // Grace deadline elapsed -> forced kill!
    broker.clock().advance_secs(1);
    let phase2 = broker.sweep_expired();
    assert_eq!(phase2.len(), 1);
    assert!(phase2[0].forced);
    assert_eq!(broker.sessions().active_count(), 0);
    assert_eq!(broker.sessions().completed_sessions().len(), 1);
    assert_eq!(
        broker
            .launcher()
            .process(process)
            .unwrap()
            .force_terminate_calls,
        1
    );

    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::SessionExpiryGracefulStarted {
            grace_period_secs: 15,
            ..
        }
    )));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::SessionTerminated {
            forced: true,
            reason: SessionTerminationReason::Expired,
            ..
        }
    )));
}

#[test]
fn zero_grace_period_immediately_force_terminates_and_natural_exit_skips_kill() {
    let mut broker = make_broker();
    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("reduced_admin");
    dec.run_duration_limit_secs = Some(30);
    dec.grace_period_secs = 0;

    let BrokerOutcome::Launched { process: p1, .. } = broker.process_request(&req, &dec) else {
        panic!("expected p1 launch");
    };

    // Second process with grace period exits naturally during grace window.
    dec.grace_period_secs = 20;
    let BrokerOutcome::Launched { process: p2, .. } = broker.process_request(&req, &dec) else {
        panic!("expected p2 launch");
    };

    broker.clock().advance_secs(30);
    let actions = broker.sweep_expired();
    assert_eq!(actions.len(), 2);
    // p1 was force-terminated immediately.
    assert!(actions.iter().any(|a| a.key == p1 && a.forced));
    // p2 entered graceful teardown.
    assert!(actions.iter().any(|a| a.key == p2 && !a.forced));

    // p2 exits naturally before grace deadline.
    let exited = broker.sessions_mut().record_exit(p2, Some(0));
    assert!(exited.is_some());
    broker.clock().advance_secs(25);
    assert!(broker.sweep_expired().is_empty());
    assert_eq!(
        broker.launcher().process(p2).unwrap().force_terminate_calls,
        0
    );
}

#[test]
fn registry_keys_by_pid_and_create_time_preventing_pid_reuse_collision() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // Force same PID 7777 at two different creation timestamps.
    broker.launcher().set_next_pid(7777);
    let req1 = sample_request(path_a_context(), 100);
    let BrokerOutcome::Launched { process: k1, .. } = broker.process_request(&req1, &dec) else {
        panic!("expected k1");
    };

    broker.clock().advance_secs(2);
    broker.launcher().set_next_pid(7777);
    let req2 = sample_request(path_a_context(), 102);
    let BrokerOutcome::Launched { process: k2, .. } = broker.process_request(&req2, &dec) else {
        panic!("expected k2");
    };

    assert_eq!(k1.pid, 7777);
    assert_eq!(k2.pid, 7777);
    assert_ne!(k1.created, k2.created);
    assert_eq!(broker.sessions().active_count(), 2);
    assert!(broker.sessions().get(k1).is_some());
    assert!(broker.sessions().get(k2).is_some());

    // Revoking all sessions for USER_SID tears down both.
    let revoked = broker.revoke_user_sessions(USER_SID, true, SessionTerminationReason::UserLogoff);
    assert_eq!(revoked.len(), 2);
    assert_eq!(broker.sessions().active_count(), 0);
}

// ---------------------------------------------------------------------------
// 7. Failure modes, watchdog timeout, and unhealthy/killed broker
// ---------------------------------------------------------------------------

#[test]
fn mint_create_and_hardening_failures_fall_back_never_elevated() {
    // Mint failure with NTSTATUS.
    let mut broker = make_broker();
    broker.token_builder().set_fault(MockTokenFault::FailMint {
        code: TokenBuildErrorCode::PrivilegeUnavailable,
        win32_error: Some(1314),        // ERROR_PRIVILEGE_NOT_HELD
        ntstatus: Some(-1_073_741_727), // STATUS_PRIVILEGE_NOT_HELD
        message: "SeCreateTokenPrivilege missing".to_owned(),
    });
    let req = sample_request(path_a_context(), 100);
    let mut dec = sample_decision("reduced_admin");
    dec.fallback_on_error = FallbackOutcome::RunAsUser;

    let out = broker.process_request(&req, &dec);
    assert!(matches!(
        out,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::RunAsUser,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::TokenMintFailed {
            win32_error: Some(1314),
            ntstatus: Some(-1_073_741_727),
            ..
        }
    )));

    // Hardening failure terminates suspended process before resume and closes token.
    let mut broker2 = make_broker();
    broker2.launcher().set_faults(MockLaunchFaults {
        fail_hardening: Some(LaunchError {
            kind: LaunchErrorKind::HardeningFailed,
            win32_error: Some(5),
            ntstatus: None,
            message: "mitigation policy rejected".to_owned(),
        }),
        ..Default::default()
    });
    let out2 = broker2.process_request(&req, &dec);
    assert!(matches!(
        out2,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::RunAsUser,
            ..
        }
    ));
    assert!(broker2.token_builder().all_handles_closed());
    let procs = broker2.launcher().all_processes();
    assert_eq!(procs.len(), 1);
    assert!(!procs[0].resumed);
    assert_eq!(procs[0].force_terminate_calls, 1);
    assert!(broker2.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::HardeningFailed {
            terminated_before_resume: true,
            ..
        }
    )));
}

#[test]
fn watchdog_timeout_and_unhealthy_broker_fail_closed() {
    let mut broker = make_broker();
    let dec = sample_decision("reduced_admin");

    // Request submitted 16s ago (> default 15s watchdog budget).
    let stale_req = sample_request(path_a_context(), 84);
    let out_stale = broker.process_request(&stale_req, &dec);
    assert!(matches!(
        out_stale,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::WatchdogOrBrokerUnavailable {
            broker_unhealthy: false,
            ..
        }
    )));

    // Broker killed / marked unhealthy mid-flight yields non-elevated outcome + audit event.
    broker.mark_unhealthy();
    assert!(!broker.is_healthy());
    let fresh_req = sample_request(path_a_context(), 100);
    let out_down = broker.process_request(&fresh_req, &dec);
    assert!(matches!(
        out_down,
        BrokerOutcome::Fallback {
            outcome: FallbackOutcome::Block,
            ..
        }
    ));
    assert!(broker.audit_events().iter().any(|e| matches!(
        e,
        BrokerAuditEvent::WatchdogOrBrokerUnavailable {
            broker_unhealthy: true,
            ..
        }
    )));
}

#[test]
fn audit_events_serialize_cleanly_to_json() {
    let mut broker = make_broker();
    let req = sample_request(path_a_context(), 100);
    let dec = sample_decision("reduced_admin");
    assert!(matches!(
        broker.process_request(&req, &dec),
        BrokerOutcome::Launched { .. }
    ));

    let events = broker.drain_audit_events();
    assert!(!events.is_empty());
    let json = serde_json::to_string(&events).unwrap();
    let roundtrip: Vec<BrokerAuditEvent> = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip, events);
}
