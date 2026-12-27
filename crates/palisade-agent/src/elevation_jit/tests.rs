//! Agent-side JIT elevation tests: simulated clock expiry, arm-and-trigger,
//! delayed start, signature forgery rejection, deny-always-wins precedence,
//! session-admin crash consistency, and ephemeral orphan sweep (#158).

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use palisade_proto::pki::{
    Domain, KeyPurpose, PublicKey, SignatureAlgorithm, Signer as _, SoftwareSigner,
};

use super::armed::GrantCacheRuntime;
use super::session_compat::{
    ADMINISTRATORS_SID, CompatJournal, CompatJournalError, CompatOp, CompatRuntimeError,
    ElevationMechanism, EphemeralAdminRuntime, MIN_EPHEMERAL_PASSWORD_LEN, MockEphemeralAccounts,
    SessionAdminActivation, SessionAdminRuntime, generate_complex_password,
};
use super::{
    AgentGrant, ArmConfig, ChildProcessPolicy, DelayedStartConfig, ExpiryModel,
    ExplicitRuleVerdict, GrantCacheError, GrantScopeDevice, GrantSignature, GrantSource,
    GrantStatus, GrantTarget, GrantUses, LaunchCandidate, LaunchDecision, MockProcessKiller,
    NoGrantReason, TokenProfile, canonical_grant_payload,
};
use crate::policy_cache::MemoryProtector;
use crate::privilege::guard::{Actor, ActorOracle};
use crate::privilege::mock::MockAccounts;
use crate::privilege::{AccountKind, LocalAccounts as _};

const HASH_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const HASH_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const USER_SID: &str = "S-1-5-21-100-200-300-1001";
const ADMIN_SID: &str = "S-1-5-21-100-200-300-500";

fn make_signer() -> (SoftwareSigner, palisade_proto::pki::Kid, PublicKey) {
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    let pk = signer.public_key(&kid).unwrap();
    (signer, kid, pk)
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sign(signer: &SoftwareSigner, kid: &palisade_proto::pki::Kid, grant: &mut AgentGrant) {
    let payload = canonical_grant_payload(grant);
    let sig = signer.sign(kid, Domain::Policy, &payload).unwrap();
    grant.signature = Some(GrantSignature {
        kid: kid.to_string(),
        algorithm: "ed25519".to_owned(),
        signature_hex: encode_hex(sig.bytes()),
    });
}

fn base_grant(id: &str, now: i64) -> AgentGrant {
    AgentGrant {
        id: id.to_owned(),
        tenant_id: "t1".to_owned(),
        status: GrantStatus::Active,
        scope_user: USER_SID.to_owned(),
        scope_device: GrantScopeDevice::Device {
            device_id: "dev-1".to_owned(),
        },
        target: GrantTarget::Hash {
            sha256: HASH_A.to_owned(),
            file_name: Some("setup.exe".to_owned()),
        },
        token_profile: TokenProfile::ReducedAdmin,
        children: ChildProcessPolicy::Reevaluate,
        uses: GrantUses::Once,
        use_count: 0,
        expiry: ExpiryModel {
            launch_window_not_before: now,
            launch_window_not_after: now + 3_600,
            execution_not_after: None,
            run_duration_limit_secs: None,
            warn_before_expiry_secs: vec![300, 60],
        },
        arm: None,
        delayed_start: None,
        source: GrantSource::Approval,
        kill_on_revoke: true,
        e8_compliant: true,
        created_at: now,
        signature: None,
    }
}

fn candidate(sha256: &str, pid: u32) -> LaunchCandidate {
    LaunchCandidate {
        user_sid: USER_SID.to_owned(),
        device_id: "dev-1".to_owned(),
        group_ids: vec!["grp-workstations".to_owned()],
        file_sha256: sha256.to_owned(),
        publisher: Some("CN=Example Corp".to_owned()),
        product: Some("Setup".to_owned()),
        version: Some("1.2.0".to_owned()),
        task_id: None,
        pid,
    }
}

#[test]
fn signature_forgery_and_path_only_targets_are_rejected() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);

    // Unsigned grant rejected.
    let unsigned = base_grant("g-unsigned", 1_000);
    assert_eq!(
        cache.ingest_signed_grant(unsigned),
        Err(GrantCacheError::InvalidSignature)
    );

    // Tampered grant rejected (forged token profile).
    let mut tampered = base_grant("g-tampered", 1_000);
    sign(&signer, &kid, &mut tampered);
    tampered.token_profile = TokenProfile::FullAdmin;
    assert_eq!(
        cache.ingest_signed_grant(tampered),
        Err(GrantCacheError::InvalidSignature)
    );

    // Signed with wrong key rejected.
    let (other_signer, other_kid, _) = make_signer();
    let mut wrong_key = base_grant("g-wrong-key", 1_000);
    sign(&other_signer, &other_kid, &mut wrong_key);
    assert_eq!(
        cache.ingest_signed_grant(wrong_key),
        Err(GrantCacheError::InvalidSignature)
    );

    // Path-only target rejected even if signed.
    let mut path_only = base_grant("g-path", 1_000);
    path_only.target = GrantTarget::PathOnly {
        path: r"C:\Tools\bad.exe".to_owned(),
    };
    sign(&signer, &kid, &mut path_only);
    assert_eq!(
        cache.ingest_signed_grant(path_only),
        Err(GrantCacheError::PathOnlyTargetDisallowed)
    );
}

#[test]
fn once_grant_elevates_exact_hash_once_and_unused_expires_unused() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);
    let killer = MockProcessKiller::default();

    let mut g = base_grant("g-once", 1_000);
    sign(&signer, &kid, &mut g);
    cache.ingest_signed_grant(g).unwrap();

    // Wrong hash is not elevated.
    let wrong = cache.evaluate_launch(
        &candidate(HASH_B, 100),
        ExplicitRuleVerdict::Unmatched,
        1_100,
    );
    assert!(matches!(
        wrong,
        LaunchDecision::NotElevated {
            reason: NoGrantReason::NoMatchingGrant,
            ..
        }
    ));

    // First launch of exact hash elevates with launch_source = "jit_grant".
    let first = cache.evaluate_launch(
        &candidate(HASH_A, 101),
        ExplicitRuleVerdict::Unmatched,
        1_100,
    );
    assert_eq!(
        first,
        LaunchDecision::Elevate {
            grant_id: "g-once".to_owned(),
            token_profile: TokenProfile::ReducedAdmin,
            children: ChildProcessPolicy::Reevaluate,
            launch_source: "jit_grant",
            triggered_armed: false,
            execution_permitted: true,
        }
    );
    assert_eq!(cache.get("g-once").unwrap().status, GrantStatus::Consumed);

    // Second launch is NOT elevated.
    let second = cache.evaluate_launch(
        &candidate(HASH_A, 102),
        ExplicitRuleVerdict::Unmatched,
        1_120,
    );
    assert_eq!(
        second,
        LaunchDecision::NotElevated {
            reason: NoGrantReason::Consumed,
            execution_permitted: false,
        }
    );

    // Check-in report reflects local consumption.
    let reports = cache.drain_use_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].status, GrantStatus::Consumed);
    assert_eq!(reports[0].use_count, 1);

    // Unused grant after 1h becomes ExpiredUnused.
    let mut g_unused = base_grant("g-unused", 2_000);
    sign(&signer, &kid, &mut g_unused);
    cache.ingest_signed_grant(g_unused).unwrap();

    let tick = cache.tick(2_000 + 3_601, &killer);
    assert_eq!(tick.expired_grants, vec!["g-unused".to_owned()]);
    assert_eq!(
        cache.get("g-unused").unwrap().status,
        GrantStatus::ExpiredUnused
    );
}

#[test]
fn explicit_deny_rules_always_win_over_valid_jit_grant() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);
    let mut g = base_grant("g-deny", 1_000);
    sign(&signer, &kid, &mut g);
    cache.ingest_signed_grant(g).unwrap();

    let blocked = cache.evaluate_launch(
        &candidate(HASH_A, 200),
        ExplicitRuleVerdict::BlockElevation,
        1_100,
    );
    assert_eq!(
        blocked,
        LaunchDecision::DeniedByExplicitRule {
            rule: ExplicitRuleVerdict::BlockElevation
        }
    );

    let dropped = cache.evaluate_launch(
        &candidate(HASH_A, 201),
        ExplicitRuleVerdict::DropAdmin,
        1_100,
    );
    assert_eq!(
        dropped,
        LaunchDecision::DeniedByExplicitRule {
            rule: ExplicitRuleVerdict::DropAdmin
        }
    );
    // Grant was not consumed because explicit deny short-circuited evaluation.
    assert_eq!(cache.get("g-deny").unwrap().use_count, 0);
}

#[test]
fn arm_and_trigger_delayed_start_launch_window_and_kill_on_revoke() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);
    let killer = MockProcessKiller::default();

    // 1. Arm-and-trigger grant (7d arm window, 1h active window on trigger).
    let mut armed = base_grant("g-armed", 1_000);
    armed.status = GrantStatus::Armed;
    armed.uses = GrantUses::Unlimited;
    armed.arm = Some(ArmConfig {
        arm_window_secs: 7 * 86_400,
        active_duration_secs: 3_600,
        pinned_sha256: HASH_A.to_owned(),
        armed_at: 1_000,
        arm_expires_at: 1_000 + 7 * 86_400,
        triggered_at: None,
    });
    sign(&signer, &kid, &mut armed);
    cache.ingest_signed_grant(armed).unwrap();

    // Matching launch 2 days later fires the armed grant and sets not_after = now + 3600.
    let fire_at = 1_000 + 2 * 86_400;
    let dec = cache.evaluate_launch(
        &candidate(HASH_A, 501),
        ExplicitRuleVerdict::Unmatched,
        fire_at,
    );
    assert!(matches!(
        dec,
        LaunchDecision::Elevate {
            triggered_armed: true,
            ..
        }
    ));
    let after_fire = cache.get("g-armed").unwrap();
    assert_eq!(after_fire.status, GrantStatus::Active);
    assert_eq!(after_fire.expiry.launch_window_not_after, fire_at + 3_600);

    // T-5m and T-1m warnings fire once each.
    let t5 = cache.tick(fire_at + 3_300, &killer);
    assert_eq!(t5.warnings.len(), 1);
    assert_eq!(t5.warnings[0].threshold_secs, 300);
    assert!(t5.warnings[0].end_now_available);
    let t1 = cache.tick(fire_at + 3_540, &killer);
    assert_eq!(t1.warnings.len(), 1);
    assert_eq!(t1.warnings[0].threshold_secs, 60);

    // Launch window expires at fire_at + 3601, but already-running PID 501 is NOT killed
    // (launch window covers launch, not process lifetime!).
    let exp_tick = cache.tick(fire_at + 3_601, &killer);
    assert_eq!(exp_tick.expired_grants, vec!["g-armed".to_owned()]);
    assert!(exp_tick.killed_pids.is_empty());
    assert!(killer.killed().is_empty());

    // 2. Delayed start + separate execution expiry + kill_on_revoke + high risk.
    let mut delayed = base_grant("g-delay", 10_000);
    delayed.status = GrantStatus::Approved;
    delayed.uses = GrantUses::Unlimited;
    delayed.expiry.execution_not_after = Some(50_000);
    delayed.delayed_start = Some(DelayedStartConfig {
        start_window_secs: 24 * 3_600,
        active_duration_secs: 1_800,
        approved_at: 10_000,
        start_deadline: 10_000 + 24 * 3_600,
        started_at: None,
    });
    sign(&signer, &kid, &mut delayed);
    cache.ingest_signed_grant(delayed).unwrap();

    assert_eq!(
        cache.delayed_start_countdown("g-delay", 10_600),
        Some(24 * 3_600 - 600)
    );
    // Before StartNow, launch is not elevated.
    assert!(matches!(
        cache.evaluate_launch(
            &candidate(HASH_A, 600),
            ExplicitRuleVerdict::Unmatched,
            10_600
        ),
        LaunchDecision::NotElevated {
            reason: NoGrantReason::DelayedStartNotStarted,
            execution_permitted: true
        }
    ));
    cache.start_now("g-delay", 11_000).unwrap();
    let elevated = cache.evaluate_launch(
        &candidate(HASH_A, 601),
        ExplicitRuleVerdict::Unmatched,
        11_050,
    );
    assert!(matches!(elevated, LaunchDecision::Elevate { .. }));

    // High device risk revokes immediately and kills PID 601 (kill_on_revoke = true).
    let killed = cache.on_device_risk_high(11_100, &killer);
    assert_eq!(killed, vec![601]);
    assert_eq!(cache.get("g-delay").unwrap().status, GrantStatus::Revoked);
}

#[test]
fn session_admin_lifecycle_actor_oracle_warnings_and_screen_lock() {
    let accounts = Arc::new(MockAccounts::new("S-1-5-21-100-200-300", None, "WS01"));
    accounts.set_group(ADMINISTRATORS_SID, &[ADMIN_SID]);
    accounts.name(ADMIN_SID, "WS01\\Administrator", AccountKind::User);
    accounts.name(USER_SID, "WS01\\alice", AccountKind::User);
    accounts.sign_in(USER_SID, 2);

    let journal = Arc::new(CompatJournal::in_memory([7u8; 32]));
    let runtime = SessionAdminRuntime::new(Arc::clone(&accounts) as Arc<_>, journal);

    let act_req = SessionAdminActivation {
        grant_id: "sa-1".to_owned(),
        user_sid: USER_SID.to_owned(),
        duration_secs: 600,
        extensions_max: 1,
        user_can_end_early: true,
        preserve_during_screen_lock: false,
        terminate_session_processes_at_end: true,
        force_logoff_at_end: true,
        warn_before_expiry_secs: vec![300, 60],
        mechanism: ElevationMechanism::LocalGroupMembership,
    };

    // Disabled by default (opt-in required).
    assert_eq!(
        runtime.activate(act_req.clone(), 1_000),
        Err(CompatRuntimeError::ModeDisabled("session_admin"))
    );

    runtime.set_enabled(true);
    let active = runtime.activate(act_req, 1_000).unwrap();
    assert!(!active.e8_compliant);
    assert!(active.privileged_group_protection_enforced);
    assert!(active.tamper_guard_enforced);
    assert!(
        accounts
            .group(ADMINISTRATORS_SID)
            .contains(&USER_SID.to_owned())
    );

    // ActorOracle reports user as Palisade-elevated so privileged-group guard
    // stays active and reverts any unauthorized local-group additions.
    let actor = Actor {
        user_sid: Some(USER_SID.to_owned()),
        ..Actor::default()
    };
    assert!(runtime.palisade_elevated(&actor));

    // Extend once (+300s -> expires at 1900); second extension rejected.
    let ext = runtime.extend("sa-1", 300, 1_100).unwrap();
    assert_eq!(ext.expires_at, 1_900);
    assert_eq!(
        runtime.extend("sa-1", 300, 1_150),
        Err(CompatRuntimeError::ExtensionLimitReached)
    );

    // T-5m and T-1m warnings notify session and stamp e8_compliant = false.
    let w5 = runtime.watchdog_tick(1_600);
    assert_eq!(w5.len(), 1);
    assert!(!w5[0].e8_compliant);
    let w1 = runtime.watchdog_tick(1_840);
    assert_eq!(w1.len(), 1);
    assert_eq!(accounts.notified(), vec![2, 2]);

    // Expiry tears down membership, kills elevated processes, and forces logoff.
    runtime.watchdog_tick(1_900);
    assert!(
        !accounts
            .group(ADMINISTRATORS_SID)
            .contains(&USER_SID.to_owned())
    );
    assert_eq!(accounts.logged_off(), vec![2]);
    assert!(!runtime.palisade_elevated(&actor));

    // Screen lock tears down when preserve_during_screen_lock == false.
    runtime
        .activate(
            SessionAdminActivation {
                grant_id: "sa-lock".to_owned(),
                user_sid: USER_SID.to_owned(),
                duration_secs: 600,
                extensions_max: 0,
                user_can_end_early: false,
                preserve_during_screen_lock: false,
                terminate_session_processes_at_end: true,
                force_logoff_at_end: false,
                warn_before_expiry_secs: vec![300, 60],
                mechanism: ElevationMechanism::LocalGroupMembership,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(
        runtime.user_end("sa-lock", 2_050),
        Err(CompatRuntimeError::SelfEndNotAllowed)
    );
    let locked_ended = runtime.on_screen_lock(USER_SID, 2_100);
    assert_eq!(locked_ended, vec!["sa-lock".to_owned()]);
    assert!(
        !accounts
            .group(ADMINISTRATORS_SID)
            .contains(&USER_SID.to_owned())
    );

    // Every emitted event is hard-stamped e8_compliant = false.
    assert!(runtime.events().iter().all(|e| !e.e8_compliant));
}

#[test]
fn session_admin_crash_consistency_and_cleanup_failure_alerting() {
    let dir =
        std::env::temp_dir().join(format!("palisade-compat-crash-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let protector = MemoryProtector::new().unwrap();
    let rng = |buf: &mut [u8]| -> io::Result<()> {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from(i.wrapping_mul(37).wrapping_add(11) & 0xff).unwrap_or(0);
        }
        Ok(())
    };

    let accounts = Arc::new(MockAccounts::new("S-1-5-21-100-200-300", None, "WS02"));
    accounts.set_group(ADMINISTRATORS_SID, &[ADMIN_SID]);

    // Step 1: Agent activates session-admin and adds USER_SID to Administrators,
    // then crashes hard (dropping runtime before expiry/teardown).
    {
        let journal = Arc::new(CompatJournal::open(&dir, &protector, rng).unwrap());
        let rt = SessionAdminRuntime::new(Arc::clone(&accounts) as Arc<_>, journal);
        rt.set_enabled(true);
        rt.activate(
            SessionAdminActivation {
                grant_id: "sa-crash-1".to_owned(),
                user_sid: USER_SID.to_owned(),
                duration_secs: 600,
                extensions_max: 0,
                user_can_end_early: true,
                preserve_during_screen_lock: true,
                terminate_session_processes_at_end: true,
                force_logoff_at_end: false,
                warn_before_expiry_secs: vec![],
                mechanism: ElevationMechanism::LocalGroupMembership,
            },
            1_000,
        )
        .unwrap();
        assert!(
            accounts
                .group(ADMINISTRATORS_SID)
                .contains(&USER_SID.to_owned())
        );
        // Also simulate a mid-add crash where Intent was written and OS added member,
        // without Done ever being written.
        let j2 = CompatJournal::open(&dir, &protector, rng).unwrap();
        let _ = j2
            .record_intent(
                CompatOp::AddAdminMember,
                "sa-crash-mid",
                "S-1-5-21-100-200-300-1002",
                1_600,
                1_050,
            )
            .unwrap();
        accounts
            .add_member(ADMINISTRATORS_SID, "S-1-5-21-100-200-300-1002")
            .unwrap();
    }

    // Step 2: Agent restarts after reboot -> reconciles journal and removes BOTH users!
    {
        let journal = Arc::new(CompatJournal::open(&dir, &protector, rng).unwrap());
        let rt = SessionAdminRuntime::new(Arc::clone(&accounts) as Arc<_>, journal);
        let events = rt.reconcile_on_startup(5_000);
        assert_eq!(events.len(), 2);
        assert!(
            events
                .iter()
                .all(|e| !e.e8_compliant && !e.is_cleanup_failure_alert)
        );
        assert_eq!(
            accounts.group(ADMINISTRATORS_SID),
            vec![ADMIN_SID.to_owned()]
        );
    }

    // Step 3: Cleanup-failure alert when OS refuses removal.
    {
        accounts.fail_remove(USER_SID);
        let journal = Arc::new(CompatJournal::in_memory([9u8; 32]));
        let rt = SessionAdminRuntime::new(Arc::clone(&accounts) as Arc<_>, journal);
        rt.set_enabled(true);
        rt.activate(
            SessionAdminActivation {
                grant_id: "sa-fail-clean".to_owned(),
                user_sid: USER_SID.to_owned(),
                duration_secs: 120,
                extensions_max: 0,
                user_can_end_early: true,
                preserve_during_screen_lock: false,
                terminate_session_processes_at_end: false,
                force_logoff_at_end: false,
                warn_before_expiry_secs: vec![],
                mechanism: ElevationMechanism::LocalGroupMembership,
            },
            6_000,
        )
        .unwrap();
        assert!(!rt.revoke("sa-fail-clean", "test failure", 6_010));
        let events = rt.events();
        let alert = events.last().unwrap();
        assert!(alert.is_cleanup_failure_alert);
        assert!(!alert.e8_compliant);
        assert_eq!(alert.event_type, "session_admin.cleanup_failed");
    }

    // Step 4: Tampering with the on-disk journal is detected on reopen.
    let jpath = dir.join(super::session_compat::COMPAT_JOURNAL_FILE);
    let mut raw = std::fs::read_to_string(&jpath).unwrap();
    raw = raw.replace("sa-crash-1", "sa-tamper!");
    std::fs::write(&jpath, raw).unwrap();
    assert!(matches!(
        CompatJournal::open(&dir, &protector, rng),
        Err(CompatJournalError::Tampered { .. })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ephemeral_admin_password_complexity_lifecycle_and_orphan_sweep() {
    let counter = AtomicU8::new(1);
    let rng = |buf: &mut [u8]| -> io::Result<()> {
        for b in buf.iter_mut() {
            *b = counter.fetch_add(13, Ordering::Relaxed);
        }
        Ok(())
    };

    // Password complexity verification.
    let pwd = generate_complex_password(MIN_EPHEMERAL_PASSWORD_LEN, rng).unwrap();
    assert!(pwd.len() >= 32);
    assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_digit()));
    assert!(pwd.chars().any(|c| !c.is_ascii_alphanumeric()));

    let backend = Arc::new(MockEphemeralAccounts::default());
    backend.seed_orphan("palisade-elev-deadbeef");
    backend.seed_orphan("palisade-tmp-cafebabe");
    backend.seed_orphan("normal-local-user");

    let journal = Arc::new(CompatJournal::in_memory([3u8; 32]));
    let rt = EphemeralAdminRuntime::new(Arc::clone(&backend) as Arc<_>, journal);

    // Startup orphan sweep deletes both ephemeral prefixes and leaves normal users intact.
    let swept = rt.reconcile_orphans_on_startup(1_000);
    assert_eq!(swept.len(), 2);
    assert!(!backend.exists("palisade-elev-deadbeef"));
    assert!(!backend.exists("palisade-tmp-cafebabe"));
    assert!(backend.exists("normal-local-user"));

    // Opt-in required; bulk target rejected.
    let hash_target = GrantTarget::Hash {
        sha256: HASH_A.to_owned(),
        file_name: Some("installer.exe".to_owned()),
    };
    assert!(matches!(
        rt.provision("e1", USER_SID, hash_target.clone(), 600, 2_000, rng),
        Err(CompatRuntimeError::ModeDisabled("ephemeral_admin"))
    ));
    rt.set_enabled(true);
    let bulk_target = GrantTarget::Bulk {
        matchers: vec![hash_target.clone()],
    };
    assert!(matches!(
        rt.provision("e-bulk", USER_SID, bulk_target, 600, 2_000, rng),
        Err(CompatRuntimeError::PerFileTargetRequired)
    ));

    // Provision -> attribution event -> auto disable + delete on exit.
    let prov = rt
        .provision("e-ok", USER_SID, hash_target, 600, 2_000, rng)
        .unwrap();
    assert!(!prov.account.e8_compliant);
    assert!(prov.account.account_name.starts_with("palisade-elev-"));
    assert!(prov.password.len() >= 32);
    assert!(backend.exists(&prov.account.account_name));

    // Password must NEVER appear in any emitted event.
    for ev in rt.events() {
        assert!(!ev.e8_compliant);
        assert!(!ev.detail.contains(prov.password.as_str()));
    }

    assert!(rt.on_process_exit("e-ok", 2_100));
    assert!(!backend.exists(&prov.account.account_name));

    // Cleanup failure raises alert with e8_compliant = false.
    let hash_target2 = GrantTarget::Hash {
        sha256: HASH_B.to_owned(),
        file_name: None,
    };
    let prov2 = rt
        .provision("e-fail", USER_SID, hash_target2, 120, 3_000, rng)
        .unwrap();
    backend.fail_delete(&prov2.account.account_name);
    let cleaned = rt.tick(3_200);
    assert_eq!(cleaned, vec![prov2.account.account_name.clone()]);
    let last = rt.events().pop().unwrap();
    assert!(last.is_cleanup_failure_alert);
    assert!(!last.e8_compliant);
    assert_eq!(last.user_sid.as_deref(), Some(USER_SID));
}

#[test]
fn ingest_preserves_monotonic_state_use_count_and_tightens_window() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);
    let killer = MockProcessKiller::default();

    // 1. Armed grant fired to Active (Consumed for Once) must NEVER be
    // resurrected by re-delivering the signed Armed grant.
    let mut armed = base_grant("g-armed-once", 1_000);
    armed.status = GrantStatus::Armed;
    armed.uses = GrantUses::Once;
    armed.arm = Some(ArmConfig {
        arm_window_secs: 86_400,
        active_duration_secs: 3_600,
        pinned_sha256: HASH_A.to_owned(),
        armed_at: 1_000,
        arm_expires_at: 87_400,
        triggered_at: None,
    });
    sign(&signer, &kid, &mut armed);
    cache.ingest_signed_grant(armed.clone()).unwrap();

    assert!(matches!(
        cache.evaluate_launch(
            &candidate(HASH_A, 10),
            ExplicitRuleVerdict::Unmatched,
            2_000,
        ),
        LaunchDecision::Elevate {
            triggered_armed: true,
            ..
        }
    ));
    assert_eq!(
        cache.get("g-armed-once").unwrap().status,
        GrantStatus::Consumed
    );
    cache.ingest_signed_grant(armed).unwrap();
    assert_eq!(
        cache.get("g-armed-once").unwrap().status,
        GrantStatus::Consumed
    );
    assert_eq!(cache.get("g-armed-once").unwrap().use_count, 1);

    // 2. Expired / ExpiredUnused grants must NEVER be resurrected by re-delivery.
    let mut exp_unused = base_grant("g-exp-unused", 1_000);
    exp_unused.status = GrantStatus::Approved;
    exp_unused.delayed_start = Some(DelayedStartConfig {
        start_window_secs: 600,
        active_duration_secs: 600,
        approved_at: 1_000,
        start_deadline: 1_600,
        started_at: None,
    });
    sign(&signer, &kid, &mut exp_unused);
    cache.ingest_signed_grant(exp_unused.clone()).unwrap();
    cache.tick(1_700, &killer);
    assert_eq!(
        cache.get("g-exp-unused").unwrap().status,
        GrantStatus::ExpiredUnused
    );
    cache.ingest_signed_grant(exp_unused).unwrap();
    assert_eq!(
        cache.get("g-exp-unused").unwrap().status,
        GrantStatus::ExpiredUnused
    );

    // 3. Active grant must NEVER be downgraded back to Armed/Approved.
    let mut delayed_active = base_grant("g-delayed-active", 5_000);
    delayed_active.status = GrantStatus::Approved;
    delayed_active.uses = GrantUses::Unlimited;
    delayed_active.delayed_start = Some(DelayedStartConfig {
        start_window_secs: 3_600,
        active_duration_secs: 1_800,
        approved_at: 5_000,
        start_deadline: 8_600,
        started_at: None,
    });
    sign(&signer, &kid, &mut delayed_active);
    cache.ingest_signed_grant(delayed_active.clone()).unwrap();
    cache.start_now("g-delayed-active", 6_000).unwrap();
    assert_eq!(
        cache.get("g-delayed-active").unwrap().status,
        GrantStatus::Active
    );
    cache.ingest_signed_grant(delayed_active).unwrap();
    let after_redeliver = cache.get("g-delayed-active").unwrap();
    assert_eq!(after_redeliver.status, GrantStatus::Active);
    assert_eq!(after_redeliver.expiry.launch_window_not_after, 7_800);

    // 4. Active Limited grant re-delivery preserves max(use_count), tightens
    // launch_window_not_after, and re-derives Consumed when exhausted.
    let mut limited = base_grant("g-limited", 10_000);
    limited.uses = GrantUses::Limited { max_uses: 2 };
    limited.expiry.launch_window_not_after = 12_000;
    sign(&signer, &kid, &mut limited);
    cache.ingest_signed_grant(limited).unwrap();

    assert!(matches!(
        cache.evaluate_launch(
            &candidate(HASH_A, 20),
            ExplicitRuleVerdict::Unmatched,
            10_100,
        ),
        LaunchDecision::Elevate { .. }
    ));
    assert_eq!(cache.get("g-limited").unwrap().use_count, 1);

    // Re-deliver same ID with wider launch window and use_count=0:
    // use_count stays 1, launch_window_not_after stays tightened at 12_000.
    let mut wider = base_grant("g-limited", 10_000);
    wider.uses = GrantUses::Limited { max_uses: 2 };
    wider.use_count = 0;
    wider.expiry.launch_window_not_after = 20_000;
    sign(&signer, &kid, &mut wider);
    cache.ingest_signed_grant(wider).unwrap();
    let merged = cache.get("g-limited").unwrap();
    assert_eq!(merged.use_count, 1);
    assert_eq!(merged.expiry.launch_window_not_after, 12_000);
    assert_eq!(merged.status, GrantStatus::Active);

    // Tightening max_uses to 1 while local use_count is 1 re-derives Consumed!
    let mut tightened = base_grant("g-limited", 10_000);
    tightened.uses = GrantUses::Limited { max_uses: 1 };
    tightened.use_count = 0;
    tightened.expiry.launch_window_not_after = 11_000;
    sign(&signer, &kid, &mut tightened);
    cache.ingest_signed_grant(tightened).unwrap();
    let consumed = cache.get("g-limited").unwrap();
    assert_eq!(consumed.use_count, 1);
    assert_eq!(consumed.expiry.launch_window_not_after, 11_000);
    assert_eq!(consumed.status, GrantStatus::Consumed);
}

#[test]
fn evaluate_launch_blocks_zero_max_uses_and_exhausted_active_grants() {
    let (signer, kid, pk) = make_signer();
    let mut cache = GrantCacheRuntime::new(pk);

    let mut zero_uses = base_grant("g-zero", 1_000);
    zero_uses.uses = GrantUses::Limited { max_uses: 0 };
    sign(&signer, &kid, &mut zero_uses);
    cache.ingest_signed_grant(zero_uses).unwrap();

    assert_eq!(
        cache.evaluate_launch(
            &candidate(HASH_A, 30),
            ExplicitRuleVerdict::Unmatched,
            1_100,
        ),
        LaunchDecision::NotElevated {
            reason: NoGrantReason::Consumed,
            execution_permitted: false,
        }
    );

    let mut pre_exhausted = base_grant("g-exhausted", 1_000);
    pre_exhausted.uses = GrantUses::Limited { max_uses: 2 };
    pre_exhausted.use_count = 2;
    sign(&signer, &kid, &mut pre_exhausted);
    cache.ingest_signed_grant(pre_exhausted).unwrap();

    assert_eq!(
        cache.evaluate_launch(
            &candidate(HASH_A, 31),
            ExplicitRuleVerdict::Unmatched,
            1_100,
        ),
        LaunchDecision::NotElevated {
            reason: NoGrantReason::Consumed,
            execution_permitted: false,
        }
    );
}

#[test]
fn session_admin_extend_rejects_expired_session_before_watchdog() {
    let accounts = Arc::new(MockAccounts::new("S-1-5-21-100-200-300", None, "WS03"));
    accounts.set_group(ADMINISTRATORS_SID, &[ADMIN_SID]);
    let journal = Arc::new(CompatJournal::in_memory([11u8; 32]));
    let runtime = SessionAdminRuntime::new(Arc::clone(&accounts) as Arc<_>, journal);
    runtime.set_enabled(true);

    let active = runtime
        .activate(
            SessionAdminActivation {
                grant_id: "sa-exp".to_owned(),
                user_sid: USER_SID.to_owned(),
                duration_secs: 600,
                extensions_max: 2,
                user_can_end_early: true,
                preserve_during_screen_lock: true,
                terminate_session_processes_at_end: false,
                force_logoff_at_end: false,
                warn_before_expiry_secs: vec![],
                mechanism: ElevationMechanism::LocalGroupMembership,
            },
            1_000,
        )
        .unwrap();
    assert_eq!(active.expires_at, 1_600);

    // Extending at exact expiry or after expiry (before watchdog_tick runs) is rejected.
    assert!(matches!(
        runtime.extend("sa-exp", 300, 1_600),
        Err(CompatRuntimeError::InvalidRequest(_))
    ));
    assert!(matches!(
        runtime.extend("sa-exp", 300, 1_900),
        Err(CompatRuntimeError::InvalidRequest(_))
    ));
    let still = runtime.active_sessions();
    assert_eq!(still.len(), 1);
    assert_eq!(still[0].expires_at, 1_600);
    assert_eq!(still[0].extensions_used, 0);
}
