//! Deterministic tests for `palisade_agent::ephemeral_trust` (#168).

use std::sync::{Arc, Mutex};

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::elevation_risk::DeviceRiskLevel;
use palisade_policy::ephemeral_trust::{
    ALLOW_REASON_EPHEMERAL_BUILD_TRUST, BuilderProcess, EphemeralTrustDecision,
    EphemeralTrustDenyReason, EphemeralTrustPolicy, EphemeralTrustScope, EphemeralTrustSource,
    ExecutionKind, FileId, FileOrigin, SECONDS_PER_HOUR, SelfAuthoriseRemember, ToolchainTrustMode,
};

use crate::policy_cache::{MemoryProtector, Protector};

use super::runtime::{
    AdminPurgeFilter, BuilderFileClosedEvent, DevTrustTelemetryEvent, EphemeralTrustRuntime,
    ExecutionCheckRequest, FileContentInput, InvalidationReason, MAX_AGGREGATED_SAMPLE_HASHES,
    PromotionAction, QuarantineArchiveHook, QuarantineReceipt, QuarantineUploadRequest,
    SelfAuthoriseError, SelfAuthoriseRequest, TrustCreationOutcome,
};
use super::store::{
    EphemeralTrustHmacKey, EphemeralTrustStore, EphemeralTrustStoreError, FileSealedStoreBackend,
    MemorySealedStoreBackend,
};

const T0_SECS: i64 = 1_800_000_000;
const ALICE_SID: &str = "S-1-5-21-100-200-300-1001";
const BOB_SID: &str = "S-1-5-21-100-200-300-1002";
const DEVICE_ID: &str = "dev-workstation-01";

/// Thread-safe deterministic mocked clock for TTL and sliding-cap tests.
#[derive(Debug)]
struct FakeClock {
    utc_secs: Mutex<i64>,
    mono_secs: Mutex<u64>,
}

impl FakeClock {
    fn new(start_secs: i64) -> Self {
        Self {
            utc_secs: Mutex::new(start_secs),
            mono_secs: Mutex::new(1_000),
        }
    }

    fn advance_secs(&self, delta: i64) {
        *self.utc_secs.lock().unwrap() += delta;
        if let Ok(d) = u64::try_from(delta) {
            *self.mono_secs.lock().unwrap() += d;
        }
    }

    fn advance_hours(&self, hours: i64) {
        self.advance_secs(hours * SECONDS_PER_HOUR);
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(*self.utc_secs.lock().unwrap() * 1_000_000)
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(*self.mono_secs.lock().unwrap() * 1_000_000)
    }
}

fn default_dev_policy() -> EphemeralTrustPolicy {
    EphemeralTrustPolicy {
        output_locations: vec![r"C:\dev\proj".to_owned(), r"C:\dev\staging".to_owned()],
        output_types: vec![".exe".to_owned(), ".dll".to_owned()],
        ..EphemeralTrustPolicy::default()
    }
}

fn make_runtime(
    policy: EphemeralTrustPolicy,
) -> (EphemeralTrustRuntime, Arc<FakeClock>, Arc<dyn Protector>) {
    let clock = Arc::new(FakeClock::new(T0_SECS));
    let protector: Arc<dyn Protector> = Arc::new(MemoryProtector::new().unwrap());
    let hmac_key = EphemeralTrustHmacKey::from_bytes([0x42; 32]);
    let store = EphemeralTrustStore::open(
        Arc::clone(&protector),
        hmac_key,
        Box::new(MemorySealedStoreBackend::default()),
    )
    .unwrap();
    let rt = EphemeralTrustRuntime::new(DEVICE_ID, policy, store, Arc::clone(&clock) as _);
    (rt, clock, protector)
}

fn fixture_compiler_event(
    run_id: &str,
    file_id: FileId,
    path: &str,
    bytes: Vec<u8>,
    user_sid: &str,
    origin: FileOrigin,
) -> BuilderFileClosedEvent {
    BuilderFileClosedEvent {
        builder_run_id: run_id.to_owned(),
        file_id,
        path: path.to_owned(),
        content: FileContentInput::Bytes(bytes),
        builder_process: BuilderProcess {
            identity: r"C:\toolchains\fixture-cc\cc.exe".to_owned(),
            sha256: "11".repeat(32),
            signer: Some("CN=Fixture Toolchain Signer".to_owned()),
        },
        builder_root_toolchain_id: "fixture-cc".to_owned(),
        toolchain_version: "1.0.0".to_owned(),
        trust_mode: ToolchainTrustMode::OutputsEphemeral,
        depth: 0,
        user_sid: user_sid.to_owned(),
        origin,
    }
}

fn exec_req(
    file_id: Option<FileId>,
    path: &str,
    bytes: Vec<u8>,
    user_sid: &str,
    origin: FileOrigin,
) -> ExecutionCheckRequest {
    ExecutionCheckRequest {
        file_id,
        path: path.to_owned(),
        content: FileContentInput::Bytes(bytes),
        user_sid: user_sid.to_owned(),
        origin,
        execution_kind: ExecutionKind::ProcessExecute,
        product_name: None,
        internally_signed: false,
    }
}

/// Fixture compiler build -> run -> 1-byte hex edit -> blocked -> rebuild -> runs.
#[test]
fn fixture_compiler_build_run_hex_edit_blocked_rebuild_runs() {
    let (mut rt, _clock, _prot) = make_runtime(default_dev_policy());
    let fid = FileId {
        volume: 0xAA01,
        id: 1001,
    };
    let exe_path = r"C:\dev\proj\target\hello.exe";
    let build1 = b"MZ\x90\x00FIXTURE_BINARY_V1_PAYLOAD".to_vec();

    // 1. Build with approved fixture compiler.
    let created = rt.on_builder_file_closed(fixture_compiler_event(
        "run-1",
        fid,
        exe_path,
        build1.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    let TrustCreationOutcome::Created {
        tagged_origin,
        refreshed,
        ..
    } = created
    else {
        panic!("expected Created, got {created:?}");
    };
    assert_eq!(tagged_origin, FileOrigin::Built);
    assert!(!refreshed);

    // 2. Run freshly built binary -> allowed with allow_reason=ephemeral_build_trust.
    let res1 = rt.evaluate_execution(&exec_req(
        Some(fid),
        exe_path,
        build1.clone(),
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert!(res1.decision.is_allowed());
    assert!(!res1.mutated_entry_invalidated);

    // 3. Edit 1 byte with a hex editor -> blocked AND stale entry invalidated.
    let mut edited = build1.clone();
    edited[10] ^= 0x01;
    let res_edited = rt.evaluate_execution(&exec_req(
        Some(fid),
        exe_path,
        edited,
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert!(!res_edited.decision.is_allowed());
    assert!(res_edited.mutated_entry_invalidated);
    assert_eq!(rt.store().len(), 0);

    // 4. Rebuild with fixture compiler -> runs again.
    let build2 = b"MZ\x90\x00FIXTURE_BINARY_V2_REBUILT".to_vec();
    let rebuilt = rt.on_builder_file_closed(fixture_compiler_event(
        "run-2",
        fid,
        exe_path,
        build2.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(matches!(rebuilt, TrustCreationOutcome::Created { .. }));
    let res2 = rt.evaluate_execution(&exec_req(
        Some(fid),
        exe_path,
        build2,
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert!(res2.decision.is_allowed());

    // Verify telemetry contains devtrust.used with allow_reason=ephemeral_build_trust and invalidation.
    let events = rt.drain_telemetry();
    assert!(events.iter().any(|e| matches!(
        e,
        DevTrustTelemetryEvent::Used { allow_reason, .. }
            if allow_reason == ALLOW_REASON_EPHEMERAL_BUILD_TRUST
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        DevTrustTelemetryEvent::Invalidated {
            reason: InvalidationReason::ByteMutation,
            affected_count: 1,
            ..
        }
    )));
}

/// Incremental linker (`/INCREMENTAL`) patches file in place on the same `file_id`,
/// refreshing trust for the new bytes and revoking the old hash.
#[test]
fn incremental_linker_refreshes_entry_and_invalidates_previous_hash() {
    let (mut rt, _clock, _prot) = make_runtime(default_dev_policy());
    let fid = FileId {
        volume: 0xAA02,
        id: 2002,
    };
    let path = r"C:\dev\proj\target\app.dll";
    let v1 = b"DLL_LINK_PASS_1".to_vec();
    let v2 = b"DLL_LINK_PASS_2_PATCHED".to_vec();

    let first = rt.on_builder_file_closed(fixture_compiler_event(
        "link-1",
        fid,
        path,
        v1.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(matches!(
        first,
        TrustCreationOutcome::Created {
            refreshed: false,
            ..
        }
    ));

    let second = rt.on_builder_file_closed(fixture_compiler_event(
        "link-2",
        fid,
        path,
        v2.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(matches!(
        second,
        TrustCreationOutcome::Created {
            refreshed: true,
            ..
        }
    ));
    assert_eq!(rt.store().len(), 1);

    // Old pre-link bytes are no longer trusted.
    let old_check = rt.evaluate_execution(&exec_req(None, path, v1, ALICE_SID, FileOrigin::Built));
    assert!(!old_check.decision.is_allowed());

    // New linked DLL is trusted for image load.
    let mut dll_req = exec_req(Some(fid), path, v2, ALICE_SID, FileOrigin::Built);
    dll_req.execution_kind = ExecutionKind::ImageLoad;
    assert!(rt.evaluate_execution(&dll_req).decision.is_allowed());
}

/// Mocked-clock TTL expiration and sliding TTL extension capped at `max_lifetime_hours`.
#[test]
fn mocked_clock_ttl_and_sliding_cap() {
    // Part A: fixed 12h TTL expires cleanly at +12h.
    let (mut rt_fixed, clock_fixed, _) = make_runtime(default_dev_policy());
    let fid = FileId { volume: 1, id: 10 };
    let path = r"C:\dev\proj\tool.exe";
    let bytes = b"FIXED_TTL_BIN".to_vec();
    rt_fixed.on_builder_file_closed(fixture_compiler_event(
        "r1",
        fid,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));

    clock_fixed.advance_hours(11);
    assert!(
        rt_fixed
            .evaluate_execution(&exec_req(
                Some(fid),
                path,
                bytes.clone(),
                ALICE_SID,
                FileOrigin::Built
            ))
            .decision
            .is_allowed()
    );
    clock_fixed.advance_hours(1); // T0 + 12h -> expired!
    let expired = rt_fixed.evaluate_execution(&exec_req(
        Some(fid),
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert_eq!(
        expired.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::Expired
        }
    );
    let telemetry = rt_fixed.drain_telemetry();
    assert!(telemetry.iter().any(|e| matches!(
        e,
        DevTrustTelemetryEvent::Expired(summary) if summary.total_count == 1
    )));

    // Part B: sliding TTL (12h TTL, 24h max_lifetime) extends on each run up to 24h hard cap.
    let mut sliding_policy = default_dev_policy();
    sliding_policy.ttl_hours = 12;
    sliding_policy.sliding = true;
    sliding_policy.max_lifetime_hours = 24;
    let (mut rt_slide, clock_slide, _) = make_runtime(sliding_policy);
    rt_slide.on_builder_file_closed(fixture_compiler_event(
        "r2",
        fid,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));

    // At +10h: runs and extends expires_at to +22h.
    clock_slide.advance_hours(10);
    assert!(
        rt_slide
            .evaluate_execution(&exec_req(
                Some(fid),
                path,
                bytes.clone(),
                ALICE_SID,
                FileOrigin::Built
            ))
            .decision
            .is_allowed()
    );

    // At +18h (past original 12h TTL!): still allowed, extends to capped +24h.
    clock_slide.advance_hours(8);
    assert!(
        rt_slide
            .evaluate_execution(&exec_req(
                Some(fid),
                path,
                bytes.clone(),
                ALICE_SID,
                FileOrigin::Built
            ))
            .decision
            .is_allowed()
    );

    // At +24h: hits hard max_lifetime_hours cap and is blocked!
    clock_slide.advance_hours(6);
    let at_cap = rt_slide.evaluate_execution(&exec_req(
        Some(fid),
        path,
        bytes,
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert_eq!(
        at_cap.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::Expired
        }
    );
}

/// Copy to `%TEMP%` is blocked; copy to another allowed `output_locations` folder is allowed
/// unless `require_same_path` is enabled.
#[test]
fn copy_to_temp_blocked_and_allowed_output_location_permitted() {
    let (mut rt, _clock, _) = make_runtime(default_dev_policy());
    let fid = FileId { volume: 1, id: 20 };
    let build_path = r"C:\dev\proj\bin\tool.exe";
    let bytes = b"PORTABLE_DEV_BIN".to_vec();
    rt.on_builder_file_closed(fixture_compiler_event(
        "copy-run",
        fid,
        build_path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));

    // Copy to %TEMP% -> blocked!
    let temp_res = rt.evaluate_execution(&exec_req(
        None,
        r"C:\Users\alice\AppData\Local\Temp\tool.exe",
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert_eq!(
        temp_res.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::OutsideOutputLocations
        }
    );

    // Copy to second configured output location -> allowed!
    let staging_res = rt.evaluate_execution(&exec_req(
        None,
        r"C:\dev\staging\tool.exe",
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert!(staging_res.decision.is_allowed());

    // With require_same_path=true -> staging copy is blocked!
    let mut strict_policy = default_dev_policy();
    strict_policy.require_same_path = true;
    let (mut rt_strict, _, _) = make_runtime(strict_policy);
    rt_strict.on_builder_file_closed(fixture_compiler_event(
        "copy-run",
        fid,
        build_path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    let strict_copy = rt_strict.evaluate_execution(&exec_req(
        None,
        r"C:\dev\staging\tool.exe",
        bytes,
        ALICE_SID,
        FileOrigin::Built,
    ));
    assert_eq!(
        strict_copy.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::PathMismatch
        }
    );
}

/// Another user on the same device cannot run the first user's ephemeral output under `User` scope.
#[test]
fn cross_user_blocked_under_user_scope() {
    let (mut rt, _clock, _) = make_runtime(default_dev_policy());
    let fid = FileId { volume: 1, id: 30 };
    let path = r"C:\dev\proj\alice.exe";
    let bytes = b"ALICE_ONLY_BIN".to_vec();
    rt.on_builder_file_closed(fixture_compiler_event(
        "u1",
        fid,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));

    // Bob is blocked under User scope.
    let bob = rt.evaluate_execution(&exec_req(
        Some(fid),
        path,
        bytes.clone(),
        BOB_SID,
        FileOrigin::Built,
    ));
    assert_eq!(
        bob.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::WrongUser
        }
    );

    // Under Device scope, Bob is allowed on the same device.
    let mut dev_scope_policy = default_dev_policy();
    dev_scope_policy.scope = EphemeralTrustScope::Device;
    let (mut rt_dev, _, _) = make_runtime(dev_scope_policy);
    rt_dev.on_builder_file_closed(fixture_compiler_event(
        "u2",
        fid,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(
        rt_dev
            .evaluate_execution(&exec_req(
                Some(fid),
                path,
                bytes,
                BOB_SID,
                FileOrigin::Built
            ))
            .decision
            .is_allowed()
    );
}

/// A builder that downloads a binary over the network (`FileOrigin::Fetched`) never mints trust.
#[test]
fn network_fetched_output_is_blocked() {
    let (mut rt, _clock, _) = make_runtime(default_dev_policy());
    let fid = FileId { volume: 1, id: 40 };
    let path = r"C:\dev\proj\downloaded.exe";
    let bytes = b"DOWNLOADED_PAYLOAD".to_vec();

    let outcome = rt.on_builder_file_closed(fixture_compiler_event(
        "net-run",
        fid,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Fetched,
    ));
    assert_eq!(
        outcome,
        TrustCreationOutcome::BlockedOrigin(FileOrigin::Fetched)
    );
    assert!(rt.store().is_empty());

    let exec = rt.evaluate_execution(&exec_req(
        Some(fid),
        path,
        bytes,
        ALICE_SID,
        FileOrigin::Fetched,
    ));
    assert_eq!(
        exec.decision,
        EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::BlockedOrigin(FileOrigin::Fetched)
        }
    );
}

/// Write-after-close, rename-over, dev-mode end, high device risk, admin purge,
/// and toolchain version bump all revoke ephemeral trust immediately.
#[test]
fn invalidation_and_revocation_triggers() {
    let mut policy = default_dev_policy();
    policy.requires_dev_mode = true;
    let (mut rt, _clock, _) = make_runtime(policy);
    let path = r"C:\dev\proj\svc.exe";
    let bytes = b"SERVICE_BIN_V1".to_vec();

    // Without active dev mode session, creation is refused.
    let denied_no_dev = rt.on_builder_file_closed(fixture_compiler_event(
        "rev-0",
        FileId { volume: 1, id: 50 },
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(denied_no_dev, TrustCreationOutcome::DevModeRequired);

    // Start dev mode session and build.
    rt.start_dev_mode_session("dev-sess-42");
    let fid1 = FileId { volume: 1, id: 51 };
    assert!(matches!(
        rt.on_builder_file_closed(fixture_compiler_event(
            "rev-1",
            fid1,
            path,
            bytes.clone(),
            ALICE_SID,
            FileOrigin::Local,
        )),
        TrustCreationOutcome::Created { .. }
    ));

    // Write-after-close by non-builder invalidates immediately (approved builder write ignored here).
    assert!(!rt.on_file_write_after_close(fid1, true));
    assert!(rt.on_file_write_after_close(fid1, false));
    assert!(rt.store().is_empty());

    // Rename-over by non-builder invalidates by path/file_id.
    let fid2 = FileId { volume: 1, id: 52 };
    rt.on_builder_file_closed(fixture_compiler_event(
        "rev-2",
        fid2,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(rt.on_file_rename_over(Some(fid2), path, false), 1);
    assert!(rt.store().is_empty());

    // Toolchain version bump revokes stale entries.
    let fid3 = FileId { volume: 1, id: 53 };
    rt.on_builder_file_closed(fixture_compiler_event(
        "rev-3",
        fid3,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(rt.on_toolchain_version_bumped("fixture-cc", "2.0.0"), 1);
    assert!(rt.store().is_empty());

    // High device risk revokes all entries and suspends creation.
    let fid4 = FileId { volume: 1, id: 54 };
    rt.on_builder_file_closed(fixture_compiler_event(
        "rev-4",
        fid4,
        path,
        bytes.clone(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(rt.on_device_risk_changed(DeviceRiskLevel::High), 1);
    assert!(rt.store().is_empty());
    assert_eq!(
        rt.on_builder_file_closed(fixture_compiler_event(
            "rev-4b",
            fid4,
            path,
            bytes.clone(),
            ALICE_SID,
            FileOrigin::Local,
        )),
        TrustCreationOutcome::HighDeviceRisk
    );
    rt.on_device_risk_changed(DeviceRiskLevel::Low);

    // Admin purge by user.
    let fid5 = FileId { volume: 1, id: 55 };
    let fid6 = FileId { volume: 1, id: 56 };
    rt.on_builder_file_closed(fixture_compiler_event(
        "rev-5",
        fid5,
        r"C:\dev\proj\a.exe",
        b"A".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    rt.on_builder_file_closed(fixture_compiler_event(
        "rev-5",
        fid6,
        r"C:\dev\proj\b.exe",
        b"B".to_vec(),
        BOB_SID,
        FileOrigin::Local,
    ));
    assert_eq!(
        rt.admin_purge(&AdminPurgeFilter::User(ALICE_SID.to_owned()), "secops-1"),
        1
    );
    assert_eq!(rt.store().len(), 1);

    // Ending dev mode revokes remaining session-bound entries.
    assert_eq!(rt.end_dev_mode_session(), 1);
    assert!(rt.store().is_empty());
}

struct MockQuarantine {
    uploaded: Mutex<Vec<QuarantineUploadRequest>>,
}

impl QuarantineArchiveHook for MockQuarantine {
    fn archive(&self, req: &QuarantineUploadRequest) -> Result<QuarantineReceipt, String> {
        let len = u64::try_from(req.bytes.len()).unwrap_or(0);
        self.uploaded.lock().unwrap().push(req.clone());
        Ok(QuarantineReceipt {
            archive_id: format!("qar-{}", &req.sha256[..8]),
            bytes_archived: len,
        })
    }
}

/// Self-authorisation workflow: disabled by default, rejects external origins,
/// enforces MFA/justification, archives to forensic quarantine, and honours `ThisRun`.
#[test]
fn self_authorisation_workflow_and_forensic_quarantine() {
    // Disabled by default.
    let (mut rt_off, _, _) = make_runtime(default_dev_policy());
    let base_req = SelfAuthoriseRequest {
        file_id: FileId { volume: 2, id: 1 },
        path: r"C:\dev\proj\custom.exe".to_owned(),
        content: FileContentInput::Bytes(b"CUSTOM_TOOL".to_vec()),
        user_sid: ALICE_SID.to_owned(),
        origin: FileOrigin::Local,
        justification: "Running local diagnostic build".to_owned(),
        mfa_verified: true,
        remember: SelfAuthoriseRemember::ThisRun,
        session_id: None,
    };
    assert_eq!(
        rt_off.self_authorise(&base_req),
        Err(SelfAuthoriseError::Disabled)
    );

    // Enable self-authorisation with MFA + 64-byte quarantine limit.
    let mut policy = default_dev_policy();
    policy.self_authorise_build_outputs = true;
    policy.self_authorise_require_mfa = true;
    policy.self_authorise_quarantine_max_bytes = Some(64);
    let quarantine = Arc::new(MockQuarantine {
        uploaded: Mutex::new(Vec::new()),
    });
    let (rt_raw, _, _) = make_runtime(policy);
    let mut rt = rt_raw.with_quarantine_hook(Arc::clone(&quarantine) as _);

    // External origins are NEVER permitted for self-authorisation.
    for blocked in [
        FileOrigin::Internet,
        FileOrigin::Email,
        FileOrigin::Removable,
        FileOrigin::Fetched,
    ] {
        let mut r = base_req.clone();
        r.origin = blocked;
        assert_eq!(
            rt.self_authorise(&r),
            Err(SelfAuthoriseError::DisallowedOrigin(blocked))
        );
    }

    // Missing MFA rejected.
    let mut no_mfa = base_req.clone();
    no_mfa.mfa_verified = false;
    assert_eq!(
        rt.self_authorise(&no_mfa),
        Err(SelfAuthoriseError::MfaRequired)
    );

    // Valid ThisRun self-authorisation archives binary, allows once, then consumes entry!
    let res = rt.self_authorise(&base_req).unwrap();
    assert!(res.quarantine_receipt.is_some());
    assert_eq!(quarantine.uploaded.lock().unwrap().len(), 1);

    let first_run = rt.evaluate_execution(&exec_req(
        Some(base_req.file_id),
        &base_req.path,
        b"CUSTOM_TOOL".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(first_run.decision.is_allowed());
    assert!(matches!(
        first_run.decision,
        EphemeralTrustDecision::Allow {
            source: EphemeralTrustSource::SelfAuthorised,
            ..
        }
    ));

    // Second run is denied because `remember == ThisRun` was consumed!
    let second_run = rt.evaluate_execution(&exec_req(
        Some(base_req.file_id),
        &base_req.path,
        b"CUSTOM_TOOL".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert!(!second_run.decision.is_allowed());
}

/// Sealed local store round-trips via `Protector` + HMAC-SHA256 and detects any tampering.
#[test]
fn sealed_store_persists_roundtrips_and_detects_tampering() {
    let dir = std::env::temp_dir().join(format!(
        "palisade-ephemeral-trust-store-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let db_path = dir.join("ephemeral_trust.sealed");

    let protector: Arc<dyn Protector> = Arc::new(MemoryProtector::new().unwrap());
    let key = EphemeralTrustHmacKey::generate().unwrap();

    // Create, populate, and persist to disk.
    let mut store = EphemeralTrustStore::open(
        Arc::clone(&protector),
        key.clone(),
        Box::new(FileSealedStoreBackend::new(&db_path)),
    )
    .unwrap();
    let policy = default_dev_policy();
    let (mut rt, _clock, _) = make_runtime(policy.clone());
    // Reuse runtime helper by building directly in a runtime backed by our disk store.
    let clock = Arc::new(FakeClock::new(T0_SECS));
    let mut disk_rt = EphemeralTrustRuntime::new(DEVICE_ID, policy, store, clock);
    let fid = FileId { volume: 9, id: 99 };
    disk_rt.on_builder_file_closed(fixture_compiler_event(
        "persist-1",
        fid,
        r"C:\dev\proj\persisted.exe",
        b"PERSISTED_BIN".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    disk_rt.persist_store().unwrap();

    // Sealed file must not expose plaintext SHA-256 or path.
    let raw = std::fs::read(&db_path).unwrap();
    assert!(!raw.windows(13).any(|w| w == b"PERSISTED_BIN"));
    assert!(!raw.windows(13).any(|w| w == b"persisted.exe"));

    // Reopen with same protector + key -> entry restored cleanly.
    store = EphemeralTrustStore::open(
        Arc::clone(&protector),
        key.clone(),
        Box::new(FileSealedStoreBackend::new(&db_path)),
    )
    .unwrap();
    assert_eq!(store.len(), 1);
    assert!(store.get_by_file_id(fid).is_some());

    // Wrong HMAC key -> Tampered error.
    let wrong_key = EphemeralTrustHmacKey::from_bytes([0x99; 32]);
    let wrong_key_err = EphemeralTrustStore::open(
        Arc::clone(&protector),
        wrong_key,
        Box::new(FileSealedStoreBackend::new(&db_path)),
    )
    .unwrap_err();
    assert!(matches!(
        wrong_key_err,
        EphemeralTrustStoreError::Tampered(_)
    ));

    // Bit flip on sealed file -> Tampered error.
    let mut tampered = raw;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    std::fs::write(&db_path, &tampered).unwrap();
    let flip_err = EphemeralTrustStore::open(
        Arc::clone(&protector),
        key,
        Box::new(FileSealedStoreBackend::new(&db_path)),
    )
    .unwrap_err();
    assert!(matches!(flip_err, EphemeralTrustStoreError::Tampered(_)));

    // Clean up unused dummy runtime & temp dir.
    let _ = rt.drain_telemetry();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Aggregated `devtrust.created` caps sample hashes at 20, and promotion candidate
/// detector surfaces frequently-trusted outputs with recommended actions.
#[test]
fn telemetry_aggregation_and_promotion_candidates() {
    let (mut rt, _clock, _) = make_runtime(default_dev_policy());

    // Emit 25 outputs in a single builder run -> aggregated count=25, sample_sha256s.len()==20.
    for i in 0u64..25 {
        let fid = FileId {
            volume: 3,
            id: u128::from(i + 1),
        };
        let path = format!(r"C:\dev\proj\mod_{i}.exe");
        let payload = format!("MODULE_BINARY_{i}").into_bytes();
        rt.on_builder_file_closed(fixture_compiler_event(
            "big-build-1",
            fid,
            &path,
            payload,
            ALICE_SID,
            FileOrigin::Local,
        ));
    }

    // Run `mod_0.exe` 4 times as Alice (internally signed) -> exceeds min_uses=3.
    let mut req = exec_req(
        Some(FileId { volume: 3, id: 1 }),
        r"C:\dev\proj\mod_0.exe",
        b"MODULE_BINARY_0".to_vec(),
        ALICE_SID,
        FileOrigin::Built,
    );
    req.product_name = Some("Acme.LocalTool".to_owned());
    req.internally_signed = true;
    for _ in 0..4 {
        assert!(rt.evaluate_execution(&req).decision.is_allowed());
    }

    let events = rt.drain_telemetry();
    let created_summary = events
        .iter()
        .find_map(|e| match e {
            DevTrustTelemetryEvent::Created(s) => Some(s),
            _ => None,
        })
        .expect("expected aggregated devtrust.created event");
    assert_eq!(created_summary.builder_run_id, "big-build-1");
    assert_eq!(created_summary.total_count, 25);
    assert_eq!(
        created_summary.sample_sha256s.len(),
        MAX_AGGREGATED_SAMPLE_HASHES
    );

    let candidates = rt.promotion_candidates(3, 5);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].binary_key, "acme.localtool");
    assert_eq!(candidates[0].total_uses, 4);
    assert_eq!(
        candidates[0].recommended_actions,
        vec![
            PromotionAction::MoveToSigningPipeline,
            PromotionAction::CreatePublisherProductRule,
            PromotionAction::CreateExpiringHashRule,
        ]
    );
}

/// 20,000-entry load & expired-first LRU eviction benchmark test (#168).
#[test]
fn twenty_thousand_entry_expired_first_lru_eviction_benchmark() {
    let mut policy = default_dev_policy();
    policy.max_entries_per_user = 5_000;
    policy.ttl_hours = 1;
    let (mut rt, clock, _) = make_runtime(policy);

    // Phase 1: Insert 5,000 entries at T0 (expire at T0 + 1h).
    for i in 0u64..5_000 {
        let fid = FileId {
            volume: 7,
            id: u128::from(i + 1),
        };
        let path = format!(r"C:\dev\proj\old_{i}.exe");
        let bytes = format!("OLD_BUILD_{i}").into_bytes();
        let outcome = rt.on_builder_file_closed(fixture_compiler_event(
            "bench-phase-1",
            fid,
            &path,
            bytes,
            ALICE_SID,
            FileOrigin::Local,
        ));
        assert!(matches!(outcome, TrustCreationOutcome::Created { .. }));
    }
    assert_eq!(rt.store().user_entry_count(ALICE_SID), 5_000);

    // Advance 2 hours so all 5,000 Phase-1 entries are expired.
    clock.advance_hours(2);

    // Phase 2: Insert 15,000 more entries (20,000 total inserts!).
    // The first 5,000 evict all expired Phase-1 entries; the remaining 10,000 evict LRU Phase-2 entries.
    for i in 5_000u64..20_000 {
        let fid = FileId {
            volume: 7,
            id: u128::from(i + 1),
        };
        let path = format!(r"C:\dev\proj\new_{i}.exe");
        let bytes = format!("NEW_BUILD_{i}").into_bytes();
        let outcome = rt.on_builder_file_closed(fixture_compiler_event(
            "bench-phase-2",
            fid,
            &path,
            bytes,
            ALICE_SID,
            FileOrigin::Local,
        ));
        assert!(matches!(outcome, TrustCreationOutcome::Created { .. }));
    }

    // Store stayed strictly capped at 5,000 entries; oldest remaining is id=15_001, newest is id=20_000.
    assert_eq!(rt.store().user_entry_count(ALICE_SID), 5_000);
    assert_eq!(rt.store().len(), 5_000);
    assert!(
        rt.store()
            .get_by_file_id(FileId { volume: 7, id: 1 })
            .is_none()
    );
    assert!(
        rt.store()
            .get_by_file_id(FileId {
                volume: 7,
                id: 15_000
            })
            .is_none()
    );
    assert!(
        rt.store()
            .get_by_file_id(FileId {
                volume: 7,
                id: 15_001
            })
            .is_some()
    );
    assert!(
        rt.store()
            .get_by_file_id(FileId {
                volume: 7,
                id: 20_000
            })
            .is_some()
    );
}

/// Disk-backed post-close hashing and `max_file_size_bytes` enforcement emit
/// `devtrust.oversized_skipped` without hashing or trusting oversized files.
#[test]
fn disk_path_post_close_hashing_and_oversized_cap() {
    let dir = std::env::temp_dir().join(format!(
        "palisade-ephemeral-trust-disk-hash-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ok_file = dir.join("small.exe");
    let big_file = dir.join("huge.exe");
    std::fs::write(&ok_file, b"SMALL_OK_BIN").unwrap();
    std::fs::write(&big_file, vec![0x5Au8; 128]).unwrap();

    let mut policy = default_dev_policy();
    policy.max_file_size_bytes = 64;
    let (mut rt, _clock, _) = make_runtime(policy);

    let mut ok_evt = fixture_compiler_event(
        "disk-1",
        FileId { volume: 8, id: 1 },
        r"C:\dev\proj\small.exe",
        Vec::new(),
        ALICE_SID,
        FileOrigin::Local,
    );
    ok_evt.content = FileContentInput::DiskPath(ok_file.clone());
    assert!(matches!(
        rt.on_builder_file_closed(ok_evt),
        TrustCreationOutcome::Created { .. }
    ));

    let mut exec = exec_req(
        Some(FileId { volume: 8, id: 1 }),
        r"C:\dev\proj\small.exe",
        Vec::new(),
        ALICE_SID,
        FileOrigin::Built,
    );
    exec.content = FileContentInput::DiskPath(ok_file);
    assert!(rt.evaluate_execution(&exec).decision.is_allowed());

    let mut big_evt = fixture_compiler_event(
        "disk-1",
        FileId { volume: 8, id: 2 },
        r"C:\dev\proj\huge.exe",
        Vec::new(),
        ALICE_SID,
        FileOrigin::Local,
    );
    big_evt.content = FileContentInput::DiskPath(big_file);
    assert_eq!(
        rt.on_builder_file_closed(big_evt),
        TrustCreationOutcome::Oversized {
            size: 128,
            limit: 64
        }
    );

    let telemetry = rt.drain_telemetry();
    assert!(telemetry.iter().any(|e| matches!(
        e,
        DevTrustTelemetryEvent::OversizedSkipped {
            size: 128,
            limit: 64,
            ..
        }
    )));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sweep-expired aggregation, toolchain/all admin purges, and session/TTL self-authorisation.
#[test]
fn sweep_expired_admin_purges_and_session_self_authorisation() {
    let mut policy = default_dev_policy();
    policy.self_authorise_build_outputs = true;
    policy.ttl_hours = 2;
    let (mut rt, clock, _) = make_runtime(policy);
    rt.start_dev_mode_session("sess-99");

    // Self-authorise with Session retention.
    let session_req = SelfAuthoriseRequest {
        file_id: FileId { volume: 5, id: 1 },
        path: r"C:\dev\proj\sess_tool.exe".to_owned(),
        content: FileContentInput::Bytes(b"SESSION_TOOL".to_vec()),
        user_sid: ALICE_SID.to_owned(),
        origin: FileOrigin::Local,
        justification: "Session utility".to_owned(),
        mfa_verified: false,
        remember: SelfAuthoriseRemember::Session,
        session_id: Some("sess-99".to_owned()),
    };
    rt.self_authorise(&session_req).unwrap();

    // Runs multiple times during the same session.
    for _ in 0..2 {
        assert!(
            rt.evaluate_execution(&exec_req(
                Some(session_req.file_id),
                &session_req.path,
                b"SESSION_TOOL".to_vec(),
                ALICE_SID,
                FileOrigin::Local,
            ))
            .decision
            .is_allowed()
        );
    }

    // Also add two toolchain-built outputs and test Toolchain + All purges and sweep_expired.
    rt.on_builder_file_closed(fixture_compiler_event(
        "p1",
        FileId { volume: 5, id: 2 },
        r"C:\dev\proj\tc1.exe",
        b"TC1".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(
        rt.admin_purge(&AdminPurgeFilter::Toolchain("fixture-cc".to_owned()), "ops"),
        1
    );

    // Advance past 2h TTL and sweep remaining expired session entry.
    clock.advance_hours(3);
    assert_eq!(rt.sweep_expired(), 1);
    assert!(rt.store().is_empty());

    let events = rt.drain_telemetry();
    assert!(events.iter().any(|e| matches!(
        e,
        DevTrustTelemetryEvent::Expired(s) if s.total_count == 1
    )));

    // Add one entry and verify AdminPurgeFilter::All clears it.
    rt.on_builder_file_closed(fixture_compiler_event(
        "p2",
        FileId { volume: 5, id: 3 },
        r"C:\dev\proj\tc2.exe",
        b"TC2".to_vec(),
        ALICE_SID,
        FileOrigin::Local,
    ));
    assert_eq!(rt.admin_purge(&AdminPurgeFilter::All, "ops"), 1);
    assert!(rt.store().is_empty());
}
