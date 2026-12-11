//! Unit and integration tests for `palisade_agent::dev_folders` (#164).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};

use palisade_core::platform::{Clock, MonotonicTime, UtcTime};
use palisade_policy::dev_folders::{
    AclSafetyStatus, AllowedType, CompilerTempRule, DEFAULT_BUILD_CACHE_PATHS, DevFolder,
    DevFolderDecision, DevFolderDenyReason, DevFoldersPolicy, DevVolumePolicy, ExceptionMetadata,
    ExecutionRequest, FileOriginKind, IntermediateIgnoreList, OriginVerificationStatus, OwnerScope,
    PerfExclusion, PerfProcessMatcher, ProcessFacts, ProcessMatcher, ToolchainMatcherGroup,
    TrustedDevVolume,
};
use palisade_policy::model::{Date, Timestamp};

use super::*;

struct FakeClock {
    secs: AtomicI64,
}

impl FakeClock {
    fn new(secs: i64) -> Self {
        Self {
            secs: AtomicI64::new(secs),
        }
    }

    fn advance(&self, delta_secs: i64) {
        self.secs.fetch_add(delta_secs, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.secs.load(Ordering::SeqCst).saturating_mul(1_000_000))
    }

    fn monotonic(&self) -> MonotonicTime {
        let s = u64::try_from(self.secs.load(Ordering::SeqCst).max(0)).unwrap_or(0);
        MonotonicTime(s.saturating_mul(1_000_000))
    }
}

struct MockAclInspector {
    probes: BTreeMap<String, Result<PathSafetyProbe, AclInspectError>>,
}

impl MockAclInspector {
    fn new() -> Self {
        Self {
            probes: BTreeMap::new(),
        }
    }

    fn set_probe(&mut self, root: &str, probe: PathSafetyProbe) {
        self.probes.insert(root.to_ascii_lowercase(), Ok(probe));
    }

    fn set_error(&mut self, root: &str, msg: &str) {
        self.probes
            .insert(root.to_ascii_lowercase(), Err(AclInspectError::new(msg)));
    }
}

impl AclInspector for MockAclInspector {
    fn inspect(&self, root_path: &str) -> Result<PathSafetyProbe, AclInspectError> {
        self.probes
            .get(&root_path.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| Err(AclInspectError::new("unmocked path")))
    }
}

fn safe_probe() -> PathSafetyProbe {
    PathSafetyProbe {
        is_junction_or_symlink: false,
        ancestor_untrusted_reparse: None,
        volume_kind: VolumeKind::FixedNtfs,
        owner_sid: "S-1-5-21-1000-2000-3000-1001".to_owned(),
        effective_rights: vec![
            PrincipalRights {
                principal: PrincipalKind::Owner,
                rights: EffectiveRights {
                    generic_all: true,
                    ..EffectiveRights::default()
                },
            },
            PrincipalRights {
                principal: PrincipalKind::System,
                rights: EffectiveRights {
                    generic_all: true,
                    ..EffectiveRights::default()
                },
            },
            PrincipalRights {
                principal: PrincipalKind::Administrators,
                rights: EffectiveRights {
                    generic_all: true,
                    ..EffectiveRights::default()
                },
            },
            PrincipalRights {
                principal: PrincipalKind::Users,
                rights: EffectiveRights::default(),
            },
            PrincipalRights {
                principal: PrincipalKind::Everyone,
                rights: EffectiveRights::default(),
            },
            PrincipalRights {
                principal: PrincipalKind::AuthenticatedUsers,
                rights: EffectiveRights::default(),
            },
            PrincipalRights {
                principal: PrincipalKind::Interactive,
                rights: EffectiveRights::default(),
            },
        ],
    }
}

fn compiler_process() -> ProcessFacts {
    ProcessFacts {
        pid: 31337,
        start_time_secs: 1_750_000_000,
        image_path: r"C:\Tools\Rust\bin\rustc.exe".to_owned(),
        signer_subject: Some("CN=Toolchain Signer".to_owned()),
        product_name: Some("Rust Compiler".to_owned()),
        sha256: Some("a".repeat(64)),
    }
}

fn js_runtime_process() -> ProcessFacts {
    ProcessFacts {
        pid: 8080,
        start_time_secs: 1_750_000_000,
        image_path: r"C:\Tools\Runtime\jsrt.exe".to_owned(),
        signer_subject: Some("CN=Runtime Signer".to_owned()),
        product_name: Some("JS Runtime".to_owned()),
        sha256: Some("b".repeat(64)),
    }
}

fn sample_policy() -> DevFoldersPolicy {
    DevFoldersPolicy {
        dev_folders: vec![DevFolder {
            id: "dev-repos".to_owned(),
            root: r"%USERPROFILE%\source\repos".to_owned(),
            owner_scope: OwnerScope::PerUser,
            allowed_types: AllowedType::default_set(),
            created_by: ToolchainMatcherGroup {
                group_id: "compilers".to_owned(),
                matchers: vec![ProcessMatcher {
                    name: "rustc".to_owned(),
                    path_pattern: Some(r"**\rustc.exe".to_owned()),
                    signer_subject: Some("CN=Toolchain Signer".to_owned()),
                    product_name: Some("Rust Compiler".to_owned()),
                    sha256: None,
                    is_vcs_client: false,
                }],
            },
            launched_by: None,
            requires_dev_mode: true,
            max_file_age_hours: Some(24),
            exclude_patterns: vec![r"**\Downloads\**".to_owned()],
            exception: ExceptionMetadata {
                exception_id: "EXC-164".to_owned(),
                owner: "devsec@example.test".to_owned(),
                justification: "Local developer builds".to_owned(),
                expires_at: Timestamp::checked(1_900_000_000).expect("ts"),
                review_by: Date::parse("2028-01-01").expect("date"),
            },
        }],
        perf_exclusions: vec![PerfExclusion {
            id: "perf-js-restore".to_owned(),
            process: Some(PerfProcessMatcher {
                path_pattern: Some(r"C:\Tools\Runtime\jsrt.exe".to_owned()),
                signer_subject: Some("CN=Runtime Signer".to_owned()),
                product_name: Some("JS Runtime".to_owned()),
                sha256: None,
            }),
            paths: DEFAULT_BUILD_CACHE_PATHS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            tracking_only: true,
            owner: "devsec@example.test".to_owned(),
            justification: "Suppress high-churn JS dependency restore tracking".to_owned(),
            expires_at: Timestamp::checked(1_900_000_000).expect("ts"),
        }],
        intermediate_ignores: IntermediateIgnoreList::default(),
        compiler_temp: CompilerTempRule::default(),
        dev_volume_policy: DevVolumePolicy {
            attach_filter_by_default: true,
            trusted_volumes: vec![TrustedDevVolume {
                volume_id: "D:".to_owned(),
                dev_folder_id: "dev-repos".to_owned(),
                require_acl_validation: true,
            }],
        },
    }
}

// ---------------------------------------------------------------------------
// ACL Guard tests
// ---------------------------------------------------------------------------

#[test]
fn acl_guard_suspends_within_15_min_when_users_granted_modify() {
    let root = r"C:\Users\dev1\source\repos";
    let mut inspector = MockAclInspector::new();
    inspector.set_probe(root, safe_probe());

    let clock = FakeClock::new(1_750_000_000);
    let mut guard = DevFolderAclGuard::new(inspector);

    // Clean at policy apply
    let initial = guard.on_policy_apply("dev-repos", root, OwnerScope::PerUser, &clock);
    assert_eq!(initial.status, AclSafetyStatus::Safe);
    assert!(initial.alert.is_none());

    // Mutate ACL: grant Users:(M) (write_data + delete)
    let mut mutated = safe_probe();
    mutated.effective_rights.push(PrincipalRights {
        principal: PrincipalKind::Users,
        rights: EffectiveRights {
            write_data: true,
            delete: true,
            ..EffectiveRights::default()
        },
    });
    guard.inspector_mut().set_probe(root, mutated);

    // Before 15 minutes have elapsed, tick does not re-check yet
    clock.advance(ACL_RECHECK_INTERVAL_SECS - 1);
    assert!(guard.tick(&clock).is_empty());

    // At 15 minutes, periodic tick immediately suspends and emits alert
    clock.advance(1);
    let alerts = guard.tick(&clock);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].event_type, "dev_folder.acl_suspended");
    assert_eq!(alerts[0].trigger, ValidationTrigger::Periodic15Min);
    assert!(alerts[0].suspended);
    assert!(matches!(
        guard.status("dev-repos"),
        AclSafetyStatus::Suspended { .. }
    ));

    // Remediation + security-descriptor change event restores Safe status
    guard.inspector_mut().set_probe(root, safe_probe());
    let resumed = guard
        .on_security_descriptor_change("dev-repos", &clock)
        .expect("registered");
    assert_eq!(resumed.status, AclSafetyStatus::Safe);
    assert!(resumed.alert.is_none());
}

#[test]
fn acl_guard_suspends_immediately_on_sd_change_dacl_owner_and_non_owner_rights() {
    let root = r"D:\dev\dev1";
    let mut inspector = MockAclInspector::new();
    inspector.set_probe(root, safe_probe());
    let clock = FakeClock::new(1_750_000_000);
    let mut guard = DevFolderAclGuard::new(inspector);
    guard.on_policy_apply("dev-d", root, OwnerScope::PerUser, &clock);

    // Test Everyone WRITE_DAC, AuthenticatedUsers WRITE_OWNER, INTERACTIVE append_data, OtherNonOwner generic_write
    for (principal, rights) in [
        (
            PrincipalKind::Everyone,
            EffectiveRights {
                write_dac: true,
                ..EffectiveRights::default()
            },
        ),
        (
            PrincipalKind::AuthenticatedUsers,
            EffectiveRights {
                write_owner: true,
                ..EffectiveRights::default()
            },
        ),
        (
            PrincipalKind::Interactive,
            EffectiveRights {
                append_data: true,
                ..EffectiveRights::default()
            },
        ),
        (
            PrincipalKind::OtherNonOwner("S-1-5-21-999-1002".to_owned()),
            EffectiveRights {
                generic_write: true,
                ..EffectiveRights::default()
            },
        ),
    ] {
        let mut bad = safe_probe();
        bad.effective_rights
            .push(PrincipalRights { principal, rights });
        guard.inspector_mut().set_probe(root, bad);
        let outcome = guard
            .on_security_descriptor_change("dev-d", &clock)
            .expect("registered");
        assert!(matches!(outcome.status, AclSafetyStatus::Suspended { .. }));
        let alert = outcome.alert.expect("alert expected");
        assert_eq!(alert.trigger, ValidationTrigger::SecurityDescriptorChange);
    }

    // SharedGroup allows ApprovedGroup write, PerUser rejects it
    let mut shared_probe = safe_probe();
    shared_probe.effective_rights.push(PrincipalRights {
        principal: PrincipalKind::ApprovedGroup("S-1-5-21-1000-5100".to_owned()),
        rights: EffectiveRights {
            write_data: true,
            ..EffectiveRights::default()
        },
    });
    guard.inspector_mut().set_probe(root, shared_probe.clone());
    let per_user_out = guard.on_policy_apply("per-user", root, OwnerScope::PerUser, &clock);
    assert!(matches!(
        per_user_out.status,
        AclSafetyStatus::Suspended { .. }
    ));

    guard.inspector_mut().set_probe(root, shared_probe);
    let shared_out = guard.on_policy_apply("shared", root, OwnerScope::SharedGroup, &clock);
    assert_eq!(shared_out.status, AclSafetyStatus::Safe);

    assert!(
        guard
            .on_security_descriptor_change("unknown", &clock)
            .is_none()
    );
    assert_eq!(guard.status("unknown"), AclSafetyStatus::Unchecked);
}

#[test]
fn acl_guard_rejects_junctions_reparse_removable_network_denied_and_errors() {
    let clock = FakeClock::new(1_750_000_000);

    // 1. Junction (e.g., pointing to C:\Windows\Temp)
    let mut insp = MockAclInspector::new();
    let mut junction_probe = safe_probe();
    junction_probe.is_junction_or_symlink = true;
    insp.set_probe(r"C:\Users\dev1\source\junction", junction_probe);

    // 2. Untrusted ancestor reparse point
    let mut ancestor_probe = safe_probe();
    ancestor_probe.ancestor_untrusted_reparse = Some(r"C:\Users\dev1\source".to_owned());
    insp.set_probe(r"C:\Users\dev1\source\nested", ancestor_probe);

    // 3. Removable media
    let mut removable_probe = safe_probe();
    removable_probe.volume_kind = VolumeKind::Removable;
    insp.set_probe(r"E:\dev", removable_probe);

    // 4. Network share
    let mut net_probe = safe_probe();
    net_probe.volume_kind = VolumeKind::NetworkShare;
    insp.set_probe(r"Z:\dev", net_probe);

    // 5. Unknown volume
    let mut unk_probe = safe_probe();
    unk_probe.volume_kind = VolumeKind::Unknown;
    insp.set_probe(r"Q:\dev", unk_probe);

    // 6. Hard-coded denied location (Downloads)
    insp.set_probe(r"C:\Users\dev1\Downloads", safe_probe());

    // 7. Inspector failure -> fail closed
    insp.set_error(r"C:\Users\dev1\source\unreadable", "access denied");

    let mut guard = DevFolderAclGuard::new(insp);

    for (id, path, expected) in [
        (
            "f-junc",
            r"C:\Users\dev1\source\junction",
            AclViolationKind::JunctionOrSymlink,
        ),
        (
            "f-ancestor",
            r"C:\Users\dev1\source\nested",
            AclViolationKind::UntrustedAncestorReparse {
                ancestor: r"C:\Users\dev1\source".to_owned(),
            },
        ),
        ("f-usb", r"E:\dev", AclViolationKind::RemovableMedia),
        ("f-net", r"Z:\dev", AclViolationKind::NetworkShare),
        ("f-unk", r"Q:\dev", AclViolationKind::UnsupportedVolume),
    ] {
        let out = guard.on_policy_apply(id, path, OwnerScope::PerUser, &clock);
        assert!(matches!(out.status, AclSafetyStatus::Suspended { .. }));
        let alert = out.alert.expect("alert");
        assert!(alert.violations.contains(&expected));
    }

    let dl = guard.on_policy_apply(
        "f-dl",
        r"C:\Users\dev1\Downloads",
        OwnerScope::PerUser,
        &clock,
    );
    assert!(
        dl.alert
            .expect("alert")
            .violations
            .iter()
            .any(|v| matches!(v, AclViolationKind::HardcodedDeniedLocation { .. }))
    );

    let err_out = guard.on_policy_apply(
        "f-err",
        r"C:\Users\dev1\source\unreadable",
        OwnerScope::PerUser,
        &clock,
    );
    assert!(
        err_out
            .alert
            .expect("alert")
            .violations
            .iter()
            .any(|v| matches!(v, AclViolationKind::InspectionFailed { .. }))
    );
    assert!(guard.folder_state("f-err").is_some());
}

#[test]
fn hardened_per_user_provision_plan_and_rejections() {
    let plan = build_provision_plan(
        r"C:\Users\dev1\source\repos",
        "S-1-5-21-1000-2000-3000-1001",
    )
    .expect("valid plan");
    assert!(plan.disable_inheritance);
    assert!(plan.remove_inherited_aces);
    assert_eq!(plan.aces.len(), 3);
    assert_eq!(plan.aces[0].principal, PrincipalKind::Owner);
    assert_eq!(plan.aces[1].principal, PrincipalKind::System);
    assert_eq!(plan.aces[1].sid, "S-1-5-18");
    assert_eq!(plan.aces[2].principal, PrincipalKind::Administrators);
    assert_eq!(plan.aces[2].sid, "S-1-5-32-544");

    assert!(matches!(
        build_provision_plan(r"\\server\share\dev", "S-1-5-21-1000-1001"),
        Err(ProvisionError::InvalidRootPath(_))
    ));
    assert!(matches!(
        build_provision_plan(r"relative\dev", "S-1-5-21-1000-1001"),
        Err(ProvisionError::InvalidRootPath(_))
    ));
    assert!(matches!(
        build_provision_plan(r"C:\dev\proj-*", "S-1-5-21-1000-1001"),
        Err(ProvisionError::InvalidRootPath(_))
    ));
    assert!(matches!(
        build_provision_plan(r"C:\Users\dev1\Downloads", "S-1-5-21-1000-1001"),
        Err(ProvisionError::DeniedLocation(_))
    ));
    assert!(matches!(
        build_provision_plan(r"C:\Users\dev1\source\repos", "bad-sid"),
        Err(ProvisionError::InvalidOwnerSid(_))
    ));
}

// ---------------------------------------------------------------------------
// Signed HMAC origin DB & forged ADS tag tests
// ---------------------------------------------------------------------------

#[test]
fn origin_db_verifies_authentic_ads_and_rejects_forged_ads_tags() {
    assert!(matches!(
        DevOriginKey::new(vec![1u8; 16]),
        Err(OriginDbError::KeyTooShort(16))
    ));

    let key = DevOriginKey::new(vec![0x42u8; 32]).expect("key");
    let mut db = DevOriginDb::open_in_memory(key, OriginTrackingMode::Minifilter).expect("db");

    let file_path = r"C:\Users\dev1\source\repos\app\bin\Debug\app.exe";
    let digest = [0xABu8; 32];
    let tag = db
        .record_file_creation(&FileOriginInput {
            dev_folder_id: "dev-repos".to_owned(),
            file_path: file_path.to_owned(),
            file_sha256: digest,
            origin_kind: FileOriginKind::Toolchain,
            creator: compiler_process(),
            created_at_secs: 1_750_000_000,
        })
        .expect("record");

    // Roundtrip ADS wire bytes
    let wire = tag.to_ads_bytes().expect("encode");
    let decoded = AdsOriginTag::from_ads_bytes(&wire).expect("decode");
    assert_eq!(decoded, tag);

    // 1. Authentic ADS tag + matching DB record -> Verified
    let ok = db
        .verify_origin(file_path, &digest, Some(&decoded))
        .expect("verify");
    assert_eq!(ok.status, OriginVerificationStatus::Verified);
    assert!(ok.forgery_alert.is_none());
    assert_eq!(
        ok.record.expect("record").origin_kind,
        FileOriginKind::Toolchain
    );

    // 2. Forged ADS tag (attacker tampers with HMAC or claims Toolchain origin without signing)
    let mut forged_hmac = decoded.clone();
    forged_hmac.hmac_tag[0] ^= 0xFF;
    let res_forged = db
        .verify_origin(file_path, &digest, Some(&forged_hmac))
        .expect("verify");
    assert_eq!(
        res_forged.status,
        OriginVerificationStatus::ForgedOrTampered
    );
    assert!(res_forged.record.is_none());
    assert!(res_forged.forgery_alert.is_some());

    // 3. Forged ADS tag signed with a different key / missing from local DB
    let rogue_key = DevOriginKey::new(vec![0x99u8; 32]).expect("rogue key");
    let mut rogue_db =
        DevOriginDb::open_in_memory(rogue_key, OriginTrackingMode::Minifilter).expect("rogue db");
    let rogue_tag = rogue_db
        .record_file_creation(&FileOriginInput {
            dev_folder_id: "dev-repos".to_owned(),
            file_path: r"C:\Users\dev1\source\repos\app\downloaded.exe".to_owned(),
            file_sha256: [0xCDu8; 32],
            origin_kind: FileOriginKind::Toolchain,
            creator: compiler_process(),
            created_at_secs: 1_750_000_000,
        })
        .expect("rogue record");
    let res_rogue = db
        .verify_origin(
            r"C:\Users\dev1\source\repos\app\downloaded.exe",
            &[0xCDu8; 32],
            Some(&rogue_tag),
        )
        .expect("verify");
    assert_eq!(res_rogue.status, OriginVerificationStatus::ForgedOrTampered);
    assert!(res_rogue.forgery_alert.is_some());

    // 4. Valid HMAC tag copied onto another file path -> rejected as relocated stream
    let res_reloc = db
        .verify_origin(
            r"C:\Users\dev1\source\repos\app\other.exe",
            &digest,
            Some(&decoded),
        )
        .expect("verify");
    assert_eq!(res_reloc.status, OriginVerificationStatus::ForgedOrTampered);

    // 5. File modified after tagging (SHA-256 changed) -> rejected
    let res_modified = db
        .verify_origin(file_path, &[0x11u8; 32], Some(&decoded))
        .expect("verify");
    assert_eq!(
        res_modified.status,
        OriginVerificationStatus::ForgedOrTampered
    );

    // 6. Valid HMAC tag whose DB entry was invalidated -> rejected (ADS alone is insufficient!)
    assert!(db.invalidate_path(file_path).expect("invalidate"));
    let res_no_db = db
        .verify_origin(file_path, &digest, Some(&decoded))
        .expect("verify");
    assert_eq!(res_no_db.status, OriginVerificationStatus::ForgedOrTampered);
    assert!(
        res_no_db
            .forgery_alert
            .expect("alert")
            .reason
            .contains("no matching signed record")
    );

    // 7. Missing both ADS and DB -> Missing
    let res_missing = db.verify_origin(file_path, &digest, None).expect("verify");
    assert_eq!(res_missing.status, OriginVerificationStatus::Missing);
}

#[test]
fn origin_db_degraded_etw_mode_returns_audit_only_but_still_catches_forgeries() {
    let key = DevOriginKey::new(vec![0x55u8; 64]).expect("long key");
    let mut db = DevOriginDb::open_in_memory(key, OriginTrackingMode::EtwDegraded).expect("db");
    assert_eq!(db.mode(), OriginTrackingMode::EtwDegraded);

    let file_path = r"C:\Users\dev1\source\repos\app\bin\app.exe";
    let digest = [0x77u8; 32];
    let tag = db
        .record_file_creation(&FileOriginInput {
            dev_folder_id: "dev-repos".to_owned(),
            file_path: file_path.to_owned(),
            file_sha256: digest,
            origin_kind: FileOriginKind::Toolchain,
            creator: compiler_process(),
            created_at_secs: 1_750_000_000,
        })
        .expect("record");

    // In degraded mode (no minifilter), returns DegradedAuditOnly
    let degraded = db
        .verify_origin(file_path, &digest, Some(&tag))
        .expect("verify");
    assert_eq!(degraded.status, OriginVerificationStatus::DegradedAuditOnly);
    assert!(degraded.record.is_some());
    assert!(degraded.forgery_alert.is_none());

    // Even in degraded mode, a forged ADS tag is STILL rejected and alerted
    let mut bad = tag.clone();
    bad.version = 99;
    let res_bad_ver = db
        .verify_origin(file_path, &digest, Some(&bad))
        .expect("verify");
    assert_eq!(
        res_bad_ver.status,
        OriginVerificationStatus::ForgedOrTampered
    );
    assert!(res_bad_ver.forgery_alert.is_some());

    // Recovering minifilter restores Verified
    db.set_mode(OriginTrackingMode::Minifilter);
    let recovered = db
        .verify_origin(file_path, &digest, Some(&tag))
        .expect("verify");
    assert_eq!(recovered.status, OriginVerificationStatus::Verified);
}

// ---------------------------------------------------------------------------
// PerfExclusionTracker & enforcement preservation tests
// ---------------------------------------------------------------------------

#[test]
fn perf_tracker_aggregates_hourly_hits_and_blocks_unknown_exe_in_excluded_path() {
    let clock = FakeClock::new(1_750_000_000);
    let mut tracker = PerfExclusionTracker::new(sample_policy());
    let writer = js_runtime_process();

    // Simulate JS dependency restore writes in node_modules + intermediate build artefacts
    for i in 0..10 {
        let p = format!(r"C:\Users\dev1\source\repos\web\node_modules\pkg{i}\index.js");
        let td = tracker.record_file_write(&p, &writer, &clock);
        assert!(td.skip_origin_tagging);
        assert!(td.skip_write_hash);
        assert!(td.skip_inventory_update);
        assert!(!td.enforcement_relaxed);
        assert_eq!(td.matched_exclusion_id.as_deref(), Some("perf-js-restore"));
    }

    for i in 0..3 {
        let p = format!(r"C:\Users\dev1\source\repos\web\build\unit{i}.obj");
        let td = tracker.record_file_write(&p, &writer, &clock);
        assert!(td.matched_intermediate_ignore);
        assert!(!td.enforcement_relaxed);
    }

    // Normal source file is NOT excluded from tracking
    let normal = tracker.record_file_write(
        r"C:\Users\dev1\source\repos\web\src\app.rs",
        &writer,
        &clock,
    );
    assert!(!normal.skip_origin_tagging);
    assert!(!normal.enforcement_relaxed);

    // Hour not yet elapsed -> nothing flushed
    assert!(tracker.flush_completed_hours(&clock).is_empty());

    // Advance past the hour boundary -> hourly `perf_exclusion.hits` emitted
    clock.advance(HOUR_SECS);
    let events = tracker.flush_completed_hours(&clock);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "perf_exclusion.hits");
    assert_eq!(events[0].total_hits, 13);
    assert_eq!(events[0].by_exclusion_id.get("perf-js-restore"), Some(&10));
    assert_eq!(events[0].intermediate_ignore_hits, 3);
    assert_eq!(
        events[0].window_end_secs - events[0].window_start_secs,
        HOUR_SECS
    );

    // CRITICAL: Enforcement STILL blocks an unknown executable dropped in `node_modules`!
    let mut env = BTreeMap::new();
    env.insert("USERPROFILE".to_owned(), r"C:\Users\dev1".to_owned());
    let dropped_exe_req = ExecutionRequest {
        file_path: r"C:\Users\dev1\source\repos\web\node_modules\.bin\unknown_dropper.exe"
            .to_owned(),
        file_type: AllowedType::Exe,
        file_modified_at: Timestamp::checked(1_750_000_000).expect("ts"),
        now: Timestamp::checked(1_750_000_100).expect("ts"),
        dev_mode_active: true,
        acl_status: AclSafetyStatus::Safe,
        origin_kind: FileOriginKind::Unknown,
        origin_status: OriginVerificationStatus::Missing,
        creator: None,
        launcher: None,
        archive_extractor_is_toolchain: false,
        env_vars: env.clone(),
    };
    let decision = tracker.evaluate_execution(&dropped_exe_req);
    assert_eq!(
        decision,
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::OriginDisallowed {
                origin: FileOriginKind::Unknown
            },
        }
    );

    // Browser-downloaded binary in the same dev folder is also blocked
    let browser_req = ExecutionRequest {
        file_path: r"C:\Users\dev1\source\repos\app\bin\Debug\app.exe".to_owned(),
        file_type: AllowedType::Exe,
        file_modified_at: Timestamp::checked(1_750_000_000).expect("ts"),
        now: Timestamp::checked(1_750_000_100).expect("ts"),
        dev_mode_active: true,
        acl_status: AclSafetyStatus::Safe,
        origin_kind: FileOriginKind::Browser,
        origin_status: OriginVerificationStatus::Verified,
        creator: Some(compiler_process()),
        launcher: None,
        archive_extractor_is_toolchain: false,
        env_vars: env,
    };
    assert_eq!(
        tracker.evaluate_execution(&browser_req),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::OriginDisallowed {
                origin: FileOriginKind::Browser
            },
        }
    );

    // OS developer volumes always attach filter and require ACL validation
    let trusted_vol = tracker.assess_dev_volume("D:", true);
    assert!(trusted_vol.filter_attached);
    assert!(trusted_vol.acl_validation_required);
    assert_eq!(
        trusted_vol.trusted_dev_folder_id.as_deref(),
        Some("dev-repos")
    );

    let untrusted_vol = tracker.assess_dev_volume("F:", true);
    assert!(untrusted_vol.filter_attached);
    assert!(untrusted_vol.acl_validation_required);
    assert!(untrusted_vol.trusted_dev_folder_id.is_none());

    // Flush remaining (empty now)
    assert!(tracker.flush_all().is_empty());
}
