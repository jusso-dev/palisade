//! End-to-end tests for the live execution-path evaluation, identity cache,
//! `signer.spki_sha256` (#318), scoped learning (#70), and masquerade /
//! `ImageMismatch` detection (#59).
//!
//! Built on real synthetic PE images + real Authenticode PKCS#7 fixtures from
//! `palisade-fileid` and real signed `PolicyBundle` envelopes activated in
//! `PolicyCache`. Runs on every OS.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "../../palisade-fileid/tests/common/mod.rs"]
mod common;

#[path = "eval/latency.rs"]
mod latency;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use common::PeBuilder;
use palisade_agent::learning::{LearningRecorder, Limits};
use palisade_agent::mode::TrustedTime;
use palisade_agent::pipeline::intake::channel;
use palisade_agent::policy_cache::{
    AgentFacts, BoundedSink, CacheSetup, FileRecordStore, PolicyCache, PolicyStore, SignedEnvelopes,
};
use palisade_agent::telemetry::eval::{EvaluatingSink, ExecutionEvaluator, FileIdentifier};
use palisade_agent::telemetry::output::{ImageKind, ImageLoad, TelemetryEvent, TelemetrySink};
use palisade_agent::telemetry::tree::{ProcInfo, TokenFacts};
use palisade_core::Uuid7;
use palisade_core::path::VolumeMap;
use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, UtcTime};
use palisade_fileid::authenticode::{CertSelection, TrustConfig, extract_certificates};
use palisade_fileid::catalog::{CatalogStore, CatalogStoreBuilder, StoreLimits};
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::identity::{
    Field, FileIdentity, IdentityContext, PathInfo, Tiers, VolumeSummary, WritableSummary,
    identify_bytes,
};
use palisade_policy::bundle::{Body, Header, PolicyBundle, SourceRevisions, TargetScope};
use palisade_policy::engine::EngineConfig;
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{
    Field as PolicyField, LearningScope, Mode, ModeOptions, Operator, PolicyDocument,
    SignerOptions, TbsPosition,
};
use palisade_policy::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, criterion};
use palisade_proto::events::{
    EventMode, EventType, HostId, Outcome as EventOutcome, TenantId, Timestamp,
};
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, SignatureAlgorithm, Signer as _, SoftwareSigner, TrustSet, TrustedKey,
    Validity,
};
use palisade_proto::policy_bundle::envelope::Envelope;
use palisade_proto::policy_bundle::record::RecordKey;
use palisade_proto::policy_bundle::stale::StaleAfter;
use palisade_proto::policy_bundle::{EffectiveMode, Scope, Target};

mod support;

/// 2030-01-01T00:00:00Z — inside every Authenticode fixture's validity window.
const Y2030_SECS: i64 = 1_893_456_000;
const Y2030_MICROS: i64 = Y2030_SECS * 1_000_000;
const DAY_MICROS: i64 = 86_400 * 1_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "palisade-eval-test-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct TestClock {
    utc: i64,
    mono: AtomicU64,
}

impl Clock for TestClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc)
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono.load(Ordering::Relaxed))
    }
}

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn fixture(name: &str) -> Vec<u8> {
    support::fileid_fixture(&format!("authenticode/{name}"))
}

fn signed_image(pkcs7: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(&(u32::try_from(pkcs7.len()).unwrap() + 8).to_le_bytes());
    entry.extend_from_slice(&0x0200_u16.to_le_bytes());
    entry.extend_from_slice(&2_u16.to_le_bytes());
    entry.extend_from_slice(pkcs7);
    while entry.len() % 8 != 0 {
        entry.push(0);
    }
    PeBuilder {
        certificate: Some(entry),
        ..PeBuilder::default()
    }
    .build()
}

fn embedded_root(pkcs7: &[u8]) -> Vec<u8> {
    extract_certificates(&signed_image(pkcs7), CertSelection::All)
        .unwrap()
        .certificates
        .into_iter()
        .find(|c| c.is_root)
        .unwrap()
        .cert
        .der
}

fn empty_catalogs() -> CatalogStore {
    CatalogStoreBuilder::new(StoreLimits::default()).build()
}

/// Real `palisade-fileid` identifier running over synthetic in-memory PE bytes
/// for deterministic cross-OS verification of tier escalation & caching.
#[derive(Debug)]
struct SyntheticFileIdentifier {
    files: BTreeMap<String, (Vec<u8>, Option<Vec<u8>>)>,
    calls: AtomicUsize,
    journal_usn: AtomicI64,
}

impl SyntheticFileIdentifier {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            calls: AtomicUsize::new(0),
            journal_usn: AtomicI64::new(1),
        }
    }

    fn add(&mut self, path: &str, bytes: Vec<u8>, trusted_root: Option<Vec<u8>>) {
        self.files
            .insert(path.to_ascii_lowercase(), (bytes, trusted_root));
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl FileIdentifier for SyntheticFileIdentifier {
    fn file_version(&self, path: &str) -> Option<palisade_fileid::hash::FileKey> {
        let (bytes, _) = self.files.get(&path.to_ascii_lowercase())?;
        Some(palisade_fileid::hash::FileKey::Strong {
            volume_serial: 1,
            file_id: [1; 16],
            usn_journal_id: 1,
            usn: self.journal_usn.load(Ordering::Relaxed),
            last_write: palisade_fileid::hash::FileTime(0),
            size: bytes.len() as u64,
        })
    }

    fn identify_version(
        &self,
        path: &str,
        tiers: Tiers,
        admin_sids: &AdminSids,
        version: Option<&palisade_fileid::hash::FileKey>,
    ) -> Option<FileIdentity> {
        if self.file_version(path).as_ref() != version {
            return None;
        }
        self.identify(path, tiers, admin_sids)
    }
    fn identify(&self, path: &str, tiers: Tiers, admin_sids: &AdminSids) -> Option<FileIdentity> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let (bytes, root) = self.files.get(&path.to_ascii_lowercase())?;
        let mut trust = TrustConfig::new();
        if let Some(root_der) = root {
            trust.add_anchor("test root", root_der).unwrap();
        }
        let catalogs = empty_catalogs();
        let mut ctx = IdentityContext::untrusted(Y2030_SECS);
        ctx.code_trust = &trust;
        ctx.tsa_trust = &trust;
        ctx.catalogs = Some(&catalogs);
        ctx.admin_sids = Some(admin_sids);

        let file_name = path.rsplit('\\').next();
        let mut id = identify_bytes(bytes, file_name, tiers, &ctx);
        // Attach synthetic fixed-volume non-user-writable OS path info so
        // location heuristics and path rules work identically across OSes.
        id.fs.path = Field::Computed(PathInfo {
            original: path.to_owned(),
            claimed: false,
            normalized: Some(path.to_owned()),
            normalize_error: None,
            final_path: Some(path.to_owned()),
            lexical_key: Some(path.to_ascii_lowercase()),
            rule_key: Some(path.to_ascii_lowercase()),
            final_case_sensitive: Vec::new(),
            final_fold_unknown: false,
        });
        id.fs.volume = Field::Computed(VolumeSummary {
            mount_root: None,
            fs_type: Some("ntfs".to_owned()),
            location: "os_volume".to_owned(),
            drive_type: Some("fixed".to_owned()),
            bus_type: Some("nvme".to_owned()),
            is_hotplug: Some(false),
            is_os_volume: Some(true),
            serial: Some(7),
            supports_owner: true,
        });
        if tiers.contains(palisade_fileid::identity::Tier::Context) {
            id.fs.user_writable = Field::Computed(WritableSummary {
                path_user_writable: false,
                file_user_writable: false,
                first_user_writable_ancestor: None,
                change_perms_by_non_admin: false,
                principals_with_write: Vec::new(),
            });
        }
        Some(id)
    }
}

fn activate_policy(dir: &Path, doc: PolicyDocument, version: u64) -> Arc<PolicyCache> {
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    let validity = Validity::new(
        Timestamp::from_unix_micros(Y2030_MICROS - 365 * DAY_MICROS).unwrap(),
        Timestamp::from_unix_micros(Y2030_MICROS + 365 * DAY_MICROS).unwrap(),
    )
    .unwrap();
    let mut trust = TrustSet::new(
        1,
        Timestamp::from_unix_micros(Y2030_MICROS).unwrap(),
        &[SignatureAlgorithm::Ed25519],
    )
    .unwrap();
    trust
        .add_policy_key(
            TrustedKey::new(
                signer.public_key(&kid).unwrap(),
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::Ed25519,
                KeyStatus::Active,
                validity,
            )
            .unwrap(),
        )
        .unwrap();

    let header = Header::new(
        palisade_policy::bundle::Target {
            tenant: uuid(1),
            scope: TargetScope::Device(uuid(2)),
        },
        version,
        Y2030_MICROS,
    );
    let bundle = PolicyBundle::new(
        header,
        Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
    );
    let env = Envelope::sign_bundle(&bundle.to_bytes().unwrap(), &signer, &[kid])
        .unwrap()
        .encode();

    let setup = CacheSetup {
        target: Target {
            tenant: TenantId(uuid(1)),
            scope: Scope::Device(HostId(uuid(2))),
        },
        store: PolicyStore::open(dir.join("policy")).unwrap(),
        records: Box::new(FileRecordStore::open(dir.join("record")).unwrap()),
        key: RecordKey::from_bytes(&[9u8; 32]),
        verifier: Box::new(SignedEnvelopes::new(Arc::new(ArcSwap::from_pointee(trust)))),
        facts: AgentFacts::default(),
        events: Arc::new(BoundedSink::default()),
        mode: EffectiveMode::ENFORCE,
        stale_after: StaleAfter::DEFAULT,
        engine: EngineConfig::default(),
    };
    let cache = Arc::new(PolicyCache::new(setup));
    let now = Timestamp::from_unix_micros(Y2030_MICROS).unwrap();
    cache.load_startup(now);
    cache.activate(&env, now).unwrap();
    cache
}

fn proc_info(pid: u32, path: &str) -> ProcInfo {
    let mut p = ProcInfo::new(
        ProcessKey {
            pid,
            created: UtcTime(Y2030_MICROS),
        },
        4,
        path.to_owned(),
    );
    p.image_path_normalised = Some(path.to_owned());
    p.session_id = Some(1);
    p.token = TokenFacts {
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        ..TokenFacts::default()
    };
    p
}

#[test]
fn live_evaluation_refreshes_media_mounted_in_a_folder() {
    use palisade_policy::decision::ReasonCode;
    use palisade_policy::test_util::all;

    use palisade_policy::facts::PathVariable;
    const ROOT: &str = r"C:\Media\External";
    const OPTICAL: usize = 0;
    const FIXED: usize = 1;
    const NO_ROOT: usize = 2;
    const UNREADABLE: usize = 3;
    const PARENT_MOUNT: usize = 4;
    const PATH: &str = r"C:\Media\External\Tools\sample.exe";

    #[derive(Debug)]
    struct MountedMedia {
        files: SyntheticFileIdentifier,
        generation: AtomicUsize,
    }

    impl FileIdentifier for MountedMedia {
        fn file_version(&self, path: &str) -> Option<palisade_fileid::hash::FileKey> {
            self.files.file_version(path)
        }

        fn identify_version(
            &self,
            path: &str,
            tiers: Tiers,
            admins: &AdminSids,
            version: Option<&palisade_fileid::hash::FileKey>,
        ) -> Option<FileIdentity> {
            if self.file_version(path).as_ref() != version {
                return None;
            }
            self.identify(path, tiers, admins)
        }

        fn identify(&self, path: &str, tiers: Tiers, admins: &AdminSids) -> Option<FileIdentity> {
            let mut id = self.files.identify(path, tiers, admins)?;
            if !tiers.contains(palisade_fileid::identity::Tier::Context) {
                id.fs.volume = Field::NotRequested;
            } else if let Field::Computed(v) = &mut id.fs.volume {
                let generation = self.generation.load(Ordering::Relaxed);
                if generation == UNREADABLE {
                    return None;
                }
                v.location = if generation == FIXED {
                    "other_fixed"
                } else {
                    "optical"
                }
                .into();
                v.mount_root = match generation {
                    NO_ROOT => None,
                    PARENT_MOUNT => Some(r"C:\Media".into()),
                    _ => Some(ROOT.into()),
                };
                v.is_hotplug = Some(generation != FIXED);
            }
            Some(id)
        }
    }

    let doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::blocklist(1).rule(RuleBuilder::deny(
            7,
            all(vec![
                criterion(
                    PolicyField::PathDirectory,
                    Operator::StartsWith,
                    &[r"%HOT%\Tools"],
                ),
                criterion(
                    PolicyField::PathFull,
                    Operator::Wildcard,
                    &[r"%REMOVABLE%\Tools\*.exe"],
                ),
            ]),
        )))
        .build();
    let dir = TempDir::new("mounted-media");
    let cache = activate_policy(dir.path(), doc, 7);
    let mut files = SyntheticFileIdentifier::new();
    files.add(PATH, PeBuilder::default().build(), None);
    let id = Arc::new(MountedMedia {
        files,
        generation: AtomicUsize::new(OPTICAL),
    });
    let trusted = Arc::new(TrustedTime::new());
    trusted.anchor(
        Timestamp::from_unix_micros(Y2030_MICROS).unwrap(),
        MonotonicTime(1_000_000),
    );
    let eval = ExecutionEvaluator::new(
        cache,
        id.clone(),
        Arc::new(TestClock {
            utc: Y2030_MICROS,
            mono: AtomicU64::new(1_000_000),
        }),
        VolumeMap::new(),
        // Deliberately stale ambient roots must never restore missing or moved media.
        PathVariables::new()
            .with(PathVariable::Hot, &[ROOT])
            .with(PathVariable::Removable, &[ROOT]),
    )
    .with_trusted_time(trusted);
    for (i, expect) in [
        (OPTICAL, true),
        (FIXED, false),
        (NO_ROOT, false),
        (UNREADABLE, false),
        (PARENT_MOUNT, false),
        (OPTICAL, true),
    ] {
        id.generation.store(i, Ordering::Relaxed);
        let before = id.files.calls();
        let out = eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(proc_info(120, PATH)),
            ancestry: vec![],
        });
        let reason = out.decision.unwrap().reason_code();
        assert_eq!(
            reason == ReasonCode::ExplicitDeny,
            expect,
            "generation {i}: {reason:?}"
        );
        assert!(
            id.files.calls() >= before + 2,
            "each launch requests fresh context"
        );
    }
}

#[test]
fn live_execution_path_evaluates_signer_spki_end_to_end_and_caches_tiers() {
    let rsa_p7 = fixture("rsa2048-sha256.p7");
    let p384_p7 = fixture("p384-sha384.p7");
    let rsa_img = signed_image(&rsa_p7);
    let p384_img = signed_image(&p384_p7);
    let rsa_root = embedded_root(&rsa_p7);
    let p384_root = embedded_root(&p384_p7);

    // Extract the real leaf SPKI SHA-256 of the RSA-signed fixture.
    let rsa_leaf_spki = extract_certificates(&rsa_img, CertSelection::All)
        .unwrap()
        .certificates
        .into_iter()
        .find(|c| c.is_signer)
        .unwrap()
        .cert
        .spki_sha256
        .to_string();

    let mut spki_crit = criterion(
        PolicyField::SignerSpkiSha256,
        Operator::Equals,
        &[rsa_leaf_spki.as_str()],
    );
    if let palisade_policy::model::Match::Criterion(ref mut c) = spki_crit {
        c.signer = Some(Box::new(SignerOptions {
            position: Some(TbsPosition::Leaf),
            ..SignerOptions::default()
        }));
    }
    let doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(7, spki_crit)))
        .build();

    let dir = TempDir::new("spki");
    let cache = activate_policy(dir.path(), doc, 5);

    let allowed_path = r"C:\Program Files\Acme\tool.exe";
    let other_path = r"C:\Temp\fixture.pdf.exe";
    let mut ident = SyntheticFileIdentifier::new();
    ident.add(allowed_path, rsa_img, Some(rsa_root));
    ident.add(other_path, p384_img, Some(p384_root));
    let ident = Arc::new(ident);

    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(1_000_000),
    });
    let eval = Arc::new(ExecutionEvaluator::new(
        cache,
        ident.clone(),
        clock,
        VolumeMap::new(),
        PathVariables::new(),
    ));
    let (intake, outlet) = channel(64, 64);
    let sink = EvaluatingSink::new(eval.clone(), intake);

    // First run escalates from T0 to T3 (Trust) and allows by real leaf SPKI (#318).
    assert!(sink.offer(TelemetryEvent::ProcessStart {
        process: Box::new(proc_info(100, allowed_path)),
        ancestry: Vec::new(),
    }));
    let calls_after_first = ident.calls();
    assert!(calls_after_first >= 2);

    // Second run of the same image hits IdentityCache: zero extra identify() calls!
    assert!(sink.offer(TelemetryEvent::ProcessStart {
        process: Box::new(proc_info(101, allowed_path)),
        ancestry: Vec::new(),
    }));
    assert_eq!(ident.calls(), calls_after_first);

    // Replacing the same path invalidates its previous signing and hash facts.
    ident.journal_usn.fetch_add(1, Ordering::Relaxed);
    let _ = eval.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(proc_info(103, allowed_path)),
        ancestry: Vec::new(),
    });
    assert!(ident.calls() > calls_after_first);

    // A different signer is an audited denial. Terminal Services facts
    // remain available even if the agent could not read the process token.
    let mut remote = proc_info(102, other_path);
    remote.token.user_sid = None;
    remote.session_id = Some(9);
    let session = palisade_proto::events::TerminalSession {
        kind: palisade_proto::events::TerminalSessionKind::RemoteDesktop,
        client_hostname: Some(palisade_proto::events::Name::new("desk-9").unwrap()),
        client_ip: Some("192.0.2.9".parse().unwrap()),
        client_build: Some(24000),
    };
    remote.session = Some(session.clone());
    assert!(sink.offer(TelemetryEvent::ProcessStart {
        process: Box::new(remote),
        ancestry: vec![proc_info(4, "parent").key, proc_info(3, "grandparent").key],
    }));

    let mut decisions = Vec::new();
    let mut found_created = false;
    let mut found_signal = false;
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        if ev.process.as_ref().and_then(|p| p.pid) == Some(102) {
            let user = ev.user.as_ref().unwrap();
            assert!(user.sid.is_none());
            assert_eq!(user.session_id, Some(9));
            assert_eq!(user.session.as_ref(), Some(&session));
            let process = ev.process.as_ref().unwrap();
            assert_eq!(process.parent.as_ref().unwrap().pid, Some(4));
            assert_eq!(process.grandparent.as_ref().unwrap().pid, Some(3));
            if ev.event_type == EventType::ProcessCreated {
                found_created = true;
                assert!(ev.description.as_str().contains("double_extension"));
                assert!(ev.description.as_str().contains("would block"));
                assert_eq!(ev.mode, Some(EventMode::Audit));
                assert_eq!(ev.policy.as_ref().unwrap().version, Some(5));
                assert!(
                    ev.file
                        .as_ref()
                        .is_some_and(|file| file.hashes.sha256.is_some())
                );
            } else if ev.action.as_str() == "masquerade" {
                found_signal = true;
                assert!(ev.description.as_str().contains("double_extension"));
            }
        }
        if ev.event_type == EventType::ExecDecision {
            decisions.push(ev);
        }
    }
    assert!(found_created && found_signal);
    assert_eq!(decisions.len(), 3);
    assert_eq!(
        decisions
            .iter()
            .filter(|e| e.outcome == EventOutcome::Allowed)
            .count(),
        2
    );
    let denied = decisions
        .iter()
        .find(|e| e.action.as_str() == "would_block")
        .unwrap();
    assert_eq!(denied.outcome, EventOutcome::Audited);
    assert_eq!(denied.mode, Some(EventMode::Audit));
    assert!(decisions.iter().all(|e| e.outcome != EventOutcome::Blocked));
    let allowed_ev = decisions
        .iter()
        .find(|e| e.outcome == EventOutcome::Allowed)
        .unwrap();
    assert_eq!(allowed_ev.policy.as_ref().and_then(|p| p.version), Some(5));
    assert!(allowed_ev.policy.as_ref().and_then(|p| p.rule_id).is_some());
}

#[test]
fn learning_mode_propagates_learned_process_to_loaded_libraries_and_detects_image_mismatch() {
    let rsa_p7 = fixture("rsa2048-sha256.p7");
    let rsa_root = embedded_root(&rsa_p7);
    let app_img = signed_image(&rsa_p7);
    let dll_img = signed_image(&fixture("p384-sha384.p7"));
    let dll_root = embedded_root(&fixture("p384-sha384.p7"));

    let mut doc = PolicyBuilder::new().mode(Mode::Learning).build();
    doc.policy.mode_options = ModeOptions {
        learning: Some(LearningScope {
            paths: vec![r"C:\Program Files\App\app.exe".into()],
            capture_modules: true,
            ..LearningScope::default()
        }),
        ..ModeOptions::default()
    };

    let dir = TempDir::new("learn");
    let cache = activate_policy(dir.path(), doc, 2);

    let app_path = r"C:\Program Files\App\app.exe";
    let dll_path = r"C:\Program Files\App\helper.dll";
    let rogue_path = r"C:\Temp\hijack.exe";
    let mut ident = SyntheticFileIdentifier::new();
    ident.add(app_path, app_img.clone(), Some(rsa_root.clone()));
    ident.add(dll_path, dll_img, Some(dll_root));
    ident.add(rogue_path, app_img, Some(rsa_root));

    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(1_000_000),
    });
    let trusted = Arc::new(TrustedTime::new());
    trusted.anchor(
        Timestamp::from_unix_micros(Y2030_MICROS).unwrap(),
        MonotonicTime(1_000_000),
    );
    let (intake, outlet) = channel(64, 64);
    let learning = Arc::new(LearningRecorder::new(
        Arc::new(intake.clone()),
        Limits::default(),
    ));
    let eval = Arc::new(
        ExecutionEvaluator::new(
            cache,
            Arc::new(ident),
            clock,
            VolumeMap::new(),
            PathVariables::new().with(
                palisade_policy::facts::PathVariable::ProgramFiles,
                &[r"C:\Program Files"],
            ),
        )
        .with_trusted_time(trusted)
        .with_learning(learning),
    );
    let sink = EvaluatingSink::new(eval.clone(), intake);

    // A second instance of the same executable is a repeat sighting.
    assert!(sink.offer(TelemetryEvent::ProcessStart {
        process: Box::new(proc_info(41, app_path)),
        ancestry: Vec::new(),
    }));
    let proc = proc_info(42, app_path);
    let proc_key = proc.key;
    assert!(sink.offer(TelemetryEvent::ProcessStart {
        process: Box::new(proc),
        ancestry: Vec::new(),
    }));

    // Library loaded by the learned process is captured and reported (#70).
    assert!(sink.offer(TelemetryEvent::ImageLoad(ImageLoad {
        process: Some(proc_key),
        user: None,
        kind: ImageKind::Library,
        image_path: dll_path.to_owned(),
        image_path_normalised: Some(dll_path.to_owned()),
        base: 0x1000,
        size: 4096,
        checksum: 1,
        time_date_stamp: 2,
        time: UtcTime(Y2030_MICROS + 1_000_000),
    })));

    // Executable image load with a DIFFERENT path on the same ProcessKey -> ImageMismatch (#59).
    assert!(sink.offer(TelemetryEvent::ImageLoad(ImageLoad {
        process: Some(proc_key),
        user: None,
        kind: ImageKind::Executable,
        image_path: rogue_path.to_owned(),
        image_path_normalised: Some(rogue_path.to_owned()),
        base: 0x4000,
        size: 4096,
        checksum: 3,
        time_date_stamp: 4,
        time: UtcTime(Y2030_MICROS + 2_000_000),
    })));

    // ParentSpoof signal also emits AgentTamper.
    assert!(sink.offer(TelemetryEvent::ParentSpoof {
        child: proc_key,
        parent_pid: 10,
        creator: ProcessKey {
            pid: 99,
            created: UtcTime(Y2030_MICROS),
        },
    }));

    assert_eq!(eval.counters().image_mismatches.load(Ordering::Relaxed), 1);
    assert_eq!(eval.counters().parent_spoofs.load(Ordering::Relaxed), 1);

    let mut learned_paths = Vec::new();
    let mut tamper_events = 0usize;
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        if ev.event_type == EventType::LearningItem {
            assert_eq!(
                ev.learning.unwrap().status,
                palisade_proto::events::LearningStatus::Learned
            );
            learned_paths.push(
                ev.file
                    .unwrap()
                    .path_normalised
                    .unwrap()
                    .as_str()
                    .to_owned(),
            );
        }
        if ev.event_type == EventType::AgentTamper {
            tamper_events += 1;
        }
    }
    assert_eq!(learned_paths, [app_path, dll_path]);
    assert_eq!(tamper_events, 2);
}

#[test]
fn scoped_learning_tracks_setup_descendants_until_the_signed_window_expires() {
    check_scoped_window(3600);
}

#[test]
fn scoped_learning_repeated_triggers_cannot_extend_the_session() {
    check_scoped_window(300);
}

fn check_scoped_window(duration: u32) {
    use palisade_agent::learning::Observed;
    use palisade_agent::mode::{LogModeSink, ModeController};
    use palisade_policy::learning::NotLearnedReason;
    use palisade_policy::model::{
        LearningTrigger, ModeTimeBox, ProcessScope, Timestamp as Seconds,
    };

    const SETUP: &str = r"C:\Users\u\AppData\Local\Programs\setup.exe";
    const CHILD: &str = r"C:\Users\u\Downloads\child.exe";
    let mut doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    doc.policy.mode_options.time_box = Some(ModeTimeBox {
        mode: Mode::Learning,
        from: Seconds(Y2030_SECS),
        until: Seconds(Y2030_SECS + 900),
        reason: "install test".into(),
        ticket: None,
    });
    doc.policy.mode_options.learning = Some(LearningScope {
        processes: vec![ProcessScope {
            path: SETUP.into(),
            descendants: true,
        }],
        triggers: vec![LearningTrigger::ProcessStart(SETUP.into())],
        post_trigger_secs: Some(duration),
        ..LearningScope::default()
    });
    let dir = TempDir::new("learning-session");
    let cache = activate_policy(dir.path(), doc, 7);
    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(0),
    });
    let mode = Arc::new(ModeController::new(clock.clone(), Arc::new(LogModeSink)));
    let anchor = |offset| {
        mode.anchor(Timestamp::from_unix_micros(Y2030_MICROS + offset * 1_000_000_i64).unwrap())
    };
    let mut ident = SyntheticFileIdentifier::new();
    // Identical content gets a distinct assessment when run from Downloads.
    for path in [SETUP, CHILD] {
        ident.add(path, b"same file".to_vec(), None);
    }
    let (intake, outlet) = channel(16, 16);
    let eval = ExecutionEvaluator::new(
        cache.clone(),
        Arc::new(ident),
        clock.clone(),
        VolumeMap::new(),
        PathVariables::new(),
    )
    .with_mode(mode.clone())
    .with_learning(Arc::new(LearningRecorder::new(
        Arc::new(intake),
        Limits::default(),
    )));
    let start = |process, ancestry| {
        eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(process),
            ancestry,
        })
        .learning
        .unwrap()
    };
    let root = proc_info(10, SETUP).key;
    assert_eq!(start(proc_info(10, SETUP), vec![]), Observed::Skipped);
    anchor(0);
    mode.tick(&cache);
    assert_eq!(start(proc_info(11, CHILD), vec![root]), Observed::Skipped);
    assert_eq!(start(proc_info(10, SETUP), vec![]), Observed::Learned);
    assert_eq!(start(proc_info(12, CHILD), vec![]), Observed::OutOfScope);
    let reused_pid = ProcessKey {
        created: UtcTime(root.created.0 - 1),
        ..root
    };
    assert_eq!(
        start(proc_info(13, CHILD), vec![reused_pid]),
        Observed::OutOfScope
    );
    let mut other_creator = proc_info(19, CHILD);
    other_creator.creator = Some(proc_info(12, CHILD).key);
    assert_eq!(start(other_creator, vec![root]), Observed::OutOfScope);
    let mut unknown_creator = proc_info(20, CHILD);
    unknown_creator.unresolved_creator = true;
    assert_eq!(start(unknown_creator, vec![root]), Observed::OutOfScope);
    mode.invalidate();
    assert_eq!(start(proc_info(14, CHILD), vec![root]), Observed::Skipped);
    let end = i64::from(duration).min(900);
    anchor(end - 1);
    assert_eq!(start(proc_info(10, SETUP), vec![]), Observed::Seen);
    assert_eq!(
        start(proc_info(15, CHILD), vec![root]),
        Observed::NotLearned(NotLearnedReason::DeniedLocation)
    );
    assert_eq!(start(proc_info(16, CHILD), vec![root]), Observed::Seen);
    eval.evaluate_event(&TelemetryEvent::ProcessStop {
        process: Box::new(proc_info(10, SETUP)),
    });
    let child = proc_info(15, CHILD).key;
    assert_eq!(
        start(proc_info(21, CHILD), vec![child, root]),
        Observed::Seen
    );
    // Cross the exclusive deadline offline, without a mode tick.
    clock.mono.store(1_000_000, Ordering::Relaxed);
    assert_eq!(mode.device_state().mode, Mode::Learning);
    assert_eq!(start(proc_info(10, SETUP), vec![]), Observed::Skipped);
    assert_eq!(start(proc_info(17, CHILD), vec![root]), Observed::Skipped);
    anchor(end + 1);
    assert_eq!(start(proc_info(18, SETUP), vec![]), Observed::Skipped);
    let app = outlet.recv(Duration::ZERO).unwrap();
    let rejected = outlet.recv(Duration::ZERO).unwrap();
    assert!(outlet.recv(Duration::ZERO).is_none());
    assert_eq!(rejected.validate(), Ok(()));
    let file = rejected.file.unwrap();
    assert!(file.hashes.sha256.is_some());
    assert_eq!(file.hashes.sha256, app.file.unwrap().hashes.sha256);
    let learning = rejected.learning.unwrap();
    assert_eq!(learning.window_revision, Some(7));
    assert_eq!(learning.reason.unwrap().as_str(), "denied_location");
    assert_eq!(learning.location.as_str(), "denied_user_profile");
    assert_eq!(learning.ancestry.as_slice()[0].as_str(), SETUP);
}

#[test]
fn scoped_msi_and_per_user_window_captures_writes_and_resolves_user_folders() {
    use palisade_agent::learning::Observed;
    use palisade_agent::mode::{LogModeSink, ModeController};
    use palisade_core::test_util::MockUserFolders;
    use palisade_policy::facts::PathVariable;
    use palisade_policy::learning::{DeniedLocationExceptions, NotLearnedReason};
    use palisade_policy::model::{
        LearningTrigger, ModeTimeBox, ObjectType, ProcessScope, Timestamp as Seconds,
    };

    const MSIEXEC: &str = r"C:\Windows\System32\msiexec.exe";
    const CUSTOM_ACTION: &str = r"C:\Windows\Temp\acme_ca.exe";
    const MSI_APP: &str = r"C:\Program Files\Acme\erp.exe";
    const MSI_DLL: &str = r"C:\Program Files\Acme\erp_core.dll";
    const UNRELATED_WRITER: &str = r"C:\Windows\System32\notepad.exe";
    const UNRELATED_WRITE: &str = r"C:\Program Files\Other\noise.exe";
    const PER_USER_EXE: &str = r"C:\Users\alice\AppData\Local\Programs\PerUserApp\client.exe";
    const ALICE_DOWNLOAD_DENIED: &str = r"C:\Users\alice\Downloads\untrusted.exe";
    const ALICE_DOWNLOAD_EXEMPT: &str = r"C:\Users\alice\Downloads\catalogue_tool.exe";
    const ALICE_SID: &str = "S-1-5-21-1-2-3-1001";

    let mut doc = PolicyBuilder::new().mode(Mode::Enforce).build();
    doc.policy.mode_options.time_box = Some(ModeTimeBox {
        mode: Mode::Learning,
        from: Seconds(Y2030_SECS),
        until: Seconds(Y2030_SECS + 3_600),
        reason: "MSI and per-user install window".into(),
        ticket: Some("CHG-70".into()),
    });
    doc.policy.mode_options.learning = Some(LearningScope {
        processes: vec![ProcessScope {
            path: r"%SYSTEM32%\msiexec.exe".into(),
            descendants: true,
        }],
        triggers: vec![LearningTrigger::InstallDetected],
        post_trigger_secs: Some(3_600),
        capture_modules: true,
        ..LearningScope::default()
    });

    let dir = TempDir::new("msi-per-user-learning");
    let cache = activate_policy(dir.path(), doc, 9);
    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(0),
    });
    let mode = Arc::new(ModeController::new(clock.clone(), Arc::new(LogModeSink)));
    mode.anchor(Timestamp::from_unix_micros(Y2030_MICROS).unwrap());
    mode.tick(&cache);

    let mut ident = SyntheticFileIdentifier::new();
    for (idx, path) in [
        MSIEXEC,
        CUSTOM_ACTION,
        MSI_APP,
        MSI_DLL,
        UNRELATED_WRITER,
        UNRELATED_WRITE,
        PER_USER_EXE,
        ALICE_DOWNLOAD_DENIED,
        ALICE_DOWNLOAD_EXEMPT,
    ]
    .into_iter()
    .enumerate()
    {
        ident.add(path, format!("payload-{idx}").into_bytes(), None);
    }

    let user_folders =
        Arc::new(MockUserFolders::new().with_standard_windows_user(ALICE_SID, r"C:\Users\alice"));
    let machine_vars = PathVariables::new()
        .with(PathVariable::Windir, &[r"C:\Windows"])
        .with(PathVariable::System32, &[r"C:\Windows\System32"])
        .with(PathVariable::ProgramFiles, &[r"C:\Program Files"])
        .with(PathVariable::Public, &[r"C:\Users\Public"]);

    let (intake, outlet) = channel(32, 32);
    let recorder = Arc::new(
        LearningRecorder::new(Arc::new(intake), Limits::default()).with_denied_location_exceptions(
            DeniedLocationExceptions::default().with_catalogue_entries(true),
        ),
    );
    let eval = ExecutionEvaluator::new(
        cache,
        Arc::new(ident),
        clock,
        VolumeMap::new(),
        machine_vars,
    )
    .with_mode(mode)
    .with_learning(recorder)
    .with_user_folders(user_folders);

    let alice_proc = |pid: u32, path: &str| {
        let mut p = proc_info(pid, path);
        p.token.user_sid = Some(ALICE_SID.to_owned());
        p
    };
    let at = Timestamp::from_unix_micros(Y2030_MICROS).unwrap();

    // 1. Before trigger fires, unrelated process starts/writes do nothing.
    let notepad = alice_proc(200, UNRELATED_WRITER);
    let notepad_key = notepad.key;
    assert_eq!(
        eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(notepad),
            ancestry: vec![],
        })
        .learning,
        Some(Observed::Skipped)
    );

    // 2. MSI installer starts -> fires InstallDetected trigger & opens window.
    let msi = alice_proc(300, MSIEXEC);
    let msi_key = msi.key;
    assert_eq!(
        eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(msi),
            ancestry: vec![],
        })
        .learning,
        Some(Observed::Learned)
    );

    // 3. Verified installer custom-action descendant starts.
    let ca = alice_proc(301, CUSTOM_ACTION);
    let ca_key = ca.key;
    assert_eq!(
        eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(ca),
            ancestry: vec![msi_key],
        })
        .learning,
        Some(Observed::NotLearned(NotLearnedReason::DeniedLocation))
    );

    // 4. Custom action writes MSI_APP and MSI_DLL into Program Files -> captured
    //    with written_by_window_process = true.
    assert_eq!(
        eval.evaluate_file_write(ca_key, MSI_APP, ObjectType::Executable, false, at)
            .learning,
        Some(Observed::Learned)
    );
    assert_eq!(
        eval.evaluate_file_write(ca_key, MSI_DLL, ObjectType::Library, false, at)
            .learning,
        Some(Observed::Learned)
    );

    // 5. Concurrent unrelated writer writes into Program Files -> OutOfScope!
    assert_eq!(
        eval.evaluate_file_write(
            notepad_key,
            UNRELATED_WRITE,
            ObjectType::Executable,
            false,
            at
        )
        .learning,
        Some(Observed::OutOfScope)
    );

    // 6. Per-user app written into Alice's %LOCALAPPDATA%\Programs -> resolved
    //    via MockUserFolders and learned strictly as hash_or_publisher!
    assert_eq!(
        eval.evaluate_file_write(ca_key, PER_USER_EXE, ObjectType::Executable, false, at)
            .learning,
        Some(Observed::Learned)
    );

    // 7. Denied-location file in Alice's Downloads: unexempted -> NotLearned;
    //    explicitly opted-in catalogue match -> Learned (flagged hash_or_publisher).
    assert_eq!(
        eval.evaluate_file_write(
            ca_key,
            ALICE_DOWNLOAD_DENIED,
            ObjectType::Executable,
            false,
            at
        )
        .learning,
        Some(Observed::NotLearned(NotLearnedReason::DeniedLocation))
    );
    assert_eq!(
        eval.evaluate_file_write(
            ca_key,
            ALICE_DOWNLOAD_EXEMPT,
            ObjectType::Executable,
            true,
            at
        )
        .learning,
        Some(Observed::Learned)
    );

    // Collect and assert all emitted learning.item events.
    let mut emitted = Vec::new();
    while let Some(ev) = outlet.recv(Duration::ZERO) {
        assert_eq!(ev.validate(), Ok(()));
        emitted.push(ev);
    }
    let find = |path: &str| {
        emitted
            .iter()
            .find(|e| {
                e.file
                    .as_ref()
                    .and_then(|f| f.path_normalised.as_ref())
                    .is_some_and(|p| p.as_str().eq_ignore_ascii_case(path))
            })
            .cloned()
    };

    // Unrelated write was excluded completely.
    assert!(find(UNRELATED_WRITE).is_none());

    // Installer-written files have written_by_window_process = true.
    let app_ev = find(MSI_APP).unwrap();
    let app_l = app_ev.learning.as_ref().unwrap();
    assert!(app_l.written_by_window_process);
    assert_eq!(
        app_l.learn_as.as_ref().unwrap().as_str(),
        "path_publisher_or_hash"
    );

    let dll_ev = find(MSI_DLL).unwrap();
    assert!(dll_ev.learning.as_ref().unwrap().written_by_window_process);

    // Per-user app resolved via UserFolderResolver -> hash_or_publisher only.
    let per_user_ev = find(PER_USER_EXE).unwrap();
    let per_user_l = per_user_ev.learning.as_ref().unwrap();
    assert!(per_user_l.written_by_window_process);
    assert_eq!(per_user_l.location.as_str(), "per_user_programs");
    assert_eq!(
        per_user_l.learn_as.as_ref().unwrap().as_str(),
        "hash_or_publisher"
    );

    // Unexempted Downloads file -> NotLearned(denied_location).
    let denied_ev = find(ALICE_DOWNLOAD_DENIED).unwrap();
    let denied_l = denied_ev.learning.as_ref().unwrap();
    assert_eq!(
        denied_l.status,
        palisade_proto::events::LearningStatus::NotLearned
    );
    assert_eq!(
        denied_l.reason.as_ref().unwrap().as_str(),
        "denied_location"
    );

    // Opted-in catalogue Downloads file -> Learned as hash_or_publisher + flagged!
    let exempt_ev = find(ALICE_DOWNLOAD_EXEMPT).unwrap();
    let exempt_l = exempt_ev.learning.as_ref().unwrap();
    assert_eq!(
        exempt_l.status,
        palisade_proto::events::LearningStatus::Learned
    );
    assert_eq!(
        exempt_l.learn_as.as_ref().unwrap().as_str(),
        "hash_or_publisher"
    );
    assert_eq!(
        exempt_l
            .denied_location_exception
            .as_ref()
            .unwrap()
            .as_str(),
        "catalogue_entry"
    );
}
