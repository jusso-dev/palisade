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
    p.observed_start = true;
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
    let empty = cache
        .report_current_hits(Timestamp::from_unix_micros(Y2030_MICROS - 1_000_000).unwrap())
        .expect("a quiet signed bundle must still report its observation window");
    assert!(empty.rules.is_empty());
    assert_eq!(
        empty.bundle_hash,
        cache.current().bundle_sha256().map(|h| h.to_string())
    );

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
        Arc::clone(&cache),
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

    let mut stopped = proc_info(100, allowed_path);
    stopped.end_time = Some(UtcTime(stopped.key.created.0 + 10));
    assert!(sink.offer(TelemetryEvent::ProcessStop {
        keyed: true,
        process: Box::new(stopped)
    }));
    let mut found_exit = false;
    let mut decisions = Vec::new();
    let mut found_created = false;
    let mut found_signal = false;
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        if ev.event_type == EventType::ProcessExited {
            assert_eq!(ev.process.as_ref().unwrap().pid, Some(100));
            found_exit = true;
        }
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
    assert!(found_created && found_signal && found_exit);
    assert_eq!(decisions.len(), 3);
    assert_eq!(
        decisions
            .iter()
            .filter(|e| e.outcome == EventOutcome::Allowed)
            .count(),
        2
    );
    // Live policy evaluation records every matched rule into Active::counters()
    // for periodic 24-hour / policy-change upload (#40, #63).
    let hits = cache
        .report_current_hits(Timestamp::from_unix_micros(Y2030_MICROS).unwrap())
        .expect("live evaluations must populate rule hit counters");
    assert_eq!(hits.bundle_hash, empty.bundle_hash);
    assert_eq!(hits.observed_since, empty.observed_since);
    assert_eq!(hits.rules.len(), 1);
    assert_eq!(hits.rules[0].hits_total, 3);
    assert_eq!(hits.rules[0].hits_since_report, 3);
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
    // The server learns who signed the file, once a rule made the agent look.
    let signers = allowed_ev.file.as_ref().unwrap().signers.as_slice();
    assert_eq!(signers.len(), 1);
    assert!(signers[0].publisher.is_some() && signers[0].leaf_thumbprint.is_some());
    assert_eq!(signers[0].chain_valid, Some(true));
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
    let expected_hash = cache.current().bundle_sha256().unwrap();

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
    let mut library_actors = Vec::new();
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        if ev.event_type == EventType::LearningItem {
            assert_eq!(ev.policy.unwrap().hash, Some(expected_hash));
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
        if ev.event_type == EventType::LibraryDecision {
            let actor = ev.process.unwrap();
            assert_eq!(actor.pid, Some(proc_key.pid));
            library_actors.push(actor.process_key.unwrap().to_string());
        }
        if ev.event_type == EventType::AgentTamper {
            tamper_events += 1;
        }
    }
    assert_eq!(learned_paths, [app_path, dll_path]);
    assert_eq!(tamper_events, 2);
    assert_eq!(library_actors, [proc_key.to_string()]);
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
    let mut repeated = proc_info(22, SETUP);
    repeated.key.created = UtcTime(Y2030_MICROS + (end - 1) * 1_000_000);
    assert_eq!(start(repeated, vec![]), Observed::Seen);
    assert_eq!(
        start(proc_info(15, CHILD), vec![root]),
        Observed::NotLearned(NotLearnedReason::DeniedLocation)
    );
    assert_eq!(start(proc_info(16, CHILD), vec![root]), Observed::Seen);
    eval.evaluate_event(&TelemetryEvent::ProcessStop {
        keyed: true,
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
    assert_eq!(
        rejected.policy.unwrap().hash,
        cache.current().bundle_sha256()
    );
    let file = rejected.file.unwrap();
    assert!(file.hashes.sha256.is_some());
    assert_eq!(file.hashes.sha256, app.file.unwrap().hashes.sha256);
    let learning = rejected.learning.unwrap();
    let proof = learning.trigger.unwrap();
    assert_eq!(proof.at.unix_micros(), Y2030_MICROS);
    assert_eq!(proof.index, 0);
    assert_eq!(app.learning.unwrap().trigger, Some(proof));
    assert_eq!(learning.window_revision, Some(7));
    assert_eq!(learning.reason.unwrap().as_str(), "denied_location");
    assert_eq!(learning.location.as_str(), "denied_user_profile");
    assert_eq!(learning.ancestry.as_slice()[0].as_str(), SETUP);
}

/// Acceptance test (#59): standard-user (`Medium`), elevated (`High`),
/// `System` PPL service, and packaged AppContainer (`Low`) processes populate
/// complete `ProcInfo` fields, carry them into canonical events, and match
/// distinct integrity-level / privilege policy rules.
#[test]
fn integrity_level_attribution_and_procinfo_fields_drive_policy_evaluation() {
    use palisade_agent::telemetry::kernel::{ProcessStart as KernelProcessStart, encode};
    use palisade_agent::telemetry::monitor::{
        Enricher, Enrichment, MonitorSettings, ProcessMonitor,
    };
    use palisade_agent::telemetry::output::Counters;
    use palisade_agent::telemetry::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree};
    use palisade_core::platform::{
        Elevation, GroupMembership, IntegrityLevel, ProcessProtection, ProtectionSigner,
        ProtectionType,
    };
    use palisade_policy::test_util::all;
    use palisade_proto::events::IntegrityLevel as EventIntegrityLevel;
    use palisade_proto::events::TokenElevationType as EventElevationType;

    let tool_path = r"C:\Tools\worker.exe";
    let doc = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                // Rule 10: allow System service accounts running the tool.
                .rule(RuleBuilder::allow(
                    10,
                    all(vec![
                        criterion(PolicyField::PathFull, Operator::Equals, &[tool_path]),
                        criterion(PolicyField::UserIntegrityLevel, Operator::Eq, &["system"]),
                        criterion(PolicyField::UserIsSystem, Operator::IsTrue, &[]),
                        criterion(PolicyField::UserIsServiceAccount, Operator::IsTrue, &[]),
                    ]),
                ))
                // Rule 11: allow elevated High-integrity admins running the tool.
                .rule(RuleBuilder::allow(
                    11,
                    all(vec![
                        criterion(PolicyField::PathFull, Operator::Equals, &[tool_path]),
                        criterion(PolicyField::UserIntegrityLevel, Operator::Eq, &["high"]),
                        criterion(PolicyField::UserIsElevated, Operator::IsTrue, &[]),
                    ]),
                )),
        )
        .rule_set(
            RuleSetBuilder::blocklist(2)
                // Rule 20: deny unelevated standard-user Medium processes.
                .rule(RuleBuilder::deny(
                    20,
                    all(vec![
                        criterion(PolicyField::PathFull, Operator::Equals, &[tool_path]),
                        criterion(PolicyField::UserIntegrityLevel, Operator::Eq, &["medium"]),
                        criterion(PolicyField::UserIsElevated, Operator::IsFalse, &[]),
                    ]),
                )),
        )
        .build();

    let dir = TempDir::new("integrity-attribution");
    let cache = activate_policy(dir.path(), doc, 9);

    let mut ident = SyntheticFileIdentifier::new();
    ident.add(tool_path, PeBuilder::default().build(), None);

    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(1_000_000),
    });
    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'c');

    let eval = Arc::new(ExecutionEvaluator::new(
        cache,
        Arc::new(ident),
        clock,
        volumes.clone(),
        PathVariables::new(),
    ));
    let (intake, outlet) = channel(64, 64);
    let sink = EvaluatingSink::new(eval, intake);

    struct FixtureEnricher;
    impl Enricher for FixtureEnricher {
        fn enrich(&self, key: ProcessKey) -> Enrichment {
            match key.pid {
                // Standard user: Medium integrity, split token Limited, not elevated.
                1001 => Enrichment {
                    command_line: Some("worker.exe --user".into()),
                    cwd: Some(r"C:\Users\alice".into()),
                    token: Some(TokenFacts {
                        user_sid: Some("S-1-5-21-1-2-3-1001".into()),
                        logon_id: Some(0x1001),
                        integrity: Some(IntegrityLevel::Medium),
                        elevation: Some(Elevation::Limited),
                        elevated: Some(false),
                        app_container: Some(false),
                        groups: Some(vec![GroupMembership {
                            sid: "S-1-5-32-545".into(),
                            deny_only: false,
                        }]),
                        ..TokenFacts::default()
                    }),
                    ..Enrichment::default()
                },
                // Elevated admin: High integrity, Full token, Administrators group.
                1002 => Enrichment {
                    command_line: Some("worker.exe --admin".into()),
                    cwd: Some(r"C:\Windows\System32".into()),
                    token: Some(TokenFacts {
                        user_sid: Some("S-1-5-21-1-2-3-500".into()),
                        logon_id: Some(0x1002),
                        integrity: Some(IntegrityLevel::High),
                        elevation: Some(Elevation::Full),
                        elevated: Some(true),
                        app_container: Some(false),
                        groups: Some(vec![GroupMembership {
                            sid: "S-1-5-32-544".into(),
                            deny_only: false,
                        }]),
                        ..TokenFacts::default()
                    }),
                    ..Enrichment::default()
                },
                // System PPL service: LocalSystem, System integrity, SCM service + PPL.
                1003 => Enrichment {
                    command_line: Some("worker.exe --service".into()),
                    cwd: Some(r"C:\Windows\System32".into()),
                    token: Some(TokenFacts {
                        user_sid: Some("S-1-5-18".into()),
                        logon_id: Some(0x3e7),
                        integrity: Some(IntegrityLevel::System),
                        elevation: Some(Elevation::Default),
                        elevated: Some(true),
                        app_container: Some(false),
                        groups: Some(vec![GroupMembership {
                            sid: "S-1-5-32-544".into(),
                            deny_only: false,
                        }]),
                        ..TokenFacts::default()
                    }),
                    is_service: Some(true),
                    service_name: Some("PalisadeSvc".into()),
                    protection: Some(ProcessProtection {
                        kind: ProtectionType::Light,
                        signer: ProtectionSigner::Antimalware,
                    }),
                    ..Enrichment::default()
                },
                // Packaged AppContainer process: Low integrity, package full name.
                1004 => Enrichment {
                    command_line: Some("worker.exe --uwp".into()),
                    cwd: Some(r"C:\Program Files\WindowsApps\Acme.App_1.0.0.0_x64__abc".into()),
                    token: Some(TokenFacts {
                        user_sid: Some("S-1-5-21-1-2-3-1001".into()),
                        logon_id: Some(0x1001),
                        integrity: Some(IntegrityLevel::Low),
                        elevation: Some(Elevation::Limited),
                        elevated: Some(false),
                        app_container: Some(true),
                        groups: Some(vec![]),
                        ..TokenFacts::default()
                    }),
                    is_packaged: Some(true),
                    package_full_name: Some("Acme.App_1.0.0.0_x64__abc".into()),
                    ..Enrichment::default()
                },
                _ => Enrichment::default(),
            }
        }
    }

    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volumes,
        sink,
        Arc::new(Counters::default()),
    );

    let make_start = |pid: u32,
                      seq: u64,
                      integrity: IntegrityLevel,
                      elevation: Elevation,
                      elevated: bool,
                      pkg: Option<&str>| {
        KernelProcessStart {
            pid,
            sequence: Some(seq),
            created: UtcTime(Y2030_MICROS + i64::from(pid)),
            logged: UtcTime(Y2030_MICROS + i64::from(pid)),
            parent_pid: 4,
            parent_sequence: Some(0),
            session_id: u32::from(pid != 1003),
            user_sid: None,
            flags: Some(0),
            elevation: Some(elevation),
            elevated: Some(elevated),
            integrity: Some(integrity),
            image_name: "\\Device\\HarddiskVolume3\\Tools\\worker.exe".into(),
            image_checksum: Some(1),
            time_date_stamp: Some(2),
            package_full_name: pkg.map(str::to_owned),
            package_app_id: None,
            security_mitigations: Some(0),
            creator_pid: 4,
        }
    };

    monitor.handle(
        &encode::process_start(
            &make_start(
                1001,
                1,
                IntegrityLevel::Medium,
                Elevation::Limited,
                false,
                None,
            ),
            4,
            0,
        ),
        &FixtureEnricher,
    );
    monitor.handle(
        &encode::process_start(
            &make_start(1002, 2, IntegrityLevel::High, Elevation::Full, true, None),
            4,
            0,
        ),
        &FixtureEnricher,
    );
    monitor.handle(
        &encode::process_start(
            &make_start(
                1003,
                3,
                IntegrityLevel::System,
                Elevation::Default,
                true,
                None,
            ),
            4,
            0,
        ),
        &FixtureEnricher,
    );
    monitor.handle(
        &encode::process_start(
            &make_start(
                1004,
                4,
                IntegrityLevel::Low,
                Elevation::Limited,
                false,
                Some("Acme.App_1.0.0.0_x64__abc"),
            ),
            4,
            0,
        ),
        &FixtureEnricher,
    );

    // Verify all enriched ProcInfo fields on the live ProcessTree.
    let now = UtcTime(Y2030_MICROS + 2000);
    let p_std = monitor.tree().alive_at(1001, now).unwrap();
    assert_eq!(p_std.cwd.as_deref(), Some(r"C:\Users\alice"));
    assert_eq!(p_std.logon_id, Some(0x1001));
    assert_ne!(p_std.is_service, Some(true));
    assert_ne!(p_std.is_protected, Some(true));
    assert_ne!(p_std.is_packaged, Some(true));
    assert_eq!(p_std.app_container, Some(false));

    let p_svc = monitor.tree().alive_at(1003, now).unwrap();
    assert_eq!(p_svc.is_service, Some(true));
    assert_eq!(p_svc.service_name.as_deref(), Some("PalisadeSvc"));
    assert_eq!(p_svc.is_protected, Some(true));
    assert_eq!(
        p_svc.protection,
        Some(ProcessProtection {
            kind: ProtectionType::Light,
            signer: ProtectionSigner::Antimalware,
        })
    );
    assert_eq!(p_svc.logon_id, Some(0x3e7));

    let p_pkg = monitor.tree().alive_at(1004, now).unwrap();
    assert_eq!(p_pkg.is_packaged, Some(true));
    assert_eq!(p_pkg.app_container, Some(true));
    assert_eq!(
        p_pkg.package_full_name.as_deref(),
        Some("Acme.App_1.0.0.0_x64__abc")
    );

    // Collect emitted canonical events.
    let mut created_by_pid = BTreeMap::new();
    let mut decision_by_pid = BTreeMap::new();
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        assert_eq!(ev.validate(), Ok(()));
        let pid = ev.process.as_ref().and_then(|p| p.pid).unwrap();
        match ev.event_type {
            EventType::ProcessCreated => {
                created_by_pid.insert(pid, ev);
            }
            EventType::ExecDecision => {
                decision_by_pid.insert(pid, ev);
            }
            _ => {}
        }
    }

    // Standard user (1001): Medium, Limited, logon_id=0x1001, not admin -> audited denial (rule 20).
    let ev_std = &created_by_pid[&1001];
    assert_eq!(
        ev_std.process.as_ref().unwrap().integrity_level,
        Some(EventIntegrityLevel::Medium)
    );
    assert_eq!(
        ev_std.process.as_ref().unwrap().token_elevation_type,
        Some(EventElevationType::Limited)
    );
    assert_eq!(ev_std.user.as_ref().unwrap().logon_id, Some(0x1001));
    assert_eq!(ev_std.user.as_ref().unwrap().elevated, Some(false));
    assert_eq!(ev_std.user.as_ref().unwrap().is_admin, Some(false));
    let dec_std = &decision_by_pid[&1001];
    assert_eq!(dec_std.outcome, EventOutcome::Audited);
    assert_eq!(dec_std.action.as_str(), "would_block");
    assert!(dec_std.policy.as_ref().unwrap().rule_id.is_some());

    // Elevated admin (1002): High, Full, logon_id=0x1002, is_admin=true -> Allowed (rule 11).
    let ev_adm = &created_by_pid[&1002];
    assert_eq!(
        ev_adm.process.as_ref().unwrap().integrity_level,
        Some(EventIntegrityLevel::High)
    );
    assert_eq!(
        ev_adm.process.as_ref().unwrap().token_elevation_type,
        Some(EventElevationType::Full)
    );
    assert_eq!(ev_adm.user.as_ref().unwrap().logon_id, Some(0x1002));
    assert_eq!(ev_adm.user.as_ref().unwrap().elevated, Some(true));
    assert_eq!(ev_adm.user.as_ref().unwrap().is_admin, Some(true));
    assert_eq!(decision_by_pid[&1002].outcome, EventOutcome::Allowed);

    // System PPL service (1003): System, Default, logon_id=0x3e7 -> Allowed (rule 10).
    let ev_sys = &created_by_pid[&1003];
    assert_eq!(
        ev_sys.process.as_ref().unwrap().integrity_level,
        Some(EventIntegrityLevel::System)
    );
    assert_eq!(ev_sys.user.as_ref().unwrap().logon_id, Some(0x3e7));
    assert_eq!(ev_sys.user.as_ref().unwrap().is_admin, Some(true));
    assert_eq!(decision_by_pid[&1003].outcome, EventOutcome::Allowed);

    // Packaged AppContainer (1004): Low integrity, File.package_name carried.
    let ev_pkg = &created_by_pid[&1004];
    assert_eq!(
        ev_pkg.process.as_ref().unwrap().integrity_level,
        Some(EventIntegrityLevel::Low)
    );
    assert_eq!(
        ev_pkg
            .file
            .as_ref()
            .and_then(|f| f.package_name.as_ref())
            .map(palisade_proto::events::Name::as_str),
        Some("Acme.App_1.0.0.0_x64__abc")
    );
}

/// Acceptance test (#59): a renamed interpreter copied into `%TEMP%` whose PE
/// version resource claims `OriginalFilename = "powershell.exe"` is detected
/// as a masquerade and audited by policy evaluation.
#[test]
fn renamed_interpreter_in_temp_triggers_masquerade_and_audit_decision() {
    use common::VersionSpec;
    use palisade_agent::telemetry::kernel::{ProcessStart as KernelProcessStart, encode};
    use palisade_agent::telemetry::monitor::{MonitorSettings, NoEnrichment, ProcessMonitor};
    use palisade_agent::telemetry::output::Counters;
    use palisade_agent::telemetry::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree};
    use palisade_core::platform::{Elevation, IntegrityLevel};
    use palisade_policy::facts::PathVariable;

    let pe_bytes = common::with_version(&VersionSpec {
        fixed: Some(common::fixed_info((5, 1, 19041, 1), (5, 1, 19041, 1))),
        tables: vec![(
            "040904b0",
            vec![
                common::string("OriginalFilename", "powershell.exe"),
                common::string("InternalName", "powershell"),
                common::string("CompanyName", "Example OS Vendor"),
            ],
        )],
        translations: vec![(0x0409, 0x04b0)],
    })
    .build();

    let temp_dir = r"C:\Users\alice\AppData\Local\Temp";
    let spoofed_path = r"C:\Users\alice\AppData\Local\Temp\svchost_helper.exe";

    // Compute the PE's real SHA-256 so an allowlist rule would match it if
    // not overridden by the blocklist rule on `OriginalFilename`.
    let pe_sha256 = identify_bytes(
        &pe_bytes,
        Some("svchost_helper.exe"),
        Tiers::only(palisade_fileid::identity::Tier::Hash),
        &IdentityContext::untrusted(Y2030_SECS),
    )
    .hashes
    .computed()
    .unwrap()
    .sha256
    .clone()
    .unwrap();

    // Audit-mode policy: block any executable in `%TEMP%` claiming
    // `OriginalFilename == "powershell.exe"` that is not signed by the OS
    // vendor. The allowlist rule forces blocklist evaluation; combining
    // metadata and signer checks escalates through Hash + Classify + Trust +
    // Deep.
    use palisade_policy::test_util::{all, not};
    let doc = PolicyBuilder::new()
        .mode(Mode::Audit)
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            41,
            criterion(PolicyField::HashSha256, Operator::Equals, &[&pe_sha256]),
        )))
        .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(
            42,
            all(vec![
                criterion(
                    PolicyField::PathFull,
                    Operator::Wildcard,
                    &[r"%TEMP%\*.exe"],
                ),
                criterion(
                    PolicyField::MetaOriginalFilename,
                    Operator::Equals,
                    &["powershell.exe"],
                ),
                not(criterion(
                    PolicyField::SignerPublisher,
                    Operator::Equals,
                    &["Example OS Vendor"],
                )),
            ]),
        )))
        .build();

    let dir = TempDir::new("temp-masquerade");
    let cache = activate_policy(dir.path(), doc, 12);

    let mut ident = SyntheticFileIdentifier::new();
    ident.add(spoofed_path, pe_bytes, None);

    let mut volumes = VolumeMap::new();
    volumes.insert("\\Device\\HarddiskVolume3", 'c');

    let eval = Arc::new(ExecutionEvaluator::new(
        cache,
        Arc::new(ident),
        Arc::new(TestClock {
            utc: Y2030_MICROS,
            mono: AtomicU64::new(1_000_000),
        }),
        volumes.clone(),
        PathVariables::new()
            .with(PathVariable::Temp, &[temp_dir])
            .with(PathVariable::UserProfile, &[r"C:\Users\alice"]),
    ));
    let (intake, outlet) = channel(32, 32);
    let sink = EvaluatingSink::new(eval, intake);

    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volumes,
        sink,
        Arc::new(Counters::default()),
    );

    let start = KernelProcessStart {
        pid: 4444,
        sequence: Some(50),
        created: UtcTime(Y2030_MICROS),
        logged: UtcTime(Y2030_MICROS),
        parent_pid: 4,
        parent_sequence: Some(0),
        session_id: 1,
        user_sid: None,
        flags: Some(0),
        elevation: Some(Elevation::Limited),
        elevated: Some(false),
        integrity: Some(IntegrityLevel::Medium),
        image_name:
            "\\Device\\HarddiskVolume3\\Users\\alice\\AppData\\Local\\Temp\\svchost_helper.exe"
                .into(),
        image_checksum: Some(1),
        time_date_stamp: Some(2),
        package_full_name: None,
        package_app_id: None,
        security_mitigations: Some(0),
        creator_pid: 4,
    };
    monitor.handle(&encode::process_start(&start, 4, 0), &NoEnrichment);

    let mut saw_created = false;
    let mut saw_decision = false;
    let mut saw_masquerade = false;
    while let Some(ev) = outlet.recv(Duration::from_millis(5)) {
        assert_eq!(ev.validate(), Ok(()));
        match ev.event_type {
            EventType::ProcessCreated => {
                saw_created = true;
                assert!(ev.description.as_str().contains("protected_name_claimed"));
                assert!(ev.description.as_str().contains("would block"));
                assert_eq!(ev.mode, Some(EventMode::Audit));
                assert_eq!(ev.policy.as_ref().unwrap().version, Some(12));
                assert!(
                    ev.file
                        .as_ref()
                        .and_then(|f| f.hashes.sha256.as_ref())
                        .is_some()
                );
            }
            EventType::ExecDecision => {
                saw_decision = true;
                assert_eq!(ev.outcome, EventOutcome::Audited);
                assert_eq!(ev.action.as_str(), "would_block");
                assert_eq!(ev.mode, Some(EventMode::Audit));
                assert!(
                    ev.policy.as_ref().and_then(|p| p.rule_id).is_some(),
                    "expected matched rule_id in ExecDecision, got ev={ev:?}"
                );
            }
            EventType::AgentTamper if ev.action.as_str() == "masquerade" => {
                saw_masquerade = true;
                assert!(ev.description.as_str().contains("protected_name_claimed"));
                assert_eq!(
                    ev.file
                        .as_ref()
                        .and_then(|f| f.path_normalised.as_ref())
                        .map(|p| p.as_str()),
                    Some(spoofed_path)
                );
            }
            _ => {}
        }
    }
    assert!(saw_created && saw_decision && saw_masquerade);
}

/// Encoded Kernel-File records through the production monitor, evaluator,
/// signed policy and bounded pipeline, before the dropped DLL ever loads.
#[test]
fn kernel_file_activity_feeds_writer_provenance_and_learning_path_write_trigger() {
    use palisade_agent::mode::{LogModeSink, ModeController};
    use palisade_agent::telemetry::kernel::{FileEvent, FileRecordKind, ProcessStart, encode};
    use palisade_agent::telemetry::monitor::{MonitorSettings, NoEnrichment, ProcessMonitor};
    use palisade_agent::telemetry::output::Counters;
    use palisade_agent::telemetry::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree};
    use palisade_policy::model::{
        LearningTrigger, ModeTimeBox, ObjectType, ProcessScope, Timestamp as Seconds,
    };

    const INSTALLER: &str = r"C:\Program Files\Acme\installer.exe";
    const CHILD: &str = r"C:\Program Files\Acme\custom-action.exe";
    const DLL: &str = r"C:\Program Files\Acme\payload.tmp";
    const DENIED: &str = r"C:\Program Files\Acme\blocked.dll";
    const TEXT: &str = r"C:\Program Files\Acme\notes.exe";
    const UNRESOLVED_ROOT: &str = r"C:\Program Files\Acme\missing-installer.exe";
    const MARKER: &str = r"C:\Program Files\Acme\ready.txt";

    let mut doc = PolicyBuilder::new()
        .mode(Mode::Enforce)
        .rule_set(
            RuleSetBuilder::blocklist(1).rule(
                RuleBuilder::deny(
                    1,
                    criterion(PolicyField::PathFull, Operator::Equals, &[DENIED]),
                )
                .object_types(&[ObjectType::Library]),
            ),
        )
        .build();
    doc.rule_sets[0].mandatory = true;
    doc.policy.mode_options.time_box = Some(ModeTimeBox {
        mode: Mode::Learning,
        from: Seconds(Y2030_SECS),
        until: Seconds(Y2030_SECS + 900),
        reason: "installer file activity".into(),
        ticket: None,
    });
    doc.policy.mode_options.learning = Some(LearningScope {
        processes: [INSTALLER, UNRESOLVED_ROOT]
            .into_iter()
            .map(|path| ProcessScope {
                path: path.into(),
                descendants: true,
            })
            .collect(),
        triggers: vec![LearningTrigger::PathWrite(MARKER.into())],
        post_trigger_secs: Some(300),
        ..LearningScope::default()
    });
    let dir = TempDir::new("kernel-file-writer");
    let cache = activate_policy(dir.path(), doc, 15);
    let expected_hash = cache.current().bundle_sha256().unwrap();
    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(0),
    });
    let mode = Arc::new(ModeController::new(clock.clone(), Arc::new(LogModeSink)));
    mode.anchor(Timestamp::from_unix_micros(Y2030_MICROS).unwrap());
    mode.tick(&cache);
    let mut ident = SyntheticFileIdentifier::new();
    let dll = PeBuilder {
        characteristics: 0x2022,
        ..PeBuilder::default()
    }
    .build();
    ident.add(INSTALLER, PeBuilder::default().build(), None);
    ident.add(CHILD, PeBuilder::default().build(), None);
    ident.add(DLL, dll.clone(), None);
    ident.add(DENIED, dll, None);
    ident.add(TEXT, b"benign installer notes".to_vec(), None);
    let ident = Arc::new(ident);
    let mut volumes = VolumeMap::new();
    volumes.insert(r"\Device\HarddiskVolume3", 'c');
    let (intake, outlet) = channel(1, 1);
    let learning = Arc::new(LearningRecorder::new(
        Arc::new(intake.clone()),
        Limits::default(),
    ));
    let eval = Arc::new(
        ExecutionEvaluator::new(
            cache,
            ident.clone(),
            clock.clone(),
            volumes.clone(),
            PathVariables::new().with(
                palisade_policy::facts::PathVariable::ProgramFiles,
                &[r"C:\Program Files"],
            ),
        )
        .with_mode(mode)
        .with_learning(learning.clone()),
    );
    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings::default(),
        volumes,
        EvaluatingSink::new(eval.clone(), intake),
        Arc::new(Counters::default()),
    );

    let own = std::process::id();
    let root = own + 1;
    let child = own + 2;
    let other = own + 3;
    let nt_path = |path: &str| path.replace("C:", r"\Device\HarddiskVolume3");
    let start = |pid, parent, name, t| {
        let start = ProcessStart {
            pid,
            sequence: None,
            created: UtcTime(Y2030_MICROS + t),
            logged: UtcTime(Y2030_MICROS + t),
            parent_pid: parent,
            parent_sequence: None,
            session_id: 1,
            user_sid: None,
            flags: None,
            elevation: None,
            elevated: None,
            integrity: None,
            image_name: nt_path(name),
            image_checksum: None,
            time_date_stamp: None,
            package_full_name: None,
            package_app_id: None,
            security_mitigations: None,
            creator_pid: parent,
        };
        encode::process_start(&start, 4, 0)
    };
    let mut send = |raw| monitor.handle(&raw, &NoEnrichment);
    send(start(root, 4, INSTALLER, 1));
    send(start(child, root, CHILD, 2));
    send(start(other, 4, CHILD, 3)); // same image as the custom action, different creator
    send(start(own, root, CHILD, 4)); // self exclusion even inside the scoped tree
    send(start(own + 4, 4, UNRESOLVED_ROOT, 5)); // only its lexical name matches

    let file = |kind, pid, obj, path: Option<&str>, t, size| {
        encode::file_event(
            &FileEvent {
                kind,
                pid,
                tid: 7,
                file_object: obj,
                file_key: 0,
                file_name: path.map(nt_path),
                byte_offset: Some(0),
                io_size: Some(size),
                timestamp: UtcTime(Y2030_MICROS + t),
            },
            8,
        )
    };
    use FileRecordKind::{Create, Delete, Rename, Write};
    send(file(Create, root, 1, Some(MARKER), 5, 0));
    send(file(Create, child, 2, Some(DLL), 6, 0));
    let calls = ident.calls();
    send(file(Write, child, 2, None, 7, 512)); // open, no trigger write yet
    send(file(Write, own, 1, None, 8, 512));
    send(file(Write, own + 99, 1, None, 9, 512)); // unresolved PID
    send(file(Write, root, 1, None, 10, 0));
    send(file(Write, child, 2, None, 11, 512));
    assert_eq!(ident.calls(), calls);

    clock.mono.store(1_000_000, Ordering::Relaxed);
    send(file(Write, root, 1, None, 1_000_000, 10)); // opens trigger window
    let calls = ident.calls();
    send(file(Write, child, 2, None, 20, 512)); // delayed pre-trigger write
    send(file(Write, other, 2, None, 1_000_001, 512));
    assert!(!eval.last_writer(DLL).unwrap().written_by_window_process);
    send(file(Write, own + 4, 2, None, 1_000_002, 512));
    send(file(Write, own, 2, None, 1_000_003, 512));
    let mut unresolved = file(Write, child, 2, None, 1_000_003, 512);
    unresolved.header_tid += 1; // header PID cannot identify a different issuing thread
    send(unresolved);
    assert!(eval.last_writer(DLL).is_none());
    send(file(Write, child, 2, None, 1_000_002, 512)); // older than unresolved activity
    send(file(Write, child, 99, None, 1_000_004, 512)); // unmapped file object
    assert_eq!(ident.calls(), calls);

    // Process-start events fill the intake. Refusal must leave the write retryable.
    send(file(Write, child, 2, None, 1_000_005, 512));
    assert!(learning.items().is_empty());
    while outlet.recv(Duration::ZERO).is_some() {}
    send(file(Write, child, 2, None, 1_000_005, 512));
    send(file(Write, child, 2, None, 1_000_006, 512));
    let item = outlet.recv(Duration::ZERO).unwrap();
    assert_eq!(item.validate(), Ok(()));
    assert_eq!(item.event_type, EventType::LearningItem);
    assert_eq!(item.policy.unwrap().hash, Some(expected_hash));
    let evidence = item.learning.unwrap();
    assert!(evidence.written_by_window_process);
    let proof = evidence.trigger.unwrap();
    assert_eq!(proof.at.unix_micros(), Y2030_MICROS + 1_000_000);
    assert_eq!(proof.index, 0);
    assert_eq!(evidence.window_revision, Some(15));
    assert_eq!(
        evidence
            .ancestry
            .as_slice()
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>(),
        [CHILD, INSTALLER]
    );
    let captured = item.file.unwrap();
    assert_eq!(captured.path_normalised.as_ref().unwrap().as_str(), DLL);
    assert_eq!(captured.object_type, Some(ObjectType::Library));
    assert!(captured.hashes.sha256.is_some());
    assert_eq!(learning.items().values().copied().collect::<Vec<_>>(), [2]);
    let writer = eval.last_writer(DLL).unwrap();
    assert_eq!(
        writer.writer,
        ProcessKey {
            pid: child,
            created: UtcTime(Y2030_MICROS + 2)
        }
    );
    assert!(writer.written_by_window_process);

    send(file(Create, child, 3, Some(DENIED), 1_000_007, 0));
    send(file(Write, child, 3, None, 1_000_008, 512));
    send(file(Create, child, 4, Some(TEXT), 1_000_009, 0));
    send(file(Write, child, 4, None, 1_000_010, 512));
    send(file(Rename, child, 2, Some(DENIED), 1_000_011, 0));
    assert!(eval.last_writer(DLL).is_none());
    send(file(Delete, child, 2, Some(DENIED), 1_000_012, 0));
    assert!(eval.last_writer(DENIED).is_none());
    send(file(Create, child, 2, Some(DLL), 1_000_013, 0));
    send(file(Write, child, 2, None, 1_000_010, 512)); // pointer remapped since this write
    let stop = palisade_agent::telemetry::kernel::ProcessStop {
        pid: child,
        sequence: None,
        created: UtcTime(Y2030_MICROS + 2),
        exited: UtcTime(Y2030_MICROS + 1_000_016),
        exit_code: 0,
        image_name: "custom-action.exe".into(),
    };
    send(encode::process_stop(&stop, 2, 0));
    send(start(child, 4, CHILD, 1_000_018)); // unrelated incarnation, same PID and image
    while outlet.recv(Duration::ZERO).is_some() {}
    let calls = ident.calls();
    send(file(Write, child, 2, None, 1_000_015, 512)); // stopped incarnation
    send(file(Write, child, 2, None, 1_000_019, 512)); // current incarnation
    assert_eq!(ident.calls(), calls);
    let calls = ident.calls();
    clock.mono.store(301_000_000, Ordering::Relaxed);
    send(file(Write, root, 1, None, 301_000_000, 8)); // retry cannot extend trigger deadline
    send(file(Write, root, 2, None, 301_000_001, 512));
    clock.mono.store(900_000_000, Ordering::Relaxed);
    send(file(Write, root, 2, None, 302_000_000, 512)); // signed outer deadline passed
    assert_eq!(ident.calls(), calls);
    assert!(outlet.recv(Duration::ZERO).is_none());
    assert_eq!(learning.items().values().copied().collect::<Vec<_>>(), [2]);
}

#[test]
fn logon_grace_is_bounded_per_session_ends_on_shell_and_never_relaxes_mandatory_deny() {
    use palisade_policy::decision::Outcome as PolicyOutcome;
    use palisade_policy::model::LogonGraceSettings;

    const UNKNOWN_APP: &str = r"C:\Apps\logon-tool.exe";
    const MANDATORY_BLOCKED: &str = r"C:\Apps\malware.exe";
    const SHELL: &str = r"C:\Windows\explorer.exe";

    let make_proc = |pid: u32, path: &str, session_id: u32, at_micros: i64| {
        let mut p = proc_info(pid, path);
        p.key.created = UtcTime(at_micros);
        p.session_id = Some(session_id);
        p
    };

    let build_policy = |grace: Option<LogonGraceSettings>| {
        let mut doc = PolicyBuilder::new()
            .mode(Mode::Enforce)
            .rule_set(RuleSetBuilder::blocklist(1).rule(RuleBuilder::deny(
                1,
                criterion(
                    PolicyField::PathFull,
                    Operator::Equals,
                    &[MANDATORY_BLOCKED],
                ),
            )))
            .build();
        doc.rule_sets[0].mandatory = true;
        doc.policy.settings.logon_grace = grace;
        doc
    };

    let mut ident = SyntheticFileIdentifier::new();
    for path in [UNKNOWN_APP, MANDATORY_BLOCKED, SHELL] {
        ident.add(path, b"pe-placeholder".to_vec(), None);
    }
    let ident: Arc<dyn FileIdentifier> = Arc::new(ident);
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(0),
    });

    // 1. Default off: logon_grace unset -> Enforce blocks immediately after logon.
    let dir_off = TempDir::new("logon-grace-off");
    let cache_off = activate_policy(dir_off.path(), build_policy(None), 1);
    let eval_off = ExecutionEvaluator::new(
        cache_off,
        Arc::clone(&ident),
        Arc::clone(&clock),
        VolumeMap::new(),
        PathVariables::new(),
    );
    eval_off.on_session_logon(10, Y2030_MICROS);
    let dec = eval_off
        .evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(make_proc(100, UNKNOWN_APP, 10, Y2030_MICROS + 2_000_000)),
            ancestry: Vec::new(),
        })
        .decision
        .unwrap();
    assert_eq!(dec.outcome(), PolicyOutcome::Blocked);
    assert_eq!(
        eval_off
            .counters()
            .logon_grace_applied
            .load(Ordering::Relaxed),
        0
    );

    // 2. Enabled with 30 s window and end_on_shell_start = true.
    let dir_on = TempDir::new("logon-grace-on");
    let cache_on = activate_policy(
        dir_on.path(),
        build_policy(Some(LogonGraceSettings {
            enabled: true,
            max_duration_secs: 30,
            end_on_shell_start: true,
        })),
        2,
    );
    let eval = ExecutionEvaluator::new(
        cache_on,
        ident,
        clock,
        VolumeMap::new(),
        PathVariables::new(),
    );
    let eval_start = |pid, path, session_id, offset_secs: i64| {
        eval.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(make_proc(
                pid,
                path,
                session_id,
                Y2030_MICROS + offset_secs * 1_000_000,
            )),
            ancestry: Vec::new(),
        })
        .decision
        .unwrap()
    };

    eval.on_session_logon(10, Y2030_MICROS);
    eval.on_session_logon(30, Y2030_MICROS);
    eval.on_session_logon(40, Y2030_MICROS);

    // Within grace window for session 10 -> relaxed to AllowedAudit.
    let in_grace = eval_start(201, UNKNOWN_APP, 10, 5);
    assert_eq!(in_grace.outcome(), PolicyOutcome::AllowedAudit);
    assert_eq!(in_grace.would_have_been(), PolicyOutcome::Blocked);

    // Other session (20) without a recent logon stays strictly Enforced.
    let other_session = eval_start(202, UNKNOWN_APP, 20, 5);
    assert_eq!(other_session.outcome(), PolicyOutcome::Blocked);

    // Mandatory deny STILL blocks even inside session 10's grace window.
    let mandatory = eval_start(203, MANDATORY_BLOCKED, 10, 6);
    assert_eq!(mandatory.outcome(), PolicyOutcome::Blocked);

    // Explorer shell starts in session 10 at T+10s -> ends grace window early.
    let _shell = eval_start(204, SHELL, 10, 10);
    let after_shell = eval_start(205, UNKNOWN_APP, 10, 11);
    assert_eq!(after_shell.outcome(), PolicyOutcome::Blocked);

    // Session 30 (no shell start) expires after max_duration_secs (30 s).
    let still_in_window = eval_start(206, UNKNOWN_APP, 30, 29);
    assert_eq!(still_in_window.outcome(), PolicyOutcome::AllowedAudit);
    let expired = eval_start(207, UNKNOWN_APP, 30, 31);
    assert_eq!(expired.outcome(), PolicyOutcome::Blocked);

    // Session 40 logs off -> grace state cleared immediately.
    eval.on_session_logoff(40);
    let after_logoff = eval_start(208, UNKNOWN_APP, 40, 2);
    assert_eq!(after_logoff.outcome(), PolicyOutcome::Blocked);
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
    assert_eq!(app_l.trigger.unwrap().at, at);
    assert_eq!(app_l.trigger.unwrap().index, 0);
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

#[test]
fn masquerading_process_and_its_children_and_modules_are_refused_by_learning() {
    use palisade_agent::learning::{LearningRecorder, Limits, Observed};
    use palisade_agent::mode::TrustedTime;
    use palisade_agent::pipeline::intake::channel;
    use palisade_agent::telemetry::output::{ImageKind, ImageLoad};
    use palisade_core::platform::{MonotonicTime, ProcessKey, UtcTime};
    use palisade_policy::learning::NotLearnedReason;
    use palisade_policy::model::Mode;

    let rsa_p7 = fixture("rsa2048-sha256.p7");
    let rsa_root = embedded_root(&rsa_p7);
    let img = signed_image(&rsa_p7);
    let mut child_img = img.clone();
    child_img.extend_from_slice(b"child-distinct");
    let dll_img = signed_image(&fixture("p384-sha384.p7"));
    let dll_root = embedded_root(&fixture("p384-sha384.p7"));

    let doc = PolicyBuilder::new().mode(Mode::Learning).build();
    let dir = TempDir::new("masquerade-learn");
    let cache = activate_policy(dir.path(), doc, 3);

    // Double extension (`invoice.pdf.exe`) on a PE triggers masquerade score >= 50.
    let masq_path = r"C:\Program Files\App\invoice.pdf.exe";
    let child_path = r"C:\Program Files\App\helper.exe";
    let dll_path = r"C:\Program Files\App\plugin.dll";
    let mut ident = SyntheticFileIdentifier::new();
    ident.add(masq_path, img, Some(rsa_root.clone()));
    ident.add(child_path, child_img, Some(rsa_root));
    ident.add(dll_path, dll_img, Some(dll_root));

    let clock = Arc::new(TestClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(1_000_000),
    });
    let trusted = Arc::new(TrustedTime::new());
    trusted.anchor(
        Timestamp::from_unix_micros(Y2030_MICROS).unwrap(),
        MonotonicTime(1_000_000),
    );
    let (intake, _outlet) = channel(64, 64);
    let learning = Arc::new(LearningRecorder::new(Arc::new(intake), Limits::default()));
    let eval = ExecutionEvaluator::new(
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
    .with_learning(Arc::clone(&learning));

    let masq_key = ProcessKey {
        pid: 400,
        created: UtcTime(Y2030_MICROS),
    };
    let masq_proc = ProcInfo::new(masq_key, 4, masq_path.to_owned());
    let out = eval.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(masq_proc),
        ancestry: vec![],
    });
    assert_eq!(
        out.learning,
        Some(Observed::NotLearned(NotLearnedReason::Masquerade))
    );
    assert!(learning.learned_candidates().is_empty());

    // A child process spawned by the masquerading process is also refused.
    let child_key = ProcessKey {
        pid: 401,
        created: UtcTime(Y2030_MICROS + 100),
    };
    let child_proc = ProcInfo::new(child_key, 400, child_path.to_owned());
    let child_out = eval.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(child_proc),
        ancestry: vec![masq_key],
    });
    assert_eq!(
        child_out.learning,
        Some(Observed::NotLearned(NotLearnedReason::Masquerade))
    );

    // A library loaded by the masquerading process is also refused.
    let dll_out = eval.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
        time: UtcTime(Y2030_MICROS + 200),
        process: Some(masq_key),
        kind: ImageKind::Library,
        image_path: dll_path.to_owned(),
        image_path_normalised: Some(dll_path.to_owned()),
        base: 0x1000,
        size: 4096,
        checksum: 0,
        time_date_stamp: 0,
        user: None,
    }));
    assert_eq!(
        dll_out.learning,
        Some(Observed::NotLearned(NotLearnedReason::Masquerade))
    );
    assert!(learning.learned_candidates().is_empty());
}

#[test]
fn image_mismatch_fires_on_pe_header_disagreement_and_dll_untrusted_only_filters_trusted_allowed() {
    use palisade_agent::telemetry::monitor::DllEvents;
    use palisade_policy::model::{ControlLevel, ObjectType};

    let rsa_p7 = fixture("rsa2048-sha256.p7");
    let signed_pe = signed_image(&rsa_p7);
    let root = embedded_root(&rsa_p7);
    let unsigned_pe = PeBuilder::default().build();
    let rsa_leaf_spki = extract_certificates(&signed_pe, CertSelection::All)
        .unwrap()
        .certificates
        .into_iter()
        .find(|c| c.is_signer)
        .unwrap()
        .cert
        .spki_sha256
        .to_string();

    let app_path = r"C:\Apps\app.exe";
    let trusted_dll = r"C:\Apps\trusted.dll";
    let unsigned_dll = r"C:\Apps\unsigned.dll";

    let mut id = SyntheticFileIdentifier::new();
    id.add(app_path, unsigned_pe.clone(), None);
    id.add(trusted_dll, signed_pe, Some(root));
    id.add(unsigned_dll, unsigned_pe, None);

    // Allow trusted signed libraries by leaf SPKI (requires Tier::Trust so
    // `id.trusted_signer()` is populated); unsigned libraries remain audited.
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
    let mut doc = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(7, spki_crit).object_types(&[ObjectType::Library])),
        )
        .build();
    doc.policy.mode = Mode::Audit;
    doc.policy.settings.dll_control = ControlLevel::Audit;
    let dir = TempDir::new("dll-untrusted-only");
    let cache = activate_policy(dir.path(), doc, 2);

    let eval = ExecutionEvaluator::new(
        cache,
        Arc::new(id),
        Arc::new(TestClock {
            utc: Y2030_MICROS,
            mono: AtomicU64::new(0),
        }),
        VolumeMap::new(),
        PathVariables::new(),
    )
    .with_dll_events(DllEvents::UntrustedOnly);

    // Start app.exe with recorded PE checksum & timestamp.
    let mut proc = proc_info(501, app_path);
    proc.image_checksum = Some(0x1111);
    proc.time_date_stamp = Some(0x2222);
    let proc_key = proc.key;
    let _ = eval.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(proc),
        ancestry: Vec::new(),
    });

    // Same path, different PE checksum -> triggers ImageMismatch tamper event.
    let mismatch_out = eval.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
        process: Some(proc_key),
        user: None,
        kind: ImageKind::Executable,
        image_path: app_path.to_owned(),
        image_path_normalised: Some(app_path.to_owned()),
        base: 0x0040_0000,
        size: 4096,
        checksum: 0x9999,
        time_date_stamp: 0x2222,
        time: UtcTime(Y2030_MICROS + 100),
    }));
    assert_eq!(eval.counters().image_mismatches.load(Ordering::Relaxed), 1);
    assert!(mismatch_out.events.iter().any(|e| {
        e.event_type == EventType::AgentTamper && e.action.as_str() == "image_mismatch"
    }));

    // Trusted, policy-allowed DLL is suppressed under UntrustedOnly.
    let trusted_out = eval.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
        process: Some(proc_key),
        user: None,
        kind: ImageKind::Library,
        image_path: trusted_dll.to_owned(),
        image_path_normalised: Some(trusted_dll.to_owned()),
        base: 0x1000,
        size: 4096,
        checksum: 1,
        time_date_stamp: 2,
        time: UtcTime(Y2030_MICROS + 200),
    }));
    assert_eq!(
        trusted_out.decision.as_ref().map(|d| d.outcome()),
        Some(palisade_policy::decision::Outcome::Allowed)
    );
    assert!(
        !trusted_out
            .events
            .iter()
            .any(|e| e.event_type == EventType::LibraryDecision),
        "trusted allowed library must be suppressed under UntrustedOnly"
    );

    // Unsigned / untrusted DLL IS emitted under UntrustedOnly (ADR 0018).
    let unsigned_out = eval.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
        process: Some(proc_key),
        user: None,
        kind: ImageKind::Library,
        image_path: unsigned_dll.to_owned(),
        image_path_normalised: Some(unsigned_dll.to_owned()),
        base: 0x2000,
        size: 4096,
        checksum: 3,
        time_date_stamp: 4,
        time: UtcTime(Y2030_MICROS + 300),
    }));
    assert!(
        unsigned_out
            .events
            .iter()
            .any(|e| e.event_type == EventType::LibraryDecision),
        "untrusted library must be emitted under UntrustedOnly"
    );
}

#[test]
fn inventory_observer_and_catalog_sink_wire_executions_writers_policy_eval_and_cache_invalidation()
{
    use palisade_agent::inventory::engine::{CatalogChange, CatalogChangeKind, CatalogChangeSink};
    use palisade_agent::inventory::entry::{PolicyEvalSummary, WriterProcess};
    use palisade_agent::telemetry::eval::InventoryObserver;
    use palisade_agent::telemetry::output::{FileActivity, FileOperation};

    #[derive(Default)]
    struct RecordingInventory {
        executions: std::sync::Mutex<Vec<(String, UtcTime)>>,
        writers: std::sync::Mutex<Vec<(String, WriterProcess)>>,
        evals: std::sync::Mutex<Vec<(String, PolicyEvalSummary)>>,
    }

    impl InventoryObserver for RecordingInventory {
        fn on_execution(&self, path: &str, at: UtcTime) {
            self.executions.lock().unwrap().push((path.to_owned(), at));
        }

        fn on_writer(&self, path: &str, writer: &WriterProcess) {
            self.writers
                .lock()
                .unwrap()
                .push((path.to_owned(), writer.clone()));
        }

        fn on_policy_eval(&self, path: &str, eval: &PolicyEvalSummary) {
            self.evals
                .lock()
                .unwrap()
                .push((path.to_owned(), eval.clone()));
        }
    }

    let app_path = r"C:\Apps\installer.exe";
    let dropped_path = r"C:\Apps\payload.dll";
    let pe = PeBuilder::default().build();
    let mut id = SyntheticFileIdentifier::new();
    id.add(app_path, pe, None);

    let mut doc = PolicyBuilder::new().build();
    doc.policy.mode = Mode::Audit;
    let dir = TempDir::new("inventory-observer");
    let cache = activate_policy(dir.path(), doc, 5);
    let observer = Arc::new(RecordingInventory::default());

    let eval = ExecutionEvaluator::new(
        cache,
        Arc::new(id),
        Arc::new(TestClock {
            utc: Y2030_MICROS,
            mono: AtomicU64::new(0),
        }),
        VolumeMap::new(),
        PathVariables::new(),
    )
    .with_inventory_observer(Arc::clone(&observer) as Arc<dyn InventoryObserver>);

    let proc = proc_info(701, app_path);
    let proc_key = proc.key;
    let _ = eval.evaluate_event(&TelemetryEvent::ProcessStart {
        process: Box::new(proc),
        ancestry: Vec::new(),
    });

    // Identity cache now has an entry; catalog change invalidates it.
    assert_eq!(eval.cache_stats().2, 1);
    eval.on_catalog_change(CatalogChange {
        path: r"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\test.cat".into(),
        kind: CatalogChangeKind::Modified,
    });
    assert_eq!(eval.cache_stats().2, 0);

    // Kernel-File write event joins writer provenance onto inventory observer.
    let _ = eval.evaluate_event(&TelemetryEvent::FileActivity(FileActivity {
        operation: FileOperation::Write,
        writer: Some(proc_key),
        writer_pid: proc_key.pid,
        writer_image: Some(app_path.to_owned()),
        path: dropped_path.to_owned(),
        path_normalised: Some(dropped_path.to_owned()),
        previous_path: None,
        previous_path_normalised: None,
        io_size: Some(4096),
        time: UtcTime(Y2030_MICROS + 500),
    }));

    assert_eq!(
        observer.executions.lock().unwrap().as_slice(),
        &[(app_path.to_owned(), proc_key.created)]
    );
    let evals = observer.evals.lock().unwrap();
    assert_eq!(evals.len(), 1);
    assert_eq!(evals[0].0, app_path);
    assert_eq!(evals[0].1.policy_version, 5);

    let writers = observer.writers.lock().unwrap();
    assert_eq!(writers.len(), 1);
    assert_eq!(writers[0].0, dropped_path);
    assert_eq!(writers[0].1.pid, 701);
    assert_eq!(writers[0].1.image_path, app_path);
    assert_eq!(
        writers[0].1.user_sid.as_deref(),
        Some("S-1-5-21-1-2-3-1001")
    );
}
