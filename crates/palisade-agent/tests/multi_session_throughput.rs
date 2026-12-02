//! Multi-session RDS throughput and attribution acceptance test (#68).
//!
//! Exercises >= 500 process starts/s across 50 concurrent RDS user sessions
//! through the full [`ProcessMonitor`] -> [`Enricher`] -> [`EvaluatingSink`]
//! ([`ExecutionEvaluator`] + [`PolicyCache`]) -> [`Intake`]/[`Outlet`] path,
//! verifying zero drops and 100% accurate per-session `WTSClient*` attribution
//! and per-session policy evaluation.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use palisade_agent::pipeline::intake::channel;
use palisade_agent::policy_cache::{
    AgentFacts, BoundedSink, CacheSetup, FileRecordStore, PolicyCache, PolicyStore, SignedEnvelopes,
};
use palisade_agent::telemetry::eval::{EvaluatingSink, ExecutionEvaluator, FileIdentifier};
use palisade_agent::telemetry::kernel::{KernelEvent, ProcessStart};
use palisade_agent::telemetry::monitor::{Enricher, Enrichment, MonitorSettings, ProcessMonitor};
use palisade_agent::telemetry::output::Counters;
use palisade_agent::telemetry::tree::{
    DEFAULT_CAPACITY, DEFAULT_RETENTION, ProcessTree, TokenFacts,
};
use palisade_core::Uuid7;
use palisade_core::path::VolumeMap;
use palisade_core::platform::{Clock, MonotonicTime, ProcessKey, SessionKind, UtcTime};
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::hash::{FileKey, FileTime};
use palisade_fileid::identity::{
    Field, FileIdentity, IdentityContext, PathInfo, Tier, Tiers, VolumeSummary, WritableSummary,
    identify_bytes,
};
use palisade_policy::bundle::{Body, Header, PolicyBundle, SourceRevisions, TargetScope};
use palisade_policy::engine::EngineConfig;
use palisade_policy::facts::PathVariables;
use palisade_policy::model::{Field as PolicyField, Mode, Operator, PolicyDocument};
use palisade_policy::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, all, criterion};
use palisade_proto::events::{
    EventType, HostId, IpAddress, Name, Outcome as EventOutcome, TenantId, TerminalSession,
    TerminalSessionKind, Timestamp,
};
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, SignatureAlgorithm, Signer as _, SoftwareSigner, TrustSet, TrustedKey,
    Validity,
};
use palisade_proto::policy_bundle::envelope::Envelope;
use palisade_proto::policy_bundle::record::RecordKey;
use palisade_proto::policy_bundle::stale::StaleAfter;
use palisade_proto::policy_bundle::{EffectiveMode, Scope, Target};

const Y2030_SECS: i64 = 1_893_456_000;
const Y2030_MICROS: i64 = Y2030_SECS * 1_000_000;
const DAY_MICROS: i64 = 86_400 * 1_000_000;
const SESSIONS: u32 = 50;
const STARTS_PER_SESSION: u32 = 50;
const TOTAL_STARTS: usize = (SESSIONS * STARTS_PER_SESSION) as usize;
const MIN_STARTS_PER_SEC: f64 = 500.0;
const RDS_APP_NT: &str = r"\Device\HarddiskVolume1\Apps\rds-app.exe";
const RDS_APP_WIN32: &str = r"C:\Apps\rds-app.exe";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "palisade-rds-throughput-{tag}-{}-{}",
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
struct FixedClock {
    utc: i64,
    mono: AtomicU64,
}

impl Clock for FixedClock {
    fn now_utc(&self) -> UtcTime {
        UtcTime(self.utc)
    }

    fn monotonic(&self) -> MonotonicTime {
        MonotonicTime(self.mono.fetch_add(10, Ordering::Relaxed))
    }
}

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70 | (n & 0x0f);
    b[8] = 0x80 | (n & 0x3f);
    Uuid7::from_bytes(b).unwrap()
}

fn activate_policy(dir: &Path, doc: PolicyDocument) -> Arc<PolicyCache> {
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
        .unwrap();
    let validity = Validity::new(
        Timestamp::from_unix_micros(Y2030_MICROS - DAY_MICROS).unwrap(),
        Timestamp::from_unix_micros(Y2030_MICROS + 30 * DAY_MICROS).unwrap(),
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
        1,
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
        key: RecordKey::from_bytes(&[7u8; 32]),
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

/// Fast, version-stamped synthetic file identifier exercising the evaluator's
/// [`IdentityCache`] just like Windows `WinStamps` does for repeated launches.
#[derive(Debug)]
struct CachedRdsIdentifier {
    path: String,
    stamp: FileKey,
    bytes: Vec<u8>,
}

impl FileIdentifier for CachedRdsIdentifier {
    fn file_version(&self, path: &str) -> Option<FileKey> {
        path.eq_ignore_ascii_case(&self.path)
            .then(|| self.stamp.clone())
    }

    fn identify_version(
        &self,
        path: &str,
        tiers: Tiers,
        admin_sids: &AdminSids,
        version: Option<&FileKey>,
    ) -> Option<FileIdentity> {
        if let Some(expected) = version
            && expected != &self.stamp
        {
            return None;
        }
        self.identify(path, tiers, admin_sids)
    }

    fn identify(&self, path: &str, tiers: Tiers, _admin_sids: &AdminSids) -> Option<FileIdentity> {
        if !path.eq_ignore_ascii_case(&self.path) {
            return None;
        }
        let ctx = IdentityContext::untrusted(Y2030_SECS);
        let file_name = path.rsplit('\\').next();
        let mut id = identify_bytes(&self.bytes, file_name, tiers, &ctx);
        id.fs.path = Field::Computed(PathInfo {
            original: self.path.clone(),
            claimed: false,
            normalized: Some(self.path.clone()),
            normalize_error: None,
            final_path: Some(self.path.clone()),
            lexical_key: Some(self.path.to_ascii_lowercase()),
            rule_key: Some(self.path.to_ascii_lowercase()),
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
        if tiers.contains(Tier::Context) {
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

/// Simulated RDS session metadata (`WTSClientName`, `WTSClientAddress`,
/// `WTSClientBuildNumber`, and per-session user SID) for 50 concurrent users.
struct RdsSessionMeta {
    sid: String,
    client_hostname: String,
    client_ip: IpAddr,
    client_build: u32,
    corp: bool,
}

fn session_meta(session_id: u32) -> RdsSessionMeta {
    let corp = session_id <= 25;
    let client_hostname = if corp {
        format!("RDS-CORP-{session_id:02}")
    } else {
        format!("RDS-EXT-{session_id:02}")
    };
    let last_octet = if corp {
        u8::try_from(session_id).unwrap()
    } else {
        u8::try_from(128 + session_id).unwrap()
    };
    let client_ip: IpAddr = format!("198.51.100.{last_octet}").parse().unwrap();
    RdsSessionMeta {
        sid: format!("S-1-5-21-1000-2000-3000-{}", 1000 + session_id),
        client_hostname,
        client_ip,
        client_build: 22621 + session_id,
        corp,
    }
}

struct MultiSessionEnricher {
    /// Maps `(pid, created)` -> `session_id` so every process receives its
    /// exact session's user token.
    pid_session: BTreeMap<ProcessKey, u32>,
    sessions: BTreeMap<u32, RdsSessionMeta>,
}

impl Enricher for MultiSessionEnricher {
    fn enrich(&self, key: ProcessKey) -> Enrichment {
        let Some(&session_id) = self.pid_session.get(&key) else {
            return Enrichment::default();
        };
        let meta = &self.sessions[&session_id];
        Enrichment {
            machine: None,
            command_line: Some(format!(r#""{RDS_APP_WIN32}" --session {session_id}"#)),
            token: Some(TokenFacts {
                user_sid: Some(meta.sid.clone()),
                session_id: Some(session_id),
                session_kind: Some(SessionKind::RemoteDesktop),
                ..TokenFacts::default()
            }),
            ..Enrichment::default()
        }
    }

    fn session(&self, id: u32, _kind: Option<SessionKind>) -> Option<TerminalSession> {
        let meta = self.sessions.get(&id)?;
        Some(TerminalSession {
            kind: TerminalSessionKind::RemoteDesktop,
            client_hostname: Some(Name::new(meta.client_hostname.clone()).unwrap()),
            client_ip: Some(IpAddress(meta.client_ip)),
            client_build: Some(meta.client_build),
        })
    }
}

#[test]
fn multi_session_rds_sustains_500_starts_per_sec_with_accurate_wts_attribution_and_zero_drops() {
    // Policy allows RDS_APP_WIN32 only for corporate RDS endpoints
    // (RDS-CORP-* from 198.51.100.0/25); external RDS clients hit implicit deny.
    let doc = PolicyBuilder::new()
        .mode(Mode::Enforce)
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            1,
            all(vec![
                criterion(PolicyField::PathFull, Operator::Equals, &[RDS_APP_WIN32]),
                criterion(PolicyField::SessionType, Operator::Equals, &["rdp"]),
                criterion(
                    PolicyField::SessionClientHostname,
                    Operator::StartsWith,
                    &["RDS-CORP-"],
                ),
                criterion(
                    PolicyField::SessionClientIp,
                    Operator::IpInCidr,
                    &["198.51.100.0/25"],
                ),
            ]),
        )))
        .build();

    let dir = TempDir::new("50-sessions");
    let cache = activate_policy(dir.path(), doc);

    let mut volumes = VolumeMap::new();
    volumes.insert(r"\Device\HarddiskVolume1", 'C');
    let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock {
        utc: Y2030_MICROS,
        mono: AtomicU64::new(1_000_000),
    });
    let identifier: Arc<dyn FileIdentifier> = Arc::new(CachedRdsIdentifier {
        path: RDS_APP_WIN32.to_owned(),
        stamp: FileKey::Strong {
            volume_serial: 0x0001_0002,
            file_id: [0x42; 16],
            usn_journal_id: 9,
            usn: 77,
            last_write: FileTime(135_000_000_000_000_000),
            size: 4096,
        },
        bytes: vec![0x4d, 0x5a, 0x90, 0x00],
    });
    let evaluator = Arc::new(ExecutionEvaluator::new(
        cache,
        identifier,
        clock,
        volumes.clone(),
        PathVariables::new(),
    ));
    // Capacity covers both ProcessCreated and ExecDecision for every start
    // without blocking or dropping.
    let (intake, outlet) = channel(TOTAL_STARTS * 2 + 64, TOTAL_STARTS * 2 + 64);
    let sink = EvaluatingSink::new(Arc::clone(&evaluator), intake);
    let counters = Arc::new(Counters::default());
    let mut monitor = ProcessMonitor::new(
        ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION),
        MonitorSettings {
            process_stop_events: false,
            ..MonitorSettings::default()
        },
        volumes,
        sink,
        Arc::clone(&counters),
    );

    // Pre-build 2,500 interleaved ProcessStart events across 50 concurrent RDS
    // sessions (50 starts per session, interleaved round-robin so every session
    // is active simultaneously).
    let mut sessions = BTreeMap::new();
    for s in 1..=SESSIONS {
        sessions.insert(s, session_meta(s));
    }
    let mut pid_session = BTreeMap::new();
    let mut starts = Vec::with_capacity(TOTAL_STARTS);
    let mut next_pid = 10_000u32;
    for round in 0..STARTS_PER_SESSION {
        for session_id in 1..=SESSIONS {
            let pid = next_pid;
            next_pid += 1;
            let created = UtcTime(Y2030_MICROS + i64::from(round) * 1_000 + i64::from(session_id));
            pid_session.insert(ProcessKey { pid, created }, session_id);
            starts.push(ProcessStart {
                pid,
                sequence: Some(u64::from(pid)),
                created,
                parent_pid: 4,
                parent_sequence: None,
                session_id,
                flags: None,
                elevation: None,
                elevated: Some(false),
                integrity: None,
                image_name: RDS_APP_NT.to_owned(),
                image_checksum: Some(0x1234),
                time_date_stamp: Some(0x5678),
                package_full_name: None,
                package_app_id: None,
                security_mitigations: None,
                creator_pid: 4,
            });
        }
    }
    let enricher = MultiSessionEnricher {
        pid_session,
        sessions,
    };

    // Timed throughput run across all 50 concurrent sessions.
    let t0 = Instant::now();
    for start in starts {
        monitor.handle_decoded(KernelEvent::ProcessStart(start), &enricher);
    }
    let elapsed = t0.elapsed();
    let starts_per_sec = TOTAL_STARTS as f64 / elapsed.as_secs_f64().max(1e-6);

    assert!(
        starts_per_sec >= MIN_STARTS_PER_SEC,
        "multi-session throughput too low: {starts_per_sec:.1} starts/s (< {MIN_STARTS_PER_SEC}) across {SESSIONS} sessions in {elapsed:?}"
    );

    // Zero drops across both monitor and evaluator.
    assert_eq!(Counters::get(&counters.dropped), 0);
    assert_eq!(Counters::get(&counters.queue_dropped), 0);
    assert_eq!(Counters::get(&counters.decode_errors), 0);
    assert_eq!(evaluator.counters().dropped.load(Ordering::Relaxed), 0);
    assert_eq!(
        evaluator.counters().evaluated.load(Ordering::Relaxed),
        TOTAL_STARTS as u64
    );
    assert_eq!(
        evaluator.counters().emitted.load(Ordering::Relaxed),
        TOTAL_STARTS as u64
    );

    // Verify 100% accurate per-session WTSClient* attribution and policy
    // outcomes across all 50 sessions.
    let mut created_per_session: BTreeMap<u32, usize> = BTreeMap::new();
    let mut decisions_per_session: BTreeMap<u32, usize> = BTreeMap::new();
    let mut corp_allowed = 0usize;
    let mut ext_would_block = 0usize;

    while let Some(ev) = outlet.recv(Duration::ZERO) {
        let user = ev.user.as_ref().expect("event must carry user attribution");
        let session_id = user.session_id.expect("event must carry session_id");
        let expected = &enricher.sessions[&session_id];
        assert_eq!(
            user.sid.as_ref().map(ToString::to_string).as_deref(),
            Some(expected.sid.as_str()),
            "session {session_id} SID mismatch"
        );
        let term = user
            .session
            .as_ref()
            .expect("event must carry WTSClient* terminal session");
        assert_eq!(term.kind, TerminalSessionKind::RemoteDesktop);
        assert_eq!(
            term.client_hostname.as_ref().map(|n| n.as_str()),
            Some(expected.client_hostname.as_str()),
            "session {session_id} WTSClientName mismatch"
        );
        assert_eq!(
            term.client_ip.map(|ip| ip.0),
            Some(expected.client_ip),
            "session {session_id} WTSClientAddress mismatch"
        );
        assert_eq!(
            term.client_build,
            Some(expected.client_build),
            "session {session_id} WTSClientBuildNumber mismatch"
        );

        match ev.event_type {
            EventType::ProcessCreated => {
                *created_per_session.entry(session_id).or_default() += 1;
            }
            EventType::ExecDecision => {
                *decisions_per_session.entry(session_id).or_default() += 1;
                if expected.corp {
                    assert_eq!(ev.outcome, EventOutcome::Allowed);
                    corp_allowed += 1;
                } else {
                    assert_eq!(ev.outcome, EventOutcome::Audited);
                    assert_eq!(ev.action.as_str(), "would_block");
                    ext_would_block += 1;
                }
            }
            other => panic!("unexpected event type: {other:?}"),
        }
    }

    assert_eq!(created_per_session.len(), SESSIONS as usize);
    assert_eq!(decisions_per_session.len(), SESSIONS as usize);
    for session_id in 1..=SESSIONS {
        assert_eq!(
            created_per_session[&session_id],
            STARTS_PER_SESSION as usize
        );
        assert_eq!(
            decisions_per_session[&session_id],
            STARTS_PER_SESSION as usize
        );
    }
    assert_eq!(corp_allowed, TOTAL_STARTS / 2);
    assert_eq!(ext_would_block, TOTAL_STARTS / 2);
}
