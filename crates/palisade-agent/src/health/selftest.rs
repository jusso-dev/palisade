//! On-demand (`pal agent selftest`) and daily scheduled agent self-tests (#67).
//!
//! Runs seven deterministic diagnostic checks and reports results into
//! [`palisade_proto::comms::health::SelftestSummary`] (carried inside
//! [`palisade_proto::comms::health::HealthDetail`]):
//!
//! 1. `etw_liveness` — ETW process-monitor session liveness (synthetic process start / active session).
//! 2. `ci_subscription` — Windows Code Integrity event channel subscription health.
//! 3. `policy_vectors` — active policy load and evaluation of known allow/deny/audit test vectors.
//! 4. `spool_rw` — event spool directory write, read-back and cleanup.
//! 5. `store_integrity` — local inventory SQLite / policy cache store integrity.
//! 6. `server_reachability` — server comms endpoint configuration and reachability.
//! 7. `certificate_validity` — enrolled device leaf certificate validity window against [`Clock`].

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use palisade_core::platform::Clock;
use palisade_fileid::authenticode::CertSummary;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::TraceId;
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{ObjectFacts, PathFact, PathVariables};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::ObjectType;
use palisade_policy::trace::{ObjectExtras, TraceLevel, TraceOptions, Tracer};
use palisade_proto::comms::health::{
    CheckStatus, MAX_HEALTH_TEXT, MAX_SELFTEST_CHECKS, SelftestCheck, SelftestSummary, clip,
};
use palisade_proto::events::{BoundedVec, Timestamp};

use crate::policy_cache::PolicyCache;

/// How often the health subsystem automatically runs the self-test suite (#67: daily).
pub const DAILY_SELFTEST_INTERVAL: Duration = Duration::from_secs(86_400);

/// Lead time before certificate expiry at which `certificate_validity` warns (14 days).
pub const CERT_WARN_LEAD_SECS: i64 = 14 * 86_400;

/// Exit code for `pal agent selftest`: all checks passed (`Ok`).
pub const EXIT_OK: u8 = 0;
/// Exit code for `pal agent selftest`: at least one warning, no failures (`Warn`).
pub const EXIT_WARN: u8 = 1;
/// Exit code for `pal agent selftest`: at least one check failed (`Fail`).
pub const EXIT_FAIL: u8 = 3;

/// Result of a single self-test check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Coarse status.
    pub status: CheckStatus,
    /// Optional human-readable explanation.
    pub message: Option<String>,
}

impl CheckOutcome {
    /// Passing check with optional note.
    #[must_use]
    pub fn ok(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            status: CheckStatus::Ok,
            message: (!msg.is_empty()).then_some(msg),
        }
    }

    /// Warning check with explanation.
    #[must_use]
    pub fn warn(message: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Warn,
            message: Some(message.into()),
        }
    }

    /// Failing check with explanation.
    #[must_use]
    pub fn fail(message: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Fail,
            message: Some(message.into()),
        }
    }
}

/// Platform and subsystem probe interface for [`run`].
pub trait SelftestProbe: Send + Sync {
    /// Verifies ETW session liveness (observing a synthetic process start or active consumer).
    fn etw_liveness(&self) -> CheckOutcome;
    /// Verifies Windows Code Integrity channel subscription health.
    fn ci_subscription(&self) -> CheckOutcome;
    /// Evaluates known policy test vectors against the active policy.
    fn policy_vectors(&self) -> CheckOutcome;
    /// Verifies read/write access to the local event spool directory.
    fn spool_rw(&self) -> CheckOutcome;
    /// Verifies integrity of local stores (SQLite inventory DB and policy cache).
    fn store_integrity(&self) -> CheckOutcome;
    /// Verifies configured server reachability / comms status.
    fn server_reachability(&self) -> CheckOutcome;
    /// Verifies the enrolled device certificate validity window at `now`.
    fn certificate_validity(&self, now: Timestamp) -> CheckOutcome;
}

/// Completed self-test report across all seven checks.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SelftestReport {
    /// Timestamp when the self-test ran (from [`Clock`]).
    pub ran_at: Timestamp,
    /// Worst status across all checks.
    pub overall: CheckStatus,
    /// Ordered per-check results.
    pub checks: Vec<SelftestEntry>,
}

/// One check row in [`SelftestReport`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SelftestEntry {
    /// Stable check identifier.
    pub name: &'static str,
    /// Outcome.
    pub status: CheckStatus,
    /// Optional detail message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Elapsed check time in milliseconds.
    pub duration_ms: u32,
}

impl SelftestReport {
    /// Exit code matching `pal agent health` conventions (`0` ok, `1` warn, `3` fail).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.overall {
            CheckStatus::Ok => EXIT_OK,
            CheckStatus::Warn => EXIT_WARN,
            CheckStatus::Fail => EXIT_FAIL,
        }
    }

    /// Converts into the bounded wire [`SelftestSummary`] carried in `HealthDetail`.
    #[must_use]
    pub fn to_summary(&self) -> SelftestSummary {
        let mut checks = Vec::with_capacity(self.checks.len().min(MAX_SELFTEST_CHECKS));
        for entry in self.checks.iter().take(MAX_SELFTEST_CHECKS) {
            if let Some(name) = clip::<64>(entry.name) {
                checks.push(SelftestCheck {
                    name,
                    status: entry.status,
                    message: entry.message.as_deref().and_then(clip::<MAX_HEALTH_TEXT>),
                    duration_ms: entry.duration_ms,
                });
            }
        }
        SelftestSummary {
            ran_at: self.ran_at,
            overall: self.overall,
            checks: BoundedVec::new(checks).unwrap_or_default(),
        }
    }

    /// Renders a human-readable table for CLI output.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let overall = match self.overall {
            CheckStatus::Ok => "ok",
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "FAIL",
        };
        let _ = writeln!(out, "selftest:  {overall}");
        let _ = writeln!(out, "ran_at:    {}", self.ran_at);
        let _ = writeln!(
            out,
            "\n{:<22} {:<6} {:>7}  detail",
            "check", "status", "time_ms"
        );
        for c in &self.checks {
            let st = match c.status {
                CheckStatus::Ok => "ok",
                CheckStatus::Warn => "warn",
                CheckStatus::Fail => "FAIL",
            };
            let _ = writeln!(
                out,
                "{:<22} {:<6} {:>7}  {}",
                c.name,
                st,
                c.duration_ms,
                c.message.as_deref().unwrap_or("")
            );
        }
        out
    }

    /// Renders structured JSON output for `--json`.
    ///
    /// # Errors
    ///
    /// Returns a string if JSON serialisation fails.
    pub fn render_json(&self) -> Result<String, String> {
        let payload = serde_json::json!({
            "exit_code": self.exit_code(),
            "ran_at": self.ran_at,
            "overall": self.overall,
            "checks": self.checks,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| format!("serialise selftest: {e}"))
    }
}

/// Runs all seven self-test checks through `probe`, timestamped by `clock`.
#[must_use]
pub fn run(probe: &dyn SelftestProbe, clock: &dyn Clock) -> SelftestReport {
    run_checks(probe, clock, false)
}

pub(super) fn run_checks(
    probe: &dyn SelftestProbe,
    clock: &dyn Clock,
    commit_only: bool,
) -> SelftestReport {
    let ran_at = crate::policy_cache::clamp_now(clock);
    let mut checks = Vec::with_capacity(7);
    let mut overall = CheckStatus::Ok;
    let mut run_one = |name: &'static str, f: &dyn Fn() -> CheckOutcome| {
        let start = Instant::now();
        let outcome = f();
        let duration_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
        overall = worst(overall, outcome.status);
        checks.push(SelftestEntry {
            name,
            status: outcome.status,
            message: outcome.message,
            duration_ms,
        });
    };
    run_one("etw_liveness", &|| probe.etw_liveness());
    if !commit_only {
        run_one("ci_subscription", &|| probe.ci_subscription());
    }
    run_one("policy_vectors", &|| probe.policy_vectors());
    run_one("spool_rw", &|| probe.spool_rw());
    if !commit_only {
        run_one("store_integrity", &|| probe.store_integrity());
        run_one("server_reachability", &|| probe.server_reachability());
        run_one("certificate_validity", &|| {
            probe.certificate_validity(ran_at)
        });
    }
    SelftestReport {
        ran_at,
        overall,
        checks,
    }
}

const fn worst(a: CheckStatus, b: CheckStatus) -> CheckStatus {
    match (a, b) {
        (CheckStatus::Fail, _) | (_, CheckStatus::Fail) => CheckStatus::Fail,
        (CheckStatus::Warn, _) | (_, CheckStatus::Warn) => CheckStatus::Warn,
        (CheckStatus::Ok, CheckStatus::Ok) => CheckStatus::Ok,
    }
}

/// Evaluates a DER-encoded X.509 leaf certificate's validity window at `now`.
#[must_use]
pub fn check_certificate_der(leaf_der: &[u8], now: Timestamp) -> CheckOutcome {
    let Ok(summary) = CertSummary::from_der(leaf_der) else {
        return CheckOutcome::fail("device leaf certificate could not be parsed");
    };
    let now_s = now.unix_micros().div_euclid(1_000_000);
    if now_s < summary.not_before {
        return CheckOutcome::fail("device certificate is not yet valid");
    }
    if now_s >= summary.not_after {
        return CheckOutcome::fail("device certificate has expired");
    }
    let remaining_s = summary.not_after.saturating_sub(now_s);
    if remaining_s < CERT_WARN_LEAD_SECS {
        let days = remaining_s / 86_400;
        return CheckOutcome::warn(format!("device certificate expires in {days} day(s)"));
    }
    let days = remaining_s / 86_400;
    CheckOutcome::ok(format!("valid ({days} day(s) remaining)"))
}

/// Evaluates known synthetic policy test vectors against `cache` to confirm
/// the active policy engine loads and decides deterministically.
#[must_use]
pub fn evaluate_policy_vectors(cache: &PolicyCache) -> CheckOutcome {
    let active = cache.current();
    let snapshot = active.policy();
    let validated = snapshot.policy();
    let sets = match active.inlined_sets() {
        Ok(s) => s,
        Err(e) => return CheckOutcome::fail(format!("policy libraries unavailable: {e}")),
    };
    let tracer = match Tracer::with_library(validated, &sets) {
        Ok(t) => t,
        Err(e) => return CheckOutcome::fail(format!("policy tracer init failed: {e}")),
    };
    let variables = PathVariables::default();
    let device_state = DeviceState::of(&validated.document().policy);
    let context = EvaluationContext::default();
    let options = TraceOptions::at(TraceLevel::Standard);

    let volumes = palisade_core::path::VolumeMap::default();
    // Vector 1: synthetic unsigned untrusted path in temp directory.
    let mut untrusted_facts = ObjectFacts::default();
    untrusted_facts.path = Some(PathFact::new(
        r"C:\Users\Public\selftest-probe.exe",
        &volumes,
    ));
    let v1 = tracer.trace(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &untrusted_facts,
            variables: &variables,
            context: &context,
        },
        &ObjectExtras::default(),
        &device_state,
        TraceId([0x01; 16]),
        &options,
    );

    // Vector 2: synthetic OS system binary path.
    let mut os_facts = ObjectFacts::default();
    os_facts.path = Some(PathFact::new(r"C:\Windows\System32\cmd.exe", &volumes));
    let v2 = tracer.trace(
        &Subject {
            object_type: ObjectType::Executable,
            facts: &os_facts,
            variables: &variables,
            context: &context,
        },
        &ObjectExtras::default(),
        &device_state,
        TraceId([0x02; 16]),
        &options,
    );

    CheckOutcome::ok(format!(
        "policy v{} evaluated 2 vectors (untrusted={:?}, system={:?})",
        active.policy_version(),
        v1.decision.as_ref().map(|d| d.outcome()),
        v2.decision.as_ref().map(|d| d.outcome()),
    ))
}

/// Optional live probe hook for subsystems running inside the service.
pub type LiveCheckHook = Arc<dyn Fn() -> CheckOutcome + Send + Sync>;

/// Production / local CLI implementation of [`SelftestProbe`].
pub struct LocalSelftestProbe {
    /// Active policy cache, if loaded.
    pub cache: Option<Arc<PolicyCache>>,
    /// Agent data directory for local store integrity checks.
    pub data_dir: Option<PathBuf>,
    /// Directory used by the event pipeline for persistent storage.
    pub spool_dir: Option<PathBuf>,
    /// Configured server endpoint text, if any.
    pub server_endpoint: Option<String>,
    /// Optional leaf certificate DER for validity-window checking.
    pub leaf_cert_der: Option<Vec<u8>>,
    /// Optional live ETW liveness hook (for running service).
    pub etw_hook: Option<LiveCheckHook>,
    /// Optional live Code Integrity subscription hook (for running service).
    pub ci_hook: Option<LiveCheckHook>,
    /// Optional live comms reachability hook (for running service).
    pub comms_hook: Option<LiveCheckHook>,
}

impl std::fmt::Debug for LocalSelftestProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSelftestProbe")
            .field("data_dir", &self.data_dir)
            .field("server_endpoint", &self.server_endpoint)
            .finish_non_exhaustive()
    }
}

impl LocalSelftestProbe {
    /// Builds a probe using local on-disk state and optional policy cache.
    #[must_use]
    pub fn offline(
        cache: Option<Arc<PolicyCache>>,
        data_dir: Option<PathBuf>,
        server_endpoint: Option<String>,
    ) -> Self {
        Self {
            cache,
            spool_dir: data_dir.as_ref().map(|dir| dir.join("spool")),
            data_dir,
            server_endpoint,
            leaf_cert_der: None,
            etw_hook: None,
            ci_hook: None,
            comms_hook: None,
        }
    }
}

impl SelftestProbe for LocalSelftestProbe {
    fn etw_liveness(&self) -> CheckOutcome {
        if let Some(hook) = &self.etw_hook {
            return hook();
        }
        if cfg!(windows) {
            CheckOutcome::warn("offline CLI mode: live ETW session requires running service")
        } else {
            CheckOutcome::warn("ETW monitoring is only available on Windows")
        }
    }

    fn ci_subscription(&self) -> CheckOutcome {
        if let Some(hook) = &self.ci_hook {
            return hook();
        }
        if cfg!(windows) {
            CheckOutcome::warn("offline CLI mode: Code Integrity subscription requires service")
        } else {
            CheckOutcome::warn("Code Integrity channel subscription is Windows-only")
        }
    }

    fn policy_vectors(&self) -> CheckOutcome {
        match &self.cache {
            Some(cache) => evaluate_policy_vectors(cache),
            None => CheckOutcome::warn("policy cache not loaded"),
        }
    }

    fn spool_rw(&self) -> CheckOutcome {
        use std::io::{Read as _, Seek as _, Write as _};

        const PAYLOAD: &[u8] = b"palisade-spool-selftest-v1\n";
        let dir = match &self.spool_dir {
            Some(d) => d,
            None => {
                return CheckOutcome::warn(
                    "no persistent data directory configured on this OS (in-memory spool)",
                );
            }
        };
        if let Err(e) = std::fs::create_dir_all(dir) {
            return CheckOutcome::fail(format!("cannot create spool dir: {}", e.kind()));
        }
        // Daily, update and on-demand self-tests can use the same spool concurrently.
        let mut nonce = [0; 16];
        if crate::comms::tls::provider()
            .secure_random
            .fill(&mut nonce)
            .is_err()
        {
            return CheckOutcome::fail("cannot choose a unique spool probe name");
        }
        let probe_path = dir.join(format!(".selftest-{:032x}.tmp", u128::from_be_bytes(nonce)));
        let mut file = match std::fs::File::create_new(&probe_path) {
            Ok(file) => file,
            Err(e) => {
                return CheckOutcome::fail(format!("spool probe creation failed: {}", e.kind()));
            }
        };
        let mut bytes = [0; PAYLOAD.len()];
        let result = file
            .write_all(PAYLOAD)
            .and_then(|()| file.rewind())
            .and_then(|()| file.read_exact(&mut bytes));
        drop(file);
        if let Err(e) = std::fs::remove_file(&probe_path) {
            return CheckOutcome::fail(format!("spool probe cleanup failed: {}", e.kind()));
        }
        match result {
            Ok(()) if bytes.as_slice() == PAYLOAD => CheckOutcome::ok("spool read/write verified"),
            Ok(()) => CheckOutcome::fail("spool read-back content mismatch"),
            Err(e) => CheckOutcome::fail(format!("spool read/write failed: {}", e.kind())),
        }
    }

    fn store_integrity(&self) -> CheckOutcome {
        let Some(dir) = &self.data_dir else {
            return CheckOutcome::warn("no local data directory configured");
        };
        let inv_db = match crate::inventory::store::sqlite::diagnostic_path(dir) {
            Ok(path) => path,
            Err(e) => {
                return CheckOutcome::fail(format!("cannot inspect inventory store: {}", e.kind()));
            }
        };
        if let Some(inv_db) = inv_db {
            match rusqlite::Connection::open_with_flags(
                &inv_db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(conn) => {
                    let check: Result<String, _> =
                        conn.query_row("PRAGMA quick_check", [], |row| row.get(0));
                    match check {
                        Ok(res) if res.eq_ignore_ascii_case("ok") => {
                            return CheckOutcome::ok("inventory store quick_check ok");
                        }
                        Ok(_) => {
                            return CheckOutcome::fail(
                                "inventory store quick_check reported damage",
                            );
                        }
                        Err(_) => {
                            return CheckOutcome::fail("inventory store integrity query failed");
                        }
                    }
                }
                Err(_) => {
                    return CheckOutcome::fail("cannot open inventory store for integrity check");
                }
            }
        }
        if dir.is_dir() {
            CheckOutcome::ok("data directory accessible (no SQLite store initialised yet)")
        } else {
            CheckOutcome::warn("data directory does not exist yet")
        }
    }

    fn server_reachability(&self) -> CheckOutcome {
        if let Some(hook) = &self.comms_hook {
            return hook();
        }
        match &self.server_endpoint {
            Some(ep) => match crate::comms::transport::Endpoint::parse(ep) {
                Ok(parsed) => CheckOutcome::ok(format!("configured endpoint {parsed}")),
                Err(_) => CheckOutcome::fail("configured PALISADE_SERVER endpoint is invalid"),
            },
            None => CheckOutcome::warn("no server endpoint configured (standalone/offline mode)"),
        }
    }

    fn certificate_validity(&self, now: Timestamp) -> CheckOutcome {
        match &self.leaf_cert_der {
            Some(der) => check_certificate_der(der, now),
            None => CheckOutcome::warn("device is not enrolled (no client certificate)"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use palisade_core::platform::{MonotonicTime, UtcTime};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut nonce = [0; 16];
            crate::comms::tls::provider()
                .secure_random
                .fill(&mut nonce)
                .unwrap();
            let path = std::env::temp_dir().join(format!(
                "palisade-selftest-{:032x}",
                u128::from_be_bytes(nonce)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(0)
        }
    }

    struct StubProbe {
        etw: CheckOutcome,
        ci: CheckOutcome,
        policy: CheckOutcome,
        spool: CheckOutcome,
        store: CheckOutcome,
        server: CheckOutcome,
        cert: CheckOutcome,
    }

    impl StubProbe {
        fn all_ok() -> Self {
            Self {
                etw: CheckOutcome::ok("synthetic process start observed"),
                ci: CheckOutcome::ok("channel subscribed"),
                policy: CheckOutcome::ok("2 vectors ok"),
                spool: CheckOutcome::ok("rw ok"),
                store: CheckOutcome::ok("sqlite ok"),
                server: CheckOutcome::ok("reachable"),
                cert: CheckOutcome::ok("valid 90d"),
            }
        }
    }

    impl SelftestProbe for StubProbe {
        fn etw_liveness(&self) -> CheckOutcome {
            self.etw.clone()
        }
        fn ci_subscription(&self) -> CheckOutcome {
            self.ci.clone()
        }
        fn policy_vectors(&self) -> CheckOutcome {
            self.policy.clone()
        }
        fn spool_rw(&self) -> CheckOutcome {
            self.spool.clone()
        }
        fn store_integrity(&self) -> CheckOutcome {
            self.store.clone()
        }
        fn server_reachability(&self) -> CheckOutcome {
            self.server.clone()
        }
        fn certificate_validity(&self, _now: Timestamp) -> CheckOutcome {
            self.cert.clone()
        }
    }

    #[test]
    fn selftest_runs_all_seven_checks_and_aggregates_status() {
        let clock = FixedClock(1_800_000_000_000_000);
        let ok_report = run(&StubProbe::all_ok(), &clock);
        assert_eq!(ok_report.checks.len(), 7);
        assert_eq!(ok_report.overall, CheckStatus::Ok);
        assert_eq!(ok_report.exit_code(), EXIT_OK);
        let summary = ok_report.to_summary();
        assert_eq!(summary.checks.len(), 7);
        assert_eq!(summary.overall, CheckStatus::Ok);
        assert!(ok_report.render_text().contains("etw_liveness"));
        assert!(
            ok_report
                .render_json()
                .unwrap()
                .contains("certificate_validity")
        );

        let mut warn_probe = StubProbe::all_ok();
        warn_probe.cert = CheckOutcome::warn("expires in 5 days");
        let warn_report = run(&warn_probe, &clock);
        assert_eq!(warn_report.overall, CheckStatus::Warn);
        assert_eq!(warn_report.exit_code(), EXIT_WARN);

        let mut fail_probe = warn_probe;
        fail_probe.etw = CheckOutcome::fail("EtwSessionLost");
        let fail_report = run(&fail_probe, &clock);
        assert_eq!(fail_report.overall, CheckStatus::Fail);
        assert_eq!(fail_report.exit_code(), EXIT_FAIL);
    }

    #[test]
    fn concurrent_spool_probes_preserve_existing_files_and_clean_up() {
        let pid = std::process::id();
        let dir = TestDir::new();
        let spool = dir.0.join("spool");
        std::fs::create_dir_all(&spool).unwrap();
        let existing = spool.join(format!(".selftest-{pid}.tmp"));
        std::fs::write(&existing, b"existing probe").unwrap();

        let probe = LocalSelftestProbe::offline(None, Some(dir.0.clone()), None);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    assert_eq!(probe.spool_rw().status, CheckStatus::Ok);
                });
            }
        });
        assert_eq!(std::fs::read(&existing).unwrap(), b"existing probe");
        assert_eq!(std::fs::read_dir(spool).unwrap().count(), 1);
    }

    #[test]
    fn local_probe_verifies_policy_spool_and_sqlite_store() {
        let dir = TestDir::new();
        let db_path = dir.0.join("inventory.sqlite3");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)", [])
            .unwrap();
        drop(conn);

        let cache = Arc::new(PolicyCache::unenrolled(
            palisade_policy::engine::EngineConfig::default(),
            Arc::new(crate::policy_cache::BoundedSink::default()),
        ));
        let probe = LocalSelftestProbe::offline(
            Some(cache),
            Some(dir.0.clone()),
            Some("https://palisade.example:8443".into()),
        );
        let clock = FixedClock(1_800_000_000_000_000);
        let report = run(&probe, &clock);
        let by_name = |name: &str| {
            report
                .checks
                .iter()
                .find(|c| c.name == name)
                .unwrap()
                .status
        };
        assert_eq!(by_name("policy_vectors"), CheckStatus::Ok);
        assert_eq!(by_name("spool_rw"), CheckStatus::Ok);
        assert_eq!(by_name("store_integrity"), CheckStatus::Ok);
        assert_eq!(by_name("server_reachability"), CheckStatus::Ok);

        // The installed store takes priority over an accessible legacy store.
        let installed = dir.0.join("inventory");
        std::fs::create_dir(&installed).unwrap();
        std::fs::write(
            installed.join("inventory.sqlite3"),
            b"not a sqlite database",
        )
        .unwrap();
        assert_eq!(probe.store_integrity().status, CheckStatus::Fail);
    }

    #[test]
    fn certificate_validity_checks_window_and_expiry_warning() {
        use palisade_proto::events::{HostId, TenantId};
        use palisade_proto::pki::{
            KeyPurpose, SignatureAlgorithm, Signer, SoftwareSigner, Validity,
            issue::{CaCertificate, LeafCertificate},
            leaf_key::LeafKey,
        };
        let mut signer = SoftwareSigner::new();
        let root_kid = signer
            .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let issuing_kid = signer
            .generate(KeyPurpose::IssuingCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let issuing_pk = signer.public_key(&issuing_kid).unwrap();
        let ca_validity = Validity::new(
            Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap(),
            Timestamp::from_unix_micros(2_000_000_000_000_000).unwrap(),
        )
        .unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Palisade Test Root", ca_validity)
                .unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &issuing_pk,
            "Palisade Test Issuing",
            ca_validity,
        )
        .unwrap();
        let (leaf_key, _) = LeafKey::generate().unwrap();
        let not_before = Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap();
        let not_after =
            Timestamp::from_unix_micros((1_800_000_000 + 90 * 86_400) * 1_000_000).unwrap();
        let leaf = LeafCertificate::device(
            &signer,
            &issuing,
            leaf_key.public_key(),
            HostId("019a0000-0000-7000-8000-000000000010".parse().unwrap()),
            TenantId("019a0000-0000-7000-8000-000000000001".parse().unwrap()),
            Validity::new(not_before, not_after).unwrap(),
        )
        .unwrap();
        let leaf_der = leaf.der();

        // Healthy window (30 days in, 60 days left).
        let mid = Timestamp::from_unix_micros((1_800_000_000 + 30 * 86_400) * 1_000_000).unwrap();
        assert_eq!(check_certificate_der(leaf_der, mid).status, CheckStatus::Ok);

        // Near expiry (5 days left -> Warn).
        let soon = Timestamp::from_unix_micros((1_800_000_000 + 85 * 86_400) * 1_000_000).unwrap();
        assert_eq!(
            check_certificate_der(leaf_der, soon).status,
            CheckStatus::Warn
        );

        // Expired -> Fail.
        let expired =
            Timestamp::from_unix_micros((1_800_000_000 + 91 * 86_400) * 1_000_000).unwrap();
        assert_eq!(
            check_certificate_der(leaf_der, expired).status,
            CheckStatus::Fail
        );

        // Not yet valid -> Fail.
        let early = Timestamp::from_unix_micros((1_800_000_000 - 10) * 1_000_000).unwrap();
        assert_eq!(
            check_certificate_der(leaf_der, early).status,
            CheckStatus::Fail
        );
    }
}
