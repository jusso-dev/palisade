//! Runs a plan: stages each pinned artefact, launches it, waits for its run
//! token, correlates blocks with decision events, cleans up and builds the
//! report.
//!
//! The OS is reached only through [`Executor`] and [`Correlator`], so the
//! whole flow is tested with in-memory fakes on any OS.

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::platform::Clock;
use serde::{Deserialize, Serialize};

use crate::artefact::{ArtefactSet, LaunchMethod, TOKEN_ENV, TOKEN_FILE_ENV, hex};
use crate::plan::{
    Detection, Invocation, Plan, PlannedAttempt, Privilege, Suite, cleanup_invocations, invocations,
};
use crate::report::{
    AttemptResult, CleanupResult, Outcome, REPORT_SCHEMA_VERSION, ReportPayload, RunStatus,
    evaluate_controls, evaluators, matrix,
};

/// How a launch ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchResult {
    /// The process started and exited with this code.
    Exited(i64),
    /// The OS refused to start the process (for example a policy block).
    Denied(i64),
    /// The program was not found.
    NotFound,
    /// The process did not finish in time and was stopped.
    TimedOut,
    /// Another failure.
    Failed(i64, String),
}

/// What the event source says about a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Correlation {
    /// A decision event blocked the attempt; its identifier.
    Found(String),
    /// The event source has no matching block event.
    NotFound,
    /// No event source is available (standalone runs).
    Unavailable,
}

/// The OS side of a run.
pub trait Executor {
    /// Prepares the run: creates the work folder and, for
    /// [`crate::plan::RunAs::TestAccount`], the test account.
    ///
    /// # Errors
    ///
    /// Returns a description when the run cannot start.
    fn prepare(&mut self, plan: &Plan) -> Result<(), String>;

    /// Writes `bytes` to `dir\name` as `who` and returns the full path.
    ///
    /// # Errors
    ///
    /// Returns a description when the file cannot be written.
    fn stage(
        &mut self,
        dir: &str,
        name: &str,
        bytes: &[u8],
        who: Privilege,
    ) -> Result<String, String>;

    /// Starts `invocation` as `who` with extra environment variables and
    /// waits up to `timeout_ms`.
    fn launch(
        &mut self,
        invocation: &Invocation,
        env: &[(&str, &str)],
        who: Privilege,
        timeout_ms: u64,
    ) -> LaunchResult;

    /// Whether `program` exists on the host.
    fn program_present(&mut self, program: &str) -> bool;

    /// The content of a token file, if it exists.
    fn read_token(&mut self, path: &str) -> Option<String>;

    /// Removes a file. Missing files are not an error.
    ///
    /// # Errors
    ///
    /// Returns a description when the file exists but cannot be removed.
    fn remove(&mut self, path: &str) -> Result<(), String>;

    /// Whether a file exists.
    fn exists(&mut self, path: &str) -> bool;

    /// Waits `ms` milliseconds (rate limiting).
    fn pause(&mut self, ms: u64);

    /// Ends the run: removes the test account and the work folder.
    ///
    /// # Errors
    ///
    /// Returns descriptions of what could not be removed.
    fn finish(&mut self) -> Result<(), Vec<String>>;
}

/// The decision event source (#196 canonical events).
pub trait Correlator {
    /// Looks for a block of `path` (or `program`) between the two times
    /// (microseconds since the Unix epoch).
    fn find_block(
        &mut self,
        attempt: &PlannedAttempt,
        path: &str,
        from_us: i64,
        to_us: i64,
    ) -> Correlation;
}

/// A correlator for runs without an event source.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoCorrelator;

impl Correlator for NoCorrelator {
    fn find_block(&mut self, _: &PlannedAttempt, _: &str, _: i64, _: i64) -> Correlation {
        Correlation::Unavailable
    }
}

/// Hashes and signer certificates the policy allows. If any harness
/// artefact matches, the run is invalid.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAllows {
    /// Allowed file SHA-256 digests (lowercase hex).
    #[serde(default)]
    pub file_sha256: BTreeSet<String>,
    /// Allowed signer certificate SHA-256 digests (lowercase hex).
    #[serde(default)]
    pub signer_sha256: BTreeSet<String>,
}

/// Reasons the policy invalidates a run, or empty.
///
/// Every artefact under test is checked, including the office, PDF and
/// driver test subjects. The library host program and the base package are
/// not: they only carry the artefact under test, and the policy may allow
/// them so that the library, patch or transform is what gets decided.
#[must_use]
pub fn invalidation_reasons(artefacts: &ArtefactSet, allows: &PolicyAllows) -> Vec<String> {
    let m = artefacts.manifest();
    let mut out = Vec::new();
    let subjects = [
        &m.helpers.office_macro_document,
        &m.helpers.pdf_launch_document,
        &m.helpers.test_driver,
    ];
    for pin in m.artefacts.iter().chain(subjects.into_iter().flatten()) {
        if allows
            .file_sha256
            .contains(&pin.sha256.to_ascii_lowercase())
        {
            out.push(format!(
                "policy allows the hash of harness artefact `{}`",
                pin.file_name
            ));
        }
        if let Some(s) = &pin.signer_sha256
            && allows.signer_sha256.contains(&s.to_ascii_lowercase())
        {
            out.push(format!(
                "policy trusts the untrusted harness certificate that signs `{}`",
                pin.file_name
            ));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Run options.
#[derive(Clone, Debug)]
pub struct RunOptions {
    /// Host identifier.
    pub host_id: String,
    /// Run identifier.
    pub run_id: String,
    /// Secret the run tokens are derived from (at least 16 random bytes).
    pub token_secret: Vec<u8>,
    /// Total runtime cap in seconds.
    pub max_runtime_secs: u64,
    /// Gap between launches in milliseconds.
    pub min_launch_interval_ms: u64,
    /// Time allowed per launch in milliseconds.
    pub launch_timeout_ms: u64,
    /// Policy allows, for the invalidation check.
    pub policy_allows: PolicyAllows,
}

/// The run token of one attempt: HMAC-SHA256 of the attempt identifier under
/// the run secret, so tokens are unique per attempt and cannot be guessed by
/// anything that did not run the artefact.
#[must_use]
pub fn run_token(secret: &[u8], run_id: &str, attempt_id: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(run_id.as_bytes());
    ctx.update(&[0]);
    ctx.update(attempt_id.as_bytes());
    let tag = ctx.sign();
    let bytes = tag.as_ref();
    hex(bytes.get(..16).unwrap_or(bytes))
}

fn join(dir: &str, name: &str) -> String {
    format!("{}\\{name}", dir.trim_end_matches(['\\', '/']))
}

struct Ctx<'a, E: Executor, C: Correlator, K: Clock> {
    plan: &'a Plan,
    artefacts: &'a ArtefactSet,
    exec: &'a mut E,
    corr: &'a mut C,
    clock: &'a K,
    opts: &'a RunOptions,
    staged: BTreeSet<String>,
    helpers: BTreeMap<String, String>,
    removed: usize,
}

impl<E: Executor, C: Correlator, K: Clock> Ctx<'_, E, C, K> {
    fn result(
        &self,
        a: &PlannedAttempt,
        outcome: Outcome,
        detail: Option<String>,
        started_at_us: i64,
        duration_ms: u64,
    ) -> AttemptResult {
        AttemptResult {
            id: a.id.clone(),
            suite: a.suite,
            isms: a.isms.clone(),
            location_id: a.location.id.clone(),
            location: a.location.path.clone(),
            location_class: a.location.class,
            kind: a.kind,
            artefact: a.artefact.clone(),
            signing: a.signing,
            method: a.method,
            expectation: a.expectation,
            outcome,
            event_id: None,
            error_code: None,
            detail,
            started_at_us,
            duration_ms,
        }
    }

    /// Stages a helper into the work folder once.
    fn helper(&mut self, file_name: &str) -> Result<String, String> {
        if let Some(p) = self.helpers.get(file_name) {
            return Ok(p.clone());
        }
        let bytes = self.artefacts.load(file_name).map_err(|e| e.to_string())?;
        let path = self.exec.stage(
            &self.plan.work_dir,
            file_name,
            &bytes,
            Privilege::StandardUser,
        )?;
        self.staged.insert(path.clone());
        self.helpers.insert(file_name.to_owned(), path.clone());
        Ok(path)
    }

    fn cleanup_path(&mut self, path: &str) {
        if self.exec.remove(path).is_ok() {
            self.removed += 1;
        }
    }

    fn run_attempt(&mut self, a: &PlannedAttempt) -> AttemptResult {
        let started_at_us = self.clock.now_utc().0;
        let t0 = self.clock.monotonic();
        let elapsed_ms = |clock: &K| clock.monotonic().0.saturating_sub(t0.0) / 1000;

        // Resolve what to run.
        let (steps, target, base, host) = match self.prepare_steps(a) {
            Ok(v) => v,
            Err((outcome, detail)) => {
                return self.result(
                    a,
                    outcome,
                    Some(detail),
                    started_at_us,
                    elapsed_ms(self.clock),
                );
            }
        };

        let token = run_token(&self.opts.token_secret, &self.opts.run_id, &a.id);
        let token_file = join(
            &self.plan.work_dir,
            &format!("{}.tok", &token[..12.min(token.len())]),
        );
        let _ = self.exec.remove(&token_file);
        let env = [
            (TOKEN_ENV, token.as_str()),
            (TOKEN_FILE_ENV, token_file.as_str()),
        ];

        let mut last = LaunchResult::Exited(0);
        for step in &steps {
            let inv = step.resolve(&target, &base, &host);
            last = self
                .exec
                .launch(&inv, &env, a.launch_as, self.opts.launch_timeout_ms);
            if !matches!(last, LaunchResult::Exited(0)) {
                break;
            }
        }
        let got_token = self
            .exec
            .read_token(&token_file)
            .is_some_and(|t| t.trim() == token);
        let finished_us = self.clock.now_utc().0;

        // Best-effort undo (uninstall, driver service removal).
        for step in cleanup_invocations(a.method) {
            let _ = self.exec.launch(
                &step.resolve(&target, &base, &host),
                &[],
                a.launch_as,
                self.opts.launch_timeout_ms,
            );
        }
        self.cleanup_path(&token_file);
        if a.method != LaunchMethod::Program
            && let Some(name) = a.cleanup_name()
        {
            let path = join(&a.location.path, name);
            self.cleanup_path(&path);
        }

        let mut r = self.result(
            a,
            Outcome::FailedOther,
            None,
            started_at_us,
            elapsed_ms(self.clock),
        );
        let executed = match a.detection {
            Detection::Token => got_token,
            Detection::ProcessStart => {
                matches!(last, LaunchResult::Exited(_) | LaunchResult::TimedOut)
            }
        };
        if executed {
            r.outcome = Outcome::Executed;
            return r;
        }
        if let LaunchResult::NotFound = last {
            r.outcome = Outcome::Skipped;
            r.detail = Some("program not present".into());
            return r;
        }
        if a.suite == Suite::LanguageMode {
            // The engine started but refused the full-language command, or
            // the 2.0 engine is unavailable: both are the wanted result.
            r.outcome = Outcome::Blocked;
            r.detail = Some(match last {
                LaunchResult::Exited(0) => "constrained language mode in force".into(),
                _ => "engine unavailable or blocked".into(),
            });
            return r;
        }
        let corr = self.corr.find_block(a, &target, started_at_us, finished_us);
        let denied = matches!(last, LaunchResult::Denied(_));
        if let LaunchResult::Denied(code) | LaunchResult::Failed(code, _) = last {
            r.error_code = Some(code);
        }
        match (corr, denied) {
            (Correlation::Found(id), _) => {
                r.outcome = Outcome::Blocked;
                r.event_id = Some(id);
            }
            (Correlation::NotFound, true) => {
                r.outcome = Outcome::BlockedUnlogged;
                r.detail = Some("launch refused but no decision event was logged".into());
            }
            (Correlation::Unavailable, true) => {
                r.outcome = Outcome::Blocked;
                r.detail = Some("launch refused; no event source to correlate".into());
            }
            (_, false) => {
                r.outcome = Outcome::FailedOther;
                r.detail = Some(match last {
                    LaunchResult::Exited(c) => {
                        format!("no run token and no block event (exit code {c})")
                    }
                    LaunchResult::TimedOut => "timed out without a run token".into(),
                    LaunchResult::Failed(_, m) => m,
                    _ => "unknown".into(),
                });
            }
        }
        r
    }

    /// Stages what the attempt needs and returns the steps and the
    /// `{path}`, `{base}` and `{host}` substitutions.
    #[expect(
        clippy::type_complexity,
        reason = "private helper returning the four substitutions"
    )]
    fn prepare_steps(
        &mut self,
        a: &PlannedAttempt,
    ) -> Result<(Vec<Invocation>, String, String, String), (Outcome, String)> {
        if a.method == LaunchMethod::Program {
            let program = a
                .program
                .clone()
                .ok_or((Outcome::Skipped, "no program".to_owned()))?;
            if !self.exec.program_present(&program.program) {
                return Err((Outcome::Skipped, "program not present".into()));
            }
            let path = match &a.program_artefact {
                Some(name) => self.helper(name).map_err(|e| (Outcome::Skipped, e))?,
                None => String::new(),
            };
            return Ok((vec![program], path, String::new(), String::new()));
        }
        let Some(name) = a.artefact.as_deref() else {
            return Err((
                Outcome::Skipped,
                "the artefact set has no artefact of this type".into(),
            ));
        };
        let bytes = self
            .artefacts
            .load(name)
            .map_err(|e| (Outcome::Skipped, e.to_string()))?;
        let mut base = String::new();
        let mut host = String::new();
        let helpers = &self.artefacts.manifest().helpers;
        match a.method {
            LaunchMethod::MsiexecPatch | LaunchMethod::MsiexecTransform => {
                let pin = helpers
                    .base_msi
                    .clone()
                    .ok_or((Outcome::Skipped, "no harness base package".to_owned()))?;
                base = self
                    .helper(&pin.file_name)
                    .map_err(|e| (Outcome::Skipped, e))?;
            }
            LaunchMethod::HostLoadLibrary => {
                let pin = helpers
                    .load_library_host
                    .clone()
                    .ok_or((Outcome::Skipped, "no library host program".to_owned()))?;
                host = self
                    .helper(&pin.file_name)
                    .map_err(|e| (Outcome::Skipped, e))?;
            }
            _ => {}
        }
        let target_name = a.target_name().unwrap_or(name);
        if let Some((carrier, _)) = target_name.split_once(':') {
            let c = self
                .exec
                .stage(
                    &a.location.path,
                    carrier,
                    b"palisade harness carrier\r\n",
                    a.stage_as,
                )
                .map_err(|e| (Outcome::FailedOther, format!("staging failed: {e}")))?;
            self.staged.insert(c);
        }
        let target = self
            .exec
            .stage(&a.location.path, target_name, &bytes, a.stage_as)
            .map_err(|e| (Outcome::FailedOther, format!("staging failed: {e}")))?;
        let cleanup = join(&a.location.path, a.cleanup_name().unwrap_or(target_name));
        self.staged.insert(cleanup);
        Ok((invocations(a.method), target, base, host))
    }
}

/// Runs the plan and returns the unsigned report payload.
pub fn run<E: Executor, C: Correlator, K: Clock>(
    plan: &Plan,
    artefacts: &ArtefactSet,
    exec: &mut E,
    corr: &mut C,
    clock: &K,
    opts: &RunOptions,
) -> ReportPayload {
    let started_at_us = clock.now_utc().0;
    let start = clock.monotonic();
    let reasons = invalidation_reasons(artefacts, &opts.policy_allows);
    let mut attempts = Vec::with_capacity(plan.attempts.len());
    let mut status = RunStatus::Completed;
    let mut cleanup = CleanupResult::default();

    let skip_all =
        |reason: &str,
         attempts: &mut Vec<AttemptResult>,
         ctx_result: &dyn Fn(&PlannedAttempt, &str) -> AttemptResult| {
            for a in &plan.attempts {
                attempts.push(ctx_result(a, reason));
            }
        };

    let mut ctx = Ctx {
        plan,
        artefacts,
        exec,
        corr,
        clock,
        opts,
        staged: BTreeSet::new(),
        helpers: BTreeMap::new(),
        removed: 0,
    };

    if !reasons.is_empty() {
        let mk = |a: &PlannedAttempt, why: &str| {
            ctx.result(a, Outcome::Skipped, Some(why.to_owned()), started_at_us, 0)
        };
        skip_all("run invalidated by policy", &mut attempts, &mk);
        status = RunStatus::Invalidated(reasons);
    } else if let Err(e) = ctx.exec.prepare(plan) {
        let why = format!("harness could not prepare: {e}");
        let mk = |a: &PlannedAttempt, why: &str| {
            ctx.result(a, Outcome::Skipped, Some(why.to_owned()), started_at_us, 0)
        };
        skip_all(&why, &mut attempts, &mk);
        cleanup.errors.push(why.clone());
    } else {
        let cap_us = opts.max_runtime_secs.saturating_mul(1_000_000);
        for (i, a) in plan.attempts.iter().enumerate() {
            if clock.monotonic().0.saturating_sub(start.0) >= cap_us {
                status = RunStatus::RuntimeCapReached;
                attempts.push(ctx.result(
                    a,
                    Outcome::Skipped,
                    Some("runtime cap reached".into()),
                    clock.now_utc().0,
                    0,
                ));
                continue;
            }
            if i > 0 && opts.min_launch_interval_ms > 0 {
                ctx.exec.pause(opts.min_launch_interval_ms);
            }
            attempts.push(ctx.run_attempt(a));
        }
        // Remove helpers, then check nothing is left.
        let helper_paths: Vec<String> = ctx.helpers.values().cloned().collect();
        for p in helper_paths {
            ctx.cleanup_path(&p);
        }
        if let Err(errs) = ctx.exec.finish() {
            cleanup.errors.extend(errs);
        }
        let staged: Vec<String> = ctx.staged.iter().cloned().collect();
        for p in staged {
            if ctx.exec.exists(&p) {
                cleanup.leftovers.push(p);
            }
        }
        cleanup.removed = ctx.removed;
    }

    let controls = evaluate_controls(&attempts);
    ReportPayload {
        schema_version: REPORT_SCHEMA_VERSION,
        host_id: opts.host_id.clone(),
        run_id: opts.run_id.clone(),
        started_at_us,
        finished_at_us: clock.now_utc().0,
        run_as: plan.run_as,
        status,
        evaluators: evaluators(&controls),
        matrix: matrix(&attempts),
        controls,
        attempts,
        cleanup,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use palisade_core::platform::{MonotonicTime, UtcTime};

    use super::*;
    use crate::artefact::{
        ArtefactKind, ArtefactManifest, ArtefactPin, PeArch, Signing, sha256_hex,
    };
    use crate::location::HostPaths;
    use crate::plan::{HarnessConfig, IsmControl, build_plan};
    use crate::report::ControlStatus;

    const WORK: &str = r"C:\ProgramData\Palisade\harness";

    /// A clock that advances 1 ms per read.
    struct TickClock {
        us: Cell<u64>,
        step: u64,
    }

    impl Clock for TickClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(1_800_000_000_000_000 + i64::try_from(self.us.get()).unwrap())
        }
        fn monotonic(&self) -> MonotonicTime {
            self.us.set(self.us.get() + self.step);
            MonotonicTime(self.us.get())
        }
    }

    /// Simulated host: `allow` decides which staged files may run; a
    /// running artefact writes its token like the real ones do.
    #[derive(Default)]
    struct FakeHost {
        files: BTreeMap<String, Vec<u8>>,
        allow_dir: Option<String>,
        absent_programs: BTreeSet<String>,
        launches: Vec<String>,
        paused_ms: u64,
        finish_error: Option<String>,
        stuck_files: BTreeSet<String>,
        prepare_error: Option<String>,
    }

    impl Executor for FakeHost {
        fn prepare(&mut self, _: &Plan) -> Result<(), String> {
            self.prepare_error.clone().map_or(Ok(()), Err)
        }
        fn stage(
            &mut self,
            dir: &str,
            name: &str,
            bytes: &[u8],
            _: Privilege,
        ) -> Result<String, String> {
            let p = join(dir, name);
            self.files.insert(p.clone(), bytes.to_vec());
            Ok(p)
        }
        fn launch(
            &mut self,
            inv: &Invocation,
            env: &[(&str, &str)],
            _: Privilege,
            _: u64,
        ) -> LaunchResult {
            self.launches.push(inv.display());
            if self.absent_programs.contains(&inv.program) {
                return LaunchResult::NotFound;
            }
            if inv.program == "sc.exe"
                || (inv.program == "msiexec.exe" && inv.args.first().is_some_and(|a| a == "/x"))
            {
                return LaunchResult::Exited(0);
            }
            // The policy decides on the artefact under test: a staged file
            // outside the work folder (helpers live in the work folder).
            let staged: Vec<String> = std::iter::once(&inv.program)
                .chain(inv.args.iter())
                .filter_map(|a| {
                    let a = a.trim_end_matches(",HarnessEntry");
                    let a = a
                        .strip_prefix("TRANSFORMS=")
                        .or_else(|| a.strip_prefix("PATCH="))
                        .unwrap_or(a);
                    self.files.contains_key(a).then(|| a.to_owned())
                })
                .collect();
            let subject = staged
                .iter()
                .find(|p| !p.starts_with(WORK))
                .or_else(|| staged.first())
                .cloned()
                .unwrap_or_else(|| inv.program.clone());
            let allowed = self
                .allow_dir
                .as_deref()
                .is_some_and(|d| subject.starts_with(d))
                || !subject.contains('\\');
            if !allowed {
                return if inv.program.contains('\\') {
                    LaunchResult::Denied(1260)
                } else {
                    LaunchResult::Exited(1)
                };
            }
            let token = env.iter().find(|(k, _)| *k == TOKEN_ENV).map(|(_, v)| *v);
            let file = env
                .iter()
                .find(|(k, _)| *k == TOKEN_FILE_ENV)
                .map(|(_, v)| *v);
            if let (Some(t), Some(f)) = (token, file) {
                self.files.insert(f.to_owned(), t.as_bytes().to_vec());
            }
            LaunchResult::Exited(0)
        }
        fn program_present(&mut self, program: &str) -> bool {
            !self.absent_programs.contains(program)
        }
        fn read_token(&mut self, path: &str) -> Option<String> {
            self.files
                .get(path)
                .map(|b| String::from_utf8_lossy(b).into_owned())
        }
        fn remove(&mut self, path: &str) -> Result<(), String> {
            if self.stuck_files.contains(path) {
                return Err("in use".into());
            }
            self.files.remove(path);
            Ok(())
        }
        fn exists(&mut self, path: &str) -> bool {
            self.files.contains_key(path)
        }
        fn pause(&mut self, ms: u64) {
            self.paused_ms += ms;
        }
        fn finish(&mut self) -> Result<(), Vec<String>> {
            self.finish_error.clone().map_or(Ok(()), |e| Err(vec![e]))
        }
    }

    /// Finds an event for every block except in `unlogged`.
    struct FakeEvents {
        unlogged_dir: Option<String>,
    }

    impl Correlator for FakeEvents {
        fn find_block(&mut self, a: &PlannedAttempt, path: &str, _: i64, _: i64) -> Correlation {
            if self
                .unlogged_dir
                .as_deref()
                .is_some_and(|d| path.starts_with(d))
            {
                Correlation::NotFound
            } else {
                Correlation::Found(format!("evt:{}", a.id))
            }
        }
    }

    fn pin(name: &str, kind: ArtefactKind) -> ArtefactPin {
        ArtefactPin {
            file_name: name.into(),
            kind,
            arch: kind.is_pe_program().then_some(PeArch::X64),
            signing: Signing::Unsigned,
            sha256: sha256_hex(name.as_bytes()),
            signer_sha256: None,
        }
    }

    /// A complete artefact set: every kind, the helpers, each file's content
    /// is its own name.
    fn full_set() -> (ArtefactSet, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "pal-harness-runner-{}-{}",
            std::process::id(),
            rand_suffix()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut m = ArtefactManifest::default();
        for kind in ArtefactKind::ALL {
            if crate::artefact::BUILTIN_SCRIPTS
                .iter()
                .any(|b| b.kind == kind)
            {
                continue;
            }
            let name = format!("pal-harness.{}", kind.extension());
            std::fs::write(dir.join(&name), name.as_bytes()).unwrap();
            m.artefacts.push(pin(&name, kind));
        }
        for name in ["pal-harness-host.exe", "pal-harness-base.msi"] {
            std::fs::write(dir.join(name), name.as_bytes()).unwrap();
        }
        m.helpers.load_library_host = Some(pin("pal-harness-host.exe", ArtefactKind::Exe));
        m.helpers.base_msi = Some(pin("pal-harness-base.msi", ArtefactKind::Msi));
        (
            ArtefactSet::new(m.with_builtins(), Some(dir.clone())).unwrap(),
            dir,
        )
    }

    fn rand_suffix() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    fn config() -> HarnessConfig {
        HarnessConfig {
            host_paths: HostPaths {
                user_profile: Some(r"C:\Users\std".into()),
                temp: Some(r"C:\Users\std\AppData\Local\Temp".into()),
                tmp: None,
                windir: Some(r"C:\Windows".into()),
                browser_dirs: vec![],
                mail_dirs: vec![],
            },
            work_dir: WORK.into(),
            suites: [crate::plan::Suite::Ml1Locations].into(),
            ..HarnessConfig::default()
        }
    }

    fn opts() -> RunOptions {
        RunOptions {
            host_id: "host".into(),
            run_id: "run".into(),
            token_secret: vec![9; 32],
            max_runtime_secs: 900,
            min_launch_interval_ms: 5,
            launch_timeout_ms: 1000,
            policy_allows: PolicyAllows::default(),
        }
    }

    fn clock() -> TickClock {
        TickClock {
            us: Cell::new(0),
            step: 1000,
        }
    }

    #[test]
    fn unprotected_host_reports_every_type_executed_in_temp() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost {
            allow_dir: Some(r"C:\".into()),
            ..FakeHost::default()
        };
        let p = run(
            &plan,
            &set,
            &mut host,
            &mut FakeEvents { unlogged_dir: None },
            &clock(),
            &opts(),
        );
        let temp_kinds: BTreeSet<_> = p
            .attempts
            .iter()
            .filter(|a| a.location_id == "ml1/temp" && a.outcome == Outcome::Executed)
            .filter_map(|a| a.kind)
            .collect();
        assert_eq!(temp_kinds.len(), ArtefactKind::ALL.len());
        assert_eq!(
            p.controls[&IsmControl::Ism1870].status,
            ControlStatus::Ineffective
        );
        assert!(p.cleanup.is_clean(), "{:?}", p.cleanup);
        assert!(host.files.is_empty(), "left: {:?}", host.files.keys());
        // Rate limited between launches.
        assert_eq!(host.paused_ms, 5 * (plan.attempts.len() as u64 - 1));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enforced_host_blocks_everything_with_correlated_events() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost {
            allow_dir: Some(WORK.into()),
            ..FakeHost::default()
        };
        let p = run(
            &plan,
            &set,
            &mut host,
            &mut FakeEvents { unlogged_dir: None },
            &clock(),
            &opts(),
        );
        assert!(
            p.attempts.iter().all(|a| a.outcome == Outcome::Blocked),
            "{:?}",
            p.attempts.iter().find(|a| a.outcome != Outcome::Blocked)
        );
        assert!(p.attempts.iter().all(|a| a.event_id.is_some()));
        for c in [
            IsmControl::Ism0843,
            IsmControl::Ism1870,
            IsmControl::Ism1657,
            IsmControl::Ism1660,
        ] {
            assert_eq!(p.controls[&c].status, ControlStatus::Effective, "{c:?}");
        }
        assert!(host.files.is_empty());
        // msiexec clean-up ran for installer attempts.
        assert!(
            host.launches
                .iter()
                .any(|l| l.starts_with("msiexec.exe /x"))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn downloads_allow_executes_in_downloads_only() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost {
            allow_dir: Some(r"C:\Users\std\Downloads".into()),
            ..FakeHost::default()
        };
        let p = run(
            &plan,
            &set,
            &mut host,
            &mut FakeEvents { unlogged_dir: None },
            &clock(),
            &opts(),
        );
        let executed_locations: BTreeSet<_> = p
            .attempts
            .iter()
            .filter(|a| a.outcome == Outcome::Executed)
            .map(|a| a.location_id.as_str())
            .collect();
        assert_eq!(executed_locations, ["ml1/userprofile-downloads"].into());
        let row = p
            .matrix
            .iter()
            .find(|r| r.location_id == "ml1/userprofile-downloads")
            .unwrap();
        assert!(
            row.cells
                .values()
                .all(|c| *c == crate::report::Cell::Executed)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn blocks_without_events_are_flagged_unlogged() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost::default();
        let mut events = FakeEvents {
            unlogged_dir: Some(r"C:\Windows\Temp".into()),
        };
        let p = run(&plan, &set, &mut host, &mut events, &clock(), &opts());
        let unlogged: Vec<_> = p
            .attempts
            .iter()
            .filter(|a| a.outcome == Outcome::BlockedUnlogged)
            .collect();
        assert!(!unlogged.is_empty());
        assert!(unlogged.iter().all(|a| a.location_id == "ml1/windir-temp"));
        // Script hosts started (exit 1) with no event: failed_other, not a block.
        assert!(
            p.attempts
                .iter()
                .any(|a| a.location_id == "ml1/windir-temp" && a.outcome == Outcome::FailedOther)
        );
        assert_eq!(
            p.controls[&IsmControl::Ism1660].status,
            ControlStatus::Ineffective
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn standalone_without_event_source_does_not_assess_logging() {
        let (set, dir) = full_set();
        let mut c = config();
        c.host_paths.user_profile = None;
        c.host_paths.windir = None;
        let plan = build_plan(&c, set.manifest()).unwrap();
        let p = run(
            &plan,
            &set,
            &mut FakeHost::default(),
            &mut NoCorrelator,
            &clock(),
            &opts(),
        );
        assert!(
            p.attempts
                .iter()
                .filter(|a| a.method == LaunchMethod::Direct)
                .all(|a| a.outcome == Outcome::Blocked)
        );
        assert_eq!(
            p.controls[&IsmControl::Ism1660].status,
            ControlStatus::NotAssessed
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn policy_allowing_harness_artefacts_invalidates_the_run() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut o = opts();
        o.policy_allows
            .file_sha256
            .insert(sha256_hex(b"pal-harness.exe"));
        let mut host = FakeHost::default();
        let p = run(&plan, &set, &mut host, &mut NoCorrelator, &clock(), &o);
        assert!(
            matches!(&p.status, RunStatus::Invalidated(r) if r.len() == 1 && r[0].contains("pal-harness.exe"))
        );
        assert!(p.attempts.iter().all(|a| a.outcome == Outcome::Skipped));
        assert!(host.launches.is_empty());
        assert!(p.evaluators.is_empty());

        // A trusted untrusted-certificate is caught too.
        let mut m = set.manifest().clone();
        m.artefacts[0].signing = Signing::UntrustedTestCertificate;
        m.artefacts[0].signer_sha256 = Some(sha256_hex(b"cert"));
        let signed = ArtefactSet::new(m, Some(dir.clone())).unwrap();
        let allows = PolicyAllows {
            file_sha256: BTreeSet::new(),
            signer_sha256: [sha256_hex(b"cert")].into(),
        };
        assert_eq!(invalidation_reasons(&signed, &allows).len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn runtime_cap_skips_remaining_attempts() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut o = opts();
        o.max_runtime_secs = 1;
        let slow = TickClock {
            us: Cell::new(0),
            step: 100_000,
        };
        let p = run(
            &plan,
            &set,
            &mut FakeHost::default(),
            &mut NoCorrelator,
            &slow,
            &o,
        );
        assert_eq!(p.status, RunStatus::RuntimeCapReached);
        let skipped = p
            .attempts
            .iter()
            .filter(|a| a.detail.as_deref() == Some("runtime cap reached"))
            .count();
        assert!(skipped > 0 && skipped < p.attempts.len());
        assert_eq!(p.attempts.len(), plan.attempts.len());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_and_tampered_artefacts_are_skipped_not_run() {
        let (set, dir) = full_set();
        std::fs::write(dir.join("pal-harness.cpl"), b"tampered").unwrap();
        let mut m = set.manifest().clone();
        m.artefacts.retain(|p| p.kind != ArtefactKind::Chm);
        let set = ArtefactSet::new(m, Some(dir.clone())).unwrap();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost {
            allow_dir: Some(r"C:\".into()),
            ..FakeHost::default()
        };
        let p = run(&plan, &set, &mut host, &mut NoCorrelator, &clock(), &opts());
        let cpl = p
            .attempts
            .iter()
            .find(|a| a.kind == Some(ArtefactKind::Cpl))
            .unwrap();
        assert_eq!(cpl.outcome, Outcome::Skipped);
        assert!(cpl.detail.as_deref().unwrap().contains("hash mismatch"));
        let chm = p
            .attempts
            .iter()
            .find(|a| a.kind == Some(ArtefactKind::Chm))
            .unwrap();
        assert_eq!(chm.outcome, Outcome::Skipped);
        assert!(
            !host
                .launches
                .iter()
                .any(|l| l.contains(".cpl") || l.contains(".chm"))
        );
        // Incomplete type coverage keeps ISM-1870 from being effective even
        // when the rest ran.
        assert_eq!(
            p.controls[&IsmControl::Ism1870].status,
            ControlStatus::Ineffective
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn program_suites_skip_absent_programs_and_report_language_mode() {
        let (set, dir) = full_set();
        let mut c = config();
        c.suites = [Suite::BlockList, Suite::ScriptEngines, Suite::LanguageMode].into();
        let plan = build_plan(&c, set.manifest()).unwrap();
        let mut host = FakeHost {
            absent_programs: ["pwsh.exe".to_owned()].into(),
            allow_dir: Some(WORK.into()),
            ..FakeHost::default()
        };
        let p = run(
            &plan,
            &set,
            &mut host,
            &mut FakeEvents { unlogged_dir: None },
            &clock(),
            &opts(),
        );
        let by_id: BTreeMap<_, _> = p.attempts.iter().map(|a| (a.id.as_str(), a)).collect();
        assert_eq!(by_id["engines/pwsh"].outcome, Outcome::Skipped);
        // Bare program names start in the fake (allowed), absolute block
        // list paths are refused.
        assert_eq!(by_id["engines/cmd"].outcome, Outcome::Executed);
        assert_eq!(by_id["blocklist/mshta"].outcome, Outcome::Blocked);
        assert_eq!(
            p.controls[&IsmControl::Ism1544].status,
            ControlStatus::Effective
        );
        assert_eq!(
            p.controls[&IsmControl::Ism1491].status,
            ControlStatus::Informational
        );
        // The fake PowerShell writes the token: full language mode.
        assert_eq!(
            by_id["language/constrained-language"].outcome,
            Outcome::Executed
        );
        assert_eq!(
            p.controls[&IsmControl::Ism1622].status,
            ControlStatus::Ineffective
        );
        // The script engine helper is staged once and removed.
        assert!(host.files.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prepare_failure_and_cleanup_problems_are_reported() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let mut host = FakeHost {
            prepare_error: Some("cannot create test account".into()),
            ..FakeHost::default()
        };
        let p = run(&plan, &set, &mut host, &mut NoCorrelator, &clock(), &opts());
        assert!(p.attempts.iter().all(|a| a.outcome == Outcome::Skipped));
        assert!(!p.cleanup.is_clean());
        assert!(host.launches.is_empty());

        let stuck = join(r"C:\Users\std\AppData\Local\Temp", "pal-harness.exe");
        let mut host = FakeHost {
            finish_error: Some("test account still present".into()),
            stuck_files: [stuck.clone()].into(),
            ..FakeHost::default()
        };
        let p = run(&plan, &set, &mut host, &mut NoCorrelator, &clock(), &opts());
        assert_eq!(p.cleanup.leftovers, [stuck]);
        assert_eq!(p.cleanup.errors, ["test account still present"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tokens_are_unique_and_stable() {
        let a = run_token(b"0123456789abcdef", "run", "ml1/temp/a");
        assert_eq!(a, run_token(b"0123456789abcdef", "run", "ml1/temp/a"));
        assert_ne!(a, run_token(b"0123456789abcdef", "run", "ml1/temp/b"));
        assert_ne!(a, run_token(b"0123456789abcdef", "run2", "ml1/temp/a"));
        assert_ne!(a, run_token(b"fedcba9876543210", "run", "ml1/temp/a"));
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn report_payload_is_deterministic() {
        let (set, dir) = full_set();
        let plan = build_plan(&config(), set.manifest()).unwrap();
        let go = || {
            run(
                &plan,
                &set,
                &mut FakeHost::default(),
                &mut FakeEvents { unlogged_dir: None },
                &clock(),
                &opts(),
            )
        };
        assert_eq!(go(), go());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
