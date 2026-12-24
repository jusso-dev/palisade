//! Production subscriptions. A failed callback latches its channel before any
//! later callback can persist a cursor. The worker reopens it from disk.
use super::{
    capture_channels_for,
    channel_mgmt::{ChannelManager, WindowsChannelConfigBackend},
    correlate::{DEFAULT_RATE, RateLimiter},
    enrich::FileIdEnricher,
    ingest::{EngineDecisionFeed, Ingest, LagMonitor, LagSample},
    journal::{Journal, Observation},
};
use crate::ffi::eventlog::{self, Record, Subscription};
use crate::pipeline::{
    core::{EventOwner, Pipeline},
    intake::Intake,
    upload::Uploader,
};
use palisade_core::platform::Clock;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_QUERY_RESULT_INVALID_POSITION,
    ERROR_EVT_QUERY_RESULT_STALE,
};

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
fn utc() -> i64 {
    crate::platform::SystemClock.now_utc().0
}
fn stale(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error().map(i32::cast_unsigned),
        Some(ERROR_EVT_QUERY_RESULT_INVALID_POSITION | ERROR_EVT_QUERY_RESULT_STALE)
    )
}
/// Enumeration and subscription are separate Win32 calls. Only the explicit
/// absence code for an optional channel is an expected first-start outcome.
fn optional_channel_absent(channel: &str, error: &io::Error) -> bool {
    super::spec_for(channel).is_some_and(|spec| spec.optional)
        && error.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_EVT_CHANNEL_NOT_FOUND)
}

fn open(path: &Path) -> io::Result<Journal> {
    Journal::open(path, Arc::from(crate::policy_cache::protect::platform()))
}

#[derive(Default)]
struct ChannelState {
    failed: Option<io::Error>,
    closed: bool,
}
struct Active {
    state: Arc<Mutex<ChannelState>>,
    _sub: Subscription,
}
impl Drop for Active {
    fn drop(&mut self) {
        lock(&self.state).closed = true;
    }
}

struct Capture {
    db: Journal,
    quota: RateLimiter,
    since: Instant,
}

struct Collection {
    state_path: PathBuf,
    config: crate::config::EventLogConfig,
    db: Journal,
    capture: Arc<Mutex<Capture>>,
    uploader: Arc<dyn Uploader>,
    active: BTreeMap<String, Active>,
    next_scan: Instant,
    status: Option<String>,
    ingest: Ingest,
    lag: LagMonitor,
    enricher: Arc<FileIdEnricher>,
}
impl Collection {
    fn new(
        path: &Path,
        config: crate::config::EventLogConfig,
        uploader: Arc<dyn Uploader>,
        intake: Intake,
        native_rules: Arc<crate::native::events::NativeRules>,
    ) -> io::Result<Self> {
        let state_path = path.with_file_name("channel-state.json");
        Self::apply_channel_config(&state_path, &config);
        let enricher = Arc::new(
            FileIdEnricher::new(Arc::new(crate::platform::SystemClock))
                .with_volume_map(crate::telemetry::windows::volume_map()),
        );
        let tamper_sink = Arc::new(crate::pipeline::intake::TamperPipelineSink::new(intake));
        let mut ingest = Ingest::new()
            .map_err(io::Error::other)?
            .with_tamper_sink(tamper_sink)
            .with_native_rules(native_rules);
        ingest.set_keep_os_duplicates(config.keep_os_duplicates);
        Ok(Self {
            state_path,
            config,
            db: open(path)?,
            capture: Arc::new(Mutex::new(Capture {
                db: open(path)?,
                quota: RateLimiter::new(DEFAULT_RATE),
                since: Instant::now(),
            })),
            uploader,
            active: BTreeMap::new(),
            next_scan: Instant::now(),
            status: None,
            ingest,
            lag: LagMonitor::default(),
            enricher,
        })
    }

    fn apply_channel_config(state_path: &Path, config: &crate::config::EventLogConfig) {
        match ChannelManager::load(state_path) {
            Ok(mut mgr) => match mgr.apply(&WindowsChannelConfigBackend, config) {
                Ok(report) => {
                    for warning in &report.warnings {
                        tracing::warn!(warning = %warning, "event-log channel configuration warning");
                    }
                    if let Err(e) = mgr.save(state_path) {
                        tracing::warn!(error = %e, "could not persist pre-Palisade channel state");
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "could not apply CI event-log channel settings");
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "could not load pre-Palisade channel state");
            }
        }
    }
    fn subscribe(&self, channel: &str) -> io::Result<Active> {
        let (saved, history) = {
            let capture = lock(&self.capture);
            (
                capture.db.bookmark(channel)?,
                (!capture.db.recovering(channel)?).then_some(self.config.backfill_days),
            )
        };
        let state = Arc::new(Mutex::new(ChannelState::default()));
        let capture = Arc::clone(&self.capture);
        let uploader = Arc::clone(&self.uploader);
        let name = channel.to_owned();
        let gate = Arc::clone(&state);
        let callback = Arc::new(move |item: io::Result<Record>| {
            let mut gate = lock(&gate);
            if gate.closed || gate.failed.is_some() {
                return;
            }
            let result = item.and_then(|record| {
                let mut c = lock(&capture);
                let now = u64::try_from(c.since.elapsed().as_micros()).unwrap_or(u64::MAX);
                let xml = if c.quota.allow(now) {
                    record
                        .xml
                        .as_deref()
                        .map_err(|_| "native XML render failures")
                } else {
                    Err("rate-limited native records")
                };
                let (owner, owner_since) = uploader
                    .event_owner_since()
                    .unwrap_or((EventOwner::UNENROLLED, i64::MAX));
                c.db.capture(&Observation {
                    channel: &name,
                    bookmark: &record.bookmark,
                    xml,
                    owner,
                    owner_since,
                    received: utc(),
                })
            });
            if let Err(e) = result {
                gate.failed = Some(e);
            }
        });
        let sub = Subscription::start(channel, saved.as_deref(), history, callback)?;
        Ok(Active { state, _sub: sub })
    }

    fn apply_settings(&mut self, settings: crate::config::EventLogConfig) {
        self.config.backfill_days = settings.backfill_days;
        self.config.keep_os_duplicates = settings.keep_os_duplicates;
        self.ingest
            .set_keep_os_duplicates(settings.keep_os_duplicates);

        let ci_changed = self.config.ci_verbose != settings.ci_verbose
            || self.config.ci_channel_min_size_mb != settings.ci_channel_min_size_mb;
        let channels_changed = ci_changed
            || self.config.powershell_operational != settings.powershell_operational
            || self.config.powershell_analytic != settings.powershell_analytic
            || self.config.security_log != settings.security_log
            || self.config.system_log != settings.system_log;
        if !channels_changed {
            return;
        }
        self.config.ci_verbose = settings.ci_verbose;
        self.config.ci_channel_min_size_mb = settings.ci_channel_min_size_mb;
        self.config.powershell_operational = settings.powershell_operational;
        self.config.powershell_analytic = settings.powershell_analytic;
        self.config.security_log = settings.security_log;
        self.config.system_log = settings.system_log;
        if ci_changed {
            Self::apply_channel_config(&self.state_path, &self.config);
        }
        // Stop callbacks for channels disabled by policy/config. An operator
        // opt-out does not count as a channel interruption.
        self.active.retain(|name, _| {
            let Some(spec) = super::spec_for(name) else {
                return true;
            };
            match spec.source {
                super::Source::CodeIntegrity => !spec.optional || self.config.ci_verbose,
                super::Source::RuleCollection => true,
                super::Source::PowerShell if spec.suffix.ends_with("/Operational") => {
                    self.config.powershell_operational
                }
                super::Source::PowerShell if spec.suffix.ends_with("/Analytic") => {
                    self.config.powershell_analytic
                }
                super::Source::PowerShell => false,
                super::Source::Security => self.config.security_log,
                super::Source::System => self.config.system_log,
            }
        });
        self.next_scan = Instant::now();
    }

    /// Whether the code integrity log is subscribed to, and the subscription
    /// has not failed.
    fn reads_code_integrity(&self) -> bool {
        self.active.iter().any(|(name, live)| {
            super::spec_for(name).is_some_and(|s| s.source == super::Source::CodeIntegrity)
                && lock(&live.state).failed.is_none()
        })
    }

    fn refresh(&mut self) -> io::Result<Option<String>> {
        let now = Instant::now();
        if now < self.next_scan {
            return Ok(self.status.clone());
        }
        self.next_scan = now + Duration::from_secs(5);
        self.refresh_installed(&eventlog::channels()?)
    }

    fn refresh_installed(&mut self, installed: &[String]) -> io::Result<Option<String>> {
        let (channels, mut issues) = capture_channels_for(installed, &self.config);
        // A previously live channel which vanishes has an observation gap.
        // Record that interruption exactly once before retiring the handle.
        let retired = self
            .active
            .keys()
            .filter(|name| !channels.contains(&name.as_str()))
            .count();
        self.db.loss(
            "native subscription interruptions",
            u64::try_from(retired).map_err(io::Error::other)?,
        )?;
        self.active
            .retain(|name, _| channels.contains(&name.as_str()));
        for name in channels {
            if let Some(live) = self.active.get(name) {
                let failed = lock(&live.state)
                    .failed
                    .as_ref()
                    .map(|e| (stale(e), e.to_string()));
                let Some((was_stale, reason)) = failed else {
                    continue;
                };
                self.active.remove(name);
                let mut c = lock(&self.capture);
                c.db.loss("native subscription interruptions", 1)?;
                if was_stale {
                    c.db.stale(name)?;
                }
                issues.push(format!("{name}: {reason}"));
            }
            match self.subscribe(name) {
                Ok(active) => {
                    self.active.insert(name.to_owned(), active);
                }
                Err(e) if optional_channel_absent(name, &e) => {}
                Err(e) => {
                    if stale(&e) {
                        lock(&self.capture).db.stale(name)?;
                    }
                    // Access, disabled-channel and runtime errors remain visible.
                    issues.push(format!("{name}: {e}"));
                }
            }
        }
        let counts = self.db.losses()?;
        issues.extend(
            counts
                .into_iter()
                .filter(|(s, _)| {
                    !matches!(
                        s.as_str(),
                        "unmapped native records"
                            | "native records suppressed by policy"
                            | "native records filtered by policy"
                    )
                })
                .map(|(s, n)| format!("{s}: {n}")),
        );
        self.status = (!issues.is_empty()).then(|| issues.join(", "));
        Ok(self.status.clone())
    }
}

/// Used only with a successfully opened disk spool. Initialization and replay
/// take place on the sole spool writer before any upload or unrelated append.
pub(crate) struct Runtime {
    config: tokio::sync::watch::Receiver<crate::config::LoadedConfig>,
    path: PathBuf,
    uploader: Arc<dyn Uploader>,
    intake: Intake,
    process_tree:
        Arc<std::sync::OnceLock<Arc<std::sync::RwLock<crate::telemetry::tree::ProcessTree>>>>,
    decision_feed: Arc<EngineDecisionFeed>,
    native_rules: Arc<crate::native::events::NativeRules>,
    inner: Option<Collection>,
    next: Instant,
    status: Option<String>,
}
impl Runtime {
    pub(crate) fn new(
        path: PathBuf,
        config: tokio::sync::watch::Receiver<crate::config::LoadedConfig>,
        uploader: Arc<dyn Uploader>,
        intake: Intake,
        process_tree: Arc<
            std::sync::OnceLock<Arc<std::sync::RwLock<crate::telemetry::tree::ProcessTree>>>,
        >,
        decision_feed: Arc<EngineDecisionFeed>,
        native_rules: Arc<crate::native::events::NativeRules>,
    ) -> Self {
        Self {
            config,
            path,
            uploader,
            intake,
            process_tree,
            decision_feed,
            native_rules,
            inner: None,
            next: Instant::now(),
            status: None,
        }
    }
    pub(crate) fn stop(mut self, pipeline: &mut Pipeline, mono: u64) -> io::Result<()> {
        if let Some(mut collection) = self.inner.take() {
            collection.active.clear();
            collection.db.finish_prepared(pipeline, mono)?;
        } else if self.path.try_exists()? {
            open(&self.path)?.finish_prepared(pipeline, mono)?;
        }
        Ok(())
    }
    /// Moves records on, and says whether the log with the OS's own decisions
    /// is read: only then does the evaluator leave those decisions to it.
    pub(crate) fn pump(
        &mut self,
        pipeline: &mut Pipeline,
        utc: i64,
        mono: u64,
        stopping: impl Fn() -> bool,
    ) -> io::Result<Option<String>> {
        let result = self.pump_records(pipeline, utc, mono, stopping);
        let reads = result.is_ok()
            && self
                .inner
                .as_ref()
                .is_some_and(Collection::reads_code_integrity);
        self.native_rules.set_collecting(reads);
        result
    }

    fn pump_records(
        &mut self,
        pipeline: &mut Pipeline,
        utc: i64,
        mono: u64,
        stopping: impl Fn() -> bool,
    ) -> io::Result<Option<String>> {
        if Instant::now() < self.next {
            return Ok(self.status.clone());
        }
        let settings = self.config.borrow().config.eventlog;
        if let Some(collection) = &mut self.inner {
            collection.apply_settings(settings);
        } else {
            self.inner = Some(Collection::new(
                &self.path,
                settings,
                Arc::clone(&self.uploader),
                self.intake.clone(),
                Arc::clone(&self.native_rules),
            )?);
        }
        let c = self
            .inner
            .as_mut()
            .ok_or_else(|| io::Error::other("native collection not initialized"))?;
        self.decision_feed.drain_into(&mut c.ingest);
        self.status = c.refresh().unwrap_or_else(|e| Some(e.to_string()));
        let tree_guard = self
            .process_tree
            .get()
            .map(|t| t.read().unwrap_or_else(PoisonError::into_inner));
        if let Err(e) = c.db.pump_with_enrichment(
            pipeline,
            &mut c.ingest,
            &mut self.intake,
            tree_guard.as_deref(),
            Some(c.enricher.as_ref()),
            utc,
            mono,
            &stopping,
        ) {
            if c.db.has_prepared()? {
                return Err(e);
            }
            self.status = Some(format!("native event projection: {e}"));
        }
        if stopping() {
            return Ok(self.status.clone());
        }
        if let Ok(depth) = c.db.pending_depth()
            && let Some(now_utc) = palisade_proto::events::Timestamp::from_unix_micros(utc)
        {
            let sample = LagSample {
                channel: None,
                source: None,
                queue_depth: depth,
                bookmark_lag_records: 0,
                now_monotonic_micros: mono,
                now_utc,
            };
            if let Some(lag_event) = c.lag.build_if_lagging(&sample, &mut self.intake)
                && let Ok(Ok(record)) = pipeline.prepare_native(lag_event, mono)
                && pipeline.commit_native(record).unwrap_or(false)
            {
                c.lag.record_emitted(mono);
            }
        }
        self.next = Instant::now() + Duration::from_millis(100);
        Ok(self.status.clone())
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.native_rules.set_collecting(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::comms::events::LiveEventUploader;
    use crate::eventlog::{Source, spec_for};
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    fn startup_tolerates_msi_channel_absence_at_the_native_open() {
        let root = std::env::temp_dir().join(format!(
            "palisade-channel-start-{}-{}",
            std::process::id(),
            utc()
        ));
        std::fs::create_dir(&root).unwrap();
        let (intake, _outlet) = crate::pipeline::intake::channel(4, 4);
        let mut collection = Collection::new(
            &root.join("journal.db"),
            crate::config::EventLogConfig {
                backfill_days: 0,
                ..Default::default()
            },
            Arc::new(LiveEventUploader::new()),
            intake,
            Arc::default(),
        )
        .unwrap();
        let prefix = format!("Palisade-{}-Missing", std::process::id());
        let missing = format!("{prefix}/MSI and Script");
        let required = format!("{prefix}/EXE and DLL");
        let installed = eventlog::channels().unwrap();
        assert!(!installed.iter().any(|n| n == &missing || n == &required));

        let mut without_msi: Vec<_> = installed
            .into_iter()
            .filter(|name| {
                spec_for(name).is_some_and(|spec| {
                    !spec.optional
                        && matches!(spec.source, Source::CodeIntegrity | Source::RuleCollection)
                })
            })
            .collect();
        let baseline = collection.refresh_installed(&without_msi).unwrap();
        // The enumeration at startup succeeded, then the optional provider
        // disappeared. EvtSubscribe below runs against the actual local OS.
        let native_error = collection
            .subscribe(&missing)
            .err()
            .expect("absent channel");
        assert_eq!(
            native_error.raw_os_error(),
            Some(ERROR_EVT_CHANNEL_NOT_FOUND.cast_signed())
        );
        without_msi.push(missing.clone());
        assert_eq!(
            collection.refresh_installed(&without_msi).unwrap(),
            baseline
        );
        assert!(!collection.active.contains_key(&missing));
        assert!(!optional_channel_absent(&required, &native_error));
        assert!(!optional_channel_absent(
            &missing,
            &io::Error::from_raw_os_error(ERROR_ACCESS_DENIED.cast_signed())
        ));

        // Exercise teardown with real callback handles even on images without a
        // PowerShell channel. Only the registry key identifies the subscription
        // to the collection during opt-out.
        let mut reloaded = crate::config::EventLogConfig {
            backfill_days: 3,
            powershell_operational: true,
            ..Default::default()
        };
        collection.apply_settings(reloaded);
        assert_eq!(collection.config.backfill_days, 3);
        reloaded.backfill_days = 0;
        collection.apply_settings(reloaded);
        assert_eq!(collection.config.backfill_days, 0);
        let powershell = collection.subscribe("System").unwrap();
        let gate = Arc::clone(&powershell.state);
        collection
            .active
            .insert("PowerShellCore/Operational".into(), powershell);
        reloaded.powershell_operational = false;
        collection.apply_settings(reloaded);
        assert!(lock(&gate).closed);
        assert!(!collection.active.contains_key("PowerShellCore/Operational"));
        assert!(
            !collection
                .db
                .losses()
                .unwrap()
                .iter()
                .any(|(reason, _)| reason == "native subscription interruptions")
        );

        // Use the built-in System log so the interruption test also runs on
        // a minimal image without either of the two policy providers.
        let live = collection.subscribe("System").unwrap();
        collection.active.insert("System".into(), live);
        for _ in 0..2 {
            collection.refresh_installed(&without_msi).unwrap();
        }
        assert_eq!(
            collection
                .db
                .losses()
                .unwrap()
                .into_iter()
                .find(|(reason, _)| reason == "native subscription interruptions")
                .map(|(_, count)| count),
            Some(1)
        );
        without_msi.retain(|n| !n.to_ascii_lowercase().ends_with("/exe and dll"));
        without_msi.push(required.clone());
        let required_issue = collection.refresh_installed(&without_msi).unwrap().unwrap();
        assert!(required_issue.contains(&required));
        assert!(!required_issue.contains(&missing));
        drop(collection);
        std::fs::remove_dir_all(root).unwrap();
    }
}
