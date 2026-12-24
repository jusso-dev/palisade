//! Process creation and image-load monitoring (#59).
//!
//! The parts that read untrusted bytes or hold state are portable, have
//! no `unsafe` code, and are tested (and fuzzed) on every OS:
//!
//! - [`kernel`] decodes the kernel process provider's ETW records.
//! - [`tree`] is the process tree, keyed by process ID **and** creation
//!   time, so a reused process ID never corrupts ancestry.
//! - [`cmdline`] captures, redacts and truncates command lines.
//! - [`monitor`] is the state machine that turns records into events.
//! - [`output`] is what it emits: a [`TelemetrySink`](output::TelemetrySink),
//!   which the event pipeline's intake (#63) implements.
//!
//! On Windows, `windows` is the subsystem that runs the ETW session
//! through `ffi::etw` (the agent's allowlisted unsafe module, ADR 0011)
//! and feeds the monitor.

#![forbid(unsafe_code)]

#[cfg(test)]
mod audit_storm;
pub mod cmdline;
pub mod eval;
#[cfg(any(windows, test))]
mod health_window;
pub mod kernel;
pub mod monitor;
pub mod output;
pub(crate) mod own;
pub mod recovery;
pub mod session;
pub mod tree;
#[cfg(windows)]
pub mod windows;

use std::sync::Arc;

use output::Counters;

use crate::subsystem::{Health, Subsystem};

// Match diagnostic stages without writing user profile paths to the agent log.
fn diagnostic_path_id(path: &str) -> palisade_proto::events::Sha256Hex {
    palisade_proto::comms::repo::content_sha256(path.to_ascii_lowercase().as_bytes())
}

/// The subsystem's name.
pub const NAME: &str = "process-monitor";

/// The ETW session's name. There is one per machine; a stale one left by a
/// crash is stopped and started again.
pub const SESSION_NAME: &str = "Palisade-Agent-Trace";

/// The subsystems that read the OS, for the console and service runs. On
/// Windows, the process monitor, whose events go into the event pipeline
/// (#63) through `intake`; events its queue cannot take are counted in the
/// monitor's health and by the pipeline.
#[must_use]
pub fn os_subsystems(intake: crate::pipeline::intake::Intake) -> Vec<Arc<dyn Subsystem>> {
    os_subsystems_with_sink(Arc::new(intake))
}

#[cfg(windows)]
pub(crate) fn evaluating_monitor(
    intake: crate::pipeline::intake::Intake,
    cache: Arc<crate::policy_cache::PolicyCache>,
    mode: Arc<crate::mode::ModeController>,
    decision_feed: Arc<crate::eventlog::ingest::EngineDecisionFeed>,
    native_rules: Arc<crate::native::events::NativeRules>,
    inventory: Arc<crate::inventory::subsystem::InventorySubsystem>,
    exclusions: Arc<std::sync::Mutex<crate::perf::exclusions::Exclusions>>,
) -> (windows::EtwProcessMonitor, Arc<eval::ExecutionEvaluator>) {
    use crate::platform::SystemClock;

    let clock: Arc<dyn palisade_core::platform::Clock + Send + Sync> = Arc::new(SystemClock);
    let identifier = Arc::new(
        eval::FsFileIdentifier::new(Arc::clone(&clock)).with_policy_cache(Arc::clone(&cache)),
    );
    let learning = Arc::new(crate::learning::LearningRecorder::new(
        Arc::new(intake.clone()),
        crate::learning::Limits::default(),
    ));
    let settings = monitor::MonitorSettings::from_policy(
        &cache.current().policy().policy().document().policy.settings,
    );
    let learning_source = Arc::clone(&learning);
    mode.set_learned_source(Arc::new(move || learning_source.learned_candidates()));
    let evaluator = Arc::new(
        eval::ExecutionEvaluator::new(
            cache,
            identifier,
            clock,
            windows::volume_map(),
            windows::learning_path_variables(),
        )
        .with_mode(mode)
        .with_learning(learning)
        .with_inventory_observer(Arc::clone(&inventory) as Arc<dyn eval::InventoryObserver>)
        .with_user_folders(Arc::new(crate::platform::windows::user_folder_resolver()))
        .with_decision_feed(decision_feed)
        .with_native_rules(native_rules)
        // Enable built-in elevated-hijack & search-order DLL audit defaults on the
        // live ETW image-load path (#104). Operator-configured host-scoped DLL rules
        // and COM audit rules from policy bundles are deferred to a follow-up once
        // the policy bundle schema carries those sections (#104, #107).
        .with_dll_policy(crate::enforce::dll::DllPolicyConfig::default()),
    );
    inventory.attach_catalog_sink(
        Arc::clone(&evaluator) as Arc<dyn crate::inventory::engine::CatalogChangeSink>
    );
    let sink = Arc::new(
        eval::EvaluatingSink::new(Arc::clone(&evaluator), intake).with_exclusions(exclusions),
    );
    (windows::EtwProcessMonitor::new(sink, settings), evaluator)
}

/// Like [`os_subsystems`], wiring any [`output::TelemetrySink`] (such as
/// [`eval::EvaluatingSink`] for live identity resolution, policy evaluation,
/// and learning).
#[must_use]
pub fn os_subsystems_with_sink(sink: Arc<dyn output::TelemetrySink>) -> Vec<Arc<dyn Subsystem>> {
    #[cfg(windows)]
    {
        vec![Arc::new(windows::EtwProcessMonitor::new(
            sink,
            monitor::MonitorSettings::default(),
        ))]
    }
    #[cfg(not(windows))]
    {
        drop(sink);
        Vec::new()
    }
}

/// Summarizes cumulative losses for a diagnostic report. The live Windows
/// monitor uses the same categories for losses observed during its sampling interval.
#[must_use]
pub fn health_of(counters: &Counters, status: Option<String>) -> Health {
    loss_health(loss_totals(counters), status)
}

fn loss_totals(c: &Counters) -> [u64; 4] {
    [
        Counters::get(&c.os_lost),
        Counters::get(&c.queue_dropped),
        Counters::get(&c.decode_errors),
        Counters::get(&c.dropped),
    ]
}

fn loss_health(totals: [u64; 4], status: Option<String>) -> Health {
    let mut reasons: Vec<_> = status.into_iter().collect();
    for (what, value) in [
        "events lost by the OS",
        "records dropped from the queue",
        "records not decoded",
        "events dropped by the sink",
    ]
    .into_iter()
    .zip(totals)
    {
        if value > 0 {
            reasons.push(format!("{value} {what}"));
        }
    }
    if reasons.is_empty() {
        Health::Healthy
    } else {
        Health::Degraded(reasons.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_oses_have_no_os_subsystems() {
        let (intake, _outlet) = crate::pipeline::intake::channel(1, 1);
        assert_eq!(os_subsystems(intake).len(), usize::from(cfg!(windows)));
    }

    #[test]
    fn health_reports_every_loss() {
        let c = Counters::default();
        assert_eq!(health_of(&c, None), Health::Healthy);
        Counters::bump(&c.os_lost);
        Counters::bump(&c.dropped);
        let Health::Degraded(why) = health_of(&c, Some("query failed".into())) else {
            panic!()
        };
        assert_eq!(
            why,
            "query failed; 1 events lost by the OS; 1 events dropped by the sink"
        );
    }
}
