//! Hourly performance-exclusion hit tracker and enforcement boundary guard (#164).
//!
//! Tracks writes suppressed from origin tagging, write-time hashing, and
//! file-inventory updates under [`DevFoldersPolicy`], emitting hourly
//! aggregated `perf_exclusion.hits` events while guaranteeing that execution
//! enforcement is **never** relaxed for files dropped in excluded paths.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::platform::Clock;
use palisade_policy::dev_folders::{
    DevFolderDecision, DevFolderEvaluator, DevFoldersPolicy, DevVolumeDecision, ExecutionRequest,
    ProcessFacts,
};
use palisade_policy::model::Timestamp;
use serde::{Deserialize, Serialize};

/// Duration of one aggregation window: 1 hour (3,600 seconds).
pub const HOUR_SECS: i64 = 3_600;

/// Tracking outcome returned for one file write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackingDecision {
    /// Skip writing Palisade origin tags.
    pub skip_origin_tagging: bool,
    /// Skip write-time SHA-256 hashing.
    pub skip_write_hash: bool,
    /// Skip file-inventory table update.
    pub skip_inventory_update: bool,
    /// Matched `perf_exclusion` rule ID, if any.
    pub matched_exclusion_id: Option<String>,
    /// True if skipped via the non-executable intermediate ignore list.
    pub matched_intermediate_ignore: bool,
    /// Always `false`: performance exclusions never bypass execution enforcement.
    pub enforcement_relaxed: bool,
}

/// Hourly aggregated audit event (`perf_exclusion.hits`, #164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfExclusionHitsEvent {
    /// Event identifier (`"perf_exclusion.hits"`).
    pub event_type: String,
    /// Inclusive UTC window start (whole seconds aligned to hour boundary).
    pub window_start_secs: i64,
    /// Exclusive UTC window end (`window_start_secs + 3600`).
    pub window_end_secs: i64,
    /// Total write events suppressed from tracking in this window.
    pub total_hits: u64,
    /// Per-exclusion-ID hit counts.
    pub by_exclusion_id: BTreeMap<String, u64>,
    /// Number of hits suppressed by the intermediate non-executable ignore list.
    pub intermediate_ignore_hits: u64,
}

/// Agent assessment for an OS-level developer volume (#164).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevVolumeAssessment {
    /// Volume identifier (mount point or GUID).
    pub volume_id: String,
    /// Whether the OS reported this volume as a developer volume.
    pub is_os_dev_volume: bool,
    /// Always `true`: the Palisade filter attaches by default and never runs unenforced.
    pub filter_attached: bool,
    /// Linked `dev_folder_id` if the tenant opted this volume into `trusted_dev_volume`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_dev_folder_id: Option<String>,
    /// Always `true`: continuous ACL validation still applies.
    pub acl_validation_required: bool,
}

#[derive(Default)]
struct HourBucket {
    total_hits: u64,
    by_exclusion_id: BTreeMap<String, u64>,
    intermediate_ignore_hits: u64,
}

/// Tracks performance-exclusion hits per hour and preserves execution enforcement (#164).
pub struct PerfExclusionTracker {
    policy: DevFoldersPolicy,
    buckets: BTreeMap<i64, HourBucket>,
}

impl PerfExclusionTracker {
    /// Creates a tracker governed by `policy`.
    #[must_use]
    pub fn new(policy: DevFoldersPolicy) -> Self {
        Self {
            policy,
            buckets: BTreeMap::new(),
        }
    }

    /// Returns a reference to the active [`DevFoldersPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &DevFoldersPolicy {
        &self.policy
    }

    /// Evaluates a file write for tracking suppression and increments hourly hit counters.
    pub fn record_file_write(
        &mut self,
        file_path: &str,
        writer: &ProcessFacts,
        clock: &dyn Clock,
    ) -> TrackingDecision {
        let now_secs = clock.now_utc().unix_secs();
        let now_ts = Timestamp::checked(now_secs).unwrap_or(Timestamp(0));
        let evaluator = DevFolderEvaluator::new(&self.policy);
        let td = evaluator.evaluate_perf_tracking(file_path, writer, now_ts);

        if td.matched_intermediate_ignore || td.matched_exclusion_id.is_some() {
            let window_start = now_secs.div_euclid(HOUR_SECS).saturating_mul(HOUR_SECS);
            let bucket = self.buckets.entry(window_start).or_default();
            bucket.total_hits = bucket.total_hits.saturating_add(1);
            if td.matched_intermediate_ignore {
                bucket.intermediate_ignore_hits = bucket.intermediate_ignore_hits.saturating_add(1);
            }
            if let Some(id) = &td.matched_exclusion_id {
                let entry = bucket.by_exclusion_id.entry(id.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }

        TrackingDecision {
            skip_origin_tagging: td.skip_origin_tagging,
            skip_write_hash: td.skip_write_hash,
            skip_inventory_update: td.skip_inventory_update,
            matched_exclusion_id: td.matched_exclusion_id,
            matched_intermediate_ignore: td.matched_intermediate_ignore,
            enforcement_relaxed: !td.enforce_execution,
        }
    }

    /// Flushes all completed hourly buckets (`window_end_secs <= now`) into `perf_exclusion.hits` events.
    pub fn flush_completed_hours(&mut self, clock: &dyn Clock) -> Vec<PerfExclusionHitsEvent> {
        let now_secs = clock.now_utc().unix_secs();
        let completed_keys: Vec<i64> = self
            .buckets
            .keys()
            .copied()
            .filter(|&start| start.saturating_add(HOUR_SECS) <= now_secs)
            .collect();

        completed_keys
            .into_iter()
            .filter_map(|start| {
                self.buckets
                    .remove(&start)
                    .map(|b| bucket_to_event(start, b))
            })
            .collect()
    }

    /// Flushes all accumulated buckets regardless of whether the current hour has elapsed.
    pub fn flush_all(&mut self) -> Vec<PerfExclusionHitsEvent> {
        let drained = core::mem::take(&mut self.buckets);
        drained
            .into_iter()
            .map(|(start, b)| bucket_to_event(start, b))
            .collect()
    }

    /// Evaluates an execution attempt — even inside a `perf_exclusion` build-cache path.
    ///
    /// Guarantees that performance exclusions **never** allow an unknown or untrusted
    /// executable dropped into excluded folders like `node_modules` or `target`.
    #[must_use]
    pub fn evaluate_execution(&self, req: &ExecutionRequest) -> DevFolderDecision {
        DevFolderEvaluator::new(&self.policy).evaluate(req)
    }

    /// Assesses filter attachment and dev-folder semantics for an OS developer volume.
    #[must_use]
    pub fn assess_dev_volume(
        &self,
        volume_id: &str,
        is_os_dev_volume: bool,
    ) -> DevVolumeAssessment {
        let trusted_dev_folder_id = match self.policy.dev_volume_policy.decide(volume_id) {
            DevVolumeDecision::AttachAndEnforceStandard => None,
            DevVolumeDecision::AttachWithDevFolderSemantics { dev_folder_id } => {
                Some(dev_folder_id)
            }
        };
        DevVolumeAssessment {
            volume_id: volume_id.to_owned(),
            is_os_dev_volume,
            filter_attached: true,
            trusted_dev_folder_id,
            acl_validation_required: true,
        }
    }
}

fn bucket_to_event(window_start_secs: i64, bucket: HourBucket) -> PerfExclusionHitsEvent {
    PerfExclusionHitsEvent {
        event_type: "perf_exclusion.hits".to_owned(),
        window_start_secs,
        window_end_secs: window_start_secs.saturating_add(HOUR_SECS),
        total_hits: bucket.total_hits,
        by_exclusion_id: bucket.by_exclusion_id,
        intermediate_ignore_hits: bucket.intermediate_ignore_hits,
    }
}
