//! Server-side scoped learning windows, audit re-evaluation, and end-of-window
//! learning reports (#70, #74, #78).
//!
//! While the agent filters learning candidates locally to bound upload volume,
//! the server owns the [`LearningWindow`] specification (`target`, `ticket_ref`,
//! `created_by`, `permit_user_end`, explicit denied-location exceptions),
//! repeats scope and location evaluation for audit ([`evaluate_window`]),
//! separates the learned set from the not-learned queue ([`LearningSet`]), and
//! produces an end-of-window [`LearningReport`] whose captured evidence feeds
//! directly into [`crate::recommend::recommend`] (#74).
//!
//! # Security invariants
//!
//! - **Fail closed**: missing facts or unknown locations route to the
//!   not-learned queue, never the learned set.
//! - **Denied-location exceptions require explicit opt-in**: only explicitly
//!   listed catalogue entry IDs (excluding `KnownMalicious` and
//!   `PotentiallyUnwanted`) or explicitly listed trusted publishers/TBS hashes
//!   may exempt a denied location, strictly as [`LearnAs::HashOrPublisher`]
//!   (**never** a path rule), and every exempted item is flagged for review.
//! - **Tenant and group isolation**: every API route authenticates via
//!   [`crate::token::TokenStore`] and enforces tenant and group boundaries.

#![forbid(unsafe_code)]

pub(crate) mod close_review;
pub mod production;
pub mod routes;
pub mod store;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::path::VolumeMap;
use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::{Outcome as PolicyOutcome, TraceId};
use palisade_policy::evaluate::{Evaluator, Subject as PolicySubject};
use palisade_policy::facts::{ObjectFacts, PathFact, PathVariable, PathVariables};
use palisade_policy::learning::{
    Assessment, Candidate, CompiledScope, DeniedLocationException, DeniedLocationExceptions,
    LearnAs, Location,
};
use palisade_policy::model::{Field, GenerationStyle, LearningScope, ObjectType};
use palisade_policy::unknown::VolumeKind;
use palisade_proto::events::{
    DeviceType, Event, EventType, HostId, LearningStatus, Sha256Hex, TenantId, Timestamp, Uuid7,
};
use serde::{Deserialize, Serialize};

use crate::apps::{Application, Evidence, FileFacts, FileKind, Member, Role, Sighting, Source};
use crate::catalogue::{BusinessWeight, Category, Entry as CatalogueEntry};
use crate::enrol::FileRepository;
use crate::recommend::{self, Config as RecommendConfig, Identity, Preference, Risk};

/// Default arming duration for trigger-armed windows: 7 days (#70).
pub const DEFAULT_ARM_WINDOW_SECS: u32 = 7 * 86_400;
/// Maximum window duration: 30 days.
pub const MAX_WINDOW_DURATION_SECS: u32 = 30 * 86_400;
/// Minimum window duration: 5 minutes.
pub const MIN_WINDOW_DURATION_SECS: u32 = 300;
/// Maximum number of top publishers included in a [`LearningReport`].
pub const MAX_TOP_PUBLISHERS: usize = 25;

/// Which devices a [`LearningWindow`] covers (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WindowScope {
    /// A single enrolled device, optionally associated with a group for RBAC.
    Device {
        /// Target device ID.
        device_id: HostId,
        /// Owning group ID, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<Uuid7>,
    },
    /// Every enrolled device in one group.
    Group {
        /// Target group ID.
        group_id: Uuid7,
    },
    /// An explicit set of enrolled devices, optionally scoped to one group.
    Devices {
        /// Target device IDs.
        device_ids: BTreeSet<HostId>,
        /// Owning group ID, if all devices belong to one group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<Uuid7>,
    },
}

impl WindowScope {
    /// The group this window is scoped to, if any.
    #[must_use]
    pub const fn group_id(&self) -> Option<Uuid7> {
        match self {
            Self::Device { group_id, .. } | Self::Devices { group_id, .. } => *group_id,
            Self::Group { group_id } => Some(*group_id),
        }
    }

    /// Whether `device_id` (in `device_group`) falls inside this scope.
    #[must_use]
    pub fn matches_device(&self, device_id: HostId, device_group: Option<Uuid7>) -> bool {
        match self {
            Self::Device {
                device_id: target, ..
            } => *target == device_id,
            Self::Group { group_id } => device_group == Some(*group_id),
            Self::Devices { device_ids, .. } => device_ids.contains(&device_id),
        }
    }

    /// Validates that the scope names at least one target.
    ///
    /// # Errors
    ///
    /// Returns a human-readable validation error if `Devices` is empty.
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Devices { device_ids, .. } = self
            && device_ids.is_empty()
        {
            return Err("device set scope must include at least one device".to_owned());
        }
        Ok(())
    }
}

/// Organisational scope for [`LearningTarget::NewApplication`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationTargetScope {
    /// Scoped to one device.
    Device,
    /// Scoped to one group.
    Group,
    /// Scoped to the whole tenant / organisation.
    Organisation,
}

/// Where learned files are placed when the window closes (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LearningTarget {
    /// Create a new named application definition.
    NewApplication {
        /// Display name of the new application.
        name: String,
        /// Whether the definition applies to a device, group, or organisation.
        scope: ApplicationTargetScope,
    },
    /// Add learned items to an existing application definition.
    ExistingApplication {
        /// The target application's ID.
        app_id: Uuid7,
    },
    /// Create one application per device (`$hostname/Learned-<YYYY-MM-DD>`).
    AutoPerDevice,
    /// Create one application per group.
    AutoPerGroup,
    /// Drivers and OS-vendor-signed OS files only.
    SystemOnly,
}

impl LearningTarget {
    /// Stable short label for reports.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::NewApplication { .. } => "new_application",
            Self::ExistingApplication { .. } => "existing_application",
            Self::AutoPerDevice => "auto_per_device",
            Self::AutoPerGroup => "auto_per_group",
            Self::SystemOnly => "system_only",
        }
    }

    /// Validates the target fields.
    ///
    /// # Errors
    ///
    /// Returns an error if `NewApplication::name` fails application name checks.
    pub fn validate(&self) -> Result<(), String> {
        if let Self::NewApplication { name, .. } = self {
            crate::apps::model::check_name(name)?;
        }
        Ok(())
    }
}

/// Lifecycle state of a [`LearningWindow`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowStatus {
    /// Armed and waiting for a configured trigger to fire.
    Armed,
    /// Actively recording learning candidates.
    Active,
    /// Closed; its end-of-window learning report is complete.
    Ended,
}

/// Explicit per-window opt-ins allowing known files in denied locations to be
/// learned strictly as hash or publisher rules (never path rules), clearly
/// flagged for administrator review (#70, #78).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeniedLocationExceptionConfig {
    /// Explicitly opted-in curated catalogue entry IDs (#78).
    /// Entries categorised as `known_malicious` or `potentially_unwanted` are
    /// always ignored even if listed here.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub catalogue_entry_ids: BTreeSet<String>,
    /// Explicitly opted-in trusted publisher names (verified signatures only).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub trusted_publishers: BTreeSet<String>,
    /// Explicitly opted-in leaf certificate TBS SHA-256 hex digests.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub trusted_signer_tbs: BTreeSet<String>,
}

impl DeniedLocationExceptionConfig {
    /// Converts this window config into policy-layer [`DeniedLocationExceptions`].
    #[must_use]
    pub fn to_policy_exceptions(&self) -> DeniedLocationExceptions {
        let mut out = DeniedLocationExceptions::default()
            .with_catalogue_entries(!self.catalogue_entry_ids.is_empty());
        for p in &self.trusted_publishers {
            out = out.with_trusted_publisher(p);
        }
        for tbs in &self.trusted_signer_tbs {
            out = out.with_trusted_signer_tbs(tbs);
        }
        out
    }

    /// Validates that configured TBS hashes are 64-character hex digests and
    /// entries are non-empty.
    ///
    /// # Errors
    ///
    /// Returns a validation error message on malformed values.
    pub fn validate(&self) -> Result<(), String> {
        for id in &self.catalogue_entry_ids {
            if id.trim().is_empty() {
                return Err("catalogue_entry_ids must not contain empty values".to_owned());
            }
        }
        for pub_name in &self.trusted_publishers {
            if pub_name.trim().is_empty() {
                return Err("trusted_publishers must not contain empty values".to_owned());
            }
        }
        for tbs in &self.trusted_signer_tbs {
            let trimmed = tbs.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "trusted_signer_tbs `{trimmed}` must be a 64-character SHA-256 hex digest"
                ));
            }
        }
        Ok(())
    }
}

/// Server-side learning window specification and lifecycle metadata (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningWindow {
    /// Stable window identifier.
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Devices / group covered by the window.
    pub scope: WindowScope,
    /// Where learned files are targeted when the window closes.
    pub target: LearningTarget,
    /// Policy-layer filters, triggers, module capture, and rule-generation style.
    pub learning_scope: LearningScope,
    /// Optional policy revision pinning which `learning.item` events belong to
    /// this window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<u64>,
    /// Maximum arming duration when triggers are set, in seconds (default 7d).
    pub arm_window_secs: u32,
    /// Administrative justification for opening the window.
    pub reason: String,
    /// Optional change / ITSM ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Authenticated principal who created the window.
    pub created_by: String,
    /// Whether an end user on the device is permitted to end the window early.
    pub permit_user_end: bool,
    /// Whether the tray notifies the end user while learning is active.
    pub notify_user: bool,
    /// Explicit denied-location exceptions for this window (#70, #78).
    #[serde(default)]
    pub denied_location_exceptions: DeniedLocationExceptionConfig,
    /// Current lifecycle status.
    pub status: WindowStatus,
    /// When the window was created.
    pub created_at: Timestamp,
    /// Scheduled expiry timestamp.
    pub ends_at: Timestamp,
    /// When the window was closed, if ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    /// Principal who closed the window, if ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<String>,
}

/// Device metadata used during server-side window evaluation and reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceMeta {
    /// Device hostname (used for `AutoPerDevice` naming).
    pub hostname: String,
    /// Device group ID.
    pub group_id: Option<Uuid7>,
}

/// One file accepted into the window's learned set after server-side audit
/// re-evaluation (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedRecord {
    /// Content SHA-256, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// Normalised file path on the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Object type (`executable`, `library`, `driver`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_type: Option<ObjectType>,
    /// Reporting device ID.
    pub device_id: HostId,
    /// Device hostname, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Acting user SID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Verified trusted publisher from the file repository, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// How this file may be allowed (never `PathPublisherOrHash` for
    /// user-writable or denied-location-exempted files).
    pub learn_as: LearnAs,
    /// Evaluated location class string.
    pub location: String,
    /// Observed process ancestry (nearest first).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestry: Vec<String>,
    /// True when captured via installer-aware file-write tracking (#70).
    #[serde(default)]
    pub written_by_window_process: bool,
    /// Present when a denied-location exception applied (#70, #78).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_location_exception: Option<DeniedLocationException>,
    /// Matched curated catalogue entry ID when exempted via catalogue (#78).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalogue_entry_id: Option<String>,
    /// True when this item requires explicit administrator review (always true
    /// for denied-location exceptions).
    #[serde(default)]
    pub flagged_for_review: bool,
    /// Total sightings in the window.
    pub count: u64,
    /// Earliest sighting timestamp.
    pub first_seen: Timestamp,
}

/// One file routed to the window's not-learned queue (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotLearnedRecord {
    /// Owning learning window ID.
    pub window_id: Uuid7,
    /// Content SHA-256, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// Normalised file path on the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Object type, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_type: Option<ObjectType>,
    /// Reporting device ID.
    pub device_id: HostId,
    /// Acting user SID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Verified trusted publisher, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Why the item was not learned (`denied_location`, `unknown_location`,
    /// `no_identity`, `over_limit`, `masquerade`, `policy_denied`,
    /// `target_mismatch`).
    pub reason: String,
    /// Evaluated location class string.
    pub location: String,
    /// Observed process ancestry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestry: Vec<String>,
    /// True when captured via installer-aware file-write tracking.
    #[serde(default)]
    pub written_by_window_process: bool,
    /// Sighting count.
    pub count: u64,
    /// Earliest sighting timestamp.
    pub first_seen: Timestamp,
}

/// Records when server-side audit re-evaluation disagreed with the agent's
/// local learning classification (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOverride {
    /// Reporting device ID.
    pub device_id: HostId,
    /// File path, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// File SHA-256, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// Status reported by the agent.
    pub agent_status: String,
    /// Authoritative status determined by the server.
    pub server_status: String,
    /// Explanation of why the server overrode the agent classification.
    pub detail: String,
}

/// Captured learned set and not-learned queue for one [`LearningWindow`] after
/// server-side audit re-evaluation (#70).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningSet {
    /// Owning window ID.
    pub window_id: Uuid7,
    /// Items accepted into the learned set.
    pub learned: Vec<LearnedRecord>,
    /// Items routed to the not-learned queue for explicit triage.
    pub not_learned: Vec<NotLearnedRecord>,
    /// Disagreements caught during server-side audit re-evaluation.
    pub audit_overrides: Vec<AuditOverride>,
}

/// Publisher frequency entry in a [`LearningReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherCount {
    /// Verified trusted publisher name.
    pub publisher: String,
    /// Number of learned items signed by this publisher.
    pub count: u64,
}

/// Application targeted or discovered by closing a [`LearningWindow`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredApplication {
    /// Application ID.
    pub id: Uuid7,
    /// Application display name.
    pub name: String,
    /// Target mode that formed this application.
    pub target_kind: String,
    /// Number of member files placed into this application.
    pub member_count: usize,
    /// Member SHA-256 digests.
    pub members: Vec<Sha256Hex>,
}

/// An exempted denied-location item explicitly flagged for administrator review
/// in the end-of-window report (#70, #78).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlaggedReviewItem {
    /// File SHA-256, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// File path, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Denied location class.
    pub location: String,
    /// Which explicit opt-in exception applied.
    pub exception: DeniedLocationException,
    /// Opted-in curated catalogue entry ID, if matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalogue_entry_id: Option<String>,
    /// Verified publisher, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Strictly [`LearnAs::HashOrPublisher`] (never path).
    pub learn_as: LearnAs,
    /// Human-readable review warning.
    pub note: String,
}

/// End-of-window learning report feeding captured evidence directly into rule
/// recommendations (#70, #74).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LearningReport {
    /// Window ID.
    pub window_id: Uuid7,
    /// Owning tenant.
    pub tenant_id: TenantId,
    /// Configured learning target.
    pub target: LearningTarget,
    /// Window status when this report was generated.
    pub status: WindowStatus,
    /// Generation timestamp.
    pub generated_at: Timestamp,
    /// Total distinct captured items (learned + not learned).
    pub total_items: u64,
    /// Number of items in the learned set.
    pub learned_count: u64,
    /// Number of items in the not-learned queue.
    pub not_learned_count: u64,
    /// Number of items captured via installer-aware file-write tracking.
    pub written_by_window_process_count: u64,
    /// Number of learned items exempted from denied locations and flagged for
    /// review.
    pub flagged_for_review_count: u64,
    /// Counts per evaluated location class.
    pub counts_by_location: BTreeMap<String, u64>,
    /// Top verified publishers across learned items.
    pub top_publishers: Vec<PublisherCount>,
    /// Applications created or updated according to `target`.
    pub discovered_applications: Vec<DiscoveredApplication>,
    /// Counts per reason in the not-learned queue.
    pub not_learned_by_reason: BTreeMap<String, u64>,
    /// Full learned set.
    pub learned: Vec<LearnedRecord>,
    /// Full not-learned queue.
    pub not_learned: Vec<NotLearnedRecord>,
    /// Exempted denied-location items flagged for explicit review.
    pub flagged_items: Vec<FlaggedReviewItem>,
    /// Server-side audit re-evaluation overrides.
    pub audit_overrides: Vec<AuditOverride>,
    /// Rule recommendations produced directly from the captured evidence (#74).
    pub recommendations: recommend::Report,
    /// API link to open recommendations for this window.
    pub recommendations_link: String,
}

/// Inputs to [`evaluate_window`] and [`build_learning_report`].
pub struct EvaluationInputs<'a, R: FileRepository> {
    /// Tenant event stream (filtered to matching `learning.item` events).
    pub events: &'a [Event],
    /// Device metadata map (hostname + group) for scope matching and naming.
    pub devices: &'a BTreeMap<HostId, DeviceMeta>,
    /// Verified file identity repository (#64).
    pub repo: &'a R,
    /// Optional effective curated catalogue entries (#78) for opted-in
    /// denied-location exceptions and recommendation annotation.
    pub catalogue: Option<&'a [CatalogueEntry]>,
    /// Optional current policy evaluator for audit re-evaluation and skipping
    /// already-allowed or explicitly-denied files.
    pub current_policy: Option<&'a Evaluator<'a>>,
    /// Existing applications (used when `target` is `ExistingApplication`).
    pub existing_applications: &'a [Application],
    /// Machine-wide path variables for server-side location re-evaluation.
    pub variables: &'a PathVariables,
}

/// Performs server-side audit re-evaluation of all `learning.item` events
/// belonging to `window` (#70).
///
/// The agent filters locally to reduce upload volume, and the server repeats
/// scope, location-heuristic, denied-location-exception, masquerade, policy,
/// and `SystemOnly` target checks authoritatively against the file repository.
#[must_use]
pub fn evaluate_window<R: FileRepository>(
    window: &LearningWindow,
    inputs: &EvaluationInputs<'_, R>,
) -> LearningSet {
    let mut set = LearningSet {
        window_id: window.id,
        learned: Vec::new(),
        not_learned: Vec::new(),
        audit_overrides: Vec::new(),
    };
    let compiled = CompiledScope::compile(&window.learning_scope).unwrap_or_default();
    let policy_exceptions = window.denied_location_exceptions.to_policy_exceptions();

    for event in inputs.events {
        if event.event_type != EventType::LearningItem || event.tenant_id != window.tenant_id {
            continue;
        }
        let (Some(learning), Some(file)) = (&event.learning, &event.file) else {
            continue;
        };
        if let Some(rev) = window.policy_revision
            && learning.window_revision != Some(rev)
        {
            continue;
        }
        let meta = inputs.devices.get(&event.host.id);
        let device_group = meta.and_then(|m| m.group_id);
        if !window.scope.matches_device(event.host.id, device_group) {
            continue;
        }

        let sha = file.hashes.sha256;
        let path_str = file
            .path_normalised
            .as_ref()
            .or(file.path.as_ref())
            .map(|p| p.as_str().to_owned());
        let user_sid = event
            .user
            .as_ref()
            .and_then(|u| u.sid.as_ref())
            .map(|s| s.as_str().to_owned());
        let ancestry: Vec<String> = learning
            .ancestry
            .as_slice()
            .iter()
            .map(|a| a.as_str().to_owned())
            .collect();
        let object_type = file.object_type.unwrap_or(ObjectType::Executable);
        let repo_facts = sha
            .and_then(|h| inputs.repo.identity(window.tenant_id, &h))
            .map(|id| FileFacts::from_content(&id.content));
        let publisher = repo_facts.as_ref().and_then(|f| f.publisher.clone());
        let hostname = meta
            .map(|m| m.hostname.clone())
            .or_else(|| event.host.name.as_ref().map(|n| n.as_str().to_owned()));

        // Preserve agent overflow hold unconditionally.
        if learning.reason.as_ref().map(|r| r.as_str()) == Some("over_limit") {
            set.not_learned.push(NotLearnedRecord {
                window_id: window.id,
                sha256: sha,
                path: path_str,
                object_type: file.object_type,
                device_id: event.host.id,
                user_sid,
                publisher,
                reason: "over_limit".to_owned(),
                location: learning.location.as_str().to_owned(),
                ancestry,
                written_by_window_process: learning.written_by_window_process,
                count: learning.count.get(),
                first_seen: learning.first_seen,
            });
            continue;
        }

        // Check explicitly opted-in curated catalogue entry (#78).
        // KnownMalicious and PotentiallyUnwanted entries are NEVER eligible.
        let matched_catalogue_id = repo_facts.as_ref().and_then(|facts| {
            let catalogue = inputs.catalogue?;
            if window
                .denied_location_exceptions
                .catalogue_entry_ids
                .is_empty()
            {
                return None;
            }
            catalogue.iter().find_map(|entry| {
                if !window
                    .denied_location_exceptions
                    .catalogue_entry_ids
                    .contains(&entry.id)
                {
                    return None;
                }
                if matches!(
                    entry.category,
                    Category::KnownMalicious | Category::PotentiallyUnwanted
                ) {
                    return None;
                }
                entry.matches(facts).then(|| entry.id.clone())
            })
        });

        let obj_facts = reconstruct_object_facts(path_str.as_deref(), file, repo_facts.as_ref());
        let eval_vars = variables_for_path(inputs.variables, path_str.as_deref());
        let cand = Candidate {
            object_type,
            facts: &obj_facts,
            variables: &eval_vars,
            user_sid: user_sid.as_deref(),
            ancestors: (!ancestry.is_empty()).then_some(ancestry.as_slice()),
            written_by_window_process: learning.written_by_window_process,
            catalogue_match: matched_catalogue_id.is_some(),
        };

        // Re-evaluate scope & location heuristics authoritatively on the server.
        // Libraries captured via `capture_modules` may not match the root
        // executable filter directly, so run location rules when the agent
        // captured a library under a process ancestry.
        let assessment = assess(&compiled, &cand, &policy_exceptions);

        let agent_status_label = match learning.status {
            LearningStatus::Learned => format!(
                "learned:{}",
                learning.learn_as.as_ref().map_or("unknown", |t| t.as_str())
            ),
            LearningStatus::NotLearned => format!(
                "not_learned:{}",
                learning.reason.as_ref().map_or("unknown", |t| t.as_str())
            ),
        };

        // Server-side guardrails: masquerade, explicit policy deny, SystemOnly.
        if repo_facts
            .as_ref()
            .is_some_and(|f| f.masquerade >= MASQUERADE_THRESHOLD)
        {
            if learning.status == LearningStatus::Learned {
                set.audit_overrides.push(AuditOverride {
                    device_id: event.host.id,
                    path: path_str.clone(),
                    sha256: sha,
                    agent_status: agent_status_label,
                    server_status: "not_learned:masquerade".to_owned(),
                    detail: "Server demoted file with high masquerade score to not-learned queue."
                        .to_owned(),
                });
            }
            set.not_learned.push(NotLearnedRecord {
                window_id: window.id,
                sha256: sha,
                path: path_str,
                object_type: file.object_type,
                device_id: event.host.id,
                user_sid,
                publisher,
                reason: "masquerade".to_owned(),
                location: learning.location.as_str().to_owned(),
                ancestry,
                written_by_window_process: learning.written_by_window_process,
                count: learning.count.get(),
                first_seen: learning.first_seen,
            });
            continue;
        }

        if let Some(evaluator) = inputs.current_policy
            && is_explicitly_denied(evaluator, &cand, event, event.ts)
        {
            if learning.status == LearningStatus::Learned {
                set.audit_overrides.push(AuditOverride {
                    device_id: event.host.id,
                    path: path_str.clone(),
                    sha256: sha,
                    agent_status: agent_status_label,
                    server_status: "not_learned:policy_denied".to_owned(),
                    detail: "Server demoted file explicitly denied by current policy.".to_owned(),
                });
            }
            set.not_learned.push(NotLearnedRecord {
                window_id: window.id,
                sha256: sha,
                path: path_str,
                object_type: file.object_type,
                device_id: event.host.id,
                user_sid,
                publisher,
                reason: "policy_denied".to_owned(),
                location: learning.location.as_str().to_owned(),
                ancestry,
                written_by_window_process: learning.written_by_window_process,
                count: learning.count.get(),
                first_seen: learning.first_seen,
            });
            continue;
        }

        match assessment {
            Assessment::OutOfScope => {
                if learning.status == LearningStatus::Learned {
                    set.audit_overrides.push(AuditOverride {
                        device_id: event.host.id,
                        path: path_str,
                        sha256: sha,
                        agent_status: agent_status_label,
                        server_status: "out_of_scope".to_owned(),
                        detail: "Server audit re-evaluation found item outside window scope."
                            .to_owned(),
                    });
                }
            }
            Assessment::NotLearned { reason, location } => {
                if learning.status == LearningStatus::Learned {
                    set.audit_overrides.push(AuditOverride {
                        device_id: event.host.id,
                        path: path_str.clone(),
                        sha256: sha,
                        agent_status: agent_status_label,
                        server_status: format!("not_learned:{}", reason.as_str()),
                        detail: format!(
                            "Server audit re-evaluation rejected item ({}, location {}).",
                            reason.as_str(),
                            location.as_str()
                        ),
                    });
                }
                set.not_learned.push(NotLearnedRecord {
                    window_id: window.id,
                    sha256: sha,
                    path: path_str,
                    object_type: file.object_type,
                    device_id: event.host.id,
                    user_sid,
                    publisher,
                    reason: reason.as_str().to_owned(),
                    location: location.as_str().to_owned(),
                    ancestry,
                    written_by_window_process: learning.written_by_window_process,
                    count: learning.count.get(),
                    first_seen: learning.first_seen,
                });
            }
            Assessment::Learn {
                how,
                location,
                exception,
            } => {
                // Enforce `SystemOnly` target: drivers or OS-signed files inside `%WINDIR%` only.
                if matches!(window.target, LearningTarget::SystemOnly)
                    && !is_system_only_eligible(
                        object_type,
                        location,
                        path_str.as_deref(),
                        publisher.as_deref(),
                    )
                {
                    if learning.status == LearningStatus::Learned {
                        set.audit_overrides.push(AuditOverride {
                            device_id: event.host.id,
                            path: path_str.clone(),
                            sha256: sha,
                            agent_status: agent_status_label,
                            server_status: "not_learned:target_mismatch".to_owned(),
                            detail: "SystemOnly target accepts drivers and OS-vendor-signed OS files only."
                                .to_owned(),
                        });
                    }
                    set.not_learned.push(NotLearnedRecord {
                        window_id: window.id,
                        sha256: sha,
                        path: path_str,
                        object_type: file.object_type,
                        device_id: event.host.id,
                        user_sid,
                        publisher,
                        reason: "target_mismatch".to_owned(),
                        location: location.as_str().to_owned(),
                        ancestry,
                        written_by_window_process: learning.written_by_window_process,
                        count: learning.count.get(),
                        first_seen: learning.first_seen,
                    });
                    continue;
                }

                // Defence-in-depth: denied-location exceptions NEVER allow path rules.
                let effective_how = if exception.is_some() {
                    LearnAs::HashOrPublisher
                } else {
                    how
                };
                let server_status_label = format!("learned:{}", effective_how.as_str());
                if learning.status != LearningStatus::Learned
                    || learning.learn_as.as_ref().map(|t| t.as_str())
                        != Some(effective_how.as_str())
                {
                    set.audit_overrides.push(AuditOverride {
                        device_id: event.host.id,
                        path: path_str.clone(),
                        sha256: sha,
                        agent_status: agent_status_label,
                        server_status: server_status_label,
                        detail: match exception {
                            Some(exc) => format!(
                                "Server applied opted-in denied-location exception ({}) as hash_or_publisher, flagged for review.",
                                exc.as_str()
                            ),
                            None => format!(
                                "Server audit re-evaluation adjusted learning classification to {}.",
                                effective_how.as_str()
                            ),
                        },
                    });
                }

                let catalogue_entry_id =
                    if exception == Some(DeniedLocationException::CatalogueEntry) {
                        matched_catalogue_id
                    } else {
                        None
                    };

                set.learned.push(LearnedRecord {
                    sha256: sha,
                    path: path_str,
                    object_type: file.object_type,
                    device_id: event.host.id,
                    hostname,
                    user_sid,
                    publisher,
                    learn_as: effective_how,
                    location: location.as_str().to_owned(),
                    ancestry,
                    written_by_window_process: learning.written_by_window_process,
                    denied_location_exception: exception,
                    catalogue_entry_id,
                    flagged_for_review: exception.is_some(),
                    count: learning.count.get(),
                    first_seen: learning.first_seen,
                });
            }
        }
    }

    set
}

/// Builds the complete end-of-window [`LearningReport`] for `window`, feeding
/// captured evidence directly into [`crate::recommend::recommend`] (#70, #74).
#[must_use]
pub fn build_learning_report<R: FileRepository>(
    window: &LearningWindow,
    inputs: &EvaluationInputs<'_, R>,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> LearningReport {
    let set = evaluate_window(window, inputs);

    let mut counts_by_location: BTreeMap<String, u64> = BTreeMap::new();
    let mut publisher_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut not_learned_by_reason: BTreeMap<String, u64> = BTreeMap::new();
    let mut written_count: u64 = 0;
    let mut flagged_items = Vec::new();
    let mut flagged_hashes: BTreeSet<Sha256Hex> = BTreeSet::new();
    let mut no_path_hashes: BTreeSet<Sha256Hex> = BTreeSet::new();

    for item in &set.learned {
        *counts_by_location.entry(item.location.clone()).or_default() += 1;
        if let Some(pub_name) = &item.publisher {
            *publisher_counts.entry(pub_name.clone()).or_default() += 1;
        }
        if item.written_by_window_process {
            written_count = written_count.saturating_add(1);
        }
        if item.learn_as == LearnAs::HashOrPublisher
            && let Some(sha) = item.sha256
        {
            no_path_hashes.insert(sha);
        }
        if let Some(exc) = item.denied_location_exception {
            if let Some(sha) = item.sha256 {
                flagged_hashes.insert(sha);
                no_path_hashes.insert(sha);
            }
            flagged_items.push(FlaggedReviewItem {
                sha256: item.sha256,
                path: item.path.clone(),
                location: item.location.clone(),
                exception: exc,
                catalogue_entry_id: item.catalogue_entry_id.clone(),
                publisher: item.publisher.clone(),
                learn_as: LearnAs::HashOrPublisher,
                note: format!(
                    "Learned from denied location `{}` via opted-in `{}` exception; strictly hash or publisher rule only (path rules forbidden). Review required.",
                    item.location,
                    exc.as_str()
                ),
            });
        }
    }
    for item in &set.not_learned {
        *counts_by_location.entry(item.location.clone()).or_default() += 1;
        *not_learned_by_reason
            .entry(item.reason.clone())
            .or_default() += 1;
        if item.written_by_window_process {
            written_count = written_count.saturating_add(1);
        }
    }

    let mut top_publishers: Vec<PublisherCount> = publisher_counts
        .into_iter()
        .map(|(publisher, count)| PublisherCount { publisher, count })
        .collect();
    top_publishers.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.publisher.cmp(&b.publisher))
    });
    top_publishers.truncate(MAX_TOP_PUBLISHERS);

    // Build Evidence for `palisade_server::recommend` from learned records.
    let mut evidence = Evidence::default();
    for item in &set.learned {
        let Some(sha) = item.sha256 else {
            continue;
        };
        if let Some(identity) = inputs.repo.identity(window.tenant_id, &sha) {
            evidence.add_identity(sha, &identity.content);
        } else {
            let (kind, script_kind) = object_type_to_file_kind(item.object_type);
            evidence.files.entry(sha).or_insert_with(|| FileFacts {
                sha256: Some(sha),
                kind: Some(kind),
                script_kind,
                publisher: item.publisher.clone(),
                ..FileFacts::default()
            });
        }
        // Only mark user_writable = Some(false) and fixed_volume = Some(true)
        // when the server verified `LearnAs::PathPublisherOrHash`; otherwise
        // force user_writable = Some(true) so path rules are never proposed.
        let (fixed_volume, user_writable) = if item.learn_as == LearnAs::PathPublisherOrHash {
            (Some(true), Some(false))
        } else {
            (Some(true), Some(true))
        };
        evidence.add_sighting(
            sha,
            Sighting {
                device: item.device_id,
                path: item.path.clone(),
                user_writable,
                fixed_volume,
                first_seen: Some(item.first_seen),
            },
        );
    }

    // Form target applications from the learned set.
    let target_apps = build_target_applications(
        window,
        &set.learned,
        inputs.devices,
        inputs.existing_applications,
        now,
        new_id,
    );
    let discovered_applications: Vec<DiscoveredApplication> = target_apps
        .iter()
        .map(|a| DiscoveredApplication {
            id: a.id,
            name: a.name.clone(),
            target_kind: window.target.kind_str().to_owned(),
            member_count: a.members.len(),
            members: a.members.iter().map(|m| m.sha256).collect(),
        })
        .collect();

    // Configure recommendation engine based on `generation_style`.
    let allowed_identities: BTreeSet<Identity> = match window.learning_scope.generation_style {
        GenerationStyle::HashesOnly => BTreeSet::from([Identity::Hash]),
        GenerationStyle::RecommendedRules => Identity::ALL.into_iter().collect(),
    };
    let cfg = RecommendConfig {
        min_devices: 1,
        min_executions: 1,
        selected: None,
        allowed: allowed_identities,
        preference: match window.learning_scope.generation_style {
            GenerationStyle::HashesOnly => Preference::Strongest,
            GenerationStyle::RecommendedRules => Preference::UpdateTolerant,
        },
        ..RecommendConfig::default()
    };

    let mut recommendations = recommend::recommend(
        &evidence,
        &target_apps,
        inputs.current_policy,
        &cfg,
        now,
        new_id,
    );

    // Annotate recommendations with curated catalogue context (#78).
    if let Some(catalogue) = inputs.catalogue {
        let matching = crate::catalogue::match_with_weight(
            catalogue,
            &target_apps,
            &evidence,
            BusinessWeight::default(),
        );
        crate::catalogue::annotate(&mut recommendations, &matching);
    }

    // Defence-in-depth: strip any `Identity::Path` proposal covering a
    // non-path-eligible file and add an explicit review risk note for every
    // recommendation that includes a denied-location-exempted file.
    for rec in &mut recommendations.recommendations {
        let has_no_path = rec
            .evidence
            .files
            .iter()
            .any(|sha| no_path_hashes.contains(sha));
        if has_no_path {
            rec.alternatives.retain(|p| p.identity != Identity::Path);
            if rec.chosen.identity == Identity::Path
                && let Some(pos) = rec
                    .alternatives
                    .iter()
                    .position(|p| p.identity != Identity::Path)
            {
                let replacement = rec.alternatives.remove(pos);
                rec.chosen = replacement;
            }
        }
        let exempted_files: Vec<Sha256Hex> = rec
            .evidence
            .files
            .iter()
            .copied()
            .filter(|sha| flagged_hashes.contains(sha))
            .collect();
        if !exempted_files.is_empty() {
            rec.chosen.risks.push(Risk {
                code: "denied_location_exception",
                note: format!(
                    "Covers {} file(s) learned from a denied location via an explicit exception; path rules are forbidden and administrator review is required.",
                    exempted_files.len()
                ),
            });
        }
    }

    let learned_count = u64::try_from(set.learned.len()).unwrap_or(u64::MAX);
    let not_learned_count = u64::try_from(set.not_learned.len()).unwrap_or(u64::MAX);
    let flagged_for_review_count = u64::try_from(flagged_items.len()).unwrap_or(u64::MAX);

    LearningReport {
        window_id: window.id,
        tenant_id: window.tenant_id,
        target: window.target.clone(),
        status: window.status,
        generated_at: now,
        total_items: learned_count.saturating_add(not_learned_count),
        learned_count,
        not_learned_count,
        written_by_window_process_count: written_count,
        flagged_for_review_count,
        counts_by_location,
        top_publishers,
        discovered_applications,
        not_learned_by_reason,
        learned: set.learned,
        not_learned: set.not_learned,
        flagged_items,
        audit_overrides: set.audit_overrides,
        recommendations,
        recommendations_link: format!("/api/v1/learning/windows/{}/report", window.id),
    }
}

fn build_target_applications(
    window: &LearningWindow,
    learned: &[LearnedRecord],
    devices: &BTreeMap<HostId, DeviceMeta>,
    existing_apps: &[Application],
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Vec<Application> {
    let date_label = format_iso_date(now);

    match &window.target {
        LearningTarget::NewApplication { name, .. } => {
            let members = dedup_members(learned);
            if members.is_empty() {
                return Vec::new();
            }
            vec![make_learning_app(
                new_id(),
                name.clone(),
                true,
                members,
                learned,
                vec![format!("learning:{}", window.id)],
            )]
        }
        LearningTarget::ExistingApplication { app_id } => {
            let members = dedup_members(learned);
            if members.is_empty() {
                return Vec::new();
            }
            if let Some(existing) = existing_apps.iter().find(|a| a.id == *app_id) {
                let mut merged = existing.clone();
                merged.source = Source::Learning;
                for m in members {
                    if !merged.members.iter().any(|x| x.sha256 == m.sha256) {
                        merged.members.push(m);
                    }
                }
                merged.refresh_confidence();
                vec![merged]
            } else {
                vec![make_learning_app(
                    *app_id,
                    format!("Application {app_id}"),
                    false,
                    members,
                    learned,
                    vec![format!("learning:{}", window.id)],
                )]
            }
        }
        LearningTarget::AutoPerDevice => {
            let mut by_device: BTreeMap<HostId, Vec<&LearnedRecord>> = BTreeMap::new();
            for item in learned {
                by_device.entry(item.device_id).or_default().push(item);
            }
            let mut apps = Vec::new();
            for (device_id, records) in by_device {
                let owned: Vec<LearnedRecord> = records.iter().copied().cloned().collect();
                let members = dedup_members(&owned);
                if members.is_empty() {
                    continue;
                }
                let hostname = devices
                    .get(&device_id)
                    .map(|m| m.hostname.clone())
                    .or_else(|| records.iter().find_map(|r| r.hostname.clone()))
                    .unwrap_or_else(|| device_id.0.to_string());
                let name = format!("{hostname}/Learned-{date_label}");
                apps.push(make_learning_app(
                    new_id(),
                    name,
                    true,
                    members,
                    &owned,
                    vec![format!("learning:{}:device:{}", window.id, device_id.0)],
                ));
            }
            apps
        }
        LearningTarget::AutoPerGroup => {
            let mut by_group: BTreeMap<Option<Uuid7>, Vec<&LearnedRecord>> = BTreeMap::new();
            for item in learned {
                let gid = devices
                    .get(&item.device_id)
                    .and_then(|m| m.group_id)
                    .or_else(|| window.scope.group_id());
                by_group.entry(gid).or_default().push(item);
            }
            let mut apps = Vec::new();
            for (group_id, records) in by_group {
                let owned: Vec<LearnedRecord> = records.iter().copied().cloned().collect();
                let members = dedup_members(&owned);
                if members.is_empty() {
                    continue;
                }
                let group_label =
                    group_id.map_or_else(|| "default".to_owned(), |g| format!("group-{g}"));
                let name = format!("{group_label}/Learned-{date_label}");
                apps.push(make_learning_app(
                    new_id(),
                    name,
                    true,
                    members,
                    &owned,
                    vec![format!("learning:{}:{group_label}", window.id)],
                ));
            }
            apps
        }
        LearningTarget::SystemOnly => {
            let members = dedup_members(learned);
            if members.is_empty() {
                return Vec::new();
            }
            vec![make_learning_app(
                new_id(),
                format!("System Files/Learned-{date_label}"),
                true,
                members,
                learned,
                vec![format!("learning:{}:system_only", window.id)],
            )]
        }
    }
}

fn dedup_members(records: &[LearnedRecord]) -> Vec<Member> {
    let mut by_hash: BTreeMap<Sha256Hex, Member> = BTreeMap::new();
    for item in records {
        let Some(sha256) = item.sha256 else {
            continue;
        };
        by_hash.entry(sha256).or_insert_with(|| Member {
            sha256,
            role: role_for_object_type(item.object_type),
            confidence: 100,
            version: None,
            pinned: true,
        });
    }
    by_hash.into_values().collect()
}

fn make_learning_app(
    id: Uuid7,
    name: String,
    custom_name: bool,
    members: Vec<Member>,
    records: &[LearnedRecord],
    keys: Vec<String>,
) -> Application {
    let publishers: Vec<String> = records
        .iter()
        .filter_map(|r| r.publisher.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let devices: BTreeSet<HostId> = records.iter().map(|r| r.device_id).collect();
    let users: BTreeSet<&str> = records
        .iter()
        .filter_map(|r| r.user_sid.as_deref())
        .collect();
    let first_seen = records.iter().map(|r| r.first_seen).min();
    let last_seen = records.iter().map(|r| r.first_seen).max();
    let vendor = publishers.first().cloned();
    Application {
        id,
        keys,
        name,
        custom_name,
        vendor,
        version_range: None,
        members,
        publishers,
        install_locations: Vec::new(),
        product_codes: Vec::new(),
        pfns: Vec::new(),
        source: Source::Learning,
        confidence: 100,
        shared_component: false,
        first_seen,
        last_active: last_seen,
        last_seen,
        device_count: u32::try_from(devices.len()).unwrap_or(u32::MAX),
        user_count: u32::try_from(users.len()).unwrap_or(u32::MAX),
        tags: vec!["learned".to_owned()],
        category: None,
        excluded: Vec::new(),
    }
}

fn role_for_object_type(obj: Option<ObjectType>) -> Role {
    match obj {
        Some(ObjectType::Library) => Role::Dll,
        Some(ObjectType::Driver) => Role::Driver,
        Some(ObjectType::Installer) => Role::Installer,
        Some(ObjectType::PackagedApp) => Role::Package,
        Some(ObjectType::Script(_)) => Role::Script,
        _ => Role::Exe,
    }
}

fn object_type_to_file_kind(obj: Option<ObjectType>) -> (FileKind, Option<String>) {
    match obj {
        Some(ObjectType::Library) => (FileKind::Dll, None),
        Some(ObjectType::Driver) => (FileKind::Driver, None),
        Some(ObjectType::Installer) => (FileKind::Installer, None),
        Some(ObjectType::PackagedApp) => (FileKind::Package, None),
        Some(ObjectType::Script(kind)) => (FileKind::Script, Some(kind.as_str().to_owned())),
        _ => (FileKind::Exe, None),
    }
}

fn assess(
    scope: &CompiledScope,
    candidate: &Candidate<'_>,
    exceptions: &DeniedLocationExceptions,
) -> Assessment {
    if scope.capture_modules()
        && candidate.object_type == ObjectType::Library
        && candidate.ancestors.is_some_and(|a| !a.is_empty())
    {
        scope.place_with_exceptions(candidate, exceptions)
    } else {
        scope.assess_with_exceptions(candidate, exceptions)
    }
}

fn reconstruct_object_facts(
    path: Option<&str>,
    file: &palisade_proto::events::File,
    repo_facts: Option<&FileFacts>,
) -> ObjectFacts {
    let mut facts = repo_facts
        .map(|f| recommend::draft::object_facts(f, None))
        .unwrap_or_default();
    if let Some(path_str) = path {
        let mut p = PathFact::new(path_str, &VolumeMap::new());
        p.user_writable = file.user_writable_location;
        p.volume = file.device_type.map(|d| match d {
            DeviceType::Fixed | DeviceType::Virtual => VolumeKind::Fixed,
            DeviceType::Removable => VolumeKind::Removable,
            DeviceType::Cdrom => VolumeKind::Optical,
            DeviceType::Network => VolumeKind::Network,
        });
        facts.path = Some(p);
    }
    if let Some(sha) = file.hashes.sha256 {
        facts.set(Field::HashSha256, sha.to_string());
    }
    facts
}

/// Derives per-user variables when `path` lies inside a standard Windows
/// `X:\Users\<name>\...` profile so server-side audit re-evaluation accurately
/// distinguishes `Downloads`, `Temp`, and `%LOCALAPPDATA%\Programs` on
/// uploaded events.
fn variables_for_path(base: &PathVariables, path: Option<&str>) -> PathVariables {
    let mut vars = base.clone();
    let Some(path) = path else {
        return vars;
    };
    let parts: Vec<&str> = path.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
    if parts.len() >= 3
        && parts[0].ends_with(':')
        && parts[1].eq_ignore_ascii_case("Users")
        && !parts[2].eq_ignore_ascii_case("Public")
    {
        let profile = format!("{}\\Users\\{}", parts[0], parts[2]);
        let local = format!("{profile}\\AppData\\Local");
        let roaming = format!("{profile}\\AppData\\Roaming");
        let temp = format!("{local}\\Temp");
        vars.set(PathVariable::UserProfile, &[profile.as_str()]);
        vars.set(PathVariable::LocalAppData, &[local.as_str()]);
        vars.set(PathVariable::AppData, &[roaming.as_str()]);
        vars.set(PathVariable::Temp, &[temp.as_str(), r"C:\Windows\Temp"]);
    }
    vars
}

fn is_explicitly_denied(
    evaluator: &Evaluator<'_>,
    candidate: &Candidate<'_>,
    event: &Event,
    at: Timestamp,
) -> bool {
    let mut context = EvaluationContext::default();
    context.scope.device_id = Some(event.host.id.0);
    context.scope.time = Some(palisade_policy::scope::TrustedTime {
        unix_secs: at.unix_micros().div_euclid(1_000_000),
        trusted: event.clock_synced,
    });
    context.device.hostname = event.host.name.as_ref().map(|n| n.as_str().to_owned());
    if let Some(sid) = candidate.user_sid {
        context.user.sid = Some(sid.to_owned());
        context.scope.process_token =
            Some(palisade_policy::scope::Token::new().with_user(Some(sid), None));
    }
    let ancestors = candidate.ancestors.unwrap_or_default();
    for (source, target) in ancestors.iter().zip([
        &mut context.process.parent,
        &mut context.process.grandparent,
    ]) {
        target.path = Some(source.clone());
        target.file_name = source.rsplit(['/', '\\']).next().map(str::to_owned);
    }
    let subject = PolicySubject {
        object_type: candidate.object_type,
        facts: candidate.facts,
        variables: candidate.variables,
        context: &context,
    };
    let decision = evaluator.evaluate(&subject, TraceId([0; 16]));
    matches!(decision.outcome(), PolicyOutcome::Blocked) && decision.matched_rule().is_some()
}

fn is_system_only_eligible(
    object_type: ObjectType,
    location: Location,
    path: Option<&str>,
    publisher: Option<&str>,
) -> bool {
    if object_type == ObjectType::Driver {
        return true;
    }
    let in_windows_dir = path.is_some_and(|p| {
        let lower = p.to_ascii_lowercase();
        lower.contains(r"\windows\")
    });
    let os_signed = publisher.is_some_and(|p| p.to_ascii_lowercase().contains("windows"));
    in_windows_dir
        && os_signed
        && matches!(location, Location::Protected | Location::ProtectedWritable)
}

/// Formats `ts` as `YYYY-MM-DD` (UTC) for `AutoPerDevice` / `AutoPerGroup`
/// application names (`$hostname/Learned-<date>`).
fn format_iso_date(ts: Timestamp) -> String {
    let secs = ts.unix_micros().div_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// Standard Windows machine-wide [`PathVariables`] used as the server default
/// when evaluating uploaded learning events.
#[must_use]
pub fn default_windows_variables() -> PathVariables {
    PathVariables::new()
        .with(PathVariable::Windir, &[r"C:\Windows"])
        .with(PathVariable::System32, &[r"C:\Windows\System32"])
        .with(
            PathVariable::ProgramFiles,
            &[r"C:\Program Files", r"C:\Program Files (x86)"],
        )
        .with(PathVariable::ProgramData, &[r"C:\ProgramData"])
        .with(PathVariable::OsDrive, &[r"C:"])
        .with(PathVariable::Public, &[r"C:\Users\Public"])
        .with(PathVariable::UserProfile, &[r"C:\Users\Default"])
        .with(
            PathVariable::LocalAppData,
            &[r"C:\Users\Default\AppData\Local"],
        )
        .with(
            PathVariable::AppData,
            &[r"C:\Users\Default\AppData\Roaming"],
        )
        .with(PathVariable::Temp, &[r"C:\Windows\Temp"])
}
