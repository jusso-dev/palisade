//! Per-script-type audit readiness and delta simulation (#103).
//!
//! Aggregates recorded [`FactsSnapshot`] telemetry by script type (over a
//! configurable 1–90 day window, default 14 days), computes per-type readiness
//! scores, affected hosts/users, top processors, suggested draft allow rules,
//! and transition-gate warnings, and simulates policy-change deltas between a
//! baseline policy and a candidate policy.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::decision::Outcome;
use crate::evaluate::BuildError;
use crate::model::{Field, ObjectType, ScriptKind};
use crate::scripts::registry::ScriptTypeId;
use crate::validate::ValidatedPolicy;

use super::simulate::{FactsSnapshot, SimError, Simulator, object_key};
use super::{RuleDraft, TraceLevel, TraceOptions};

/// Default readiness lookback window in days (#103).
pub const DEFAULT_SCRIPT_READINESS_DAYS: u32 = 14;
/// Maximum readiness lookback window in days (#103).
pub const MAX_SCRIPT_READINESS_DAYS: u32 = 90;
/// Default cap on top processors listed per script type.
pub const DEFAULT_TOP_PROCESSORS: usize = 10;
/// Default cap on suggested rules listed per script type.
pub const DEFAULT_TOP_SUGGESTIONS: usize = 20;

/// Options controlling [`script_readiness`] (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptReadinessOptions {
    /// End of the readiness window, in wall-clock seconds (exclusive).
    pub until: i64,
    /// Window length in days (`1..=90`, default 14).
    pub days: u32,
    /// Would-block count at or above which `gate_warning` is raised for a script type.
    pub gate_threshold: u64,
    /// Maximum top processors to list per script type.
    pub top_processors: usize,
    /// Maximum suggested draft allow rules to list per script type.
    pub top_suggestions: usize,
}

impl ScriptReadinessOptions {
    /// Creates options with default 14-day lookback ending at `until`.
    #[must_use]
    pub const fn new(until: i64) -> Self {
        Self {
            until,
            days: DEFAULT_SCRIPT_READINESS_DAYS,
            gate_threshold: 1,
            top_processors: DEFAULT_TOP_PROCESSORS,
            top_suggestions: DEFAULT_TOP_SUGGESTIONS,
        }
    }
}

/// One script processor's would-block tally within a script type (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProcessorTally {
    /// Processor slug or image name (e.g. `powershell.exe`, `python`).
    pub processor: String,
    /// Number of would-block events attributed to this processor.
    pub would_block: u64,
}

/// One suggested draft allow rule for a recurring would-block script (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SuggestedScriptRule {
    /// Canonical object key (`sha256:...` or `path:...`).
    pub script_key: String,
    /// Script type slug.
    pub script_type: String,
    /// Observed processor, if present.
    pub processor: Option<String>,
    /// Would-block events for this script in the window.
    pub would_block_events: u64,
    /// Distinct hosts affected.
    pub hosts_affected: u64,
    /// Draft allow rule produced by the tracer, when available.
    pub recommended_rule: Option<RuleDraft>,
}

/// Readiness metrics for one script type (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptTypeReadiness {
    /// Script type slug (e.g. `powershell`, `vbscript`, `python`).
    pub script_type: String,
    /// Total evaluated events of this script type in the window.
    pub total_events: u64,
    /// Events that would be blocked if enforced (`allowed_audit` with blocking `would_have_been`).
    pub would_block_events: u64,
    /// Distinct scripts (by hash or path) with at least one would-block.
    pub distinct_scripts: u64,
    /// Distinct hosts (`device_id`) with at least one would-block.
    pub hosts_affected: u64,
    /// Distinct users (`context.user.sid` or `name`) with at least one would-block.
    pub users_affected: u64,
    /// Top processors generating would-block events, highest first.
    pub top_processors: Vec<ProcessorTally>,
    /// Suggested allow rules for the highest-impact would-block scripts.
    pub suggested_rules: Vec<SuggestedScriptRule>,
    /// Readiness score `0..=100` (`100` when zero would-blocks or 100% clean).
    pub readiness_score: u8,
    /// Whether `would_block_events >= options.gate_threshold` (transition gate warning).
    pub gate_warning: bool,
}

/// Per-script-type audit readiness report (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptReadinessReport {
    /// Evaluated window `[from, until)` in wall-clock seconds.
    pub window: (i64, i64),
    /// Clamped lookback window length in days (`1..=90`).
    pub days: u32,
    /// Total script events inside the window.
    pub events_in_window: u64,
    /// Events skipped because they were outside the window or lacked a timestamp.
    pub events_outside_window: u64,
    /// Non-script events skipped.
    pub non_script_events: u64,
    /// Readiness breakdown per observed script type, sorted by slug.
    pub by_type: Vec<ScriptTypeReadiness>,
    /// Minimum readiness score across all observed script types (`100` if none).
    pub overall_readiness_score: u8,
    /// `true` if any script type raised a transition gate warning.
    pub any_gate_warning: bool,
}

/// Per-script-type delta between a baseline policy and a candidate policy (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptTypeDelta {
    /// Script type slug.
    pub script_type: String,
    /// Total events of this script type evaluated.
    pub total_events: u64,
    /// Events that were not blocked under baseline and ARE blocked under candidate.
    pub newly_blocked: u64,
    /// Events that were blocked (or would-block) under baseline and are allowed under candidate.
    pub newly_allowed: u64,
    /// Events that became `allowed_audit` (would-block) under candidate.
    pub newly_would_block: u64,
    /// Events whose outcome did not change.
    pub unchanged: u64,
}

/// Delta simulation report comparing baseline vs candidate across script types (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScriptDeltaReport {
    /// Total script snapshots evaluated.
    pub total_script_events: u64,
    /// Per-script-type deltas, sorted by slug.
    pub by_type: Vec<ScriptTypeDelta>,
}

/// Computes per-script-type audit readiness over recorded `snapshots` (#103).
///
/// # Errors
///
/// Returns [`SimError`] if any snapshot is invalid or `policy` fails to compile.
pub fn script_readiness(
    policy: &ValidatedPolicy,
    snapshots: &[FactsSnapshot],
    options: &ScriptReadinessOptions,
) -> Result<ScriptReadinessReport, SimError> {
    super::simulate::check_snapshots(snapshots).map_err(SimError::Snapshot)?;
    let sim = Simulator::new(policy).map_err(build_err)?;

    let days = options.days.clamp(1, MAX_SCRIPT_READINESS_DAYS);
    let from = options
        .until
        .saturating_sub(i64::from(days).saturating_mul(86_400));

    let mut in_window = Vec::new();
    let mut outside_window = 0u64;
    let mut non_script = 0u64;

    for s in snapshots {
        if snapshot_script_type(s).is_none() {
            non_script += 1;
            continue;
        }
        if s.timestamp.is_some_and(|t| t >= from && t < options.until) {
            in_window.push(s.clone());
        } else {
            outside_window += 1;
        }
    }

    let decisions = sim.decide_all(&in_window).map_err(SimError::Snapshot)?;

    #[derive(Default)]
    struct ScriptObjTally {
        would_block: u64,
        hosts: BTreeSet<String>,
        processor: Option<String>,
        sample_idx: usize,
    }

    #[derive(Default)]
    struct TypeAccum {
        total: u64,
        would_block: u64,
        hosts: BTreeSet<String>,
        users: BTreeSet<String>,
        processors: BTreeMap<String, u64>,
        objects: BTreeMap<String, ScriptObjTally>,
    }

    let mut by_type_map: BTreeMap<String, TypeAccum> = BTreeMap::new();

    for (idx, (snap, dec)) in in_window.iter().zip(&decisions).enumerate() {
        let Some(stype) = snapshot_script_type(snap) else {
            continue;
        };
        let acc = by_type_map.entry(stype).or_default();
        acc.total += 1;

        let is_would_block = dec
            .as_ref()
            .is_some_and(|d| d.outcome() == Outcome::AllowedAudit && d.would_have_been().stops());
        if !is_would_block {
            continue;
        }

        acc.would_block += 1;
        let host = snap
            .device_id
            .clone()
            .unwrap_or_else(|| "(unknown)".to_owned());
        acc.hosts.insert(host.clone());
        if let Some(user) = snap
            .context
            .user_sid
            .clone()
            .or_else(|| snap.context.user_account_name.clone())
        {
            acc.users.insert(user);
        }

        let proc_name = snapshot_processor(snap);
        if let Some(ref p) = proc_name {
            *acc.processors.entry(p.clone()).or_default() += 1;
        }

        let obj_key = object_key(snap).unwrap_or_else(|| "(unknown)".to_owned());
        let obj = acc
            .objects
            .entry(obj_key)
            .or_insert_with(|| ScriptObjTally {
                would_block: 0,
                hosts: BTreeSet::new(),
                processor: proc_name.clone(),
                sample_idx: idx,
            });
        obj.would_block += 1;
        obj.hosts.insert(host);
    }

    let trace_opts = TraceOptions::at(TraceLevel::Full);

    let mut by_type = Vec::with_capacity(by_type_map.len());
    let mut overall_score = 100u8;
    let mut any_gate_warning = false;

    for (stype, acc) in by_type_map {
        let mut top_processors: Vec<ProcessorTally> = acc
            .processors
            .into_iter()
            .map(|(processor, would_block)| ProcessorTally {
                processor,
                would_block,
            })
            .collect();
        top_processors.sort_by(|a, b| {
            b.would_block
                .cmp(&a.would_block)
                .then_with(|| a.processor.cmp(&b.processor))
        });
        top_processors.truncate(options.top_processors);

        let distinct_scripts = u64::try_from(acc.objects.len()).unwrap_or(u64::MAX);
        let mut obj_list: Vec<(String, ScriptObjTally)> = acc.objects.into_iter().collect();
        obj_list.sort_by(|a, b| {
            b.1.would_block
                .cmp(&a.1.would_block)
                .then_with(|| a.0.cmp(&b.0))
        });
        obj_list.truncate(options.top_suggestions);

        let mut suggested_rules = Vec::with_capacity(obj_list.len());
        for (script_key, tally) in obj_list {
            let draft = sim
                .trace(&in_window[tally.sample_idx], &trace_opts)
                .ok()
                .and_then(|t| t.allow_suggestion);
            suggested_rules.push(SuggestedScriptRule {
                script_key,
                script_type: stype.clone(),
                processor: tally.processor,
                would_block_events: tally.would_block,
                hosts_affected: u64::try_from(tally.hosts.len()).unwrap_or(u64::MAX),
                recommended_rule: draft,
            });
        }

        let readiness_score = compute_readiness_score(acc.total, acc.would_block);
        let gate_warning = options.gate_threshold > 0 && acc.would_block >= options.gate_threshold;
        overall_score = overall_score.min(readiness_score);
        any_gate_warning |= gate_warning;

        by_type.push(ScriptTypeReadiness {
            script_type: stype,
            total_events: acc.total,
            would_block_events: acc.would_block,
            distinct_scripts,
            hosts_affected: u64::try_from(acc.hosts.len()).unwrap_or(u64::MAX),
            users_affected: u64::try_from(acc.users.len()).unwrap_or(u64::MAX),
            top_processors,
            suggested_rules,
            readiness_score,
            gate_warning,
        });
    }

    Ok(ScriptReadinessReport {
        window: (from, options.until),
        days,
        events_in_window: u64::try_from(in_window.len()).unwrap_or(u64::MAX),
        events_outside_window: outside_window,
        non_script_events: non_script,
        by_type,
        overall_readiness_score: overall_score,
        any_gate_warning,
    })
}

/// Simulates the per-script-type outcome delta between `baseline` and `candidate` (#103).
///
/// # Errors
///
/// Returns [`SimError`] if any snapshot is invalid or either policy fails to compile.
pub fn simulate_script_delta(
    baseline: &ValidatedPolicy,
    candidate: &ValidatedPolicy,
    snapshots: &[FactsSnapshot],
) -> Result<ScriptDeltaReport, SimError> {
    super::simulate::check_snapshots(snapshots).map_err(SimError::Snapshot)?;
    let base_sim = Simulator::new(baseline).map_err(build_err)?;
    let cand_sim = Simulator::new(candidate).map_err(build_err)?;

    let script_snaps: Vec<FactsSnapshot> = snapshots
        .iter()
        .filter(|s| snapshot_script_type(s).is_some())
        .cloned()
        .collect();

    let base_decisions = base_sim
        .decide_all(&script_snaps)
        .map_err(SimError::Snapshot)?;
    let cand_decisions = cand_sim
        .decide_all(&script_snaps)
        .map_err(SimError::Snapshot)?;

    let mut map: BTreeMap<String, ScriptTypeDelta> = BTreeMap::new();
    for ((snap, base_d), cand_d) in script_snaps
        .iter()
        .zip(&base_decisions)
        .zip(&cand_decisions)
    {
        let Some(stype) = snapshot_script_type(snap) else {
            continue;
        };
        let entry = map.entry(stype.clone()).or_insert_with(|| ScriptTypeDelta {
            script_type: stype,
            total_events: 0,
            newly_blocked: 0,
            newly_allowed: 0,
            newly_would_block: 0,
            unchanged: 0,
        });
        entry.total_events += 1;

        let base_out = base_d.as_ref().map(crate::decision::Decision::outcome);
        let cand_out = cand_d.as_ref().map(crate::decision::Decision::outcome);
        if base_out == cand_out {
            entry.unchanged += 1;
        } else if cand_out.is_some_and(Outcome::stops) && !base_out.is_some_and(Outcome::stops) {
            entry.newly_blocked += 1;
        } else if cand_out == Some(Outcome::AllowedAudit) && base_out != Some(Outcome::AllowedAudit)
        {
            entry.newly_would_block += 1;
        } else if matches!(cand_out, Some(Outcome::Allowed | Outcome::Ignored))
            && matches!(
                base_out,
                Some(Outcome::Blocked | Outcome::PendingUser | Outcome::AllowedAudit)
            )
        {
            entry.newly_allowed += 1;
        }
    }

    Ok(ScriptDeltaReport {
        total_script_events: u64::try_from(script_snaps.len()).unwrap_or(u64::MAX),
        by_type: map.into_values().collect(),
    })
}

fn snapshot_script_type(s: &FactsSnapshot) -> Option<String> {
    if let Some(explicit) = s.facts.values.get(&Field::ScriptType)
        && !explicit.trim().is_empty()
    {
        return Some(explicit.trim().to_ascii_lowercase());
    }
    match s.object_type {
        ObjectType::Script(kind) => Some(script_kind_to_slug(kind).to_owned()),
        ObjectType::ControlPanelApplet => Some(ScriptTypeId::CONTROL_PANEL_APPLET.to_owned()),
        ObjectType::Installer => Some(ScriptTypeId::WINDOWS_INSTALLER.to_owned()),
        ObjectType::CompiledHtml => Some(ScriptTypeId::COMPILED_HTML.to_owned()),
        ObjectType::HtmlApplication => Some(ScriptTypeId::HTML_APPLICATION.to_owned()),
        _ => None,
    }
}

fn script_kind_to_slug(kind: ScriptKind) -> &'static str {
    match kind {
        ScriptKind::Powershell => ScriptTypeId::POWERSHELL,
        ScriptKind::Batch => ScriptTypeId::BATCH,
        ScriptKind::Cmd => ScriptTypeId::COMMAND,
        ScriptKind::Vbscript => ScriptTypeId::VBSCRIPT,
        ScriptKind::Jscript => ScriptTypeId::JSCRIPT,
        ScriptKind::Wsf => ScriptTypeId::WSF,
        ScriptKind::Wsc => ScriptTypeId::WINDOWS_SCRIPT_COMPONENT,
        ScriptKind::Python => ScriptTypeId::PYTHON,
        ScriptKind::Java => ScriptTypeId::JAVA_ARCHIVE,
        ScriptKind::Reg => ScriptTypeId::REGISTRY_SCRIPT,
        ScriptKind::Other => "other",
    }
}

fn snapshot_processor(s: &FactsSnapshot) -> Option<String> {
    if let Some(proc_id) = s.facts.values.get(&Field::ScriptProcessor)
        && !proc_id.trim().is_empty()
    {
        return Some(proc_id.trim().to_ascii_lowercase());
    }
    s.context.parent_file_name.clone()
}

fn compute_readiness_score(total: u64, would_block: u64) -> u8 {
    if total == 0 || would_block == 0 {
        return 100;
    }
    let clean = total.saturating_sub(would_block);
    let pct = clean.saturating_mul(100) / total;
    u8::try_from(pct.min(100)).unwrap_or(100)
}

fn build_err(e: BuildError) -> SimError {
    SimError::Candidate(super::simulate::CandidateError::Build(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Criterion, Match, Mode, Operator};
    use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder};
    use crate::trace::simulate::{SnapshotContext, SnapshotFacts, SnapshotPath, SnapshotState};

    #[allow(clippy::too_many_arguments)]
    fn make_script_snapshot(
        event_id: &str,
        device: &str,
        user: &str,
        ts: i64,
        kind: ScriptKind,
        path: &str,
        processor: &str,
        mode: Option<Mode>,
    ) -> FactsSnapshot {
        let mut values = BTreeMap::new();
        values.insert(Field::ScriptProcessor, processor.to_owned());
        FactsSnapshot {
            event_id: event_id.to_owned(),
            device_id: Some(device.to_owned()),
            timestamp: Some(ts),
            object_type: ObjectType::Script(kind),
            facts: SnapshotFacts {
                values,
                path: Some(SnapshotPath {
                    path: path.to_owned(),
                    alias: None,
                    short_name_unresolved: false,
                    fold_unknown: false,
                    user_writable: Some(false),
                    volume: Some(crate::trace::simulate::SnapshotVolume::Fixed),
                }),
                signers: None,
            },
            variables: BTreeMap::new(),
            context: SnapshotContext {
                user_sid: Some(user.to_owned()),
                user_account_name: Some(user.to_owned()),
                ..SnapshotContext::default()
            },
            device_state: SnapshotState {
                mode,
                ..SnapshotState::default()
            },
            recorded: None,
        }
    }

    #[test]
    fn per_type_readiness_aggregates_would_blocks_and_gate_warnings() {
        let allow_ps = RuleBuilder::allow(
            1,
            Match::Criterion(Criterion::new(
                Field::PathFull,
                Operator::StartsWith,
                [r"C:\Approved"],
            )),
        )
        .object_types(&[ObjectType::Script(ScriptKind::Powershell)]);
        let mut doc = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(allow_ps))
            .build();
        doc.policy.mode = Mode::Audit;
        let policy = doc.validate().expect("valid");

        let now = 1_700_000_000i64;
        let snaps = vec![
            // Allowed PowerShell script
            make_script_snapshot(
                "e1",
                "host-a",
                "u1",
                now - 100,
                ScriptKind::Powershell,
                r"C:\Approved\ok.ps1",
                "powershell.exe",
                Some(Mode::Audit),
            ),
            // Would-block PowerShell script
            make_script_snapshot(
                "e2",
                "host-a",
                "u1",
                now - 200,
                ScriptKind::Powershell,
                r"C:\Temp\unapproved.ps1",
                "powershell.exe",
                Some(Mode::Audit),
            ),
            // Would-block VBScript on two hosts
            make_script_snapshot(
                "e3",
                "host-a",
                "u1",
                now - 300,
                ScriptKind::Vbscript,
                r"C:\Legacy\login.vbs",
                "wscript.exe",
                Some(Mode::Audit),
            ),
            make_script_snapshot(
                "e4",
                "host-b",
                "u2",
                now - 400,
                ScriptKind::Vbscript,
                r"C:\Legacy\login.vbs",
                "cscript.exe",
                Some(Mode::Audit),
            ),
            // Outside 14-day window
            make_script_snapshot(
                "e5",
                "host-c",
                "u3",
                now - 20 * 86_400,
                ScriptKind::Python,
                r"C:\Scripts\old.py",
                "python.exe",
                Some(Mode::Audit),
            ),
        ];

        let report = script_readiness(&policy, &snaps, &ScriptReadinessOptions::new(now))
            .expect("readiness ok");
        assert_eq!(report.days, 14);
        assert_eq!(report.events_in_window, 4);
        assert_eq!(report.events_outside_window, 1);
        assert!(report.any_gate_warning);
        assert_eq!(report.by_type.len(), 2);

        let ps = report
            .by_type
            .iter()
            .find(|t| t.script_type == "powershell")
            .unwrap();
        assert_eq!(ps.total_events, 2);
        assert_eq!(ps.would_block_events, 1);
        assert_eq!(ps.readiness_score, 50);
        assert!(ps.gate_warning);
        assert_eq!(ps.top_processors[0].processor, "powershell.exe");

        let vbs = report
            .by_type
            .iter()
            .find(|t| t.script_type == "vbscript")
            .unwrap();
        assert_eq!(vbs.total_events, 2);
        assert_eq!(vbs.would_block_events, 2);
        assert_eq!(vbs.distinct_scripts, 1);
        assert_eq!(vbs.hosts_affected, 2);
        assert_eq!(vbs.users_affected, 2);
        assert_eq!(vbs.readiness_score, 0);
        assert!(!vbs.suggested_rules.is_empty());
    }

    #[test]
    fn delta_simulation_reports_newly_blocked_and_newly_allowed_by_type() {
        let mut base_doc = PolicyBuilder::new().build();
        base_doc.policy.mode = Mode::Audit;
        let baseline = base_doc.validate().expect("base valid");

        let allow_vbs = RuleBuilder::allow(
            1,
            Match::Criterion(Criterion::new(
                Field::PathFull,
                Operator::StartsWith,
                [r"C:\Legacy"],
            )),
        )
        .object_types(&[ObjectType::Script(ScriptKind::Vbscript)]);
        let mut cand_doc = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(allow_vbs))
            .build();
        cand_doc.policy.mode = Mode::Enforce;
        let candidate = cand_doc.validate().expect("cand valid");

        let now = 1_700_000_000i64;
        let ps_snap = make_script_snapshot(
            "d1",
            "host-a",
            "u1",
            now - 10,
            ScriptKind::Powershell,
            r"C:\Temp\a.ps1",
            "powershell.exe",
            None,
        );
        let vbs_snap = make_script_snapshot(
            "d2",
            "host-a",
            "u1",
            now - 10,
            ScriptKind::Vbscript,
            r"C:\Legacy\ok.vbs",
            "wscript.exe",
            None,
        );

        let delta =
            simulate_script_delta(&baseline, &candidate, &[ps_snap, vbs_snap]).expect("delta ok");
        assert_eq!(delta.total_script_events, 2);

        let ps = delta
            .by_type
            .iter()
            .find(|t| t.script_type == "powershell")
            .unwrap();
        assert_eq!(ps.newly_blocked, 1);

        let vbs = delta
            .by_type
            .iter()
            .find(|t| t.script_type == "vbscript")
            .unwrap();
        assert_eq!(vbs.newly_allowed, 1);
    }
}
