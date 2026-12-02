//! Interactive policy tester engine and simulated-deny event projection (#71).
//!
//! Evaluates selected recorded events, file hashes, or file paths against a
//! published policy or draft candidate through the E02 evaluator, returning
//! full [`Trace`] records, rendered explanations, simulated-deny metadata
//! (`simulated`, `decision_trace_ref`, `rule_ids`, `mode_source`), and
//! [`UnsimulatableRule`] fidelity warnings.

use palisade_policy::decision::Outcome;
use palisade_policy::model::PolicyDocument;
use palisade_policy::scope::{NoLibrary, ScopeLibrary};
use palisade_policy::trace::simulate::{
    Candidate, Change, FactsSnapshot, FidelityAccumulator, FidelityIndex, SimDecision, Simulator,
    UnsimulatableRule, mode_source_of, trace_id,
};
use palisade_policy::trace::{
    Catalog, Trace, TraceLevel, TraceOptions, Verbosity, explain, render_text,
};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::Event;
use serde::Serialize;

use super::{AnalysisError, classify, item_key, publisher, replay};

/// Maximum number of items evaluated in a single interactive policy test call.
pub const MAX_TEST_ITEMS: usize = 1_000;

/// How an interactive policy test input was supplied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestInputKind {
    /// A recorded canonical event (selected by ID or provided inline).
    Event,
    /// A file SHA-256 digest probe.
    Hash,
    /// A file path probe.
    Path,
}

/// One normalized input item to evaluate in [`evaluate_items`].
#[derive(Clone, Debug)]
pub struct TestItem {
    /// Whether this item came from a recorded event, hash, or path.
    pub kind: TestInputKind,
    /// Original selector value (event ID, SHA-256 hex, or file path).
    pub input_ref: String,
    /// Simulator snapshot for this item.
    pub snapshot: FactsSnapshot,
}

/// Evaluation result for a single policy-test item, with full decision trace
/// and fidelity warnings.
#[derive(Clone, Debug, Serialize)]
pub struct PolicyTestItemResult {
    /// Input source kind.
    pub input_kind: TestInputKind,
    /// Original selector value (event ID, hash, or path).
    pub input_ref: String,
    /// Snapshot event identifier used for trace derivation.
    pub event_id: String,
    /// Object class evaluated.
    pub object_type: String,
    /// Whether enforce mode would block this item while the effective mode lets
    /// it run (`allowed_audit` would-block).
    pub simulated: bool,
    /// Deterministic decision trace reference (32-hex trace ID).
    pub decision_trace_ref: String,
    /// Deciding rule IDs (empty for implicit deny).
    pub rule_ids: Vec<String>,
    /// Source that determined the effective enforcement mode.
    pub mode_source: String,
    /// Decision summary under the primary policy.
    pub decision: SimDecision,
    /// Full structured decision trace (`TraceLevel::Full`).
    pub trace: Trace,
    /// Human-readable explanation rendered from `trace`.
    pub explanation: String,
    /// Decision summary under the optional candidate policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<SimDecision>,
    /// How the decision changed between the primary and candidate policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
    /// Policy rules that relied on runtime facts absent from this item.
    pub unsimulatable_rules: Vec<UnsimulatableRule>,
}

/// Complete response from an interactive policy test run.
#[derive(Clone, Debug, Serialize)]
pub struct PolicyTestResponse {
    /// Primary policy `(id, revision)`.
    pub policy: (String, u64),
    /// Optional candidate policy `(id, revision)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_policy: Option<(String, u64)>,
    /// Per-item decisions, traces, and warnings, in request order.
    pub results: Vec<PolicyTestItemResult>,
    /// Aggregated `unsimulatable` rule warnings across all tested items.
    pub unsimulatable_rules: Vec<UnsimulatableRule>,
}

/// Evaluates `items` against `policy` (and an optional `candidate` draft)
/// using the E02 evaluator, returning full decision traces and unsimulatable
/// rule warnings.
///
/// # Errors
///
/// Returns [`AnalysisError::Params`] if `items` is empty or exceeds
/// [`MAX_TEST_ITEMS`], or [`AnalysisError::Policy`] if the policy, candidate,
/// or any snapshot input cannot be compiled or evaluated.
pub fn evaluate_items(
    policy: &ValidatedPolicy,
    library: Option<&dyn ScopeLibrary>,
    candidate: Option<&PolicyDocument>,
    items: &[TestItem],
) -> Result<PolicyTestResponse, AnalysisError> {
    if items.is_empty() {
        return Err(AnalysisError::Params(
            "supply at least one event_id, event, hash, or path to test".to_owned(),
        ));
    }
    if items.len() > MAX_TEST_ITEMS {
        return Err(AnalysisError::Params(format!(
            "{} items exceeds the maximum of {MAX_TEST_ITEMS} per policy test",
            items.len()
        )));
    }
    let library = library.unwrap_or(&NoLibrary);
    let sim = Simulator::with_library(policy, library)
        .map_err(|e| AnalysisError::Policy(format!("the policy does not compile: {e:?}")))?;
    let candidate_policy = candidate
        .map(|doc| Candidate::Document(Box::new(doc.clone())).resolve(policy))
        .transpose()
        .map_err(|e| AnalysisError::Policy(format!("the candidate cannot be used: {e}")))?;
    let candidate_sim = candidate_policy
        .as_ref()
        .map(|p| Simulator::with_library(p, library))
        .transpose()
        .map_err(|e| AnalysisError::Policy(format!("the candidate cannot be used: {e:?}")))?;

    let fidelity = FidelityIndex::new(policy);
    let mut fidelity_acc = FidelityAccumulator::default();
    let trace_opts = TraceOptions::at(TraceLevel::Full);
    let catalog = Catalog::english();

    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let trace = sim
            .trace(&item.snapshot, &trace_opts)
            .map_err(|e| AnalysisError::Policy(format!("item {}: {e}", item.input_ref)))?;
        let decision_ref = trace.decision.as_ref();
        let decision = SimDecision::of(decision_ref);
        let simulated = decision_ref
            .is_some_and(|d| d.outcome() == Outcome::AllowedAudit && d.would_have_been().stops());
        let decision_trace_ref = trace.trace_id.to_string();
        let rule_ids: Vec<String> = decision_ref
            .and_then(|d| d.matched_rule())
            .map(|r| r.rule_id.to_string())
            .into_iter()
            .collect();
        let mode_source = mode_source_of(policy, &item.snapshot, decision_ref).to_owned();
        let explanation = render_text(&explain(&trace, Verbosity::Normal), &catalog);
        let item_unsimulatable = fidelity.check_with_trace(&item.snapshot, &trace);
        fidelity_acc.merge_rules(&fidelity, &item_unsimulatable);

        let (cand_decision, change) = if let Some(csim) = &candidate_sim {
            let batch = csim
                .replay_batch(std::slice::from_ref(&item.snapshot), None)
                .map_err(|e| AnalysisError::Policy(format!("item {}: {e}", item.input_ref)))?;
            let cand_res = batch
                .into_iter()
                .next()
                .ok_or_else(|| {
                    AnalysisError::Policy("candidate evaluation returned no result".to_owned())
                })?
                .map_err(|e| AnalysisError::Policy(format!("item {}: {e}", item.input_ref)))?;
            let cd = SimDecision::of(cand_res.current.as_ref());
            let ch = decision.change_to(&cd);
            (Some(cd), Some(ch))
        } else {
            (None, None)
        };

        results.push(PolicyTestItemResult {
            input_kind: item.kind,
            input_ref: item.input_ref.clone(),
            event_id: item.snapshot.event_id.clone(),
            object_type: item.snapshot.object_type.to_string(),
            simulated,
            decision_trace_ref,
            rule_ids,
            mode_source,
            decision,
            trace,
            explanation,
            candidate: cand_decision,
            change,
            unsimulatable_rules: item_unsimulatable,
        });
    }

    let doc = &policy.document().policy;
    Ok(PolicyTestResponse {
        policy: (doc.id.to_string(), doc.revision),
        candidate_policy: candidate_policy.as_ref().map(|p| {
            (
                p.document().policy.id.to_string(),
                p.document().policy.revision,
            )
        }),
        results,
        unsimulatable_rules: fidelity_acc.finish(&fidelity),
    })
}

/// One event record returned by event queries (`GET /dev/v1/events`), carrying
/// simulated-deny metadata (`simulated`, `decision_trace_ref`, `rule_ids`, and
/// `mode_source`) (#71).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SimulatedEventRecord {
    /// Event identifier.
    pub event_id: String,
    /// Reporting device identifier.
    pub device_id: String,
    /// Canonical event type (`exec.decision`, etc.).
    pub event_type: String,
    /// Event timestamp in Unix seconds.
    pub timestamp: i64,
    /// Recorded event outcome.
    pub outcome: String,
    /// Recorded enforcement mode, if present.
    pub mode: Option<String>,
    /// Object class for file decisions.
    pub object_type: Option<String>,
    /// Best item identity (`sha256:...` or `path:...`).
    pub item_key: Option<String>,
    /// Representative path, if present.
    pub path: Option<String>,
    /// SHA-256 digest, if present.
    pub sha256: Option<String>,
    /// Publisher name, if verified or recorded.
    pub publisher: Option<String>,
    /// `true` when enforce mode would block this event while the active mode
    /// allowed it to run (simulated deny / would-block).
    pub simulated: bool,
    /// Deterministic decision trace reference for replayable decision events.
    pub decision_trace_ref: Option<String>,
    /// Deciding rule IDs associated with this event.
    pub rule_ids: Vec<String>,
    /// Source of the effective enforcement mode.
    pub mode_source: Option<String>,
}

/// Projects a canonical [`Event`] into a [`SimulatedEventRecord`], replaying
/// through `sim` when a published policy is available.
#[must_use]
pub fn project_event(
    event: &Event,
    published: Option<(&ValidatedPolicy, &Simulator<'_>)>,
) -> SimulatedEventRecord {
    let outcome = enum_name(&event.outcome);
    let mode = event.mode.as_ref().map(enum_name);
    let sha256 = event
        .file
        .as_ref()
        .and_then(|f| f.hashes.sha256.as_ref())
        .map(ToString::to_string);
    let path = event
        .file
        .as_ref()
        .and_then(|f| f.path_normalised.as_ref().or(f.path.as_ref()))
        .map(|p| p.as_str().to_owned());

    let snapshot = replay::snapshot(event);
    let (simulated, decision_trace_ref, rule_ids, mode_source, object_type, key, pub_name) =
        if let Some(ref snap) = snapshot {
            let key = Some(item_key(snap));
            let obj = Some(snap.object_type.to_string());
            let pub_name = publisher(snap);
            if let Some((policy, sim)) = published
                && let Ok(batch) = sim.replay_batch(std::slice::from_ref(snap), None)
                && let Some(Ok(res)) = batch.into_iter().next()
            {
                let d = res.current.as_ref();
                let (would, _blocked) = classify(d);
                let trace_ref = d
                    .map(|dec| dec.trace_id().to_string())
                    .unwrap_or_else(|| trace_id(&snap.event_id).to_string());
                let rules: Vec<String> = d
                    .and_then(|dec| dec.matched_rule())
                    .map(|r| r.rule_id.to_string())
                    .into_iter()
                    .collect();
                let source = mode_source_of(policy, snap, d).to_owned();
                (
                    would,
                    Some(trace_ref),
                    rules,
                    Some(source),
                    obj,
                    key,
                    pub_name,
                )
            } else {
                let simulated = event.outcome == palisade_proto::events::Outcome::Audited;
                let trace_ref = Some(trace_id(&snap.event_id).to_string());
                let rules: Vec<String> = event
                    .policy
                    .as_ref()
                    .and_then(|p| p.rule_id)
                    .map(|id| id.to_string())
                    .into_iter()
                    .collect();
                let source = if event.mode.is_some() {
                    Some("device_mode".to_owned())
                } else {
                    Some("policy_mode".to_owned())
                };
                (simulated, trace_ref, rules, source, obj, key, pub_name)
            }
        } else {
            let simulated = event.outcome == palisade_proto::events::Outcome::Audited;
            let rules: Vec<String> = event
                .policy
                .as_ref()
                .and_then(|p| p.rule_id)
                .map(|id| id.to_string())
                .into_iter()
                .collect();
            (simulated, None, rules, None, None, None, None)
        };

    SimulatedEventRecord {
        event_id: event.event_id.to_string(),
        device_id: event.host.id.0.to_string(),
        event_type: event.event_type.to_string(),
        timestamp: replay::event_secs(event),
        outcome,
        mode,
        object_type,
        item_key: key,
        path,
        sha256,
        publisher: pub_name,
        simulated,
        decision_trace_ref,
        rule_ids,
        mode_source,
    }
}

fn enum_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}
