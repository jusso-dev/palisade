//! Learning auto-promotion wired through the `#75` recommendation guardrails
//! (#69).
//!
//! A policy's `mode_options.learning.auto_promote` selects when learned items
//! may be automatically materialised into allow rules:
//!
//! - [`AutoPromote::Never`] (the default): auto-promotion never runs; learned
//!   recommendations wait for human review.
//! - [`AutoPromote::Daily`]: eligible recommendations run through every `#75`
//!   guardrail and lookback replay at most once per 24 hours.
//! - [`AutoPromote::OnWindowEnd`]: eligible recommendations run through every
//!   `#75` guardrail and lookback replay when the learning window ends.
//!
//! Every candidate passes through [`guard::simulate`], [`guard::check`],
//! [`review::intake`], and [`review::auto_apply`], so any rule that triggers a
//! `block` or `hold` guardrail (user-writable path, broad path, masquerade,
//! blocklist conflict, over-match, low evidence, unavailable or relaxing
//! replay, etc.) is never auto-promoted.

use std::collections::BTreeSet;

use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::{AutoPromote, PolicyDocument};
use palisade_proto::events::{Event, Sha256Hex, Timestamp, Uuid7};

use super::Recommendation;
use super::change::ChangeError;
use super::guard::{self, Destination, GuardId, Severity};
use super::review::{self, AutoApply, Checked, Intake, Item, Mode, ReviewError, Selection, store};
use crate::apps::Evidence;

/// Minimum interval between daily auto-promotion runs, in microseconds (24 h).
pub const DAILY_INTERVAL_MICROS: i64 = 86_400 * 1_000_000;

/// Event that may trigger learning auto-promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PromotionTrigger {
    /// Periodic daily promotion check.
    DailyTick,
    /// The learning window ended (`learning_ended == true`).
    WindowEnded,
}

/// Reads `mode_options.learning.auto_promote`, defaulting to
/// [`AutoPromote::Never`].
#[must_use]
pub fn policy_auto_promote(doc: &PolicyDocument) -> AutoPromote {
    doc.policy
        .mode_options
        .learning
        .as_ref()
        .map_or(AutoPromote::Never, |l| l.auto_promote)
}

/// Whether auto-promotion should run for `schedule` and `trigger` at `now`,
/// given `last_promoted_at`.
#[must_use]
pub fn should_auto_promote(
    schedule: AutoPromote,
    trigger: PromotionTrigger,
    last_promoted_at: Option<Timestamp>,
    now: Timestamp,
) -> bool {
    match schedule {
        AutoPromote::Never => false,
        AutoPromote::OnWindowEnd => matches!(trigger, PromotionTrigger::WindowEnded),
        AutoPromote::Daily => {
            matches!(trigger, PromotionTrigger::DailyTick)
                && last_promoted_at.is_none_or(|last| {
                    now.unix_micros().saturating_sub(last.unix_micros()) >= DAILY_INTERVAL_MICROS
                })
        }
    }
}

/// Inputs to one learning auto-promotion pass.
pub struct PromotionRequest<'a> {
    /// The policy document in force (its `mode_options.learning.auto_promote`
    /// controls whether promotion runs).
    pub policy: &'a PolicyDocument,
    /// Why this pass is being attempted.
    pub trigger: PromotionTrigger,
    /// When daily auto-promotion last ran, if ever.
    pub last_promoted_at: Option<Timestamp>,
    /// Current time from the server's clock.
    pub now: Timestamp,
    /// Run identifier for intake audit entries.
    pub run: Uuid7,
    /// Destination group/allowlist for promoted rules.
    pub destination: &'a Destination,
    /// Repository evidence backing the recommendations.
    pub evidence: &'a Evidence,
    /// Candidate recommendations produced from the learning window.
    pub recommendations: &'a [Recommendation],
    /// Existing review items (to honour dismissals and prior decisions).
    pub existing_items: &'a [Item],
    /// Recorded events for lookback replay (`G015` / `G016`).
    pub replay_events: &'a [Event],
    /// Tenant `#75` guardrail settings.
    pub guardrail_settings: &'a guard::Settings,
    /// Group auto-apply limits, destinations and allowed identities.
    pub auto_apply: &'a AutoApply,
    /// How many items auto-apply already promoted in the last 24 hours.
    pub applied_last_day: usize,
}

/// Details of an evaluated learning auto-promotion pass.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluatedPromotion {
    /// The policy's configured schedule.
    pub schedule: AutoPromote,
    /// Review intake output (all evaluated items and audit entries).
    pub intake: Intake,
    /// Selection outcome (`chosen` vs `skipped` with reasons).
    pub selection: Selection,
    /// The committed policy draft step when at least one safe item was
    /// promoted; `None` when every candidate was held, blocked or skipped.
    pub step: Option<store::Step>,
    /// Items with at least one `Severity::Block` guardrail finding.
    pub blocked_items: Vec<(Uuid7, Vec<GuardId>)>,
    /// Items with at least one `Severity::Hold` guardrail finding (and no
    /// `Block`).
    pub held_items: Vec<(Uuid7, Vec<GuardId>)>,
}

/// Result of [`auto_promote_learned`].
#[derive(Clone, Debug, PartialEq)]
pub enum PromotionOutcome {
    /// Auto-promotion did not run because the schedule is `never` or did not
    /// match the trigger / daily interval.
    Skipped {
        /// The policy's configured schedule.
        schedule: AutoPromote,
        /// Why promotion did not run.
        reason: &'static str,
    },
    /// Recommendations were evaluated through the `#75` guardrails and
    /// eligible safe items were materialised into a policy draft.
    Evaluated(Box<EvaluatedPromotion>),
}

/// Evaluates learned `recommendations` through the `#75` guardrails and
/// materialises safe, eligible items into a validated policy draft according
/// to `policy.policy.mode_options.learning.auto_promote` (#69, #75).
///
/// # Errors
///
/// Returns [`ReviewError`] if the base policy fails validation or the draft
/// cannot be built.
pub fn auto_promote_learned(
    req: &PromotionRequest<'_>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<PromotionOutcome, ReviewError> {
    let schedule = policy_auto_promote(req.policy);
    if !should_auto_promote(schedule, req.trigger, req.last_promoted_at, req.now) {
        let reason = match schedule {
            AutoPromote::Never => "learning.auto_promote is set to never",
            AutoPromote::Daily => "daily auto-promotion interval or trigger not met",
            AutoPromote::OnWindowEnd => "waiting for learning window end",
        };
        return Ok(PromotionOutcome::Skipped { schedule, reason });
    }

    let validated = req.policy.clone().validate().map_err(|errs| {
        ReviewError::Change(ChangeError::Invalid(
            errs.into_iter().map(|e| e.to_string()).collect(),
        ))
    })?;
    let evaluator = Evaluator::new(&validated)
        .map_err(|e| ReviewError::Change(ChangeError::Invalid(vec![e.to_string()])))?;

    let mut checked = Vec::with_capacity(req.recommendations.len());
    for rec in req.recommendations {
        let own: BTreeSet<Sha256Hex> = rec.evidence.files.iter().copied().collect();
        let simulation = if req.replay_events.is_empty() {
            None
        } else {
            guard::simulate(
                &validated,
                &rec.chosen.rules,
                &own,
                req.replay_events,
                new_id,
            )
            .ok()
        };
        let ctx = guard::Context {
            evidence: req.evidence,
            current: Some(&evaluator),
            destination: req.destination,
            simulation: simulation.as_ref(),
            catalogue: None,
            malicious_files: None,
            provenance: None,
            reference_baseline: None,
            reputation: None,
        };
        let guardrails = guard::check(rec, &ctx, req.guardrail_settings);
        checked.push(Checked {
            recommendation: rec,
            guardrails,
            simulation,
            destination: req.destination.clone(),
        });
    }

    let mut intake = review::intake(req.existing_items, &checked, req.run, req.now, new_id);

    let mut blocked_items = Vec::new();
    let mut held_items = Vec::new();
    for item in &intake.items {
        let block_ids: Vec<GuardId> = item
            .guardrails
            .iter()
            .filter(|g| g.severity == Severity::Block)
            .map(|g| g.id)
            .collect();
        if !block_ids.is_empty() {
            blocked_items.push((item.id, block_ids));
            continue;
        }
        let hold_ids: Vec<GuardId> = item
            .guardrails
            .iter()
            .filter(|g| g.severity == Severity::Hold)
            .map(|g| g.id)
            .collect();
        if !hold_ids.is_empty() {
            held_items.push((item.id, hold_ids));
        }
    }

    let mut settings = req.auto_apply.clone();
    settings.mode = Mode::AutoApply;
    let applied = review::auto_apply(
        req.policy,
        &mut intake.items,
        &settings,
        req.applied_last_day,
        req.now,
        new_id,
    )?;

    let (selection, step) = match applied {
        Some((sel, step)) => (sel, Some(step)),
        None => (
            review::auto_select(&intake.items, &settings, req.applied_last_day),
            None,
        ),
    };

    Ok(PromotionOutcome::Evaluated(Box::new(EvaluatedPromotion {
        schedule,
        intake,
        selection,
        step,
        blocked_items,
        held_items,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::fixture::{Ev, Rec, at, device, ids, sha, uuid};
    use crate::recommend::{Config, Identity, recommend};
    use palisade_policy::model::{
        Criterion, Field, LearningScope, Match, Operator, PolicyDocument, RuleId,
    };
    use serde_json::json;

    const TENANT: &str = "019a0000-0000-7000-8000-000000000001";

    fn base_policy(auto_promote: AutoPromote, denied_sha: Option<Sha256Hex>) -> PolicyDocument {
        let mut policy = json!({
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Learning Auto-Promote Test",
            "revision": 1,
            "mode": "enforce",
        });
        let mut rule_sets = Vec::new();
        if let Some(hash) = denied_sha {
            let set_id = uuid(900).to_string();
            policy["rule_sets"] = json!([set_id]);
            rule_sets.push(json!({
                "id": set_id,
                "name": "Mandatory blocklist",
                "kind": "blocklist",
                "mandatory": true,
                "rules": [{
                    "id": uuid(901).to_string(),
                    "name": "Block known bad",
                    "object_types": ["executable"],
                    "match": {"criterion": {
                        "field": "hash.sha256",
                        "operator": "equals",
                        "values": [hash.to_string()]
                    }},
                    "action": {"type": "deny"}
                }]
            }));
        }
        let mut doc = PolicyDocument::from_json(
            &json!({
                "schema_version": "1.0.0",
                "policy": policy,
                "rule_sets": rule_sets,
            })
            .to_string(),
        )
        .unwrap();
        doc.policy.mode_options.learning = Some(LearningScope {
            auto_promote,
            ..LearningScope::default()
        });
        doc
    }

    fn exec_event(n: u32, hash: &Sha256Hex, path: &str) -> Event {
        let v = json!({
            "schema_version": "1.4.0",
            "event_id": format!("019a0000-0000-7000-8000-{n:012x}"),
            "event_type": "exec.decision",
            "category": "execution",
            "action": "execute",
            "outcome": "audited",
            "mode": "audit",
            "severity": 3,
            "description": "A decision.",
            "ts": "2026-11-02T00:00:00.000000Z",
            "clock_synced": true,
            "tenant_id": TENANT,
            "host": {"id": device(1).0.to_string(), "name": "pc"},
            "seq": n,
            "prev_hash": "ab".repeat(32),
            "file": {
                "path_normalised": path,
                "device_type": "fixed",
                "user_writable_location": false,
                "hashes": {"sha256": hash.to_string()},
            },
        });
        Event::from_json(&v.to_string()).unwrap()
    }

    #[test]
    fn schedule_gates_never_daily_and_on_window_end() {
        let t0 = at(0);
        let t_half_day =
            Timestamp::from_unix_micros(t0.unix_micros() + 43_200 * 1_000_000).unwrap();
        let t_full_day =
            Timestamp::from_unix_micros(t0.unix_micros() + 86_400 * 1_000_000).unwrap();

        assert!(!should_auto_promote(
            AutoPromote::Never,
            PromotionTrigger::DailyTick,
            None,
            t0
        ));
        assert!(!should_auto_promote(
            AutoPromote::Never,
            PromotionTrigger::WindowEnded,
            None,
            t0
        ));

        assert!(!should_auto_promote(
            AutoPromote::OnWindowEnd,
            PromotionTrigger::DailyTick,
            None,
            t0
        ));
        assert!(should_auto_promote(
            AutoPromote::OnWindowEnd,
            PromotionTrigger::WindowEnded,
            None,
            t0
        ));

        assert!(should_auto_promote(
            AutoPromote::Daily,
            PromotionTrigger::DailyTick,
            None,
            t0
        ));
        assert!(!should_auto_promote(
            AutoPromote::Daily,
            PromotionTrigger::WindowEnded,
            None,
            t0
        ));
        assert!(!should_auto_promote(
            AutoPromote::Daily,
            PromotionTrigger::DailyTick,
            Some(t0),
            t_half_day
        ));
        assert!(should_auto_promote(
            AutoPromote::Daily,
            PromotionTrigger::DailyTick,
            Some(t0),
            t_full_day
        ));
    }

    #[test]
    fn never_skips_auto_promotion_without_creating_a_draft() {
        let doc = base_policy(AutoPromote::Never, None);
        let group = uuid(10);
        let dest = Destination {
            group: Some(group),
            allowlist: None,
            global: false,
            devices: 10,
        };
        let evidence = Evidence::default();
        let auto = AutoApply {
            destinations: [group].into(),
            ..AutoApply::default()
        };
        let req = PromotionRequest {
            policy: &doc,
            trigger: PromotionTrigger::WindowEnded,
            last_promoted_at: None,
            now: at(10),
            run: uuid(1),
            destination: &dest,
            evidence: &evidence,
            recommendations: &[],
            existing_items: &[],
            replay_events: &[],
            guardrail_settings: &guard::Settings::default(),
            auto_apply: &auto,
            applied_last_day: 0,
        };
        let outcome = auto_promote_learned(&req, &mut ids()).unwrap();
        assert!(matches!(
            outcome,
            PromotionOutcome::Skipped {
                schedule: AutoPromote::Never,
                ..
            }
        ));
    }

    #[test]
    fn on_window_end_promotes_safe_rules_and_blocks_unsafe_rules_via_guardrails() {
        let safe_hash = sha(1);
        let blocked_hash = sha(2);
        let masquerade_hash = sha(3);
        let safe_path = r"C:\Program Files\Vendor\safe.exe";
        let bad_path = r"C:\Program Files\Vendor\blocked.exe";
        let masq_path = r"C:\Program Files\Vendor\masq.exe";

        let mut evidence = Ev::default()
            .file(
                &Rec::pe(safe_hash, "exe")
                    .signed("Vendor", "App")
                    .version("1.0.0.0", "App"),
                safe_path,
                &[1, 2, 3],
            )
            .file(
                &Rec::pe(blocked_hash, "exe")
                    .signed("Vendor", "Bad")
                    .version("1.0.0.0", "Bad"),
                bad_path,
                &[1, 2, 3],
            )
            .file(
                &Rec::pe(masquerade_hash, "exe")
                    .signed("Vendor", "Masq")
                    .version("1.0.0.0", "Masq")
                    .masquerade(80),
                masq_path,
                &[1, 2, 3],
            )
            .runs(safe_hash, 1, 3)
            .runs(safe_hash, 2, 3)
            .runs(safe_hash, 3, 3)
            .runs(blocked_hash, 1, 3)
            .runs(blocked_hash, 2, 3)
            .runs(blocked_hash, 3, 3)
            .runs(masquerade_hash, 1, 3)
            .runs(masquerade_hash, 2, 3)
            .runs(masquerade_hash, 3, 3)
            .build();
        // Span observations across 3 days so G013 (min_days_observed = 2) passes
        // for the safe file while G007/G006 still gate the unsafe files.
        for hash in [safe_hash, blocked_hash, masquerade_hash] {
            evidence.executions.push(crate::apps::evidence::Execution {
                device: device(1),
                at: at(3 * 86_400),
                sha256: hash,
                load: false,
                host: None,
                user: Some("S-1-5-21-1-1".to_owned()),
                blocked: false,
                prevented: false,
                path: None,
                aggregate: None,
            });
        }

        let doc = base_policy(AutoPromote::OnWindowEnd, Some(blocked_hash));

        // Generate recommendations without the policy so both safe and blocked_hash
        // appear as candidates (masquerade is already refused by recommend()).
        let cfg = Config {
            allowed: [Identity::Hash].into(),
            ..Config::default()
        };
        let mut recs = recommend(&evidence, &[], None, &cfg, at(5), &mut ids()).recommendations;
        assert_eq!(recs.len(), 2);

        // Also craft an unsafe recommendation for the masquerading file to prove
        // the #75 guardrails (G006 Hold) block its auto-promotion even if injected.
        let mut unsafe_masq = recs[0].clone();
        unsafe_masq.key = "file:masquerade-test".to_owned();
        unsafe_masq.evidence.files = vec![masquerade_hash];
        unsafe_masq.chosen.rules[0].id = RuleId(uuid(777));
        unsafe_masq.chosen.rules[0].match_ = Match::Criterion(Criterion::new(
            Field::HashSha256,
            Operator::Equals,
            [masquerade_hash.to_string()],
        ));
        recs.push(unsafe_masq);

        let group = uuid(10);
        let dest = Destination {
            group: Some(group),
            allowlist: None,
            global: false,
            devices: 10,
        };
        let auto = AutoApply {
            destinations: [group].into(),
            identities: [Identity::Hash, Identity::PublisherProductVersion].into(),
            ..AutoApply::default()
        };
        let replay = vec![
            exec_event(1, &safe_hash, safe_path),
            exec_event(2, &blocked_hash, bad_path),
            exec_event(3, &masquerade_hash, masq_path),
        ];
        let req = PromotionRequest {
            policy: &doc,
            trigger: PromotionTrigger::WindowEnded,
            last_promoted_at: None,
            now: at(6),
            run: uuid(2),
            destination: &dest,
            evidence: &evidence,
            recommendations: &recs,
            existing_items: &[],
            replay_events: &replay,
            guardrail_settings: &guard::Settings::default(),
            auto_apply: &auto,
            applied_last_day: 0,
        };

        let outcome = auto_promote_learned(&req, &mut ids()).unwrap();
        let PromotionOutcome::Evaluated(eval) = outcome else {
            panic!("expected Evaluated outcome");
        };
        let EvaluatedPromotion {
            selection,
            step,
            blocked_items,
            held_items,
            ..
        } = *eval;

        // Only the safe rule is auto-promoted.
        assert_eq!(selection.chosen.len(), 1);
        assert_eq!(selection.skipped.len(), 2);
        // The blocklisted hash was blocked by G007 (BlocklistConflict).
        assert_eq!(blocked_items.len(), 1);
        assert!(blocked_items[0].1.contains(&GuardId::BlocklistConflict));
        // The masquerading file was held by G006 (ReputationRisk) and never auto-promoted.
        assert_eq!(held_items.len(), 1);
        assert!(held_items[0].1.contains(&GuardId::ReputationRisk));

        // Draft policy contains only the single safe allow rule at revision 2.
        let step = step.expect("safe rule should produce a policy draft");
        assert_eq!(step.changes.len(), 1);
        assert_eq!(step.changes[0].change.document.policy.revision, 2);
        assert_eq!(step.changes[0].change.added.len(), 1);
    }
}
