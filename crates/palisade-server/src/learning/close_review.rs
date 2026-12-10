//! Reviewed proposals from authenticated observations of a signed Learning policy.
use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::{
    bundle::{BundleSets, PolicyBundle},
    evaluate::Evaluator,
    learning::{Assessment, Candidate, CompiledScope, LearnAs},
    model::{AutoPromote, GenerationStyle, Mode, Policy},
};
use palisade_proto::events::{Event, Sha256Hex, TenantId, Timestamp, Uuid7};
use sqlx::types::Uuid;
use tokio_stream::StreamExt;

use crate::{
    apps::{Evidence, PgApplications},
    catalogue,
    db::TenantTx,
    discovery::{self, store::PgImports},
    enrol::publication::{conflict, unavailable, uuid},
    inbox::routes::{Ids, ordered_imports},
    lookback::{ReadinessParams, postgres::DecisionWindow},
    problem::Problem,
    recommend::{
        self, Identity, guard,
        review::{
            self,
            store::{PgReview, StoreError, save_items_in},
        },
    },
};

/// Late batches replay the original filters against observations from members
/// with a proven expiry, and check the destination's current policy as well.
pub(crate) struct Expiry {
    /// Destination policy when the signed head has changed.
    pub successor: Option<PolicyBundle>,
    pub published_at: i64,
    pub device: palisade_proto::events::HostId,
    /// A new proof unlocks all prior observations from this device. Otherwise
    /// require an eligible observation actually inserted by this batch.
    pub new_proof: bool,
    pub sequences: BTreeSet<u64>,
}

pub(crate) enum Trigger<'a> {
    OperatorClose {
        published_at: i64,
    },
    Expiry(&'a Expiry),
    Daily {
        published_at: i64,
        closed_at: Option<i64>,
        successor: Option<&'a PolicyBundle>,
    },
}

/// Require Learning throughout the observation, including any transitions
/// between its endpoints. Historic baseline completion is unknown, so only
/// grant times that were Learning even with a completed baseline.
fn learning_throughout(policy: &Policy, enrolled: i64, first: i64, observed: i64) -> bool {
    use palisade_policy::mode::initial_learning::effective_base_mode;
    let seconds = |us: i64| us.div_euclid(1_000_000);
    let (start, end, enrolled) = (seconds(first), seconds(observed), seconds(enrolled));
    let window = policy.mode_options.time_box.as_ref();
    [
        Some(start),
        Some(end),
        Some(enrolled.saturating_add(i64::from(policy.mode_options.initial_learning_hours) * 3600)),
        window.map(|w| w.from.0),
        window.map(|w| w.until.0),
    ]
    .into_iter()
    .flatten()
    .filter(|t| (start..=end).contains(t))
    .all(|t| effective_base_mode(policy, Some(enrolled), Some(t), true).0 == Mode::Learning)
}

/// Select observations by their authenticated journal owner and exact observed base.
/// Both timestamps must lie within the current membership and the signed window.
async fn candidates(
    tx: &mut TenantTx,
    tenant: TenantId,
    group: Uuid7,
    base: &PolicyBundle,
    hash: Sha256Hex,
    now: Timestamp,
    trigger: &Trigger<'_>,
) -> Result<Vec<Event>, Problem> {
    let policy = &base.body.document().policy;
    let conditional = policy
        .mode_options
        .learning
        .as_ref()
        .filter(|s| !s.triggers.is_empty());
    let mut start = base.header.generated_at;
    let mut end = now.unix_micros();
    match trigger {
        Trigger::Daily {
            published_at,
            closed_at,
            ..
        } => {
            start = start.max(*published_at);
            for until in [*closed_at, base.header.expires_at].into_iter().flatten() {
                end = end.min(until.saturating_sub(1));
            }
        }
        Trigger::OperatorClose { .. } | Trigger::Expiry(_) => {
            let window = policy
                .mode_options
                .time_box
                .as_ref()
                .ok_or_else(|| conflict("missing Learning window"))?;
            start = start.max(window.from.0.saturating_mul(1_000_000));
            end = end.min(window.until.0.saturating_mul(1_000_000).saturating_sub(1));
            if let Trigger::Expiry(e) = trigger {
                start = start.max(e.published_at);
            } else if let Trigger::OperatorClose { published_at } = trigger {
                start = start.max(*published_at);
            }
        }
    }
    let mut rows = sqlx::query_as::<_, (Uuid, i64, i64, i64, String)>(
        "SELECT d.id, e.event_micros, (extract(epoch from d.enrolled_at)*1000000)::bigint,
                greatest((extract(epoch from d.enrolled_at)*1000000)::bigint, d.counter_group_since, $3),
                e.envelope
         FROM palisade.agent_event e JOIN palisade.device d
           ON (d.tenant_id,d.id,d.group_id)=(e.tenant_id,e.device_id,e.group_id)
         WHERE e.tenant_id=$1 AND e.group_id=$2 AND NOT d.revoked
           AND e.event_micros BETWEEN $3 AND $4
           AND (NOT $9 OR e.event_micros <= e.received_micros)
           AND e.envelope::jsonb->>'event_type'='learning.item'
           AND e.envelope::jsonb->>'mode'='learning'
           AND (e.envelope::jsonb#>>'{learning,status}'='learned' OR
                ($10 AND e.envelope::jsonb#>'{learning,trigger}' IS NOT NULL))
           AND e.envelope::jsonb#>>'{policy,hash}'=$5
           AND e.envelope::jsonb#>>'{learning,window_revision}'=$6
           AND (NOT $7 OR EXISTS (
               SELECT FROM palisade.device_learning_expiry proof
               WHERE (proof.tenant_id,proof.group_id,proof.device_id)=(e.tenant_id,e.group_id,e.device_id)
                 AND proof.bundle_hash=$8 AND proof.membership_since=greatest(
                    (extract(epoch from d.enrolled_at)*1000000)::bigint, d.counter_group_since)))
         ORDER BY e.device_id,e.seq",
    )
    .bind(uuid(tenant.0))
    .bind(uuid(group))
    .bind(start)
    .bind(end)
    .bind(hash.to_string())
    .bind(base.header.policy_version.to_string())
    .bind(matches!(trigger, Trigger::Expiry(_)))
    .bind(hash.as_bytes().as_slice())
    .bind(conditional.is_some() || matches!(trigger, Trigger::Daily { .. }))
    .bind(conditional.is_some())
    .fetch(tx.conn());
    let mut events = Vec::new();
    let mut bytes = 0usize;
    let mut openings = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    while let Some((device, observed, enrolled, since, raw)) =
        rows.try_next().await.map_err(unavailable)?
    {
        let event = Event::from_json(&raw).map_err(unavailable)?;
        if event.tenant_id != tenant
            || uuid(event.host.id.0) != device
            || event.ts.unix_micros() != observed
        {
            return Err(unavailable(
                "learning envelope does not match its journal row",
            ));
        }
        let (Some(item), Some(reference)) = (&event.learning, &event.policy) else {
            continue;
        };
        let first = item.first_seen.unix_micros();
        let legacy_version = conditional.is_none()
            && matches!(trigger, Trigger::OperatorClose { .. })
            && reference.version.is_none();
        if !event.clock_synced
            || palisade_proto::discovery::is_forwarded_event(&event)
            || !(since..=observed).contains(&first)
            || (reference.version != Some(base.header.policy_version) && !legacy_version)
            || reference.id.is_some_and(|id| id != policy.id)
        {
            continue;
        }
        match (conditional, item.trigger) {
            (Some(scope), Some(proof)) => {
                let at = proof.at.unix_micros();
                // Operator closure identifies the time box, but initial learning
                // takes precedence while its timer or baseline wait is active.
                use palisade_policy::mode::initial_learning::{self, InitialLearningState};
                let ambiguous_close = matches!(trigger, Trigger::OperatorClose { .. })
                    && matches!(
                        initial_learning::state(
                            policy,
                            Some(enrolled.div_euclid(1_000_000)),
                            Some(at.div_euclid(1_000_000)),
                            false
                        ),
                        InitialLearningState::Active { .. }
                            | InitialLearningState::WaitingForBaseline
                    );
                if ambiguous_close
                    || event.local_ts.is_some()
                    || event.aggregate.is_some()
                    || scope.triggers.get(proof.index as usize).is_none()
                    || !(since..=first).contains(&at)
                    || !learning_throughout(policy, enrolled, at, observed)
                {
                    continue;
                }
                // A restart can lose the recorder's first match. Incompatible
                // openings on the same member and digest cannot extend review.
                if openings
                    .insert(event.host.id, proof)
                    .is_some_and(|prior| prior != proof)
                {
                    ambiguous.insert(event.host.id);
                }
                // The recorder's exclusive deadline is measured in whole seconds.
                let until = at
                    .div_euclid(1_000_000)
                    .saturating_add(i64::from(scope.post_trigger()));
                if observed.div_euclid(1_000_000) >= until
                    || item.status != palisade_proto::events::LearningStatus::Learned
                {
                    continue;
                }
            }
            (None, None) => {
                if matches!(trigger, Trigger::Daily { .. })
                    && !learning_throughout(policy, enrolled, first, observed)
                {
                    continue;
                }
            }
            _ => continue,
        }
        bytes += raw.len();
        if bytes > crate::lookback::postgres::MAX_LIVE_BYTES {
            return Err(unavailable(
                "learning observations exceed the live scan limit",
            ));
        }
        events.push(event);
    }
    events.retain(|e| !ambiguous.contains(&e.host.id));
    Ok(events)
}

/// Re-evaluate signed Learning filters and explicit policy denies before generating rules.
fn select_files(
    candidates: &[Event],
    observed: &Evidence,
    scope: &palisade_policy::model::LearningScope,
    evaluator: &Evaluator<'_>,
    destination: Option<&Evaluator<'_>>,
    daily_at: Option<Timestamp>,
) -> Result<(BTreeSet<Sha256Hex>, BTreeSet<Sha256Hex>), Problem> {
    let compiled =
        CompiledScope::compile(scope).map_err(|_| conflict("invalid signed Learning scope"))?;
    let machine_variables = super::default_windows_variables();
    let mut selected = BTreeSet::new();
    let mut restricted = BTreeSet::new();
    let mut excluded = BTreeSet::new();
    for e in candidates {
        let (Some(file), Some(learning)) = (&e.file, &e.learning) else {
            continue;
        };
        let (Some(hash), Some(kind)) = (file.hashes.sha256, file.object_type) else {
            continue;
        };
        let path = file
            .path_normalised
            .as_ref()
            .or(file.path.as_ref())
            .map(|p| p.as_str());
        let facts = super::reconstruct_object_facts(path, file, observed.files.get(&hash));
        let variables = super::variables_for_path(&machine_variables, path);
        let ancestry: Vec<_> = learning
            .ancestry
            .as_slice()
            .iter()
            .map(|a| a.as_str().to_owned())
            .collect();
        let candidate = Candidate {
            object_type: kind,
            facts: &facts,
            variables: &variables,
            user_sid: e
                .user
                .as_ref()
                .and_then(|u| u.sid.as_ref())
                .map(|s| s.as_str()),
            ancestors: Some(&ancestry),
            written_by_window_process: learning.written_by_window_process,
            catalogue_match: false,
        };
        if super::is_explicitly_denied(evaluator, &candidate, e, e.ts)
            || destination.is_some_and(|p| super::is_explicitly_denied(p, &candidate, e, e.ts))
            || daily_at.is_some_and(|at| {
                (learning.first_seen != e.ts
                    && super::is_explicitly_denied(evaluator, &candidate, e, learning.first_seen))
                    || super::is_explicitly_denied(
                        destination.unwrap_or(evaluator),
                        &candidate,
                        e,
                        at,
                    )
            })
        {
            excluded.insert(hash);
        } else if let Assessment::Learn { how, .. } =
            super::assess(&compiled, &candidate, &Default::default())
        {
            selected.insert(hash);
            if how == LearnAs::HashOrPublisher
                || learning.learn_as.as_ref().map(|s| s.as_str())
                    != Some(LearnAs::PathPublisherOrHash.as_str())
            {
                restricted.insert(hash);
            }
        } else {
            // A hash proposal covers the other sightings of the same file too.
            excluded.insert(hash);
        }
    }
    selected.retain(|h| !excluded.contains(h));
    Ok((selected, restricted))
}

pub(crate) async fn save(
    mut tx: TenantTx,
    tenant: TenantId,
    group: Uuid7,
    base: &PolicyBundle,
    hash: Sha256Hex,
    now: Timestamp,
    trigger: Trigger<'_>,
) -> Result<(TenantTx, Vec<Uuid7>), Problem> {
    let Some(scope) = base
        .body
        .document()
        .policy
        .mode_options
        .learning
        .as_ref()
        .filter(|s| match trigger {
            Trigger::Daily { .. } => s.auto_promote == AutoPromote::Daily,
            _ => s.auto_promote == AutoPromote::OnWindowEnd,
        })
    else {
        return Ok((tx, vec![]));
    };
    // Retirement may already hold the evidence fence and need a foreign-key
    // lock on our group. Release the group on conflict instead of deadlocking.
    if matches!(trigger, Trigger::OperatorClose { .. }) {
        fence(&mut tx, tenant).await?;
    }
    let candidates = candidates(&mut tx, tenant, group, base, hash, now, &trigger).await?;
    if candidates.is_empty()
        || matches!(&trigger, Trigger::Expiry(trigger) if !candidates.iter().any(|e| {
            e.host.id == trigger.device
                && (trigger.new_proof || trigger.sequences.contains(&e.seq))
        }))
    {
        return Ok((tx, vec![]));
    }
    let mut window = DecisionWindow::in_transaction(
        tx,
        tenant,
        group,
        now.unix_micros().div_euclid(1_000_000),
        ReadinessParams::default(),
    )
    .await
    .map_err(unavailable)?;
    let mut observed = Evidence::default();
    for e in &candidates {
        observed.add_learning_sighting(e);
    }
    let mut profile = PgReview::group_profile_in(&mut window.tx, tenant, group)
        .await
        .map_err(unavailable)?
        .unwrap_or_default();
    let days = profile.config.analysis_period_days;
    let since = if days > 0 {
        now.unix_micros()
            .saturating_sub(days.saturating_mul(86_400_000_000))
    } else {
        i64::MIN
    };
    let mut replay = Vec::new();
    let full = window
        .collect_evidence(since, now, Some(&mut replay), false)
        .await
        .map_err(unavailable)?;
    let mut incomplete = full.as_ref().err().copied();
    let mut evidence = full.unwrap_or_default();
    for (hash, facts) in observed.files {
        evidence.files.entry(hash).or_insert(facts);
    }
    for (hash, sightings) in &observed.sightings {
        for sighting in sightings {
            evidence.add_sighting(*hash, sighting.clone());
        }
    }
    // Missing identities are ordinary for new files. Keep the observed file
    // and the other known risks, and record the incomplete replay in its audit.
    let missing_identity = window
        .resolve_identities(&mut evidence)
        .await
        .map_err(unavailable)?;
    incomplete = incomplete.or(missing_identity);
    window
        .load_file_rarity(&mut evidence)
        .await
        .map_err(unavailable)?;
    let imports = ordered_imports(
        PgImports::group_items_in(&mut window.tx, tenant, group)
            .await
            .map_err(unavailable)?,
    )
    .map_err(unavailable)?;
    let provenance = discovery::merge(&mut evidence, tenant, &imports);
    let hashes = evidence
        .files
        .keys()
        .map(|h| h.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let apps = PgApplications::list_in(&mut window.tx, tenant, Some(&hashes))
        .await
        .map_err(unavailable)?;
    let catalogue = catalogue::store::Store::read_in(&mut window.tx, tenant)
        .await
        .map_err(unavailable)?;
    let reference = crate::baseline::store::review_reference_in(&mut window.tx, tenant, group)
        .await
        .map_err(unavailable)?;
    let destination = guard::Destination {
        group: Some(group),
        devices: window.members().len(),
        ..Default::default()
    };
    let existing = PgReview::read_items_in(&mut window.tx, None, &[], None, None)
        .await
        .map_err(unavailable)?;
    let daily = matches!(trigger, Trigger::Daily { .. });
    let current = match trigger {
        Trigger::Daily { successor, .. } => successor.cloned(),
        Trigger::Expiry(e) => e.successor.clone(),
        Trigger::OperatorClose { .. } => None,
    };
    let base = base.clone();
    let scope = scope.clone();
    let intake = tokio::task::spawn_blocking(move || {
        let policy = base
            .validate()
            .map_err(|_| conflict("invalid signed group policy"))?;
        let library = BundleSets::new(&base);
        let evaluator = Evaluator::with_library(&policy, &library).map_err(unavailable)?;
        let current_policy = current
            .as_ref()
            .map(PolicyBundle::validate)
            .transpose()
            .map_err(|_| conflict("invalid destination policy"))?;
        let current_library = current.as_ref().map(BundleSets::new);
        let current_evaluator = current_policy
            .as_ref()
            .zip(current_library.as_ref())
            .map(|(p, lib)| Evaluator::with_library(p, lib))
            .transpose()
            .map_err(unavailable)?;
        let (selected, restricted) = select_files(
            &candidates,
            &evidence,
            &scope,
            &evaluator,
            current_evaluator.as_ref(),
            daily.then_some(now),
        )?;
        let evaluator = current_evaluator.as_ref().unwrap_or(&evaluator);
        let policy = current_policy.as_ref().unwrap_or(&policy);
        let library = current_library.as_ref().unwrap_or(&library);
        if selected.is_empty() {
            return Ok(review::Intake::default());
        }

        let matching = catalogue::match_with_weight(
            &catalogue.state.effective(),
            &apps,
            &evidence,
            catalogue.state.business_weight_percent,
        );
        let mut ids = Ids::new(now);
        if scope.generation_style == GenerationStyle::HashesOnly {
            profile.config.allowed.retain(|i| *i == Identity::Hash);
        }
        // Broader inventory and replay data can reveal conflicts, but only the
        // selected observations may supply the paths of a window recommendation.
        for h in &selected {
            let paths: BTreeSet<_> = observed
                .sightings
                .get(h)
                .into_iter()
                .flatten()
                .filter_map(|s| s.path.as_deref())
                .collect();
            for sighting in evidence.sightings.entry(*h).or_default() {
                if (restricted.contains(h)
                    || !sighting.path.as_deref().is_some_and(|p| paths.contains(p)))
                    && sighting.user_writable == Some(false)
                {
                    // An unproven path disqualifies both Path and PublisherInPath.
                    sighting.user_writable = None;
                }
            }
        }
        profile.config.selected = Some(selected);
        let mut report = recommend::recommend(
            &evidence,
            &apps,
            Some(evaluator),
            &profile.config,
            now,
            &mut || ids.next(),
        );
        catalogue::annotate(&mut report, &matching);
        let mut checked = Vec::new();
        for rec in &mut report.recommendations {
            // Daily regeneration assigns fresh rule IDs and review dates. Keep
            // an equivalent rule and its earlier deadline so replay alone
            // cannot invalidate an approval or postpone the next human review.
            if daily
                && let Some(prior) = existing
                    .iter()
                    .find(|i| i.key == rec.key && i.destination == destination)
            {
                for (rule, old) in rec.chosen.rules.iter_mut().zip(&prior.rules) {
                    let mut equivalent = rule.clone();
                    equivalent.id = old.id;
                    if old.metadata.review_by.is_some()
                        && old.metadata.review_by <= rule.metadata.review_by
                    {
                        equivalent.metadata.review_by = old.metadata.review_by;
                    }
                    if equivalent == *old {
                        *rule = equivalent;
                    }
                }
            }
            let own = rec.evidence.files.iter().copied().collect();
            let mut simulation = guard::simulate_with_library(
                policy,
                library,
                None,
                &rec.chosen.rules,
                &own,
                guard::Replay {
                    events: &replay,
                    evidence: Some(&evidence),
                },
                &mut || ids.next(),
            )
            .unwrap_or_else(|error| guard::Simulation {
                error: Some(error),
                ..Default::default()
            });
            let mut findings = guard::check(
                rec,
                &guard::Context {
                    current: Some(evaluator),
                    evidence: &evidence,
                    destination: &destination,
                    simulation: Some(&simulation),
                    catalogue: matching.for_subject(&rec.subject),
                    malicious_files: Some(&matching.malicious_files),
                    provenance: Some(&provenance),
                    reference_baseline: reference.as_ref().map(|(_, hashes)| hashes),
                    reputation: None,
                },
                &profile.guardrails,
            );
            if let Some(reason) = incomplete {
                // Keep conflicts found by replaying the available decisions.
                simulation.error.get_or_insert_with(|| reason.to_owned());
                if !findings
                    .iter()
                    .any(|f| f.id == guard::GuardId::SimulationUnavailable)
                {
                    findings.push(
                        profile
                            .guardrails
                            .result(guard::GuardId::SimulationUnavailable, reason.to_owned()),
                    );
                }
            }
            checked.push(review::Checked {
                recommendation: rec,
                guardrails: findings,
                simulation: Some(simulation),
                destination: destination.clone(),
            });
        }
        let intake = review::intake_with_settings(
            &existing,
            &checked,
            ids.next(),
            now,
            &profile.guardrails,
            &mut || ids.next(),
        );
        if ids.failed {
            return Err(unavailable("review ID generation failed"));
        }
        Ok(intake)
    })
    .await
    .map_err(unavailable)??;
    let saved = save_items_in(&mut window.tx, tenant, intake.items, intake.entries)
        .await
        .map_err(|e| match e {
            StoreError::Stale(_) => conflict("review revision changed; retry Learning closure"),
            _ => unavailable(e),
        })?;
    Ok((window.tx, saved.into_iter().map(|i| i.id).collect()))
}

pub(crate) async fn fence(tx: &mut TenantTx, tenant: TenantId) -> Result<(), Problem> {
    let fenced: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended($1::uuid::text, 7501))",
    )
    .bind(uuid(tenant.0))
    .fetch_one(tx.conn())
    .await
    .map_err(unavailable)?;
    if !fenced {
        return Err(conflict(
            "review evidence is being updated; retry Learning closure",
        ));
    }
    Ok(())
}
