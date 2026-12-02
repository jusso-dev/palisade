//! Point-in-time inspection only. A replay result is never accepted as an approval.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_policy::{
    bundle::{BundleSets, PolicyBundle},
    decision::{ReasonCode, TraceId},
    evaluate::{Evaluator, Subject as EvalSubject},
    model::{Field, Operator, Rule, RuleId},
    trace::{TraceLevel, TraceOptions, Tracer, fidelity::FidelityIndex},
    validate::ValidatedPolicy,
};
use palisade_proto::{
    events::{Event, HostId, Sha256Hex, TenantId, Timestamp, Uuid7},
    policy_bundle::content_hash,
};
use serde::Serialize;

use serde_json::{Value, json};
use sqlx::types::{Json as DbJson, Uuid};

use super::{Api, Target, unavailable};
use crate::{
    apps::{Application, Evidence, PgApplications},
    catalogue,
    discovery::{self, Provenance, store::PgImports},
    enrol::verified_group,
    inbox::routes::{Ids, ordered_imports},
    lookback::{ReadinessParams, postgres::DecisionWindow},
    problem::Problem,
    recommend::{
        Subject, draft,
        guard::{self, GuardId, Severity},
        profile::GroupProfile,
        review::{self, Item},
        summarise,
    },
};

fn digest(value: &impl Serialize) -> Result<Sha256Hex, Problem> {
    serde_json::to_vec(value)
        .map(|bytes| content_hash(&bytes))
        .map_err(unavailable)
}

fn conflict(detail: &str) -> Problem {
    Problem::for_status(StatusCode::CONFLICT).with_detail(detail)
}

pub(super) async fn read(
    State((api, authority)): State<(Api, Arc<crate::enrol::Authority>)>,
    Path(target): Path<Target>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<([(header::HeaderName, &'static str); 1], Json<Value>), Problem> {
    let (caller, item, index) = api.load(&headers, target, false).await?;
    if !body.is_empty() {
        return Err(Problem::for_status(StatusCode::BAD_REQUEST)
            .with_detail("replay takes no client evidence"));
    }
    let revision = query
        .as_deref()
        .and_then(|q| q.strip_prefix("revision="))
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or_else(|| {
            Problem::for_status(StatusCode::BAD_REQUEST)
                .with_detail("expected revision as an unsigned integer")
        })?;
    let base = item
        .authored_from_revision
        .ok_or_else(|| conflict("no pending authored match"))?;
    if item.revision != revision
        || item.change.is_some()
        || !matches!(item.status, review::Status::Proposed | review::Status::Held)
    {
        return Err(conflict("authored revision is no longer pending"));
    }
    let now = api.clock.now();
    let tenant = caller.tenant;
    let mut window = DecisionWindow::open(
        &api.db,
        tenant,
        target.group,
        now.unix_micros().div_euclid(1_000_000),
        ReadinessParams::default(),
    )
    .await
    .map_err(unavailable)?;
    // Recheck the row in the evidence snapshot. A sibling rule, a move, or a
    // different edit of the same rule cannot borrow the original actor's audit.
    let row: Option<(Option<DbJson<GroupProfile>>, String)> = sqlx::query_as(
        "SELECT NULLIF(t.settings->'recommend_groups'->$2, 'null'::jsonb), a.actor
         FROM palisade.tenant t
         JOIN palisade.recommendation_item i ON i.tenant_id=t.id
         JOIN palisade.recommendation_audit a ON (a.tenant_id,a.item_id)=(i.tenant_id,i.id)
         WHERE t.id=$1 AND i.item->'destination'->>'group'=$2 AND i.id=$3 AND i.revision=$4
           AND a.entry->'match_edit' @> $5::jsonb AND a.entry->'match_edit'->'proposed'=$6::jsonb",
    )
    .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
    .bind(target.group.to_string())
    .bind(Uuid::from_bytes(*item.id.as_bytes()))
    .bind(i64::try_from(revision).map_err(unavailable)?)
    .bind(json!({"base_revision":base,"group":target.group,"rule":target.rule}))
    .bind(json!(item.rules[index].match_))
    .fetch_optional(window.tx.conn())
    .await
    .map_err(unavailable)?;
    let (profile, actor) = row.ok_or_else(|| conflict("authored rule or revision changed"))?;
    let profile = profile.map(|p| p.0).unwrap_or_default();
    profile.check().map_err(unavailable)?;
    let period = profile.config.analysis_period_days;
    let since = if period > 0 {
        now.unix_micros()
            .saturating_sub(period.saturating_mul(86_400_000_000))
    } else {
        i64::MIN
    };
    let published = window.published().await.map_err(unavailable)?;
    let bundle = published
        .as_ref()
        .map(|p| verified_group(&authority, p, tenant, target.group, now))
        .transpose()?;
    if bundle
        .as_ref()
        .and_then(|b| b.header.expires_at)
        .is_some_and(|end| end <= now.unix_micros())
    {
        return Err(conflict("published group policy has expired"));
    }
    let inventories = window.devices_with_inventory().await.map_err(unavailable)?;
    let members = window.members();
    let mut result = json!({
        "tenant":tenant, "group":target.group, "item":item.id, "rule":target.rule,
        "revision":revision, "authored_by":actor, "match":item.rules[index].match_,
        "proposal_hash":digest(&(&item.rules,&item.files,&item.cluster,&item.identity,&item.destination))?,
        "policy_hash":published.map(|p| p.bundle_hash), "profile_hash":digest(&profile.guardrails)?,
        "window_start_exclusive_micros":since, "window_end_inclusive":now,
        "members_hash":crate::lookback::routes::membership_hash(members),
        "active_devices":members.len(), "completed_inventories":inventories,
    });

    let mut missing = BTreeSet::new();
    if item.destination.global {
        missing.insert("global_destination_evidence");
    }
    if members.is_empty() {
        missing.insert("active_group_members");
    }
    if usize::try_from(inventories).ok() != Some(members.len()) {
        missing.insert("completed_device_inventory");
    }
    if bundle.is_none() {
        missing.insert("signed_group_policy");
    }
    let origin: Vec<_> = item
        .guardrails
        .iter()
        .filter(|g| g.id == GuardId::UnverifiedBaseline)
        .cloned()
        .collect();
    let mut findings: Vec<_> = item
        .rules
        .iter()
        .flat_map(|r| guard::check_rule(r, &profile.guardrails))
        .collect();
    let inputs = if let Some(bundle) = bundle {
        match GroupEvidence::load(&mut window, tenant, target.group, since, now, bundle).await? {
            Ok(inputs) => Some(inputs),
            Err(reason) => {
                missing.insert(reason);
                None
            }
        }
    } else {
        None
    };
    // Release the database connection before CPU-bound replay. An in-flight edit
    // can only make this immutable observation historical.
    window.finish(None).await.map_err(unavailable)?;
    if let Some(inputs) = inputs {
        let settings = profile.guardrails.clone();
        let checked = tokio::task::spawn_blocking(move || {
            evaluate(&item, target.rule, &settings, now, inputs)
        })
        .await
        .map_err(unavailable)??;
        result["evidence_hash"] = json!(checked.evidence_hash);
        result["evidence"] = json!(checked.summary);
        result["also_allows"] = json!(checked.also_allows);
        result["simulation"] = json!(checked.simulation);
        findings = checked.findings;
        missing.extend(checked.missing);
    }
    findings.extend(origin);
    if !missing.is_empty() {
        findings.push(profile.guardrails.result(
            GuardId::SimulationUnavailable,
            missing.iter().copied().collect::<Vec<_>>().join(", "),
        ));
    }
    for finding in &mut findings {
        if finding.id == GuardId::SimulationUnavailable {
            finding.severity = Severity::Block;
        }
    }
    result["status"] = json!(if guard::worst(&findings) == Some(Severity::Block) {
        "blocked"
    } else {
        "manual_review"
    });
    result["missing_evidence"] = json!(missing);
    result["guardrails"] = json!(guard::dedup(findings));
    result["evaluation_hash"] = json!(digest(&result)?);
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}

struct Checked {
    evidence_hash: Sha256Hex,
    summary: crate::recommend::EvidenceSummary,
    also_allows: Vec<Sha256Hex>,
    simulation: guard::Simulation,
    findings: Vec<guard::GuardrailResult>,
    missing: BTreeSet<&'static str>,
}

struct GroupEvidence {
    bundle: PolicyBundle,
    members: BTreeSet<HostId>,
    events: Vec<Event>,
    evidence: Evidence,
    apps: Vec<Application>,
    catalogue: catalogue::store::Snapshot,
    provenance: BTreeMap<Sha256Hex, Provenance>,
}

impl GroupEvidence {
    async fn load(
        window: &mut DecisionWindow,
        tenant: TenantId,
        group: Uuid7,
        since: i64,
        now: Timestamp,
        bundle: PolicyBundle,
    ) -> Result<Result<Self, &'static str>, Problem> {
        let mut events = Vec::new();
        let mut evidence = match window
            .group_evidence(since, now, Some(&mut events))
            .await
            .map_err(unavailable)?
        {
            Ok(evidence) => evidence,
            Err(reason) => return Ok(Err(reason)),
        };
        // Imports can reveal risks. Only authenticated decisions enter the replay.
        let imports = ordered_imports(
            PgImports::group_items_in(&mut window.tx, tenant, group)
                .await
                .map_err(unavailable)?,
        )
        .map_err(unavailable)?;
        if imports.iter().any(|i| i.key().is_none()) {
            return Ok(Err("discovery_file_identity"));
        }
        let provenance = discovery::merge(&mut evidence, tenant, &imports);
        let hashes: Vec<_> = evidence
            .files
            .keys()
            .map(|h| h.as_bytes().to_vec())
            .collect();
        let apps = PgApplications::list_in(&mut window.tx, tenant, Some(&hashes))
            .await
            .map_err(unavailable)?;
        let catalogue = catalogue::store::Store::read_in(&mut window.tx, tenant)
            .await
            .map_err(unavailable)?;
        Ok(Ok(Self {
            bundle,
            members: window.members().clone(),
            events,
            evidence,
            apps,
            catalogue,
            provenance,
        }))
    }
}

fn evaluate(
    item: &Item,
    rule: RuleId,
    settings: &guard::Settings,
    now: Timestamp,
    inputs: GroupEvidence,
) -> Result<Checked, Problem> {
    let GroupEvidence {
        bundle,
        members,
        events,
        evidence,
        apps,
        catalogue,
        provenance,
    } = inputs;
    let own: BTreeSet<_> = item.files.iter().copied().collect();
    let policy = bundle
        .validate()
        .map_err(|_| conflict("invalid published policy"))?;
    let library = BundleSets::new(&bundle);
    let current = Evaluator::with_library(&policy, &library).map_err(unavailable)?;
    let draft = draft::validate(&item.rules).map_err(|_| conflict("invalid stored proposal"))?;

    let mut ids = Ids::new(now);
    let (simulation, changes) = guard::simulate_changes(
        &policy,
        &library,
        item.destination.allowlist,
        &item.rules,
        &own,
        guard::Replay {
            events: &events,
            evidence: Some(&evidence),
        },
        &mut || ids.next(),
    )
    .unwrap_or_else(|error| {
        (
            guard::Simulation {
                error: Some(error),
                ..Default::default()
            },
            Vec::new(),
        )
    });
    if ids.failed {
        return Err(unavailable("no fresh simulation ID"));
    }

    let mut missing = BTreeSet::new();
    let mut witnessed = BTreeSet::new();
    let mut devices = BTreeSet::new();
    let mut edited_runs = Evidence::default();
    let mut outside = BTreeSet::new();
    let mut denied = false;
    // Each proposed rule has a fresh ID relative to this publication. If it
    // decided an event, even a change only in attribution appears here.
    let hits: BTreeMap<_, _> = changes
        .iter()
        .filter_map(|change| {
            let after = change.candidate.as_ref()?;
            after
                .would_have_been
                .unwrap_or(after.outcome)
                .runs()
                .then_some((change.event_id.as_str(), after.rule?.rule_id))
        })
        .collect();
    let placed: BTreeSet<_> = item.rules.iter().map(|r| r.id).collect();
    let edited = item
        .rules
        .iter()
        .find(|r| r.id == rule)
        .ok_or_else(|| conflict("authored rule changed"))?;
    let parent = guard::ancestor_trust(&edited.match_).any(|c| c.field.is_parent_context());
    let grandparent =
        guard::ancestor_trust(&edited.match_).any(|c| c.field.is_grandparent_context());
    let base_fidelity = FidelityIndex::new(&policy);
    let draft_fidelity = FidelityIndex::new(&draft);
    let base_trace = Tracer::with_library(&policy, &library).map_err(unavailable)?;
    let draft_trace = Tracer::new(&draft).map_err(unavailable)?;
    for event in &events {
        let Some(s) = guard::replay_snapshot(event, Some(&evidence)) else {
            missing.insert("decision_snapshot");
            continue;
        };
        let Ok(inputs) = s.inputs() else {
            missing.insert("decision_facts");
            continue;
        };
        devices.insert(event.host.id);
        let subject = EvalSubject {
            object_type: s.object_type,
            facts: &inputs.facts,
            variables: &inputs.variables,
            context: &inputs.context,
        };
        let trace = |tracer: &Tracer<'_>| {
            tracer.trace(
                &subject,
                &Default::default(),
                &s.state(policy.document().policy.mode),
                TraceId([0; 16]),
                &TraceOptions::at(TraceLevel::Full),
            )
        };
        let before = trace(&base_trace);
        let proposed = trace(&draft_trace);
        if !base_fidelity.check_with_trace(&s, &before).is_empty()
            || !draft_fidelity.check_with_trace(&s, &proposed).is_empty()
        {
            missing.insert("decision_facts");
        }
        let Some(hash) = event.file.as_ref().and_then(|f| f.hashes.sha256) else {
            missing.insert("execution_file_identity");
            continue;
        };
        if proposed
            .decision
            .as_ref()
            .is_some_and(|d| d.matched_rule().is_some())
        {
            if !own.contains(&hash) {
                outside.insert(hash);
            }
            denied |= before.decision.as_ref().is_some_and(|d| {
                matches!(
                    d.reason_code(),
                    ReasonCode::ExplicitDeny | ReasonCode::MandatoryDeny
                )
            });
        }
        if let Some(hit) = hits.get(s.event_id.as_str())
            && placed.contains(hit)
            && own.contains(&hash)
        {
            witnessed.insert(hash);
            if *hit == rule {
                edited_runs.add_event(event);
                let ctx = &inputs.context.process;
                if (parent && ctx.parent.path.is_none())
                    || (grandparent && ctx.grandparent.path.is_none())
                {
                    missing.insert("ancestor_image_path");
                }
            }
        }
    }
    if devices != members {
        missing.insert("group_decision_coverage");
    }
    if own.is_empty() || witnessed != own || edited_runs.executions.is_empty() {
        missing.insert("authored_match_execution");
    }

    // One observed SHA-256 cannot vouch for a second literal newly named
    // by the same rule, including one in another branch.
    let edited_hashes: BTreeSet<_> = edited_runs
        .executions
        .iter()
        .map(|run| run.sha256)
        .collect();
    if guard::positive_trust(&edited.match_)
        .filter(|c| c.field == Field::HashSha256 && c.operator.positive() == Operator::Equals)
        .flat_map(|c| &c.values)
        .any(|value| {
            !value
                .parse::<Sha256Hex>()
                .is_ok_and(|h| edited_hashes.contains(&h))
        })
    {
        missing.insert("unobserved_authored_hash");
    }

    check_inventory(
        &item.rules,
        &policy,
        &evidence,
        &own,
        &mut outside,
        &mut missing,
    )?;
    // Incidental runs of the same hash under other parents or sibling rules
    // cannot satisfy the authored rule's device/day thresholds.
    let mut summary = summarise(&edited_runs, &item.files, &BTreeSet::new());
    summary.publishers = item
        .files
        .iter()
        .filter_map(|h| evidence.files.get(h)?.publisher.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let matching = catalogue::match_with_weight(
        &catalogue.state.effective(),
        &apps,
        &evidence,
        catalogue.state.business_weight_percent,
    );
    let subject = item
        .application_id()
        .and_then(|id| apps.iter().find(|a| a.id == id))
        .filter(|a| {
            let members: BTreeSet<_> = a.members.iter().map(|m| m.sha256).collect();
            own.is_subset(&members)
        })
        .map(|a| Subject::Application {
            id: a.id,
            name: a.name.clone(),
            shared_component: a.shared_component,
        });
    if item.application_id().is_some() && subject.is_none() {
        missing.insert("destination_application");
    }
    let also_allows: Vec<_> = outside.into_iter().collect();
    let path_identity = item
        .rules
        .iter()
        .any(|r| palisade_policy::analysis::identity::has_path_identity(&r.match_));
    let destination = guard::Destination {
        devices: members.len(),
        ..item.destination.clone()
    };
    let mut findings = guard::check_evidence(
        &summary,
        subject.as_ref(),
        &item.rules,
        &also_allows,
        path_identity,
        &guard::Context {
            evidence: &evidence,
            current: Some(&current),
            destination: &destination,
            simulation: Some(&simulation),
            catalogue: subject.as_ref().and_then(|s| matching.for_subject(s)),
            malicious_files: Some(&matching.malicious_files),
            provenance: Some(&provenance),
            reference_baseline: None,
        },
        settings,
    );
    if findings.iter().any(|f| f.id == GuardId::LowEvidence) {
        missing.insert("observation_threshold");
    }
    if denied {
        findings.push(settings.result(
            GuardId::BlocklistConflict,
            "the authored proposal matches an execution denied by the published policy".into(),
        ));
    }
    let evidence_hash = digest(&(
        &members,
        &events,
        &evidence.files,
        &evidence.sightings,
        &evidence.ancestors,
        &apps,
        catalogue.revision,
        &provenance,
    ))?;
    Ok(Checked {
        evidence_hash,
        summary,
        simulation,
        also_allows,
        findings,
        missing,
    })
}

fn check_inventory(
    rules: &[Rule],
    policy: &ValidatedPolicy,
    evidence: &Evidence,
    own: &BTreeSet<Sha256Hex>,
    outside: &mut BTreeSet<Sha256Hex>,
    missing: &mut BTreeSet<&'static str>,
) -> Result<(), Problem> {
    // Outside inventory files may have no execution context. An unknown match
    // is a gap in repository coverage, never evidence that the file is excluded.
    let compiled = rules
        .iter()
        .map(|r| {
            palisade_policy::condition::CompiledMatch::compile_with_case_defaults(
                &r.match_,
                &policy.document().policy.settings.case_sensitivity_defaults,
            )
            .map(|tree| (r, tree))
            .map_err(|_| conflict("invalid stored condition"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let context = palisade_policy::ops::EvalContext {
        action: palisade_policy::model::ActionKind::Allow,
        variables: &Default::default(),
        context: &Default::default(),
    };
    for (hash, file) in &evidence.files {
        if own.contains(hash) {
            continue;
        }
        let Some(kind) = draft::object_type(file) else {
            continue;
        };
        let sightings = evidence
            .sightings
            .get(hash)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // Even a pathless file supplies identity facts.
        for sighting in sightings
            .iter()
            .map(Some)
            .chain(sightings.is_empty().then_some(None))
        {
            let mut facts = draft::object_facts(file, sighting.and_then(|s| s.path.as_deref()));
            if let Some(path) = &mut facts.path {
                path.user_writable = sighting.and_then(|s| s.user_writable);
                path.volume = sighting
                    .and_then(|s| s.fixed_volume)
                    .filter(|fixed| *fixed)
                    .map(|_| palisade_policy::unknown::VolumeKind::Fixed);
            }
            for (r, tree) in &compiled {
                if !r.enabled || !(r.object_types.is_empty() || r.object_types.contains(&kind)) {
                    continue;
                }
                match tree.eval(&facts, &context).result {
                    palisade_policy::ops::Tri::Match => {
                        outside.insert(*hash);
                    }
                    palisade_policy::ops::Tri::Unknown => {
                        missing.insert("repository_match_facts");
                    }
                    palisade_policy::ops::Tri::NoMatch => {}
                }
            }
        }
    }
    Ok(())
}
