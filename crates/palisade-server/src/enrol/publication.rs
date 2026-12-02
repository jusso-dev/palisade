//! Authenticated, mode-only publication from a signed group policy (#69).

use std::{collections::BTreeMap, sync::Arc};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use palisade_policy::bundle::{
    AgentVersion, Body, BundleLimits, Compiled, PolicyBundle, Target, TargetScope,
    compile::compile_enforce_draft,
};
use palisade_policy::mode::machine::{Governance, ModeMachine, Now, Request};
use palisade_policy::model::{Date, Mode, PolicyDocument, RuleId};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use palisade_proto::pki::{SkewTolerance, TrustAnchor};
use palisade_proto::policy_bundle::{EffectiveMode, Examined, content_hash, envelope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{EnrolService, authority::Authority};
use crate::db::{TenantScope, TenantTx};
use crate::lookback::{ReadinessParams, postgres::group_gate_params};
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken};

pub(super) mod gate_settings;
pub(super) mod history;
mod learning_end;
pub(super) use learning_end::end_learning;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Promotion {
    report_id: Option<Uuid7>,
    base_hash: Sha256Hex,
    draft: PolicyDocument,
    #[serde(default)]
    readiness_ack: bool,
    reason: Option<String>,
    ticket: Option<String>,
}

pub(crate) fn conflict(detail: &str) -> Problem {
    Problem::for_status(StatusCode::CONFLICT).with_detail(detail)
}

pub(crate) fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group policy publication unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

pub(crate) fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

pub(super) async fn publish(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<Promotion>,
) -> Result<Json<Value>, Problem> {
    let caller = publisher(tokens.as_ref(), &headers, group, svc.clock.now())?;
    let (mut tx, locked) = lock_group(&svc, caller.tenant.0, group).await?;
    let now = svc.clock.now();
    let request_hash = request_digest(&caller, &req)?;
    let previous: Option<(Vec<u8>, Value)> = sqlx::query_as(
        "SELECT request_hash, receipt FROM palisade.group_enforcement
         WHERE tenant_id = $1 AND group_id = $2
           AND (report_id = $3 OR ($3 IS NULL AND ungated_base_hash = $4))",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(req.report_id.map(uuid))
    .bind(req.base_hash.as_bytes().as_slice())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    if let Some((prior, receipt)) = previous {
        if prior != request_hash.as_bytes() {
            return Err(conflict(
                "evidence or signed base already used for a different publication",
            ));
        }
        return Ok(Json(receipt));
    }
    let base = locked.verify(&svc.authority, caller.tenant.0, group, req.base_hash, now)?;
    let (ack, report_created_at, gate) = match (locked.require_readiness_for_enforce, req.report_id)
    {
        (true, Some(report_id)) => {
            let (ack, created_at, gate) =
                required_evidence(&svc, &mut tx, &caller, group, &req, report_id, now).await?;
            (ack, Some(created_at), Some(gate))
        }
        (true, None) => return Err(conflict("group requires a readiness report")),
        (false, None) if !req.readiness_ack => (false, None, None),
        (false, _) => {
            return Err(conflict(
                "omit report and acknowledgement when readiness is disabled",
            ));
        }
    };
    let change = authorize_transition(&caller, &req, base.body.document().policy.mode, ack, now)?;
    let draft = req
        .draft
        .validate()
        .map_err(|_| conflict("invalid policy draft"))?;
    let compiled = compile_enforce_draft(&base, &draft, now.unix_micros(), &BundleLimits::DEFAULT)
        .map_err(|e| {
            Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY).with_detail(e.to_string())
        })?;
    // The compiler has reproduced the signed base, including its governance digest.
    let review_dates = draft
        .document()
        .rule_sets
        .iter()
        .flat_map(|set| &set.rules)
        .filter_map(|rule| palisade_policy::analysis::due(rule).map(|due| (rule.id, due)))
        .collect();
    let (version, bundle_hash) = write_signed(
        &mut tx,
        &svc.authority,
        caller.tenant.0,
        group,
        &compiled,
        Some(&review_dates),
        now,
    )
    .await?;
    let disabled_revision =
        (!locked.require_readiness_for_enforce).then_some(locked.readiness_gate_revision);
    let receipt = json!({
        "tenant_id":caller.tenant, "group_id":group, "report_id":req.report_id,
        "policy_id":draft.document().policy.id, "revision":draft.document().policy.revision,
        "base_hash":req.base_hash, "bundle_hash":bundle_hash, "version":version,
        "old_mode":change.old, "new_mode":change.new, "actor":change.actor, "token_id":caller.id,
        "require_readiness_for_enforce":locked.require_readiness_for_enforce,
        "readiness_gate_revision":locked.readiness_gate_revision, "readiness_gate":gate,
        "reason":change.reason, "ticket":change.ticket, "readiness_ack_required":ack,
        "readiness_ack":req.readiness_ack, "readiness_acked":change.readiness_acked, "published_at":now
    });
    sqlx::query(
        "INSERT INTO palisade.group_enforcement
         (tenant_id, group_id, report_id, version, request_hash, receipt, report_created_at,
          ungated_base_hash, disabled_gate_revision)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::timestamptz, $8, $9)",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(req.report_id.map(uuid))
    .bind(version)
    .bind(request_hash.as_bytes().as_slice())
    .bind(&receipt)
    .bind(report_created_at)
    .bind(disabled_revision.map(|_| req.base_hash.as_bytes().as_slice()))
    .bind(disabled_revision)
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let _ = svc.policy_nudges.send((caller.tenant, group));
    Ok(Json(receipt))
}

/// Recover a single authoring document only when it reproduces the complete signed body.
pub(crate) fn authored_source(
    base: &PolicyBundle,
    source: Option<PolicyDocument>,
) -> Result<PolicyDocument, Problem> {
    let sources = base.body.source_revisions();
    let doc = source
        .unwrap_or_else(|| base.body.document().clone())
        .validate()
        .map_err(|_| conflict("invalid authored source"))?
        .into_document();
    let revision = doc.policy.revision;
    if sources.policies != [(doc.policy.id, revision)]
        || Body::new(doc.clone(), base.body.libraries().to_vec(), sources.clone())
            .map_err(|_| conflict("invalid authored source"))?
            != base.body
    {
        return Err(conflict(
            "authored source must reproduce the signed single-policy group body including governance metadata",
        ));
    }
    Ok(doc)
}

pub(crate) fn request_digest(
    caller: &VerifiedToken,
    request: &impl Serialize,
) -> Result<Sha256Hex, Problem> {
    let bytes =
        serde_json::to_vec(&(&caller.id, &caller.created_by, request)).map_err(unavailable)?;
    Ok(content_hash(&bytes))
}

fn publisher(
    tokens: &dyn TokenStore,
    headers: &HeaderMap,
    group: Uuid7,
    now: Timestamp,
) -> Result<VerifiedToken, Problem> {
    group_operator(tokens, headers, group, now, "publish")
}

pub(crate) fn group_operator(
    tokens: &dyn TokenStore,
    headers: &HeaderMap,
    group: Uuid7,
    now: Timestamp,
    permission: &str,
) -> Result<VerifiedToken, Problem> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(bearer, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope(&format!("policy:tenant_{permission}"))
        && !caller.has_scope(&format!("policy:group_{permission}:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    Ok(caller)
}

#[derive(sqlx::FromRow)]
struct LockedBase {
    published_at: i64,
    require_readiness_for_enforce: bool,
    readiness_gate_revision: i64,
    version: i64,
    bundle_hash: Vec<u8>,
    envelope: Vec<u8>,
}

async fn lock_group(
    svc: &EnrolService,
    tenant: Uuid7,
    group: Uuid7,
) -> Result<(TenantTx, LockedBase), Problem> {
    let super::DeviceStore::Postgres(pg) = svc.policy_store() else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut tx = pg
        .db
        .read_committed_tx(&TenantScope::one(uuid(tenant)))
        .await
        .map_err(unavailable)?;
    // The group lock conflicts with the FK check for a new report, so a
    // superseding report cannot commit between the readiness check and the write.
    // Settings writers also lock g. Hold both locks until the receipt commits.
    // Read receipts after locking to see a concurrent winner at READ COMMITTED.
    let base = sqlx::query_as(
        "SELECT g.require_readiness_for_enforce, COALESCE(g.readiness_gate_revision, 0) AS readiness_gate_revision,
                p.version, p.bundle_hash, p.envelope, (extract(epoch from p.published_at)*1000000)::bigint AS published_at FROM palisade.computer_group g
         JOIN palisade.published_policy p ON p.tenant_id = g.tenant_id AND p.group_id = g.id
         WHERE g.tenant_id = $1 AND g.id = $2 FOR UPDATE OF g, p",
    )
    .bind(uuid(tenant))
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    Ok((tx, base))
}

impl LockedBase {
    fn verify(
        &self,
        authority: &Authority,
        tenant: Uuid7,
        group: Uuid7,
        base_hash: Sha256Hex,
        now: Timestamp,
    ) -> Result<PolicyBundle, Problem> {
        if self.bundle_hash != base_hash.as_bytes() {
            return Err(conflict("published group policy changed"));
        }
        let bundle = verify_group_envelope(
            authority,
            &self.envelope,
            Target {
                tenant,
                scope: TargetScope::Group(group),
            },
            u64::try_from(self.version).map_err(|_| conflict("invalid group policy version"))?,
            base_hash,
            now,
        )?;
        require_current(&bundle, now)?;
        Ok(bundle)
    }
}

/// Verify both the signed payload and its binding to the durable publication.
fn verify_group_envelope(
    authority: &Authority,
    envelope: &[u8],
    target: Target,
    version: u64,
    base_hash: Sha256Hex,
    now: Timestamp,
) -> Result<PolicyBundle, Problem> {
    let verification = verify_envelope(authority, envelope, now)?;
    if !matches!(verification.examined(), Examined::Parsed { meta, signature_valid: true, .. } if meta.sha256 == base_hash)
    {
        return Err(conflict(
            "signed payload differs from the observed bundle hash",
        ));
    }
    let base = verification
        .into_bundle()
        .ok_or_else(|| conflict("a trusted signed group bundle is required"))?;
    if base.header.target != target
        || base.header.policy_version != version
        || content_hash(&base.to_bytes().map_err(unavailable)?) != base_hash
    {
        return Err(conflict(
            "signed base differs from the observed group policy",
        ));
    }
    Ok(base)
}

async fn write_signed(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: Uuid7,
    group: Uuid7,
    compiled: &Compiled,
    authored_dates: Option<&BTreeMap<RuleId, Date>>,
    now: Timestamp,
) -> Result<(i64, Sha256Hex), Problem> {
    let signed = authority
        .sign_policy(&compiled.bytes)
        .map_err(unavailable)?;
    // A loaded ceremony key must still be accepted by the agent trust set.
    verified(authority, &signed, now)?;
    let bundle_hash = content_hash(&compiled.bytes);
    let version = i64::try_from(compiled.bundle.header.policy_version).map_err(unavailable)?;
    sqlx::query(
        "UPDATE palisade.published_policy SET version=$3, bundle_hash=$4, envelope=$5,
            review_dates=COALESCE($7, review_dates),
            review_dates_hash=CASE WHEN COALESCE($7, review_dates) IS NOT NULL THEN $4 END,
            published_at='epoch'::timestamptz + $6::bigint * interval '1 microsecond'
            WHERE tenant_id=$1 AND group_id=$2",
    )
    .bind(uuid(tenant))
    .bind(uuid(group))
    .bind(version)
    .bind(bundle_hash.as_bytes().as_slice())
    .bind(signed)
    .bind(now.unix_micros())
    .bind(authored_dates.map(sqlx::types::Json))
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    Ok((version, bundle_hash))
}

async fn required_evidence(
    svc: &EnrolService,
    tx: &mut TenantTx,
    caller: &VerifiedToken,
    group: Uuid7,
    req: &Promotion,
    report_id: Uuid7,
    now: Timestamp,
) -> Result<(bool, String, ReadinessParams), Problem> {
    let members = match &svc.store {
        super::DeviceStore::Postgres(_) => {
            super::PgEnrolStore::group_members(tx, caller.tenant, group)
                .await
                .map_err(unavailable)?
        }
        super::DeviceStore::Local(store) => {
            crate::lookback::routes::group_devices(store, caller.tenant, group)
        }
    };
    let gate = group_gate_params(tx, caller.tenant, group)
        .await
        .map_err(unavailable)?;
    let members = crate::lookback::routes::membership_hash(&members);
    let base_revision = req
        .draft
        .policy
        .revision
        .checked_sub(1)
        .and_then(|v| i64::try_from(v).ok())
        .ok_or_else(|| conflict("invalid draft revision"))?;
    // Only a full live group observation can authorize a write. Fail closed on
    // legacy reports, simulations, superseded evidence, and a window so old it
    // no longer overlaps a lookback of the same duration ending now.
    let (ack, created_at, params): (bool, String, Value) = sqlx::query_as(
        "SELECT report->'readiness_ack_required' = 'true'::jsonb, created_at::text, report->'params'
         FROM palisade.readiness_report r
         WHERE tenant_id = $1 AND group_id = $2 AND id = $3 AND policy_id = $4
           AND policy_revision = $5 AND report->>'publication_base_hash' = $6
           AND report->>'publication_members_hash' = $8
           AND report->>'inbox_coverage_source' = 'live_group'
           AND report->'inbox_coverage'->>'group' = group_id::text
           AND report->'policy' = jsonb_build_array(policy_id::text, policy_revision)
           AND report->'candidate' = 'null'::jsonb
           AND report->'readiness_ack_required' = to_jsonb(devices = 0 OR devices_ready <> devices)
           AND jsonb_typeof(report->'params') = 'object'
           AND window_until - window_from = $9::bigint * interval '24 hours'
           AND report->'window' = jsonb_build_array(extract(epoch FROM window_from), extract(epoch FROM window_until))
           AND window_until <= to_timestamp($7::bigint::double precision)
           AND window_until + (window_until - window_from) > to_timestamp($7::bigint::double precision)
           AND NOT EXISTS (
               SELECT 1 FROM palisade.readiness_report newer
               WHERE newer.tenant_id = r.tenant_id AND newer.group_id = r.group_id
                 AND newer.report ? 'publication_base_hash'
                 AND (newer.window_until, newer.created_at, newer.id) > (r.window_until, r.created_at, r.id)
           )",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(uuid(report_id))
    .bind(uuid(req.draft.policy.id.0))
    .bind(base_revision)
    .bind(req.base_hash.to_string())
    .bind(now.unix_micros().div_euclid(1_000_000))
    .bind(members.to_string())
    .bind(i64::from(gate.period_days))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| conflict("current readiness evidence for this group and draft is required"))?;
    if !matches_gate(&params, &gate) {
        return Err(conflict(
            "readiness parameters do not satisfy the group promotion gate",
        ));
    }
    Ok((ack, created_at, gate))
}

// Saved evidence must explicitly attest each threshold. Request defaults are
// for new analyses and cannot supply missing facts in historical reports.
fn matches_gate(params: &Value, gate: &ReadinessParams) -> bool {
    let count = |key: &str| params[key].as_u64();
    count("period_days") == Some(u64::from(gate.period_days))
        && count("max_would_blocks_per_device_per_day")
            .is_some_and(|n| n <= u64::from(gate.max_would_blocks_per_device_per_day))
        && count("max_distinct_new_items_per_day")
            .is_some_and(|n| n <= u64::from(gate.max_distinct_new_items_per_day))
        && count("min_observation_days").is_some_and(|n| {
            (u64::from(gate.min_observation_days)..=u64::from(gate.period_days)).contains(&n)
        })
        && count("max_unresolved_triage_items") == gate.max_unresolved_triage_items
}

fn authorize_transition(
    caller: &VerifiedToken,
    req: &Promotion,
    from: Mode,
    ack: bool,
    now: Timestamp,
) -> Result<palisade_policy::mode::machine::ModeChanged, Problem> {
    let mut transition = Request::new(Mode::Enforce, &caller.created_by);
    transition.readiness_ack = req.readiness_ack;
    transition.reason.clone_from(&req.reason);
    transition.ticket.clone_from(&req.ticket);
    ModeMachine::new(from)
        .transition(
            &transition,
            &Governance {
                readiness_ack_required: ack,
                ..Governance::default()
            },
            Now {
                wall_secs: now.unix_micros().div_euclid(1_000_000),
                monotonic_secs: 0,
            },
        )
        .map_err(|e| Problem::for_status(StatusCode::CONFLICT).with_detail(e.to_string()))?
        .pop()
        .ok_or_else(|| conflict("expected a mode change"))
}

/// Verify the signed bytes and their binding to the row selected for this group.
pub(crate) fn verified_group(
    authority: &Authority,
    published: &super::Published,
    tenant: palisade_proto::events::TenantId,
    group: Uuid7,
    now: Timestamp,
) -> Result<PolicyBundle, Problem> {
    verify_group_envelope(
        authority,
        &published.envelope,
        Target {
            tenant: tenant.0,
            scope: TargetScope::Group(group),
        },
        published.version,
        published.bundle_hash,
        now,
    )
}

pub(crate) fn require_current(bundle: &PolicyBundle, now: Timestamp) -> Result<(), Problem> {
    if bundle
        .header
        .expires_at
        .is_some_and(|end| end <= now.unix_micros())
    {
        return Err(conflict("published group policy has expired"));
    }
    Ok(())
}

pub(super) fn verified(
    authority: &Authority,
    bytes: &[u8],
    now: Timestamp,
) -> Result<PolicyBundle, Problem> {
    verify_envelope(authority, bytes, now)?
        .into_bundle()
        .ok_or_else(|| conflict("a trusted signed group bundle is required"))
}

fn verify_envelope(
    authority: &Authority,
    bytes: &[u8],
    now: Timestamp,
) -> Result<envelope::Verified, Problem> {
    let mut anchor = TrustAnchor::new(authority.root_key().clone(), SkewTolerance::DEFAULT)
        .map_err(unavailable)?;
    let trust = anchor
        .accept(&authority.trust_set(), now)
        .map_err(unavailable)?;
    let verifier = envelope::Agent {
        version: AgentVersion::new(1, 0, 0),
        limits: BundleLimits::DEFAULT,
        skew: SkewTolerance::DEFAULT,
        mode: EffectiveMode::ENFORCE,
    };
    Ok(envelope::verify(bytes, trust, &verifier, now))
}
