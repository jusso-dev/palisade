//! Authenticated promotion of one observed group policy to Enforce (#69).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use palisade_policy::bundle::{
    AgentVersion, BundleLimits, PolicyBundle, Target, TargetScope, compile::compile_enforce_draft,
};
use palisade_policy::mode::machine::{Governance, ModeMachine, Now, Request};
use palisade_policy::model::{Mode, PolicyDocument};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use palisade_proto::pki::{SkewTolerance, TrustAnchor};
use palisade_proto::policy_bundle::{EffectiveMode, content_hash, envelope};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{EnrolService, authority::Authority};
use crate::db::TenantScope;
use crate::problem::Problem;
use crate::token::{TokenStore, VerifiedToken};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Promotion {
    report_id: Uuid7,
    base_hash: Sha256Hex,
    draft: PolicyDocument,
    #[serde(default)]
    readiness_ack: bool,
    reason: Option<String>,
    ticket: Option<String>,
}

fn conflict(detail: &str) -> Problem {
    Problem::for_status(StatusCode::CONFLICT).with_detail(detail)
}

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group policy publication unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

fn uuid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

pub(super) async fn publish(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
    Json(req): Json<Promotion>,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(bearer, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope("policy:tenant_publish")
        && !caller.has_scope(&format!("policy:group_publish:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let super::DeviceStore::Postgres(pg) = svc.policy_store() else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let mut tx = pg
        .db
        .tenant_tx(&TenantScope::one(uuid(caller.tenant.0)))
        .await
        .map_err(unavailable)?;
    // The group lock conflicts with the FK check for a new report, so a
    // superseding report cannot commit between the readiness check and the write.
    // The publication lock also serializes other writers of the device-facing row.
    // Read receipts after locking to see a concurrent winner at READ COMMITTED.
    let (version, hash, envelope): (i64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT p.version, p.bundle_hash, p.envelope FROM palisade.computer_group g
         JOIN palisade.published_policy p ON p.tenant_id = g.tenant_id AND p.group_id = g.id
         WHERE g.tenant_id = $1 AND g.id = $2 FOR UPDATE OF g, p",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| Problem::for_status(StatusCode::NOT_FOUND))?;
    let request_hash = content_hash(
        &serde_json::to_vec(&(&caller.id, &caller.created_by, &req)).map_err(unavailable)?,
    );
    let previous: Option<(Vec<u8>, Value)> = sqlx::query_as(
        "SELECT request_hash, receipt FROM palisade.group_enforcement
         WHERE tenant_id = $1 AND group_id = $2 AND report_id = $3",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(uuid(req.report_id))
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?;
    if let Some((prior, receipt)) = previous {
        if prior != request_hash.as_bytes() {
            return Err(conflict("report already used for a different publication"));
        }
        return Ok(Json(receipt));
    }
    if hash != req.base_hash.as_bytes() {
        return Err(conflict("published group policy changed"));
    }
    let members = match &svc.store {
        super::DeviceStore::Postgres(_) => {
            super::PgEnrolStore::group_members(&mut tx, caller.tenant, group)
                .await
                .map_err(unavailable)?
        }
        super::DeviceStore::Local(store) => {
            crate::lookback::routes::group_devices(store, caller.tenant, group)
        }
    };
    let (ack, report_created_at) = readiness_evidence(
        &mut tx,
        caller.tenant.0,
        group,
        &req,
        now,
        crate::lookback::routes::membership_hash(&members),
    )
    .await?;
    let base = verified(&svc.authority, &envelope, now)?;
    let target = Target {
        tenant: caller.tenant.0,
        scope: TargetScope::Group(group),
    };
    if base.header.target != target
        || i64::try_from(base.header.policy_version).ok() != Some(version)
        || base
            .header
            .expires_at
            .is_some_and(|t| t <= now.unix_micros())
        || content_hash(&base.to_bytes().map_err(unavailable)?) != req.base_hash
    {
        return Err(conflict(
            "signed base differs from the observed group policy or has expired",
        ));
    }
    let change = authorize_transition(&caller, &req, base.body.document().policy.mode, ack, now)?;
    let draft = req
        .draft
        .validate()
        .map_err(|_| conflict("invalid policy draft"))?;
    let compiled = compile_enforce_draft(&base, &draft, now.unix_micros(), &BundleLimits::DEFAULT)
        .map_err(|e| {
            Problem::for_status(StatusCode::UNPROCESSABLE_ENTITY).with_detail(e.to_string())
        })?;
    let signed = svc
        .authority
        .sign_policy(&compiled.bytes)
        .map_err(unavailable)?;
    // A loaded ceremony key must still be accepted by the agent trust set.
    verified(&svc.authority, &signed, now)?;
    let bundle_hash = content_hash(&compiled.bytes);
    let version = i64::try_from(compiled.bundle.header.policy_version).map_err(unavailable)?;
    let receipt = json!({
        "tenant_id":caller.tenant, "group_id":group, "report_id":req.report_id,
        "policy_id":draft.document().policy.id, "revision":draft.document().policy.revision,
        "base_hash":req.base_hash, "bundle_hash":bundle_hash, "version":version,
        "old_mode":change.old, "new_mode":change.new, "actor":change.actor, "token_id":caller.id,
        "reason":change.reason, "ticket":change.ticket, "readiness_ack_required":ack,
        "readiness_ack":req.readiness_ack, "readiness_acked":change.readiness_acked, "published_at":now
    });
    sqlx::query(
        "UPDATE palisade.published_policy SET version=$3, bundle_hash=$4, envelope=$5,
            published_at='epoch'::timestamptz + $6::bigint * interval '1 microsecond'
            WHERE tenant_id=$1 AND group_id=$2",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(version)
    .bind(bundle_hash.as_bytes().as_slice())
    .bind(signed)
    .bind(now.unix_micros())
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    sqlx::query(
        "INSERT INTO palisade.group_enforcement
         (tenant_id, group_id, report_id, version, request_hash, receipt, report_created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text::timestamptz)",
    )
    .bind(uuid(caller.tenant.0))
    .bind(uuid(group))
    .bind(uuid(req.report_id))
    .bind(version)
    .bind(request_hash.as_bytes().as_slice())
    .bind(&receipt)
    .bind(report_created_at)
    .execute(tx.conn())
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let _ = svc.policy_nudges.send((caller.tenant, group));
    Ok(Json(receipt))
}

async fn readiness_evidence(
    tx: &mut crate::db::TenantTx,
    tenant: Uuid7,
    group: Uuid7,
    req: &Promotion,
    now: Timestamp,
    members: Sha256Hex,
) -> Result<(bool, String), Problem> {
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
    sqlx::query_as(
        "SELECT report->'readiness_ack_required' = 'true'::jsonb, created_at::text
         FROM palisade.readiness_report r
         WHERE tenant_id = $1 AND group_id = $2 AND id = $3 AND policy_id = $4
           AND policy_revision = $5 AND report->>'publication_base_hash' = $6
           AND report->>'publication_members_hash' = $8
           AND report->>'inbox_coverage_source' = 'live_group'
           AND report->'inbox_coverage'->>'group' = group_id::text
           AND report->'policy' = jsonb_build_array(policy_id::text, policy_revision)
           AND report->'candidate' = 'null'::jsonb
           AND report->'readiness_ack_required' = to_jsonb(devices = 0 OR devices_ready <> devices)
           AND window_until <= to_timestamp($7::bigint::double precision)
           AND window_until + (window_until - window_from) > to_timestamp($7::bigint::double precision)
           AND NOT EXISTS (
               SELECT 1 FROM palisade.readiness_report newer
               WHERE newer.tenant_id = r.tenant_id AND newer.group_id = r.group_id
                 AND newer.report ? 'publication_base_hash'
                 AND (newer.window_until, newer.created_at, newer.id) > (r.window_until, r.created_at, r.id)
           )",
    )
    .bind(uuid(tenant))
    .bind(uuid(group))
    .bind(uuid(req.report_id))
    .bind(uuid(req.draft.policy.id.0))
    .bind(base_revision)
    .bind(req.base_hash.to_string())
    .bind(now.unix_micros().div_euclid(1_000_000))
    .bind(members.to_string())
    .fetch_optional(tx.conn())
    .await
    .map_err(unavailable)?
    .ok_or_else(|| conflict("current readiness evidence for this group and draft is required"))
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

pub(super) fn verified(
    authority: &Authority,
    bytes: &[u8],
    now: Timestamp,
) -> Result<PolicyBundle, Problem> {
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
    envelope::verify(bytes, trust, &verifier, now)
        .into_bundle()
        .ok_or_else(|| conflict("a trusted signed group bundle is required"))
}
