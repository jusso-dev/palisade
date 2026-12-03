//! Group hygiene from the signed publication and authenticated counters.
pub(super) mod retirement;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
};
use palisade_policy::{
    analysis,
    model::{Date, RuleId},
};
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use serde_json::{Value, json};
use sqlx::types::Uuid;

use super::{
    DeviceStore, EnrolService, PgEnrolStore,
    publication::{require_current, verified_group},
};
use crate::{
    analytics::{Flag, HygieneParams, hygiene_with_review_dates},
    apps::{Application, Evidence, PgApplications, grouping},
    catalogue::{self, store::Snapshot},
    inbox::routes::Ids,
    lookback::postgres::DecisionWindow,
    problem::Problem,
    token::TokenStore,
};

fn unavailable(e: impl std::fmt::Display) -> Problem {
    tracing::error!(error = %e, "group hygiene report unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) async fn report(
    State((svc, tokens)): State<(Arc<EnrolService>, Arc<dyn TokenStore>)>,
    Path(group): Path<Uuid7>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let now = svc.clock.now();
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let caller = tokens
        .verify_authorization_header(auth, None, now)
        .map_err(|_| Problem::for_status(StatusCode::UNAUTHORIZED))?;
    if !caller.has_scope("analytics:tenant_read")
        && !caller.has_scope(&format!("analytics:group_read:{group}"))
    {
        return Err(Problem::for_status(StatusCode::FORBIDDEN));
    }
    let DeviceStore::Postgres(pg) = &svc.store else {
        return Err(Problem::for_status(StatusCode::SERVICE_UNAVAILABLE));
    };
    let tenant = caller.tenant;
    let mut window = DecisionWindow::open(
        &pg.db,
        tenant,
        group,
        now.unix_micros().div_euclid(1_000_000),
        Default::default(),
    )
    .await
    .map_err(unavailable)?;
    let published = window
        .published()
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            Problem::for_status(StatusCode::NOT_FOUND).with_detail("no published group policy")
        })?;
    let bundle = verified_group(&svc.authority, &published, tenant, group, now)?;
    require_current(&bundle, now)?;
    let doc = bundle.body.document();
    let members = window.members().clone();
    let active_devices = members.len();
    let usage = PgEnrolStore::rule_usage(&mut window.tx, tenant, group, doc, &members, now, None)
        .await
        .map_err(unavailable)?;
    let dates = sqlx::query_scalar::<_, sqlx::types::Json<BTreeMap<RuleId, Date>>>(
        "SELECT review_dates FROM palisade.published_policy
         WHERE tenant_id=$1 AND group_id=$2 AND review_dates_hash=$3",
    )
    .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
    .bind(Uuid::from_bytes(*group.as_bytes()))
    .bind(published.bundle_hash.as_bytes().as_slice())
    .fetch_optional(window.tx.conn())
    .await
    .map_err(unavailable)?;
    let inputs = CatalogueEvidence::load(&mut window, tenant).await?;
    window.tx.commit().await.map_err(unavailable)?;
    tokio::task::spawn_blocking(move || {
        let doc = bundle.body.document();
        let params = HygieneParams::default();
        let (risky, evidence, assessed) = inputs.map(|inputs| inputs.assess(now)).unwrap_or_default();
        let (report, rules_assessed) = hygiene_with_review_dates(
            doc,
            &usage,
            &risky,
            &evidence,
            &params,
            now,
            |rule| analysis::due(rule).or_else(|| dates.as_ref()?.get(&rule.id).copied()),
        );
        let mut unassessed = Vec::new();
        if report.rules.iter().any(|rule| rule.review_due.is_none()) {
            unassessed.push(Flag::Stale);
        }
        if !assessed || !rules_assessed {
            unassessed.push(Flag::RiskyCoverage);
        }
        Json(json!({
            "group_id":group, "as_of":now, "active_devices":active_devices, "unused_days":params.unused_days,
            "policy_id":doc.policy.id, "revision":doc.policy.revision, "policy_version":published.version,
            "policy_hash":published.bundle_hash, "rules":report.rules, "unused":report.unused,
            "risky_coverage_source":"catalogue_version_advisories", "unassessed_flags":unassessed
        }))
    }).await.map_err(unavailable)
}

/// All inputs come from the same snapshot as the verified publication.
struct CatalogueEvidence {
    entries: Vec<catalogue::Entry>,
    weight: catalogue::BusinessWeight,
    evidence: Evidence,
    apps: Vec<Application>,
    complete: bool,
}

impl CatalogueEvidence {
    async fn load(window: &mut DecisionWindow, tenant: TenantId) -> Result<Option<Self>, Problem> {
        let Snapshot { state, .. } = catalogue::store::Store::read_in(&mut window.tx, tenant)
            .await
            .map_err(unavailable)?;
        let entries = state.effective();
        if !entries.iter().any(|entry| !entry.advisories.is_empty()) || window.members().is_empty()
        {
            return Ok(None);
        }

        let inventoried = window.devices_with_inventory().await.map_err(unavailable)?;
        let mut evidence = Evidence::default();
        if window
            .inventory_sightings(&mut evidence)
            .await
            .map_err(unavailable)?
            .is_none()
        {
            return Ok(None);
        }
        let missing = window
            .resolve_identities(&mut evidence)
            .await
            .map_err(unavailable)?;
        let complete =
            missing.is_none() && usize::try_from(inventoried).ok() == Some(window.members().len());
        let hashes: Vec<_> = evidence
            .files
            .keys()
            .map(|h| h.as_bytes().to_vec())
            .collect();
        let apps = PgApplications::list_in(&mut window.tx, tenant, Some(&hashes))
            .await
            .map_err(unavailable)?;
        Ok(Some(Self {
            entries,
            weight: state.business_weight_percent,
            evidence,
            apps,
            complete,
        }))
    }

    fn assess(self, now: Timestamp) -> (BTreeSet<Sha256Hex>, Evidence, bool) {
        let mut ids = Ids::new(now);
        let grouped = grouping::group(&self.evidence, &self.apps, &mut || ids.next());
        if ids.failed {
            return Default::default();
        }
        let matching = catalogue::match_with_weight(
            &self.entries,
            &grouped.applications,
            &self.evidence,
            self.weight,
        );
        // Unmatched and ambiguous products or missing versions cannot prove a clean result.
        let advisory_entries: BTreeSet<_> = self
            .entries
            .iter()
            .filter(|entry| !entry.advisories.is_empty())
            .map(|entry| entry.id.as_str())
            .collect();
        let matched: BTreeSet<_> = matching
            .assessed
            .iter()
            .filter(|a| advisory_entries.contains(a.entry.as_str()))
            .flat_map(|a| &a.matched_files)
            .collect();
        let assessed = self.complete
            && self.evidence.files.iter().all(|(hash, facts)| {
                facts.empty
                    || (matched.contains(hash)
                        && facts
                            .product_version
                            .as_deref()
                            .and_then(palisade_policy::ops::Version::parse_strict)
                            .is_some())
            });
        (
            matching.vulnerable_files().collect(),
            self.evidence,
            assessed,
        )
    }
}
