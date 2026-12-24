//! Turns what the console says about groups, policies and deployments into
//! the signed bundles that agents fetch.
//!
//! [`settle`] works out which revisions each group has been given, in
//! memory. [`publish`] then compares that with what was last published and
//! signs what differs, in the transaction of the change that caused it.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use palisade_policy::bundle::{
    BundleLimits, Compiled, Header, Source, SourceRevisions, Target, TargetScope,
};
use palisade_policy::library::{Catalogue, Visibility};
use palisade_policy::model::{Date, PolicyDocument, RuleId};
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{TenantId, Timestamp, Uuid7};
use palisade_proto::policy_bundle::content_hash;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::types::{Json, Uuid};

use super::FleetLink;
use crate::db::{DbError, TenantTx};
use crate::enrol::tracks::{self, Canary};
use crate::mgmt::MgmtState;
use crate::mgmt::deploy::RolloutGroup;
use crate::mgmt::groups::{ComputerGroup, EnforcementMode};
use crate::mgmt::policy_lifecycle::{ManagedPolicy, PolicyRevision, PolicyRule};
use crate::policy_sim::{
    PolicySimServerError, compile_managed_policy, deterministic_uuid7, map_enforcement_mode,
};

/// Why a change could not be published.
#[derive(Debug)]
pub(in crate::mgmt) enum PublishError {
    /// The database refused or could not be reached.
    Db(DbError),
    /// The change asks for something that cannot be sent to computers.
    Refused(StatusCode, String),
}

impl PublishError {
    /// For a change with nobody to answer.
    pub(in crate::mgmt) fn into_db(self) -> DbError {
        match self {
            Self::Db(e) => e,
            Self::Refused(_, detail) => DbError(detail),
        }
    }
}

impl From<DbError> for PublishError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

impl From<sqlx::Error> for PublishError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e.into())
    }
}

/// The groups of one tenant, with everything they inherit.
struct Tenant {
    id: String,
    groups: BTreeMap<String, ComputerGroup>,
    /// Policies that apply to every group, or to groups whose name starts
    /// with a prefix, from the tenants above: owner, policy, prefix.
    global: Vec<(String, String, Option<String>)>,
}

impl Tenant {
    fn load(state: &MgmtState, id: &str) -> Self {
        let ancestors = state.tenants.ancestors_of(id);
        Self {
            id: id.to_owned(),
            groups: state
                .groups
                .list_groups(id)
                .into_iter()
                .map(|g| (g.id.clone(), g))
                .collect(),
            global: state
                .policies
                .global_policies_for_ancestors(&ancestors)
                .into_iter()
                .map(|(owner, policy, _, prefix)| (owner, policy, prefix))
                .collect(),
        }
    }

    /// The group and its ancestors, nearest first.
    fn chain<'a>(&'a self, group: &'a ComputerGroup) -> Vec<&'a ComputerGroup> {
        let mut chain = vec![group];
        let mut next = group.parent_id.as_deref();
        while let Some(parent) = next.and_then(|p| self.groups.get(p)) {
            if chain.iter().any(|g| g.id == parent.id) {
                break;
            }
            chain.push(parent);
            next = parent.parent_id.as_deref();
        }
        chain
    }

    /// The strictest mode of the group and its ancestors.
    fn mode(&self, group: &ComputerGroup) -> EnforcementMode {
        self.chain(group)
            .iter()
            .map(|g| g.mode)
            .max()
            .unwrap_or_default()
    }

    fn global_for<'a>(
        &'a self,
        group: &'a ComputerGroup,
    ) -> impl Iterator<Item = (&'a str, &'a str)> {
        let name = group.name.to_ascii_lowercase();
        self.global
            .iter()
            .filter(move |(_, _, prefix)| {
                prefix
                    .as_ref()
                    .is_none_or(|p| name.starts_with(&p.to_ascii_lowercase()))
            })
            .map(|(owner, policy, _)| (owner.as_str(), policy.as_str()))
    }

    /// Policies assigned to the group or its ancestors, outermost first.
    fn assigned(&self, group: &ComputerGroup) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for g in self.chain(group).into_iter().rev() {
            for policy in &g.assigned_policy_ids {
                if !out.contains(policy) {
                    out.push(policy.clone());
                }
            }
        }
        out
    }
}

/// A tenant's groups as deployments see them.
pub(in crate::mgmt) fn rollout_groups(state: &MgmtState, tenant: &str) -> Vec<RolloutGroup> {
    let tenant = Tenant::load(state, tenant);
    tenant
        .groups
        .values()
        .filter(|g| !g.staging_only)
        .map(|g| RolloutGroup {
            id: g.id.clone(),
            chain: tenant.chain(g).iter().map(|c| c.id.clone()).collect(),
            policies: tenant.assigned(g),
            auto_deploy: g.auto_deploy_on_publish && tenant.mode(g) != EnforcementMode::Enforce,
        })
        .collect()
}

/// The strictest mode of a group and its ancestors, and the policies that
/// apply to it: the policy's ID, its owner, and the ID of the ancestor group it
/// is inherited from. A policy from a tenant above names that tenant.
pub(crate) fn applies_to(
    state: &MgmtState,
    tenant: &str,
    group: &ComputerGroup,
) -> (EnforcementMode, Vec<(String, String, Option<String>)>) {
    let tenant = Tenant::load(state, tenant);
    let mut policies: Vec<(String, String, Option<String>)> = tenant
        .global_for(group)
        .map(|(owner, policy)| (policy.to_owned(), owner.to_owned(), Some(owner.to_owned())))
        .collect();
    for g in tenant.chain(group) {
        for policy in &g.assigned_policy_ids {
            if !policies.iter().any(|(id, ..)| id == policy) {
                policies.push((
                    policy.clone(),
                    tenant.id.clone(),
                    (g.id != group.id).then(|| g.id.clone()),
                ));
            }
        }
    }
    (tenant.mode(group), policies)
}

/// Records which policy revisions each group has been given.
pub(in crate::mgmt) fn settle(state: &MgmtState) {
    for tenant in state.tenants.list_all() {
        let groups = rollout_groups(state, &tenant.id);
        let published = state
            .policies
            .list_policies(&tenant.id, false)
            .into_iter()
            .filter_map(|p| Some((p.id, p.active_revision_no?)))
            .collect();
        state.deploy.settle(&tenant.id, &groups, &published);
    }
}

/// What a group's computers should run.
struct Desired {
    name: String,
    mode: EnforcementMode,
    revisions: BTreeMap<String, i64>,
    parts: Vec<(ManagedPolicy, PolicyRevision)>,
}

const fn mode_str(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::PassThrough => "pass_through",
        EnforcementMode::Audit => "audit",
        EnforcementMode::Enforce => "enforce",
    }
}

impl Desired {
    fn new(
        state: &MgmtState,
        tenant: &Tenant,
        group: &ComputerGroup,
        given: &BTreeMap<String, i64>,
    ) -> Self {
        let mut wanted: Vec<(String, String, Option<i64>)> = tenant
            .global_for(group)
            .map(|(owner, policy)| (owner.to_owned(), policy.to_owned(), None))
            .collect();
        wanted.extend(
            tenant
                .assigned(group)
                .into_iter()
                .filter_map(|p| Some((tenant.id.clone(), p.clone(), Some(*given.get(&p)?)))),
        );
        let parts: Vec<(ManagedPolicy, PolicyRevision)> = wanted
            .into_iter()
            .filter_map(|(owner, policy, revision)| {
                let meta = state
                    .policies
                    .get_policy(&owner, &policy)
                    .filter(|p| p.deleted_at_secs.is_none())?;
                let revision = match revision {
                    Some(n) => state.policies.get_revision(&owner, &policy, n)?,
                    None => state.policies.active_revision(&owner, &policy)?,
                };
                Some((meta, revision))
            })
            .collect();
        // Enforcing with no policy would stop everything but the operating
        // system, which nobody asked for by removing one.
        let mode = if parts.is_empty() {
            EnforcementMode::Audit
        } else {
            tenant.mode(group)
        };
        Self {
            name: group.name.clone(),
            mode,
            revisions: parts
                .iter()
                .map(|(p, r)| (p.id.clone(), r.revision_no))
                .collect(),
            parts,
        }
    }

    /// Identifies the content, so an unchanged group is not published again.
    fn digest(&self) -> [u8; 32] {
        let parts: Vec<_> = self
            .parts
            .iter()
            .map(|(p, r)| {
                let groups: BTreeMap<&str, i64> = r
                    .resolved_rule_groups
                    .iter()
                    .map(|(id, g)| (id.as_str(), g.group_revision_no))
                    .collect();
                json!([p.id, p.name, r.revision_no, r.content_sha256, groups])
            })
            .collect();
        let doc = json!([1, self.name, mode_str(self.mode), parts]);
        Sha256::digest(doc.to_string().as_bytes()).into()
    }

    /// One policy document with every policy's rules. Its ID is the group's,
    /// so that it stays the same when the policies change.
    fn document(&self, group: Uuid7, version: u64) -> Result<ValidatedPolicy, String> {
        let mut merged: Option<PolicyDocument> = None;
        let mut ids: BTreeSet<RuleId> = BTreeSet::new();
        for (meta, revision) in &self.parts {
            let extra: Vec<PolicyRule> = revision
                .resolved_rule_groups
                .values()
                .flat_map(|g| g.entries.iter().cloned())
                .collect();
            let mut doc = compile_managed_policy(meta, version, &revision.document, &extra)
                .map_err(|e| {
                    let (PolicySimServerError::Validation(e) | PolicySimServerError::NotFound(e)) =
                        e;
                    format!("policy '{}': {e}", meta.name)
                })?
                .into_document();
            // Two policies can hold copies of one rule.
            for rule in doc.rule_sets.iter_mut().flat_map(|s| &mut s.rules) {
                if !ids.insert(rule.id) {
                    rule.id = RuleId::from(deterministic_uuid7(
                        "rule-copy",
                        &format!("{}:{}", meta.id, rule.id),
                    ));
                    ids.insert(rule.id);
                }
            }
            match &mut merged {
                None => merged = Some(doc),
                Some(all) => {
                    all.policy.rule_sets.append(&mut doc.policy.rule_sets);
                    all.rule_sets.append(&mut doc.rule_sets);
                }
            }
        }
        let mut doc = match merged {
            Some(d) => d,
            None => PolicyDocument::from_json(
                &json!({
                    "schema_version": "1.0.0",
                    "policy": {
                        "id": group.to_string(), "name": self.name,
                        "revision": version, "mode": "audit", "rule_sets": []
                    },
                    "rule_sets": []
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?,
        };
        doc.policy.id = palisade_policy::model::PolicyId::from(group);
        self.name.clone_into(&mut doc.policy.name);
        doc.policy.description = None;
        doc.policy.revision = version;
        doc.policy.mode = map_enforcement_mode(self.mode);
        doc.validate().map_err(|errors| {
            errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
    }

    fn compile(
        &self,
        tenant: Uuid7,
        group: Uuid7,
        version: u64,
        now: Timestamp,
    ) -> Result<(Compiled, BTreeMap<RuleId, Date>), String> {
        let policy = self.document(group, version)?;
        let review = policy
            .document()
            .rule_sets
            .iter()
            .flat_map(|s| &s.rules)
            .filter_map(|r| Some((r.id, palisade_policy::analysis::due(r)?)))
            .collect();
        let doc = policy.document();
        let mut header = Header::new(
            Target {
                tenant,
                scope: TargetScope::Group(group),
            },
            version,
            now.unix_micros(),
        );
        header.schema_version = doc.schema_version;
        let source = Source {
            policy: &policy,
            catalogue: &Catalogue::default(),
            from: Visibility::Global,
            sources: SourceRevisions {
                policies: vec![(doc.policy.id, version)],
                libraries: Vec::new(),
            },
            facts: palisade_policy::analysis::Facts::default(),
            admin: None,
        };
        palisade_policy::bundle::compile(&source, header, &BundleLimits::DEFAULT)
            .map(|c| (c, review))
            .map_err(|e| e.to_string())
    }
}

#[derive(sqlx::FromRow)]
struct Head {
    group_id: Uuid,
    /// The highest version any device of the group may have accepted.
    version: i64,
    /// What the console last published.
    content: Option<Vec<u8>>,
    mode: Option<String>,
    readiness_required: bool,
    ready: bool,
}

async fn heads(tx: &mut TenantTx, tenant: Uuid) -> Result<BTreeMap<Uuid, Head>, DbError> {
    let rows: Vec<Head> = sqlx::query_as(
        "SELECT g.id AS group_id,
                GREATEST(COALESCE(p.version, 0), COALESCE((
                    SELECT max(t.version) FROM palisade.device_policy t
                    JOIN palisade.device d ON d.tenant_id = t.tenant_id AND d.id = t.device_id
                    WHERE t.tenant_id = g.tenant_id
                      AND COALESCE(d.enrolled_group_id, d.group_id) = g.id), 0)) AS version,
                c.content_sha256 AS content, c.mode,
                g.require_readiness_for_enforce AS readiness_required,
                EXISTS (SELECT 1 FROM palisade.readiness_report r
                    WHERE r.tenant_id = g.tenant_id AND r.group_id = g.id
                      AND r.report -> 'readiness_ack_required' = 'false'::jsonb
                      AND r.report ->> 'publication_base_hash' = encode(p.bundle_hash, 'hex')
                      AND r.created_at > now() - interval '7 days') AS ready
         FROM palisade.computer_group g
         LEFT JOIN palisade.published_policy p ON p.tenant_id = g.tenant_id AND p.group_id = g.id
         LEFT JOIN LATERAL (
             SELECT content_sha256, mode FROM palisade.console_publication c
             WHERE c.tenant_id = g.tenant_id AND c.group_id = g.id AND c.device_id IS NULL
             ORDER BY version DESC LIMIT 1) c ON true
         WHERE g.tenant_id = $1 AND g.retired_at IS NULL",
    )
    .bind(tenant)
    .fetch_all(tx.conn())
    .await?;
    Ok(rows.into_iter().map(|h| (h.group_id, h)).collect())
}

/// Signs and stores a new bundle for every group whose content changed, and
/// for the devices that need their own. Returns the groups to notify after
/// the commit.
///
/// With `strict`, a group that cannot be published fails the whole change;
/// otherwise it is logged and keeps its last bundle.
pub(super) async fn publish(
    state: &MgmtState,
    link: &FleetLink,
    tx: &mut TenantTx,
    strict: bool,
) -> Result<Vec<(TenantId, Uuid7)>, PublishError> {
    let authority = link.service.authority();
    let mut nudges = Vec::new();
    if !authority.can_sign_policy() {
        tracing::debug!("no policy signing key; console policy is not sent to devices");
        return Ok(nudges);
    }
    let now = link.service.now();
    for tenant in state.tenants.list_all() {
        let (Ok(tenant_id), Some(tenant_uuid)) =
            (tenant.id.parse::<Uuid7>(), tenant.id.parse::<Uuid>().ok())
        else {
            continue;
        };
        let locked_down = state
            .deploy
            .lockdown_status(&tenant.id)
            .is_some_and(|l| l.active);
        let tenant = Tenant::load(state, &tenant.id);
        let heads = heads(tx, tenant_uuid).await?;
        let mut canaries: BTreeMap<Uuid7, Canary> = BTreeMap::new();
        for group in tenant.groups.values().filter(|g| !g.staging_only) {
            let (Ok(id), Some(head)) = (
                group.id.parse::<Uuid7>(),
                group.id.parse::<Uuid>().ok().and_then(|id| heads.get(&id)),
            ) else {
                continue;
            };
            let rollout = state.deploy.rollout(&group.id);
            let desired = Desired::new(state, &tenant, group, &rollout.revisions);
            let digest = desired.digest();
            let known = head.content.as_deref();
            let nothing_yet = desired.parts.is_empty() && known.is_none();
            if !nothing_yet && known != Some(digest.as_slice()) {
                if !strict && link.failed_before(&group.id, digest) {
                    continue;
                }
                let done = async {
                    if desired.mode == EnforcementMode::Enforce
                        && head.mode.as_deref() != Some("enforce")
                    {
                        require_readiness(&tenant, group, head, locked_down)?;
                    }
                    publish_group(tx, link, tenant_id, id, &desired, digest, head, now).await
                }
                .await;
                match done {
                    Ok(()) => nudges.push((TenantId(tenant_id), id)),
                    Err(PublishError::Refused(_, detail))
                        if !strict || link.failed_before(&group.id, digest) =>
                    {
                        link.failed(&group.id, digest);
                        tracing::error!(group = %group.id, detail,
                            "the group's policy cannot be published; its computers keep the last one");
                    }
                    Err(e) => return Err(e),
                }
            }
            if let Some(c) = rollout.canary {
                let mut revisions = rollout.revisions.clone();
                revisions.extend(c.revisions);
                let desired = Desired::new(state, &tenant, group, &revisions);
                // Some of the group's computers would start to block.
                if desired.mode == EnforcementMode::Enforce
                    && head.mode.as_deref() != Some("enforce")
                    && let Err(e) = require_readiness(&tenant, group, head, locked_down)
                {
                    if strict {
                        return Err(e);
                    }
                    tracing::error!(group = %group.id,
                        "the group's canary needs a readiness report before it enforces");
                    continue;
                }
                match desired.compile(tenant_id, id, 1, now) {
                    Ok((compiled, _)) => {
                        canaries.insert(
                            id,
                            Canary {
                                percent: c.percent,
                                content: desired.digest(),
                                bundle: compiled.bundle,
                                mode: mode_str(desired.mode),
                                revisions: json!(desired.revisions),
                            },
                        );
                    }
                    Err(e) if strict => return Err(refused(&desired.name, &e)),
                    Err(e) => tracing::error!(group = %group.id, error = e,
                        "the group's canary policy cannot be published"),
                }
            }
        }
        let changed = tracks::sync(tx, authority, tenant_id, &canaries, now).await?;
        nudges.extend(changed.into_iter().map(|g| (TenantId(tenant_id), g)));
    }
    Ok(nudges)
}

fn refused(group: &str, detail: &str) -> PublishError {
    PublishError::Refused(
        StatusCode::UNPROCESSABLE_ENTITY,
        format!("The policy of group '{group}' cannot be sent to its computers: {detail}"),
    )
}

/// Blocking a group's programs needs evidence that its rules cover them, or
/// somebody's decision to go without.
fn require_readiness(
    tenant: &Tenant,
    group: &ComputerGroup,
    head: &Head,
    locked_down: bool,
) -> Result<(), PublishError> {
    if locked_down || !head.readiness_required || head.ready {
        return Ok(());
    }
    let accepted = tenant
        .chain(group)
        .iter()
        .any(|g| g.mode == EnforcementMode::Enforce && g.readiness_override.is_some());
    if accepted {
        return Ok(());
    }
    Err(PublishError::Refused(
        StatusCode::CONFLICT,
        format!(
            "Group '{}' has no readiness report from the last 7 days that shows its rules cover \
             what its computers run. Give a reason to enforce without one.",
            group.name
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn publish_group(
    tx: &mut TenantTx,
    link: &FleetLink,
    tenant: Uuid7,
    group: Uuid7,
    desired: &Desired,
    digest: [u8; 32],
    head: &Head,
    now: Timestamp,
) -> Result<(), PublishError> {
    let version = u64::try_from(head.version)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| DbError("policy versions are exhausted".to_owned()))?;
    let (compiled, review_dates) = desired
        .compile(tenant, group, version, now)
        .map_err(|e| refused(&desired.name, &e))?;
    let envelope = link
        .service
        .authority()
        .sign_policy(&compiled.bytes)
        .map_err(|e| DbError(e.to_string()))?;
    let hash = content_hash(&compiled.bytes);
    let (tenant, group) = (
        Uuid::from_bytes(*tenant.as_bytes()),
        Uuid::from_bytes(*group.as_bytes()),
    );
    let version = i64::try_from(version).map_err(|e| DbError(e.to_string()))?;
    sqlx::query(
        "INSERT INTO palisade.published_policy (tenant_id, group_id, version, bundle_hash,
             envelope, published_at, review_dates, review_dates_hash)
         VALUES ($1, $2, $3, $4, $5,
             'epoch'::timestamptz + $6::bigint * interval '1 microsecond', $7, $4)
         ON CONFLICT (tenant_id, group_id) DO UPDATE SET version = EXCLUDED.version,
             bundle_hash = EXCLUDED.bundle_hash, envelope = EXCLUDED.envelope,
             published_at = EXCLUDED.published_at, review_dates = EXCLUDED.review_dates,
             review_dates_hash = EXCLUDED.review_dates_hash",
    )
    .bind(tenant)
    .bind(group)
    .bind(version)
    .bind(hash.as_bytes().as_slice())
    .bind(envelope)
    .bind(now.unix_micros())
    .bind(Json(review_dates))
    .execute(tx.conn())
    .await?;
    sqlx::query(
        "INSERT INTO palisade.console_publication (tenant_id, bundle_hash, group_id, version,
             content_sha256, mode, revisions, published_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
             'epoch'::timestamptz + $8::bigint * interval '1 microsecond')",
    )
    .bind(tenant)
    .bind(hash.as_bytes().as_slice())
    .bind(group)
    .bind(version)
    .bind(digest.as_slice())
    .bind(mode_str(desired.mode))
    .bind(json!(desired.revisions))
    .bind(now.unix_micros())
    .execute(tx.conn())
    .await?;
    tracing::info!(
        event = "policy.published",
        %tenant, %group, version, bundle_hash = %hash, mode = mode_str(desired.mode),
        policies = desired.parts.len(),
        "published the group's policy to its computers"
    );
    Ok(())
}
