//! Deletes the events, decided approvals, and stale inventory that are older
//! than their tenant keeps them (`events_days`, `approvals_days`, and
//! `inventory_days`).
//!
//! Every server runs this. Each batch is a change of its own, so a legal hold
//! or a longer retention applies from the next batch on, whichever server it
//! was made on, and the release of a hold counts only once it is committed.
//! The lock that orders changes is held for one batch at a time. The database
//! keeps the last 90 days of agent events whatever is asked of it
//! (`keep_recent`, migration 0054).

use std::collections::BTreeSet;
use std::time::Duration;

use sqlx::types::Uuid;

use crate::db::DbError;
use crate::mgmt::MgmtState;
use crate::mgmt::api::LegalHoldTargetKind;
use crate::mgmt::approvals::ApprovalPruneReport;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::persist::change_tx_to_read;
use crate::mgmt::tenants::MIN_EVENT_RETENTION_DAYS;

const INTERVAL: Duration = Duration::from_secs(3600);
/// Rows deleted in one transaction, which holds up other changes and one
/// device's uploads.
const BATCH: i64 = 1000;
/// Leaves room for other changes between batches.
const PAUSE: Duration = Duration::from_millis(20);
const DAY_MICROS: i64 = 86_400_000_000;
const IDENTITY: &str = "system:event-retention";
const APPROVAL_IDENTITY: &str = "system:approval-retention";
const INVENTORY_IDENTITY: &str = "system:inventory-retention";

/// Resolved active legal holds for one tenant used by in-memory retention sweepers.
#[derive(Debug, Clone, Default)]
pub(crate) struct RetentionHoldSet {
    /// Active tenant-wide hold (or an active hold with an empty target): keeps everything.
    pub hold_all: bool,
    /// Lowercased device IDs and hostnames protected directly or via a held group.
    pub held_devices: BTreeSet<String>,
    /// Lowercased group IDs and names protected directly or via an ancestor group hold.
    pub held_groups: BTreeSet<String>,
    /// Lowercased user identifiers protected by active user holds.
    pub held_users: BTreeSet<String>,
    /// Whether any active `User` hold exists for the tenant (used by device-only
    /// inventory stores that lack user attribution, failing closed like event retention).
    pub has_user_hold: bool,
}

impl RetentionHoldSet {
    /// Returns `true` if `device_id`, `hostname`, `primary_group_id`, or any of
    /// `additional_group_ids` is covered by an active legal hold.
    #[must_use]
    pub(crate) fn holds_device_or_groups(
        &self,
        device_id: &str,
        hostname: Option<&str>,
        primary_group_id: Option<&str>,
        additional_group_ids: &[String],
    ) -> bool {
        if self.hold_all {
            return true;
        }
        if !device_id.is_empty() && self.held_devices.contains(&device_id.to_ascii_lowercase()) {
            return true;
        }
        if let Some(host) = hostname
            && !host.is_empty()
            && self.held_devices.contains(&host.to_ascii_lowercase())
        {
            return true;
        }
        if let Some(gid) = primary_group_id
            && !gid.is_empty()
            && self.held_groups.contains(&gid.to_ascii_lowercase())
        {
            return true;
        }
        additional_group_ids
            .iter()
            .any(|gid| !gid.is_empty() && self.held_groups.contains(&gid.to_ascii_lowercase()))
    }

    /// Returns `true` if `user_id` is covered by an active tenant or user legal hold.
    #[must_use]
    pub(crate) fn holds_user_id(&self, user_id: &str) -> bool {
        if self.hold_all {
            return true;
        }
        !user_id.is_empty() && self.held_users.contains(&user_id.to_ascii_lowercase())
    }
}

/// Summary of stale inventory entries pruned in one retention sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InventoryPruneReport {
    /// Stale/disabled managed-computer inventory records removed from `GroupStore`.
    pub computers: u64,
    /// Rows removed from PostgreSQL `palisade.device_inventory_file`.
    pub pg_files: u64,
    /// Rows removed from PostgreSQL `palisade.device_inventory_state`.
    pub pg_states: u64,
}

impl InventoryPruneReport {
    /// Total inventory entries removed across memory and database stores.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.computers + self.pg_files + self.pg_states
    }
}

/// What active legal holds keep in one tenant.
enum Held {
    Everything,
    Only {
        devices: Vec<Uuid>,
        groups: Vec<Uuid>,
    },
}

impl MgmtState {
    /// Deletes expired events, decided approvals, and stale inventory until
    /// the task is stopped.
    pub async fn run_event_retention(self) {
        let mut tick = tokio::time::interval(INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.delete_expired_events().await {
                tracing::warn!(error = %e, "expired events were not all deleted; retrying");
            }
            if let Err(e) = self.prune_expired_approvals().await {
                tracing::warn!(error = %e, "expired approvals were not all pruned; retrying");
            }
            if let Err(e) = self.prune_expired_inventory().await {
                tracing::warn!(error = %e, "expired inventory was not all pruned; retrying");
            }
        }
    }

    /// Deletes every expired event, and returns how many there were.
    ///
    /// # Errors
    ///
    /// The database fails. What was deleted until then stays deleted, and is
    /// in the audit log.
    pub async fn delete_expired_events(&self) -> Result<u64, DbError> {
        if self.event_db().is_none() {
            return Ok(0);
        }
        let mut total = 0;
        let mut first_err: Option<DbError> = None;
        for tenant in self.tenants.list_all() {
            let Ok(id) = tenant.id.parse::<Uuid>() else {
                continue;
            };
            let mut deleted = 0;
            let ended = loop {
                match self.change(self.delete_expired_batch(id)).await {
                    Ok(0) => break Ok(()),
                    Ok(n) => deleted += n,
                    Err(e) => break Err(e),
                }
                tokio::time::sleep(PAUSE).await;
            };
            if deleted > 0 {
                tracing::info!(tenant = %id, deleted, "deleted events past their retention");
                let record = self.event_retention_record(&tenant.id, deleted);
                if let Err(e) = self.change(async { self.record_audit(record).await }).await {
                    tracing::warn!(tenant = %id, error = %e, "event retention audit record failed");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            total += deleted;
            if let Err(e) = ended {
                tracing::warn!(tenant = %id, error = %e, "expired event deletion failed for tenant; continuing");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(total)
    }

    /// Prunes decided/terminal approval requests, terminal armed installs, and
    /// expired Challenge/Response log records past each tenant's
    /// `approvals_days` retention setting.
    ///
    /// Open/pending approvals and any record under an active direct, group
    /// (including ancestor groups), user, tenant, or per-request legal hold are
    /// always preserved. Changes commit atomically with their authoritative
    /// audit record inside [`MgmtState::change`].
    ///
    /// # Errors
    ///
    /// Returns a [`DbError`] if state persistence or audit recording fails.
    pub async fn prune_expired_approvals(&self) -> Result<ApprovalPruneReport, DbError> {
        self.catch_up().await?;
        let mut total = ApprovalPruneReport::default();
        for tenant in self.tenants.list_all() {
            let tenant_id = tenant.id;
            let report = self
                .change(async {
                    let Some(days) = self.approvals_retention_days(&tenant_id) else {
                        return Ok(ApprovalPruneReport::default());
                    };
                    let holds = self.resolve_retention_holds(&tenant_id);
                    let report =
                        self.approvals
                            .prune_expired(&tenant_id, days, self.now_secs(), &holds);
                    if report.total() > 0 {
                        tracing::info!(
                            tenant = %tenant_id,
                            requests = report.requests,
                            armed_installs = report.armed_installs,
                            challenge_responses = report.challenge_responses,
                            retention_days = days,
                            "pruned approvals past their retention"
                        );
                        let record = self.approval_retention_record(&tenant_id, days, report);
                        self.record_audit(record).await?;
                    }
                    Ok(report)
                })
                .await?;
            total.requests += report.requests;
            total.armed_installs += report.armed_installs;
            total.challenge_responses += report.challenge_responses;
        }
        Ok(total)
    }

    /// Prunes stale/decommissioned/unseen inventory entries past each tenant's
    /// `inventory_days` retention setting, across both the durable management
    /// computer store (`GroupStore`) and PostgreSQL fleet inventory tables
    /// (`device_inventory_file` and `device_inventory_state`).
    ///
    /// Active devices and any device covered by an active direct, group
    /// (including ancestor groups), user, or tenant legal hold are never pruned.
    ///
    /// # Errors
    ///
    /// Returns a [`DbError`] if database pruning or authoritative audit
    /// recording fails. Halts immediately if authoritative audit recording fails.
    pub async fn prune_expired_inventory(&self) -> Result<InventoryPruneReport, DbError> {
        self.catch_up().await?;
        let has_pg = self.event_db().is_some();
        let mut total = InventoryPruneReport::default();
        let mut first_err: Option<DbError> = None;

        for tenant in self.tenants.list_all() {
            let tenant_id = tenant.id;
            let removed_computers = self
                .change(async {
                    let Some(days) = self.inventory_retention_days(&tenant_id) else {
                        return Ok(0_u64);
                    };
                    let holds = self.resolve_retention_holds(&tenant_id);
                    let removed = u64::try_from(self.groups.prune_stale_computers(
                        &tenant_id,
                        days,
                        self.now_secs(),
                        &holds,
                    ))
                    .unwrap_or(u64::MAX);
                    if removed > 0 {
                        tracing::info!(
                            tenant = %tenant_id,
                            computers = removed,
                            retention_days = days,
                            "pruned stale computer inventory past retention"
                        );
                        let record =
                            self.inventory_retention_record(&tenant_id, days, removed, 0, 0);
                        self.record_audit(record).await?;
                    }
                    Ok(removed)
                })
                .await?;
            total.computers += removed_computers;

            if !has_pg {
                continue;
            }
            let Ok(id) = tenant_id.parse::<Uuid>() else {
                continue;
            };
            let mut pg_files = 0_u64;
            let mut pg_states = 0_u64;
            let ended = loop {
                match self.change(self.delete_expired_inventory_batch(id)).await {
                    Ok((0, 0)) => break Ok(()),
                    Ok((files, states)) => {
                        pg_files += files;
                        pg_states += states;
                    }
                    Err(e) => break Err(e),
                }
                tokio::time::sleep(PAUSE).await;
            };
            if pg_files > 0 || pg_states > 0 {
                let days = self
                    .inventory_retention_days(&tenant_id)
                    .unwrap_or_default();
                tracing::info!(
                    tenant = %id,
                    files = pg_files,
                    states = pg_states,
                    retention_days = days,
                    "deleted database inventory past retention"
                );
                let record =
                    self.inventory_retention_record(&tenant_id, days, 0, pg_files, pg_states);
                if let Err(e) = self.change(async { self.record_audit(record).await }).await {
                    tracing::warn!(tenant = %id, error = %e, "inventory retention audit record failed; halting sweep");
                    return Err(e);
                }
            }
            total.pg_files += pg_files;
            total.pg_states += pg_states;
            if let Err(e) = ended {
                tracing::warn!(tenant = %id, error = %e, "expired inventory deletion failed for tenant; continuing");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(total)
    }

    /// Resolves all active legal holds for `tenant_id`, recursively expanding
    /// held computer groups to all descendant groups and propagating held group
    /// membership to their devices.
    #[must_use]
    pub(crate) fn resolve_retention_holds(&self, tenant_id: &str) -> RetentionHoldSet {
        let active_holds: Vec<_> = self
            .legal_holds
            .list(tenant_id)
            .into_iter()
            .filter(|h| h.active)
            .collect();
        if active_holds.is_empty() {
            return RetentionHoldSet::default();
        }

        let groups = self.groups.list_groups(tenant_id);
        let computers = self.groups.list_computers(tenant_id);
        let users = self.auth.list_users(tenant_id);
        let mut set = RetentionHoldSet::default();

        for hold in active_holds {
            let target = hold.target_id.trim();
            match hold.target_kind {
                LegalHoldTargetKind::Tenant => {
                    set.hold_all = true;
                    return set;
                }
                LegalHoldTargetKind::Group => {
                    if target.is_empty() {
                        set.hold_all = true;
                        return set;
                    }
                    // Cycle-safe BFS expanding matching group(s) to all descendants.
                    let mut frontier: Vec<String> = groups
                        .iter()
                        .filter(|g| {
                            g.id.eq_ignore_ascii_case(target) || g.name.eq_ignore_ascii_case(target)
                        })
                        .map(|g| g.id.clone())
                        .collect();
                    if frontier.is_empty() {
                        // Renamed or removed since: fail closed like PostgreSQL `held()`.
                        set.hold_all = true;
                        return set;
                    }
                    set.held_groups.insert(target.to_ascii_lowercase());
                    let mut visited: BTreeSet<String> = frontier.iter().cloned().collect();
                    while let Some(gid) = frontier.pop() {
                        if let Some(g) = groups.iter().find(|g| g.id == gid) {
                            set.held_groups.insert(g.id.to_ascii_lowercase());
                            if !g.name.trim().is_empty() {
                                set.held_groups.insert(g.name.trim().to_ascii_lowercase());
                            }
                        }
                        for child in &groups {
                            if child.parent_id.as_deref() == Some(gid.as_str())
                                && visited.insert(child.id.clone())
                            {
                                frontier.push(child.id.clone());
                            }
                        }
                    }
                }
                LegalHoldTargetKind::Device => {
                    if target.is_empty() {
                        set.hold_all = true;
                        return set;
                    }
                    let mut matched = false;
                    for c in &computers {
                        if c.id.eq_ignore_ascii_case(target)
                            || c.hostname.eq_ignore_ascii_case(target)
                        {
                            matched = true;
                            set.held_devices.insert(c.id.to_ascii_lowercase());
                            if !c.hostname.trim().is_empty() {
                                set.held_devices
                                    .insert(c.hostname.trim().to_ascii_lowercase());
                            }
                        }
                    }
                    if !matched {
                        // Renamed or removed since: fail closed like PostgreSQL `held()`.
                        set.hold_all = true;
                        return set;
                    }
                    set.held_devices.insert(target.to_ascii_lowercase());
                }
                LegalHoldTargetKind::User => {
                    set.has_user_hold = true;
                    if target.is_empty() {
                        set.hold_all = true;
                        return set;
                    }
                    set.held_users.insert(target.to_ascii_lowercase());
                    for u in &users {
                        if u.id.eq_ignore_ascii_case(target)
                            || u.username.eq_ignore_ascii_case(target)
                            || u.email.eq_ignore_ascii_case(target)
                        {
                            set.held_users.insert(u.id.to_ascii_lowercase());
                            if !u.username.trim().is_empty() {
                                set.held_users
                                    .insert(u.username.trim().to_ascii_lowercase());
                            }
                            if !u.email.trim().is_empty() {
                                set.held_users.insert(u.email.trim().to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }

        // Propagate held group membership (including descendants) to member devices
        // so approvals referencing a computer's ID/hostname remain protected even if
        // the approval captured an earlier group ID.
        if !set.held_groups.is_empty() {
            for c in &computers {
                let in_held_group = set
                    .held_groups
                    .contains(&c.primary_group_id.to_ascii_lowercase())
                    || c.additional_group_ids
                        .iter()
                        .any(|gid| set.held_groups.contains(&gid.to_ascii_lowercase()));
                if in_held_group {
                    set.held_devices.insert(c.id.to_ascii_lowercase());
                    if !c.hostname.trim().is_empty() {
                        set.held_devices
                            .insert(c.hostname.trim().to_ascii_lowercase());
                    }
                }
            }
        }

        set
    }

    /// Deletes one batch in the transaction of the running change, so the
    /// holds it goes by are committed with it or not at all.
    async fn delete_expired_batch(&self, tenant: Uuid) -> Result<u64, DbError> {
        let id = tenant.to_string();
        // Read again for every batch: this is where a new hold takes effect.
        let Some(days) = self.event_retention_days(&id) else {
            return Ok(0);
        };
        let cutoff = self
            .now_secs()
            .saturating_mul(1_000_000)
            .saturating_sub(i64::from(days) * DAY_MICROS);
        // Policy does not depend on events, so nothing needs publishing.
        let mut change = change_tx_to_read().await?;
        let tx = change.tx()?;
        let Held::Only { devices, groups } = self.held(tx, tenant).await? else {
            return Ok(0);
        };
        // The lock that uploads take. A device that is uploading now is left
        // for the next run.
        let device: Option<Uuid> = sqlx::query_scalar(
            "SELECT d.id FROM palisade.device d
             WHERE d.tenant_id = $1 AND d.id <> ALL ($3) AND d.group_id <> ALL ($4)
               AND EXISTS (SELECT FROM palisade.agent_event e
                   WHERE e.tenant_id = d.tenant_id AND e.device_id = d.id AND e.received_micros < $2
                     AND (e.group_id IS NULL OR e.group_id <> ALL ($4))
                     AND NOT EXISTS (SELECT FROM palisade.device_learning_expiry p
                         WHERE (p.tenant_id, p.device_id, p.seq) = (e.tenant_id, e.device_id, e.seq)))
             ORDER BY d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED",
        )
        .bind(tenant)
        .bind(cutoff)
        .bind(&devices)
        .bind(&groups)
        .fetch_optional(tx.conn())
        .await?;
        let Some(device) = device else {
            return Ok(0);
        };
        // An event that proves when a learning window ended is kept with it.
        let deleted = sqlx::query(
            "DELETE FROM palisade.agent_event
             WHERE tenant_id = $1 AND device_id = $2 AND seq IN (
                 SELECT e.seq FROM palisade.agent_event e
                 WHERE e.tenant_id = $1 AND e.device_id = $2 AND e.received_micros < $3
                   AND (e.group_id IS NULL OR e.group_id <> ALL ($4))
                   AND NOT EXISTS (SELECT FROM palisade.device_learning_expiry p
                       WHERE (p.tenant_id, p.device_id, p.seq) = (e.tenant_id, e.device_id, e.seq))
                 ORDER BY e.received_micros LIMIT $5)",
        )
        .bind(tenant)
        .bind(device)
        .bind(cutoff)
        .bind(&groups)
        .bind(BATCH)
        .execute(tx.conn())
        .await?
        .rows_affected();
        Ok(deleted)
    }

    /// Deletes one bounded batch of expired PostgreSQL inventory rows in the
    /// transaction of the running change, so legal holds and deletions commit
    /// atomically: first stale, revoked, or orphaned device inventories, then
    /// removed file tombstones older than `inventory_days`.
    async fn delete_expired_inventory_batch(&self, tenant: Uuid) -> Result<(u64, u64), DbError> {
        let id = tenant.to_string();
        let Some(days) = self.inventory_retention_days(&id) else {
            return Ok((0, 0));
        };
        let cutoff = self
            .now_secs()
            .saturating_mul(1_000_000)
            .saturating_sub(i64::from(days).saturating_mul(DAY_MICROS));
        // Policy does not depend on inventory retention, so nothing needs publishing.
        let mut change = change_tx_to_read().await?;
        let tx = change.tx()?;
        let Held::Only { devices, groups } = self.held(tx, tenant).await? else {
            return Ok((0, 0));
        };

        // 1. Stale, revoked, or orphaned device inventories (never active devices).
        // Lock `device_inventory_state` with `SKIP LOCKED` so concurrent uploads are untouched.
        // Orphaned rows (`d.id IS NULL`) fail closed whenever any group legal hold is active
        // because the deleted device's former group is unknown.
        let stale_device: Option<(Uuid, bool)> = sqlx::query_as(
            "SELECT s.device_id, s.complete
             FROM palisade.device_inventory_state s
             LEFT JOIN palisade.device d
               ON d.tenant_id = s.tenant_id AND d.id = s.device_id
             WHERE s.tenant_id = $1
               AND s.device_id <> ALL ($3)
               AND s.updated_at < 'epoch'::timestamptz + $2::bigint * interval '1 microsecond'
               AND (
                   (d.id IS NULL AND cardinality($4::uuid[]) = 0)
                   OR (
                       d.id IS NOT NULL
                       AND d.group_id <> ALL ($4)
                       AND (d.revoked OR d.stale_at IS NOT NULL)
                       AND COALESCE(d.last_seen, d.enrolled_at)
                           < 'epoch'::timestamptz + $2::bigint * interval '1 microsecond'
                   )
               )
             ORDER BY s.device_id
             LIMIT 1
             FOR UPDATE OF s SKIP LOCKED",
        )
        .bind(tenant)
        .bind(cutoff)
        .bind(&devices)
        .bind(&groups)
        .fetch_optional(tx.conn())
        .await?;

        if let Some((device_id, complete)) = stale_device {
            // Flip `complete = false` once so `inventory_presence_state_changed`
            // retracts presence votes in one pass instead of per deleted file row.
            if complete {
                sqlx::query(
                    "UPDATE palisade.device_inventory_state
                     SET complete = false
                     WHERE tenant_id = $1 AND device_id = $2",
                )
                .bind(tenant)
                .bind(device_id)
                .execute(tx.conn())
                .await?;
            }
            let deleted_files = sqlx::query(
                "DELETE FROM palisade.device_inventory_file
                 WHERE ctid IN (
                     SELECT ctid FROM palisade.device_inventory_file
                     WHERE tenant_id = $1 AND device_id = $2
                     LIMIT $3
                 )",
            )
            .bind(tenant)
            .bind(device_id)
            .bind(BATCH)
            .execute(tx.conn())
            .await?
            .rows_affected();

            let batch_u64 = u64::try_from(BATCH).unwrap_or(u64::MAX);
            let deleted_states = if deleted_files < batch_u64 {
                sqlx::query(
                    "DELETE FROM palisade.device_inventory_state
                     WHERE tenant_id = $1 AND device_id = $2",
                )
                .bind(tenant)
                .bind(device_id)
                .execute(tx.conn())
                .await?
                .rows_affected()
            } else {
                0
            };
            return Ok((deleted_files, deleted_states));
        }

        // 2. Removed file tombstones older than `inventory_days` on unheld devices/groups.
        // When any group legal hold is active, only prune tombstones whose device row still
        // exists and proves it is outside the held group set (orphans fail closed).
        let deleted_tombstones = sqlx::query(
            "DELETE FROM palisade.device_inventory_file
             WHERE ctid IN (
                 SELECT f.ctid
                 FROM palisade.device_inventory_file f
                 WHERE f.tenant_id = $1
                   AND f.removed_at IS NOT NULL
                   AND f.removed_at < 'epoch'::timestamptz + $2::bigint * interval '1 microsecond'
                   AND f.device_id <> ALL ($3)
                   AND (
                       cardinality($4::uuid[]) = 0
                       OR EXISTS (
                           SELECT 1 FROM palisade.device d
                           WHERE d.tenant_id = f.tenant_id
                             AND d.id = f.device_id
                             AND d.group_id <> ALL ($4)
                       )
                   )
                 ORDER BY f.removed_at
                 LIMIT $5
                 FOR UPDATE OF f SKIP LOCKED
             )",
        )
        .bind(tenant)
        .bind(cutoff)
        .bind(&devices)
        .bind(&groups)
        .bind(BATCH)
        .execute(tx.conn())
        .await?
        .rows_affected();
        Ok((deleted_tombstones, 0))
    }

    /// How long `tenant` keeps events, or `None` without such a tenant. A
    /// shorter time stored by an earlier release, which nothing applied,
    /// counts as the shortest one allowed.
    fn event_retention_days(&self, tenant: &str) -> Option<u32> {
        let settings = self.tenants.get(tenant)?.settings;
        Some(settings.retention_days_events.max(MIN_EVENT_RETENTION_DAYS))
    }

    /// How long `tenant` keeps approval history, or `None` if the tenant does
    /// not exist or `approvals_days == 0` (disabled).
    fn approvals_retention_days(&self, tenant: &str) -> Option<u32> {
        self.tenants.get(tenant)?;
        let days = self
            .api_catalogue
            .get_settings_bundle(tenant)
            .retention
            .approvals_days;
        (days > 0).then_some(days)
    }

    /// How long `tenant` keeps stale inventory, or `None` if the tenant does
    /// not exist or `inventory_days == 0` (disabled).
    fn inventory_retention_days(&self, tenant: &str) -> Option<u32> {
        self.tenants.get(tenant)?;
        let days = self
            .api_catalogue
            .get_settings_bundle(tenant)
            .retention
            .inventory_days;
        (days > 0).then_some(days)
    }

    async fn held(&self, tx: &mut crate::db::TenantTx, tenant: Uuid) -> Result<Held, DbError> {
        let (mut devices, mut groups) = (Vec::new(), Vec::new());
        for hold in self.legal_holds.list(&tenant.to_string()) {
            if !hold.active {
                continue;
            }
            let (query, found) = match hold.target_kind {
                LegalHoldTargetKind::Device => (
                    "SELECT id FROM palisade.device
                     WHERE tenant_id = $1 AND lower($2) IN (id::text, lower(hostname))",
                    &mut devices,
                ),
                LegalHoldTargetKind::Group => (
                    "WITH RECURSIVE tree AS (
                         SELECT id FROM palisade.computer_group
                         WHERE tenant_id = $1 AND lower($2) IN (id::text, lower(name))
                         UNION
                         SELECT c.id FROM palisade.computer_group c
                         JOIN tree t ON c.parent_id = t.id
                         WHERE c.tenant_id = $1
                     )
                     SELECT id FROM tree",
                    &mut groups,
                ),
                // Events can name a user by a pseudonym only, so which ones
                // are about this user is not certain.
                LegalHoldTargetKind::Tenant | LegalHoldTargetKind::User => {
                    return Ok(Held::Everything);
                }
            };
            let ids: Vec<Uuid> = sqlx::query_scalar(query)
                .bind(tenant)
                .bind(hold.target_id.trim())
                .fetch_all(tx.conn())
                .await?;
            if ids.is_empty() {
                // Renamed or removed since. Its events may still be here.
                return Ok(Held::Everything);
            }
            found.extend(ids);
        }
        Ok(Held::Only { devices, groups })
    }

    fn event_retention_record(&self, tenant: &str, deleted: u64) -> NewAuditRecord {
        let days = self.event_retention_days(tenant).unwrap_or_default();
        NewAuditRecord {
            tenant_id: tenant.parse().unwrap_or(self.root_tenant_id),
            on_behalf_of_tenant: None,
            actor_id: IDENTITY.to_owned(),
            actor_kind: ActorKind::SystemJob,
            actor_display: "Event retention".to_owned(),
            auth_method: AuthMethod::System,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-event-retention".to_owned(),
            channel: AuditChannel::Job,
            action: "event.retention.delete".to_owned(),
            category: AuditCategory::Audit,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "agent_event".to_owned(),
            target_id: tenant.to_owned(),
            target_display: format!("{deleted} event(s)"),
            before: None,
            after: Some(serde_json::json!({
                "events_deleted": deleted,
                "retention_days": days,
            })),
            reason: Some(format!("older than the {days}-day retention")),
            ticket_ref: None,
            request_id: "event-retention".to_owned(),
            correlation_id: None,
        }
    }

    fn approval_retention_record(
        &self,
        tenant: &str,
        days: u32,
        report: ApprovalPruneReport,
    ) -> NewAuditRecord {
        NewAuditRecord {
            tenant_id: tenant.parse().unwrap_or(self.root_tenant_id),
            on_behalf_of_tenant: None,
            actor_id: APPROVAL_IDENTITY.to_owned(),
            actor_kind: ActorKind::SystemJob,
            actor_display: "Approval retention".to_owned(),
            auth_method: AuthMethod::System,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-approval-retention".to_owned(),
            channel: AuditChannel::Job,
            action: "approval.retention.delete".to_owned(),
            category: AuditCategory::Approval,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "approval_request".to_owned(),
            target_id: tenant.to_owned(),
            target_display: format!("{} approval record(s)", report.total()),
            before: None,
            after: Some(serde_json::json!({
                "requests_deleted": report.requests,
                "armed_installs_deleted": report.armed_installs,
                "challenge_responses_deleted": report.challenge_responses,
                "retention_days": days,
            })),
            reason: Some(format!("older than the {days}-day retention")),
            ticket_ref: None,
            request_id: "approval-retention".to_owned(),
            correlation_id: None,
        }
    }

    fn inventory_retention_record(
        &self,
        tenant: &str,
        days: u32,
        computers: u64,
        pg_files: u64,
        pg_states: u64,
    ) -> NewAuditRecord {
        let total = computers + pg_files + pg_states;
        NewAuditRecord {
            tenant_id: tenant.parse().unwrap_or(self.root_tenant_id),
            on_behalf_of_tenant: None,
            actor_id: INVENTORY_IDENTITY.to_owned(),
            actor_kind: ActorKind::SystemJob,
            actor_display: "Inventory retention".to_owned(),
            auth_method: AuthMethod::System,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-inventory-retention".to_owned(),
            channel: AuditChannel::Job,
            action: "inventory.retention.delete".to_owned(),
            category: AuditCategory::Audit,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "inventory".to_owned(),
            target_id: tenant.to_owned(),
            target_display: format!("{total} inventory record(s)"),
            before: None,
            after: Some(serde_json::json!({
                "computers_deleted": computers,
                "device_inventory_files_deleted": pg_files,
                "device_inventory_states_deleted": pg_states,
                "retention_days": days,
            })),
            reason: Some(format!("older than the {days}-day retention")),
            ticket_ref: None,
            request_id: "inventory-retention".to_owned(),
            correlation_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use palisade_proto::approvals::governance::ApproverIdentity;
    use palisade_proto::approvals::{
        ActorType, ApprovalScope, ArmedInstall, ChallengeAction, ChildrenPolicy, DecidedVia,
        ExceptionMeta, GrantPeriod, RequestPriority, RequestStatus, RequestType, Resolution,
        RiskLevel, TransitionActor, TransitionPermission,
    };
    use palisade_proto::events::Timestamp;
    use palisade_proto::pki::Clock;
    use serde_json::json;

    use super::*;
    use crate::mgmt::approvals::{
        ArmedInstallRecord, ArmedInstallStatus, ChallengeResponseRecord, CreateApprovalInput,
    };
    use crate::mgmt::auth::Argon2Params;
    use crate::mgmt::groups::{
        DeviceStatus, EnforcementMode, GroupKind, ManagedComputer, Platform,
    };
    use crate::mgmt::tenants::{TenantKind, TenantSettings};
    use crate::token::MemoryTokenStore;

    const DAY: i64 = 86_400;
    const BASE_NOW: i64 = 1_800_000_000;

    #[derive(Debug)]
    struct FixedClock(AtomicI64);

    impl FixedClock {
        fn new(secs: i64) -> Self {
            Self(AtomicI64::new(secs))
        }
        fn set(&self, secs: i64) {
            self.0.store(secs, Ordering::SeqCst);
        }
    }

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst) * 1_000_000)
                .expect("valid test timestamp")
        }
    }

    fn state_at(secs: i64) -> (MgmtState, Arc<FixedClock>, String) {
        let clock = Arc::new(FixedClock::new(secs));
        let state = MgmtState::new(
            Argon2Params::for_tests(),
            Arc::new(MemoryTokenStore::default()),
            None,
            None,
            Arc::clone(&clock) as Arc<dyn Clock + Send + Sync>,
        );
        let root_id = state.root_tenant_id.to_string();
        (state, clock, root_id)
    }

    fn rfc3339(secs: i64) -> String {
        jiff::Timestamp::from_second(secs)
            .expect("valid timestamp")
            .to_string()
    }

    fn approval_input(
        computer_id: &str,
        group_id: &str,
        hostname: &str,
        requester_sid: &str,
        requester_email: Option<&str>,
    ) -> CreateApprovalInput {
        CreateApprovalInput {
            request_type: RequestType::Execute,
            priority: RequestPriority::Normal,
            computer_id: computer_id.to_owned(),
            computer_group_id: group_id.to_owned(),
            hostname: hostname.to_owned(),
            requester_sid: requester_sid.to_owned(),
            requester_upn: requester_email.map(str::to_owned),
            requester_display_name: Some("End User".to_owned()),
            requester_email: requester_email.map(str::to_owned),
            file_name: "tool.exe".to_owned(),
            file_path: r"C:\Apps\tool.exe".to_owned(),
            file_sha256: Some("a".repeat(64)),
            publisher: Some("Example Corp".to_owned()),
            reason: "needed for build".to_owned(),
            rule_id: None,
            policy_id: None,
            policy_version: None,
            agent_version: None,
        }
    }

    fn admin_approver() -> (ApproverIdentity, TransitionActor) {
        let approver = ApproverIdentity {
            actor_id: "admin-1".to_owned(),
            actor_type: Some(ActorType::User),
            user_sid: Some("S-1-5-21-admin".to_owned()),
            user_upn: Some("admin@example.test".to_owned()),
            email: Some("admin@example.test".to_owned()),
            roles: BTreeSet::new(),
            token_scopes: BTreeSet::new(),
        };
        let perms = BTreeSet::from([
            TransitionPermission::Claim,
            TransitionPermission::Approve,
            TransitionPermission::ApproveTemporary,
            TransitionPermission::Escalate,
            TransitionPermission::ApproveEscalated,
            TransitionPermission::Reject,
            TransitionPermission::Ignore,
            TransitionPermission::SystemExpire,
            TransitionPermission::Revoke,
            TransitionPermission::MergeApplication,
        ]);
        let actor = TransitionActor {
            actor_type: ActorType::User,
            actor_id: "admin-1".to_owned(),
            channel: DecidedVia::Console,
            permissions: perms,
        };
        (approver, actor)
    }

    fn set_retention(state: &MgmtState, tenant_id: &str, approvals_days: u32, inventory_days: u32) {
        state
            .api_catalogue
            .update_settings_section(
                tenant_id,
                "retention",
                json!({
                    "events_days": 400,
                    "audit_days": 365,
                    "approvals_days": approvals_days,
                    "inventory_days": inventory_days,
                    "immutable_archive": true,
                }),
                &state.now_rfc3339(),
            )
            .expect("retention settings should update");
    }

    fn computer(
        id: &str,
        tenant_id: &str,
        group_id: &str,
        additional_groups: Vec<String>,
        hostname: &str,
        disabled: bool,
        device: Option<DeviceStatus>,
    ) -> ManagedComputer {
        ManagedComputer {
            id: id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            primary_group_id: group_id.to_owned(),
            additional_group_ids: additional_groups,
            hostname: hostname.to_owned(),
            domain: "corp.test".to_owned(),
            ou: String::new(),
            machine_type: "workstation".to_owned(),
            os_build: 26100,
            os_edition: "Windows 11".to_owned(),
            agent_version: "0.1.0".to_owned(),
            ip_address: "10.0.0.10".to_owned(),
            tags: Vec::new(),
            assignment_locked: false,
            assignment_reason: "enrol".to_owned(),
            desired_revisions: BTreeMap::new(),
            applied_revisions: BTreeMap::new(),
            mode: EnforcementMode::Audit,
            disabled,
            hardware_uuid: None,
            hardware_serial: None,
            device,
        }
    }

    fn device_status(
        connectivity: &str,
        last_checkin_secs: Option<i64>,
        enrolled_secs: i64,
    ) -> DeviceStatus {
        DeviceStatus {
            connectivity: connectivity.to_owned(),
            last_checkin: last_checkin_secs.map(rfc3339),
            enrolled_at: rfc3339(enrolled_secs),
            ..DeviceStatus::default()
        }
    }

    #[tokio::test]
    async fn approvals_retention_cutoff_boundary_open_preservation_and_zero_disabled() {
        let (state, clock, tenant) = state_at(BASE_NOW);
        set_retention(&state, &tenant, 30, 180);
        let cutoff = BASE_NOW - 30 * DAY;
        let (approver, actor) = admin_approver();

        // 1. Old pending, in-review, escalated, and pending-review requests MUST survive.
        let r_pending = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-open", "g-default", "WS-OPEN", "S-1-1", None),
            cutoff - 10 * DAY,
        );
        let r_in_review = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-open", "g-default", "WS-OPEN", "S-1-1", None),
            cutoff - 10 * DAY,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_in_review.id,
                &approver,
                &actor,
                RequestStatus::InReview,
                None,
                None,
                None,
                None,
                "ev-claim".to_owned(),
                cutoff - 9 * DAY,
                false,
            )
            .unwrap();
        let r_escalated = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-open", "g-default", "WS-OPEN", "S-1-1", None),
            cutoff - 10 * DAY,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_escalated.id,
                &approver,
                &actor,
                RequestStatus::Escalated,
                None,
                None,
                None,
                Some("needs tier2".to_owned()),
                "ev-esc".to_owned(),
                cutoff - 9 * DAY,
                false,
            )
            .unwrap();
        let r_temp = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-open", "g-default", "WS-OPEN", "S-1-1", None),
            cutoff - 10 * DAY,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_temp.id,
                &approver,
                &actor,
                RequestStatus::PendingReview,
                None,
                Some(Resolution::RuleHash),
                None,
                Some("temp".to_owned()),
                "ev-temp".to_owned(),
                cutoff - 9 * DAY,
                false,
            )
            .unwrap();

        // 2. Exact cutoff boundary (== cutoff): MUST survive.
        let r_boundary = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-edge", "g-default", "WS-EDGE", "S-1-2", None),
            cutoff - DAY,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_boundary.id,
                &approver,
                &actor,
                RequestStatus::Rejected,
                None,
                Some(Resolution::PolicyWorkingAsIntended),
                None,
                Some("denied at boundary".to_owned()),
                "ev-edge".to_owned(),
                cutoff,
                false,
            )
            .unwrap();

        // 3. Strictly older than cutoff (cutoff - 1) across Approved, Rejected, Expired: MUST prune.
        let r_old_approved = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-old", "g-default", "WS-OLD", "S-1-3", None),
            cutoff - 5,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_old_approved.id,
                &approver,
                &actor,
                RequestStatus::Approved,
                None,
                Some(Resolution::RuleHash),
                None,
                None,
                "ev-old-app".to_owned(),
                cutoff - 1,
                false,
            )
            .unwrap();

        let r_old_denied = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-old", "g-default", "WS-OLD", "S-1-3", None),
            cutoff - 100,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_old_denied.id,
                &approver,
                &actor,
                RequestStatus::Rejected,
                None,
                Some(Resolution::PolicyWorkingAsIntended),
                None,
                None,
                "ev-old-deny".to_owned(),
                cutoff - 2,
                false,
            )
            .unwrap();

        let r_old_expired = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-old", "g-default", "WS-OLD", "S-1-3", None),
            cutoff - 100,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_old_expired.id,
                &approver,
                &actor,
                RequestStatus::Expired,
                None,
                None,
                None,
                None,
                "ev-old-exp".to_owned(),
                cutoff - 3,
                false,
            )
            .unwrap();

        // 4. Armed installs: active/armed preserved, old terminal revoked pruned.
        let make_armed = |id: &str, status: ArmedInstallStatus, expires: i64| ArmedInstallRecord {
            tenant_id: tenant.clone(),
            armed: ArmedInstall {
                id: id.to_owned(),
                endpoint_id: "dev-old".to_owned(),
                file_sha256: [0x11; 32],
                file_display_path: r"C:\Apps\setup.exe".to_owned(),
                file_signer: None,
                user_sid: None,
                armed_at_unix_secs: expires - 3600,
                arm_expires_at_unix_secs: expires,
                fire_duration_minutes: 60,
                request_id: r_old_approved.id.clone(),
                approved_by: "admin-1".to_owned(),
                reason: "install".to_owned(),
                ticket_ref: None,
                self_approved: false,
                allow_shell_descendants: false,
                shell_descendant_reason: None,
            },
            file_sha256_hex: "11".repeat(32),
            status,
            revoked_by: None,
        };
        state.approvals.insert_armed_install(make_armed(
            "ai-active",
            ArmedInstallStatus::Armed,
            cutoff - 10,
        ));
        state.approvals.insert_armed_install(make_armed(
            "ai-old-revoked",
            ArmedInstallStatus::Revoked,
            cutoff - 3601,
        ));
        // `arm_expires_at + fire_duration_minutes * 60 == cutoff` -> exact boundary preserved!
        state.approvals.insert_armed_install(make_armed(
            "ai-edge-ended",
            ArmedInstallStatus::Ended,
            cutoff - 3600,
        ));
        // Linked to an open parent request (`r_pending`) -> preserved even though terminal & old!
        let mut linked_to_open = make_armed(
            "ai-linked-open",
            ArmedInstallStatus::Ended,
            cutoff - 10 * DAY,
        );
        linked_to_open.armed.request_id = r_pending.id.clone();
        state.approvals.insert_armed_install(linked_to_open);

        // Approved request with an expired exception whose `review_by_unix_secs` is within
        // `approvals_days` of `BASE_NOW` (e.g. `cutoff + DAY`) -> preserved until
        // `review_by_unix_secs + approvals_days`!
        let r_exc_horizon = state.approvals.create_request(
            &tenant,
            state.next_id(),
            approval_input("dev-old", "g-default", "WS-OLD", "S-1-3", None),
            cutoff - 100 * DAY,
        );
        state
            .approvals
            .apply_transition(
                &tenant,
                &r_exc_horizon.id,
                &approver,
                &actor,
                RequestStatus::Approved,
                None,
                Some(Resolution::RuleHash),
                None,
                None,
                "ev-exc".to_owned(),
                cutoff - 90 * DAY,
                false,
            )
            .unwrap();
        assert!(state.approvals.set_request_exception(
            &tenant,
            &r_exc_horizon.id,
            Some(ExceptionMeta {
                scope: ApprovalScope::Computer,
                scope_object_ids: vec!["dev-old".to_owned()],
                justification: "legacy app".to_owned(),
                compensating_controls: vec!["audit_only".to_owned()],
                compensating_controls_note: None,
                risk_before: RiskLevel::Medium,
                risk_after: RiskLevel::Low,
                caveats: None,
                risk_accepted_by: "risk-owner".to_owned(),
                review_by_unix_secs: cutoff + DAY,
                ticket_ref: None,
                requester_email: None,
                approving_manager: Some("mgr-1".to_owned()),
            }),
        ));

        // 5. Challenge/Response log: old pruned, active grant & invalid Until date preserved.
        let make_cr = |id: &str, issued: i64, period: GrantPeriod| ChallengeResponseRecord {
            id: id.to_owned(),
            tenant_id: tenant.clone(),
            endpoint_id: "dev-old".to_owned(),
            endpoint_short_id: "ABC123".to_owned(),
            challenge_code: "1234-5678".to_owned(),
            response_code_hash: "22".repeat(32),
            action: ChallengeAction::Run,
            children_policy: ChildrenPolicy::None,
            grant_period: period,
            issuer_id: "admin-1".to_owned(),
            reason: "helpdesk".to_owned(),
            ticket_ref: None,
            issued_at_unix_secs: issued,
        };
        state
            .approvals
            .record_cr(make_cr("cr-old", cutoff - 1, GrantPeriod::Once));
        // Issued before cutoff, but 24h grant ends after cutoff -> preserved.
        state
            .approvals
            .record_cr(make_cr("cr-long", cutoff - 3600, GrantPeriod::Hours(24)));
        // Past Until date (2020-01-01) -> pruned.
        state.approvals.record_cr(make_cr(
            "cr-until-past",
            cutoff - 100,
            GrantPeriod::Until {
                year: 2020,
                month: 1,
                day: 1,
            },
        ));
        // Invalid calendar date in Until -> fail closed (preserved).
        state.approvals.record_cr(make_cr(
            "cr-until-invalid",
            cutoff - 100,
            GrantPeriod::Until {
                year: 2020,
                month: 2,
                day: 31,
            },
        ));

        // Direct store call with retention_days == 0 MUST prune nothing.
        assert_eq!(
            state
                .approvals
                .prune_expired(&tenant, 0, BASE_NOW, &RetentionHoldSet::default()),
            ApprovalPruneReport::default()
        );

        let report = state.prune_expired_approvals().await.unwrap();
        assert_eq!(
            report,
            ApprovalPruneReport {
                requests: 3,
                armed_installs: 1,
                challenge_responses: 2,
            }
        );

        // Open and boundary requests survived; old decided requests (and their events) are gone.
        for kept in [
            &r_pending.id,
            &r_in_review.id,
            &r_escalated.id,
            &r_temp.id,
            &r_boundary.id,
            &r_exc_horizon.id,
        ] {
            assert!(
                state.approvals.get_request(&tenant, kept).is_some(),
                "approval {kept} must be preserved"
            );
        }
        for gone in [&r_old_approved.id, &r_old_denied.id, &r_old_expired.id] {
            assert!(
                state.approvals.get_request(&tenant, gone).is_none(),
                "approval {gone} must be pruned"
            );
        }
        // Verify pruned approval events were also removed from stored objects.
        let stored = state.stored_objects().unwrap();
        for gone in [&r_old_approved.id, &r_old_denied.id, &r_old_expired.id] {
            assert!(
                !stored.contains_key(&("approval_events".to_owned(), gone.clone())),
                "approval events for {gone} must be pruned"
            );
        }

        let armed_ids: BTreeSet<String> = state
            .approvals
            .list_armed_installs(&tenant)
            .into_iter()
            .map(|r| r.armed.id)
            .collect();
        assert_eq!(
            armed_ids,
            BTreeSet::from([
                "ai-active".to_owned(),
                "ai-edge-ended".to_owned(),
                "ai-linked-open".to_owned(),
            ])
        );

        let cr_ids: BTreeSet<String> = state
            .approvals
            .list_cr_log(&tenant)
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            cr_ids,
            BTreeSet::from(["cr-long".to_owned(), "cr-until-invalid".to_owned()])
        );

        // Audit record was emitted for the sweep.
        let audits = state.audit.list(&tenant, None, 100);
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].action, "approval.retention.delete");

        // Second sweep at same timestamp is a no-op, leaves Tracked change counts untouched,
        // and emits no additional audit entry.
        let approval_changes_before: BTreeMap<&'static str, u64> = state
            .approvals
            .parts()
            .into_iter()
            .map(|p| (p.kind, p.objects.changes()))
            .collect();
        assert_eq!(
            state.prune_expired_approvals().await.unwrap(),
            ApprovalPruneReport::default()
        );
        let approval_changes_after: BTreeMap<&'static str, u64> = state
            .approvals
            .parts()
            .into_iter()
            .map(|p| (p.kind, p.objects.changes()))
            .collect();
        assert_eq!(approval_changes_before, approval_changes_after);
        assert_eq!(state.audit.list(&tenant, None, 100).len(), 1);

        // Advancing clock by 1 second moves `r_boundary` and `ai-edge-ended` strictly past cutoff,
        // while `r_exc_horizon` (`review_by_unix_secs == cutoff + DAY`) stays preserved.
        clock.set(BASE_NOW + 1);
        let report2 = state.prune_expired_approvals().await.unwrap();
        assert_eq!(
            report2,
            ApprovalPruneReport {
                requests: 1,
                armed_installs: 1,
                challenge_responses: 0,
            }
        );
        assert!(
            state
                .approvals
                .get_request(&tenant, &r_exc_horizon.id)
                .is_some()
        );

        // Once `review_by_unix_secs + approvals_days` also elapses, `r_exc_horizon` (and `cr-long`) prune.
        clock.set(BASE_NOW + DAY + 1);
        let report3 = state.prune_expired_approvals().await.unwrap();
        assert_eq!(
            report3,
            ApprovalPruneReport {
                requests: 1,
                armed_installs: 0,
                challenge_responses: 1,
            }
        );
        assert!(
            state
                .approvals
                .get_request(&tenant, &r_exc_horizon.id)
                .is_none()
        );
    }

    #[tokio::test]
    async fn approvals_retention_respects_direct_group_recursive_user_flag_and_tenant_legal_holds()
    {
        let (state, _clock, tenant) = state_at(BASE_NOW);
        set_retention(&state, &tenant, 30, 180);
        let old = BASE_NOW - 60 * DAY;
        let (approver, actor) = admin_approver();

        // Group hierarchy: Parent -> Child -> Grandchild, plus unrelated Sibling.
        let parent = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                None,
                "Legal-Parent".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let child = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                Some(parent.id.clone()),
                "Legal-Child".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let grandchild = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                Some(child.id.clone()),
                "Legal-Grandchild".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let sibling = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                None,
                "Engineering".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();

        // Register the held devices so device holds resolve directly instead of failing closed.
        state.groups.upsert_computer(computer(
            "dev-held",
            &tenant,
            &sibling.id,
            Vec::new(),
            "WS-HELD",
            false,
            None,
        ));
        state.groups.upsert_computer(computer(
            "dev-by-host",
            &tenant,
            &sibling.id,
            Vec::new(),
            "WS-HOST-HOLD",
            false,
            None,
        ));
        // Register a computer in grandchild so group hold propagates to its approvals
        // even if an older approval recorded `sibling` as `computer_group_id`.
        state.groups.upsert_computer(computer(
            "dev-moved-into-grandchild",
            &tenant,
            &grandchild.id,
            Vec::new(),
            "WS-GRAND",
            false,
            None,
        ));

        let make_denied = |cid: &str, gid: &str, host: &str, sid: &str, email: Option<&str>| {
            let req = state.approvals.create_request(
                &tenant,
                state.next_id(),
                approval_input(cid, gid, host, sid, email),
                old - DAY,
            );
            state
                .approvals
                .apply_transition(
                    &tenant,
                    &req.id,
                    &approver,
                    &actor,
                    RequestStatus::Rejected,
                    None,
                    Some(Resolution::PolicyWorkingAsIntended),
                    None,
                    None,
                    format!("ev-{}", req.id),
                    old,
                    false,
                )
                .unwrap();
            req.id
        };

        let id_direct_dev = make_denied("dev-held", &sibling.id, "WS-HELD", "S-1-10", None);
        let id_host_dev = make_denied("dev-by-host", &sibling.id, "WS-HOST-HOLD", "S-1-11", None);
        let id_grandchild = make_denied("dev-gc", &grandchild.id, "WS-GC", "S-1-12", None);
        let id_moved = make_denied(
            "dev-moved-into-grandchild",
            &sibling.id,
            "WS-GRAND",
            "S-1-13",
            None,
        );
        let id_user_held = make_denied(
            "dev-u",
            &sibling.id,
            "WS-U",
            "S-1-14",
            Some("alice@corp.test"),
        );
        let id_flagged = make_denied("dev-flag", &sibling.id, "WS-FLAG", "S-1-15", None);
        let id_unheld = make_denied("dev-free", &sibling.id, "WS-FREE", "S-1-16", None);

        assert!(
            state
                .approvals
                .set_request_legal_hold(&tenant, &id_flagged, true)
        );
        // Terminal armed install linked to the per-request legal-held approval MUST stay preserved.
        state.approvals.insert_armed_install(ArmedInstallRecord {
            tenant_id: tenant.clone(),
            armed: ArmedInstall {
                id: "ai-linked-flagged".to_owned(),
                endpoint_id: "dev-flag".to_owned(),
                file_sha256: [0x33; 32],
                file_display_path: r"C:\Apps\flagged.exe".to_owned(),
                file_signer: None,
                user_sid: None,
                armed_at_unix_secs: old - 7200,
                arm_expires_at_unix_secs: old - 3600,
                fire_duration_minutes: 30,
                request_id: id_flagged.clone(),
                approved_by: "admin-1".to_owned(),
                reason: "install".to_owned(),
                ticket_ref: None,
                self_approved: false,
                allow_shell_descendants: false,
                shell_descendant_reason: None,
            },
            file_sha256_hex: "33".repeat(32),
            status: ArmedInstallStatus::Ended,
            revoked_by: None,
        });

        // Place tenant hold, renamed-group hold, and renamed-device hold -> each MUST fail closed.
        for (kind, target) in [
            (LegalHoldTargetKind::Tenant, tenant.as_str()),
            (LegalHoldTargetKind::Group, "Renamed-Or-Missing-Group"),
            (LegalHoldTargetKind::Device, "WS-RENAMED-99"),
        ] {
            let h = state.legal_holds.create(
                state.next_id(),
                tenant.clone(),
                kind,
                target.to_owned(),
                "fail-closed check".to_owned(),
                "admin".to_owned(),
                BASE_NOW,
            );
            assert_eq!(
                state.prune_expired_approvals().await.unwrap().total(),
                0,
                "hold {kind:?}({target}) must fail closed"
            );
            state.legal_holds.release(&tenant, &h.id, "admin");
        }

        // Place direct device (by ID and by hostname), ancestor group (by name), and user holds.
        let h_dev = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Device,
            "DEV-HELD".to_owned(),
            "device hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        let _h_host = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Device,
            "ws-host-hold".to_owned(),
            "hostname hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        let h_group = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Group,
            "legal-parent".to_owned(),
            "recursive group hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        let _h_user = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::User,
            "ALICE@CORP.TEST".to_owned(),
            "user hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );

        // Only `id_unheld` should be pruned; `ai-linked-flagged` MUST survive with `id_flagged`.
        let report = state.prune_expired_approvals().await.unwrap();
        assert_eq!(report.requests, 1);
        assert_eq!(report.armed_installs, 0);
        assert!(
            state
                .approvals
                .list_armed_installs(&tenant)
                .iter()
                .any(|r| r.armed.id == "ai-linked-flagged")
        );
        assert!(state.approvals.get_request(&tenant, &id_unheld).is_none());
        for kept in [
            &id_direct_dev,
            &id_host_dev,
            &id_grandchild,
            &id_moved,
            &id_user_held,
            &id_flagged,
        ] {
            assert!(
                state.approvals.get_request(&tenant, kept).is_some(),
                "held approval {kept} must be preserved"
            );
        }

        // Releasing direct device hold and parent group hold allows their approvals to prune.
        state.legal_holds.release(&tenant, &h_dev.id, "admin");
        state.legal_holds.release(&tenant, &h_group.id, "admin");
        let report2 = state.prune_expired_approvals().await.unwrap();
        assert_eq!(report2.requests, 3);
        assert!(
            state
                .approvals
                .get_request(&tenant, &id_direct_dev)
                .is_none()
        );
        assert!(
            state
                .approvals
                .get_request(&tenant, &id_grandchild)
                .is_none()
        );
        assert!(state.approvals.get_request(&tenant, &id_moved).is_none());
        // Hostname hold, user hold, and per-request flag still protect the other 3.
        assert!(state.approvals.get_request(&tenant, &id_host_dev).is_some());
        assert!(
            state
                .approvals
                .get_request(&tenant, &id_user_held)
                .is_some()
        );
        assert!(state.approvals.get_request(&tenant, &id_flagged).is_some());
        assert!(
            state
                .approvals
                .list_armed_installs(&tenant)
                .iter()
                .any(|r| r.armed.id == "ai-linked-flagged")
        );

        // Clearing the per-request legal hold allows both `id_flagged` and its linked armed install to prune.
        assert!(
            state
                .approvals
                .set_request_legal_hold(&tenant, &id_flagged, false)
        );
        let report3 = state.prune_expired_approvals().await.unwrap();
        assert_eq!(report3.requests, 1);
        assert_eq!(report3.armed_installs, 1);
        assert!(state.approvals.get_request(&tenant, &id_flagged).is_none());
        assert!(state.approvals.list_armed_installs(&tenant).is_empty());
    }

    #[tokio::test]
    async fn inventory_retention_cutoff_active_preservation_and_legal_holds() {
        let (state, clock, tenant) = state_at(BASE_NOW);
        set_retention(&state, &tenant, 365, 90);
        let cutoff = BASE_NOW - 90 * DAY;

        // Second tenant to verify tenant isolation of settings and holds.
        let tenant_b = state
            .tenants
            .create_tenant(
                state.next_id(),
                Some(tenant.clone()),
                TenantKind::Organisation,
                "beta-org".to_owned(),
                "Beta Org".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap()
            .id;
        set_retention(&state, &tenant_b, 365, 90);

        let parent = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                None,
                "Finance-Root".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let child = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                Some(parent.id.clone()),
                "Finance-Sub".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let other = state
            .groups
            .create_group(
                state.next_id(),
                tenant.clone(),
                None,
                "General".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();

        // Active online device (even with old timestamp) MUST survive.
        state.groups.upsert_computer(computer(
            "c-online",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-ONLINE",
            false,
            Some(device_status(
                "online",
                Some(cutoff - 10 * DAY),
                cutoff - 20 * DAY,
            )),
        ));
        // Active polling device MUST survive.
        state.groups.upsert_computer(computer(
            "c-polling",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-POLL",
            false,
            Some(device_status(
                "polling",
                Some(cutoff - 10 * DAY),
                cutoff - 20 * DAY,
            )),
        ));
        // Computer with no DeviceStatus timestamps MUST survive (fail closed).
        state.groups.upsert_computer(computer(
            "c-no-status",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-NOSTATUS",
            false,
            None,
        ));
        // Stale device with malformed timestamp MUST survive (fail closed).
        state.groups.upsert_computer(computer(
            "c-bad-ts",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-BADTS",
            false,
            Some(DeviceStatus {
                connectivity: "stale".to_owned(),
                last_checkin: Some("not-a-timestamp".to_owned()),
                enrolled_at: rfc3339(cutoff - 200 * DAY),
                ..DeviceStatus::default()
            }),
        ));
        // Stale device at exact cutoff boundary MUST survive.
        state.groups.upsert_computer(computer(
            "c-boundary",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-BOUNDARY",
            false,
            Some(device_status("stale", Some(cutoff), cutoff - 20 * DAY)),
        ));
        // Stale device with recent last_checkin (despite old enrolled_at) MUST survive.
        state.groups.upsert_computer(computer(
            "c-recent-checkin",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-RECENT",
            false,
            Some(device_status(
                "offline",
                Some(cutoff + DAY),
                cutoff - 200 * DAY,
            )),
        ));
        // Stale device strictly older than cutoff -> PRUNABLE.
        state.groups.upsert_computer(computer(
            "c-stale-old",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-STALE-OLD",
            false,
            Some(device_status("stale", Some(cutoff - 1), cutoff - 200 * DAY)),
        ));
        // Never checked in, enrolled strictly before cutoff, offline -> PRUNABLE.
        state.groups.upsert_computer(computer(
            "c-unseen-old",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-UNSEEN",
            false,
            Some(device_status("offline", None, cutoff - 5)),
        ));
        // Disabled/decommissioned device strictly older than cutoff -> PRUNABLE.
        state.groups.upsert_computer(computer(
            "c-disabled-old",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-DECOMM",
            true,
            Some(device_status(
                "online",
                Some(cutoff - 10),
                cutoff - 200 * DAY,
            )),
        ));
        // Stale device under direct device hold -> PRESERVED.
        state.groups.upsert_computer(computer(
            "c-held-direct",
            &tenant,
            &other.id,
            Vec::new(),
            "WS-HELD-DEV",
            false,
            Some(device_status(
                "stale",
                Some(cutoff - 30 * DAY),
                cutoff - 200 * DAY,
            )),
        ));
        // Stale device in child of held parent group -> PRESERVED.
        state.groups.upsert_computer(computer(
            "c-held-child-group",
            &tenant,
            &child.id,
            Vec::new(),
            "WS-HELD-SUB",
            false,
            Some(device_status(
                "stale",
                Some(cutoff - 30 * DAY),
                cutoff - 200 * DAY,
            )),
        ));
        // Stale device with held child group in `additional_group_ids` -> PRESERVED.
        state.groups.upsert_computer(computer(
            "c-held-addon-group",
            &tenant,
            &other.id,
            vec![child.id.clone()],
            "WS-HELD-ADDON",
            false,
            Some(device_status(
                "stale",
                Some(cutoff - 30 * DAY),
                cutoff - 200 * DAY,
            )),
        ));
        // Stale device in tenant B -> pruned independently of tenant A's holds.
        state.groups.upsert_computer(computer(
            "c-tenant-b-old",
            &tenant_b,
            "g-b",
            Vec::new(),
            "WS-BETA-OLD",
            false,
            Some(device_status(
                "stale",
                Some(cutoff - 30 * DAY),
                cutoff - 200 * DAY,
            )),
        ));

        // Direct store call with retention_days == 0 prunes nothing.
        assert_eq!(
            state
                .groups
                .prune_stale_computers(&tenant, 0, BASE_NOW, &RetentionHoldSet::default()),
            0
        );

        // Active user hold, renamed group hold, and renamed device hold on tenant A all fail
        // closed for tenant A inventory, while tenant B still prunes cleanly.
        let h_renamed_grp = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Group,
            "Renamed-Group".to_owned(),
            "renamed group hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        let report_renamed = state.prune_expired_inventory().await.unwrap();
        assert_eq!(report_renamed.computers, 1);
        assert!(
            state
                .groups
                .get_computer(&tenant_b, "c-tenant-b-old")
                .is_none()
        );
        assert!(state.groups.get_computer(&tenant, "c-stale-old").is_some());
        state
            .legal_holds
            .release(&tenant, &h_renamed_grp.id, "admin");

        let h_user = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::User,
            "alice".to_owned(),
            "user hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        assert_eq!(state.prune_expired_inventory().await.unwrap().computers, 0);
        assert!(state.groups.get_computer(&tenant, "c-stale-old").is_some());
        state.legal_holds.release(&tenant, &h_user.id, "admin");

        // Place direct device hold (by hostname) and recursive parent group hold (by ID).
        let h_dev = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Device,
            "ws-held-dev".to_owned(),
            "device hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );
        let h_grp = state.legal_holds.create(
            state.next_id(),
            tenant.clone(),
            LegalHoldTargetKind::Group,
            parent.id.clone(),
            "parent group hold".to_owned(),
            "admin".to_owned(),
            BASE_NOW,
        );

        let report = state.prune_expired_inventory().await.unwrap();
        assert_eq!(report.computers, 3);
        for gone in ["c-stale-old", "c-unseen-old", "c-disabled-old"] {
            assert!(
                state.groups.get_computer(&tenant, gone).is_none(),
                "{gone} should be pruned"
            );
        }
        for kept in [
            "c-online",
            "c-polling",
            "c-no-status",
            "c-bad-ts",
            "c-boundary",
            "c-recent-checkin",
            "c-held-direct",
            "c-held-child-group",
            "c-held-addon-group",
        ] {
            assert!(
                state.groups.get_computer(&tenant, kept).is_some(),
                "{kept} must be preserved"
            );
        }

        // Audit record emitted for tenant A.
        assert!(
            state
                .audit
                .list(&tenant, None, 100)
                .iter()
                .any(|a| a.action == "inventory.retention.delete")
        );

        // No-op sweep leaves Tracked change counts unchanged.
        let group_changes_before: BTreeMap<&'static str, u64> = state
            .groups
            .parts()
            .into_iter()
            .map(|p| (p.kind, p.objects.changes()))
            .collect();
        assert_eq!(
            state.prune_expired_inventory().await.unwrap(),
            InventoryPruneReport::default()
        );
        let group_changes_after: BTreeMap<&'static str, u64> = state
            .groups
            .parts()
            .into_iter()
            .map(|p| (p.kind, p.objects.changes()))
            .collect();
        assert_eq!(group_changes_before, group_changes_after);

        // Release holds and advance clock by 1 second -> held devices + boundary device now prune.
        state.legal_holds.release(&tenant, &h_dev.id, "admin");
        state.legal_holds.release(&tenant, &h_grp.id, "admin");
        clock.set(BASE_NOW + 1);
        let report2 = state.prune_expired_inventory().await.unwrap();
        assert_eq!(report2.computers, 4);
        assert!(state.groups.get_computer(&tenant, "c-boundary").is_none());
        assert!(
            state
                .groups
                .get_computer(&tenant, "c-held-direct")
                .is_none()
        );
        assert!(
            state
                .groups
                .get_computer(&tenant, "c-held-child-group")
                .is_none()
        );
        assert!(
            state
                .groups
                .get_computer(&tenant, "c-held-addon-group")
                .is_none()
        );
        // Active, no-status, and bad-timestamp devices STILL preserved.
        for kept in [
            "c-online",
            "c-polling",
            "c-no-status",
            "c-bad-ts",
            "c-recent-checkin",
        ] {
            assert!(
                state.groups.get_computer(&tenant, kept).is_some(),
                "{kept} must remain preserved"
            );
        }
    }
}
