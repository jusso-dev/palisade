//! Console groups as rows of `palisade.computer_group`, which enrolment,
//! devices and published policy reference.

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::events::Uuid7;
use sqlx::types::Uuid;

use crate::db::{DbError, TenantTx};
use crate::mgmt::groups::{ComputerGroup, GroupKind, GroupStore};

fn uuid(text: &str) -> Option<Uuid> {
    text.parse().ok()
}

type Row = (Uuid, Uuid, Option<Uuid>, String, bool);

async fn rows(tx: &mut TenantTx) -> Result<BTreeMap<Uuid, Row>, DbError> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, tenant_id, parent_id, name, retired_at IS NOT NULL
         FROM palisade.computer_group",
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(rows.into_iter().map(|r| (r.0, r)).collect())
}

/// Makes `palisade.computer_group` match `groups`. A group the console no
/// longer has is retired: its row stays, because history refers to it.
///
/// `tx` must have every tenant in scope.
pub(in crate::mgmt) async fn write_groups(
    tx: &mut TenantTx,
    groups: &[ComputerGroup],
) -> Result<(), DbError> {
    let existing = rows(tx).await?;
    let wanted: BTreeMap<Uuid, &ComputerGroup> = groups
        .iter()
        .filter_map(|g| Some((uuid(&g.id)?, g)))
        .collect();
    let parent = |g: &ComputerGroup| {
        g.parent_id
            .as_deref()
            .and_then(uuid)
            .filter(|p| wanted.contains_key(p))
    };

    // Names are unique among siblings, so first give up every name that
    // changes hands. What stands in for it is longer than a name may be, so
    // nobody can have it.
    let gone: Vec<Uuid> = existing
        .values()
        .filter(|r| !r.4 && !wanted.contains_key(&r.0))
        .map(|r| r.0)
        .collect();
    let renamed: Vec<Uuid> = existing
        .values()
        .filter(|r| {
            wanted
                .get(&r.0)
                .is_some_and(|g| r.4 || r.3 != g.name || r.2 != parent(g))
        })
        .map(|r| r.0)
        .collect();
    if !gone.is_empty() || !renamed.is_empty() {
        sqlx::query(
            "UPDATE palisade.computer_group SET name = repeat('.', 150) || id::text, parent_id = NULL,
                 retired_at = CASE WHEN id = ANY ($1) THEN now() END
             WHERE id = ANY ($1) OR id = ANY ($2)",
        )
        .bind(&gone)
        .bind(&renamed)
        .execute(tx.conn())
        .await?;
        // Nobody can enrol into a group that is gone.
        sqlx::query(
            "UPDATE palisade.registration_code SET revoked = true
             WHERE group_id = ANY ($1) AND NOT revoked",
        )
        .bind(&gone)
        .execute(tx.conn())
        .await?;
    }

    // Whoever enrolled into it at the last moment goes to Default.
    for g in groups.iter().filter(|g| g.built_in && g.name == "Default") {
        sqlx::query(
            "UPDATE palisade.device SET group_id = $1, placement = 'its group was deleted'
             WHERE group_id = ANY ($2) AND tenant_id = $3 AND NOT revoked",
        )
        .bind(uuid(&g.id))
        .bind(&gone)
        .bind(uuid(&g.tenant_id))
        .execute(tx.conn())
        .await?;
    }

    // Parents before children.
    let changed: BTreeSet<Uuid> = renamed.into_iter().collect();
    let mut waiting: Vec<(Uuid, &ComputerGroup)> = wanted
        .iter()
        .filter(|(id, _)| changed.contains(id) || !existing.contains_key(id))
        .map(|(id, g)| (*id, *g))
        .collect();
    while !waiting.is_empty() {
        let later: BTreeSet<Uuid> = waiting.iter().map(|(id, _)| *id).collect();
        let (ready, rest): (Vec<_>, Vec<_>) = waiting
            .into_iter()
            .partition(|(_, g)| parent(g).is_none_or(|p| !later.contains(&p)));
        if ready.is_empty() {
            return Err(DbError("computer groups form a cycle".to_owned()));
        }
        for (id, g) in ready {
            let tenant = uuid(&g.tenant_id)
                .ok_or_else(|| DbError("a group's tenant is not a UUID".to_owned()))?;
            sqlx::query(
                "INSERT INTO palisade.computer_group (id, tenant_id, parent_id, name, kind, built_in)
                 VALUES ($1, $2, $3, $4, $5::text::palisade.group_kind, $6)
                 ON CONFLICT (id) DO UPDATE SET parent_id = EXCLUDED.parent_id,
                     name = EXCLUDED.name, kind = EXCLUDED.kind, built_in = EXCLUDED.built_in",
            )
            .bind(id)
            .bind(tenant)
            .bind(parent(g))
            .bind(&g.name)
            .bind(match g.kind {
                GroupKind::Static => "static",
                GroupKind::Dynamic => "dynamic",
                GroupKind::Directory => "directory",
            })
            .bind(g.built_in)
            .execute(tx.conn())
            .await?;
        }
        waiting = rest;
    }
    Ok(())
}

/// Takes over groups that exist only in the table: before the console and
/// enrolment were connected, an operator had to insert them by hand.
pub(in crate::mgmt) async fn adopt_groups(
    tx: &mut TenantTx,
    store: &GroupStore,
) -> Result<usize, DbError> {
    let mut waiting: Vec<Row> = rows(tx)
        .await?
        .into_values()
        .filter(|r| !r.4 && store.group_tenant(&r.0.to_string()).is_none())
        .collect();
    let mut adopted = 0;
    while !waiting.is_empty() {
        let later: BTreeSet<Uuid> = waiting.iter().map(|r| r.0).collect();
        let (ready, rest): (Vec<Row>, Vec<Row>) = waiting
            .into_iter()
            .partition(|r| r.2.is_none_or(|p| !later.contains(&p)));
        if ready.is_empty() {
            break;
        }
        for (id, tenant, parent, name, _) in ready {
            let Some(id) = Uuid7::from_bytes(*id.as_bytes()) else {
                tracing::warn!(group = %id, "a computer group's ID is not a UUIDv7; not adopted");
                continue;
            };
            store.adopt_group(
                id,
                &tenant.to_string(),
                parent.map(|p| p.to_string()),
                &name,
            );
            adopted += 1;
        }
        waiting = rest;
    }
    Ok(adopted)
}
