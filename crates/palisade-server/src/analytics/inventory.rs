//! Indexed counts from the last completed inventories in PostgreSQL (#76).
//! These counts include enrolled, unrevoked devices' active inventory, including
//! inventories seeded from a linked template. They measure inventory copies.
//! Execution events and staged snapshots do not increment them.

use palisade_proto::events::{Sha256Hex, TenantId, Uuid7};
use serde::Serialize;
use sqlx::types::Uuid;

use crate::db::{Database, DbError, TenantScope};

/// Largest supported top-N request.
pub const MAX_TOP: u16 = 100;

/// A file in active inventory and the number of distinct devices with a copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct InventoryPrevalence {
    /// Inventory file identifier.
    pub sha256: Sha256Hex,
    /// Active inventory copies, counting at most once per device.
    pub devices_present: u64,
}

/// Reads at most `limit` files ordered by prevalence and then SHA-256. Both whole-tenant
/// and group queries use their own range of the precomputed ranking index.
///
/// # Errors
///
/// Rejects limits outside 1–100 and returns database errors to the caller.
pub async fn top_inventory_files(
    db: &Database,
    tenant: TenantId,
    group: Option<Uuid7>,
    limit: u16,
) -> Result<Vec<InventoryPrevalence>, DbError> {
    if !(1..=MAX_TOP).contains(&limit) {
        return Err(DbError(format!(
            "inventory top limit must be between 1 and {MAX_TOP}"
        )));
    }
    let tenant = Uuid::from_bytes(*tenant.0.as_bytes());
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await?;
    let rows: Vec<(Vec<u8>, i64)> = match group {
        Some(group) => {
            sqlx::query_as(
                "SELECT sha256, devices_present FROM palisade.inventory_presence_rank
             WHERE tenant_id=$1 AND group_id=$2 AND devices_present>0
             ORDER BY devices_present DESC, sha256 LIMIT $3",
            )
            .bind(tenant)
            .bind(Uuid::from_bytes(*group.as_bytes()))
            .bind(i64::from(limit))
            .fetch_all(tx.conn())
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT sha256, devices_present FROM palisade.inventory_presence_rank
             WHERE tenant_id=$1 AND group_id IS NULL AND devices_present>0
             ORDER BY devices_present DESC, sha256 LIMIT $2",
            )
            .bind(tenant)
            .bind(i64::from(limit))
            .fetch_all(tx.conn())
            .await?
        }
    };
    tx.commit().await?;
    rows.into_iter()
        .map(|(hash, count)| {
            let hash = hash
                .try_into()
                .map_err(|_| DbError("invalid stored inventory SHA-256".into()))?;
            Ok(InventoryPrevalence {
                sha256: Sha256Hex::from_bytes(hash),
                devices_present: u64::try_from(count)
                    .map_err(|_| DbError("invalid stored inventory count".into()))?,
            })
        })
        .collect()
}
