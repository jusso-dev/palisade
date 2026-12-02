//! File flags from the tenant's completed, unrevoked device inventories.
use std::collections::BTreeMap;

use palisade_proto::events::{Sha256Hex, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::types::Uuid;

use super::{RARE_DEVICES, Rarity};
use crate::db::{DbError, TenantTx};

/// A missing value means available inventory cannot establish the flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRarity {
    /// At most two distinct devices have this file.
    pub rare: Option<bool>,
    /// Exactly one distinct device has this file.
    pub singleton: Option<bool>,
}

impl FileRarity {
    pub(crate) fn from_presence(present: usize, complete: bool) -> Self {
        let rarity = Rarity::of(present);
        Self {
            rare: (complete || present > RARE_DEVICES).then_some(rarity != Rarity::Common),
            singleton: (complete || present > 1).then_some(rarity == Rarity::Singleton),
        }
    }

    /// Whether any subject file has each flag. A known positive wins, while
    /// a negative requires a known negative for every member.
    pub(crate) fn any(files: &[Sha256Hex], flags: &BTreeMap<Sha256Hex, Self>) -> Self {
        let any = |field: fn(&Self) -> Option<bool>| {
            let mut result = (!files.is_empty()).then_some(false);
            for hash in files {
                match flags.get(hash).and_then(field) {
                    Some(true) => return Some(true),
                    None => result = None,
                    Some(false) => {}
                }
            }
            result
        };
        Self {
            rare: any(|f| f.rare),
            singleton: any(|f| f.singleton),
        }
    }
}

pub(crate) async fn inventory_complete(
    tx: &mut TenantTx,
    tenant: TenantId,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM palisade.device d
         WHERE d.tenant_id=$1 AND NOT d.revoked AND NOT EXISTS
             (SELECT FROM palisade.device_inventory_state s
              WHERE (s.tenant_id,s.device_id)=(d.tenant_id,d.id) AND s.complete))",
    )
    .bind(Uuid::from_bytes(*tenant.0.as_bytes()))
    .fetch_one(tx.conn())
    .await?)
}
