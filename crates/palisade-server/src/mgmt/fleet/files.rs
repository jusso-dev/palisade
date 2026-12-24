//! The files agents found, for the console's Files pages.

use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::events::{Sha256Hex, Timestamp};
use sqlx::types::Uuid;

use crate::apps::evidence::FileFacts;
use crate::db::{DbError, TenantScope};
use crate::mgmt::MgmtState;

/// The most files a page lists. Any other is found by its hash.
pub(crate) const MAX_FILES: usize = 2_000;

/// A file on enrolled computers.
#[derive(Clone, Debug)]
pub(crate) struct FleetFile {
    /// The content's SHA-256, in lowercase hex.
    pub(crate) sha256: String,
    /// One path it was found at.
    pub(crate) path: Option<String>,
    /// How many computers have it now.
    pub(crate) computers: u64,
    /// When the server first learnt of it, as RFC 3339 UTC.
    pub(crate) first_seen: String,
    /// What its content says it is.
    pub(crate) facts: FileFacts,
}

#[derive(sqlx::FromRow)]
struct Row {
    sha256: Vec<u8>,
    content: String,
    first_stored_micros: i64,
    path: Option<String>,
    computers: i64,
}

impl MgmtState {
    /// Files that enrolled computers of `tenant` hold, newest first, or only
    /// the one with SHA-256 `hash`. Empty until devices are connected.
    pub(crate) async fn fleet_files(
        &self,
        tenant: &str,
        hash: Option<&str>,
    ) -> Result<Vec<FleetFile>, DbError> {
        let (Some(link), Ok(tenant)) = (self.fleet.get(), tenant.parse::<Uuid>()) else {
            return Ok(Vec::new());
        };
        let Some(pg) = link.service.postgres() else {
            return Ok(Vec::new());
        };
        let hash = match hash.map(str::parse::<Sha256Hex>) {
            None => None,
            Some(Ok(h)) => Some(h.as_bytes().to_vec()),
            Some(Err(_)) => return Ok(Vec::new()),
        };
        let mut tx = pg.db().tenant_tx(&TenantScope::one(tenant)).await?;
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT i.sha256, i.content, i.first_stored_micros, p.path,
                    COALESCE(r.devices_present, 0) AS computers
             FROM (SELECT * FROM palisade.file_identity
                   WHERE tenant_id = $1 AND ($2::bytea IS NULL OR sha256 = $2)
                   ORDER BY first_stored_micros DESC LIMIT $3) i
             LEFT JOIN palisade.inventory_presence_rank r ON r.tenant_id = i.tenant_id
                 AND r.sha256 = i.sha256 AND r.group_id IS NULL
             LEFT JOIN LATERAL (SELECT f.path FROM palisade.device_inventory_file f
                 WHERE f.tenant_id = i.tenant_id AND f.sha256 = i.sha256 AND f.removed_at IS NULL
                 LIMIT 1) p ON true
             ORDER BY i.first_stored_micros DESC",
        )
        .bind(tenant)
        .bind(hash)
        .bind(i64::try_from(MAX_FILES).unwrap_or(i64::MAX))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let sha256: [u8; 32] = r.sha256.try_into().ok()?;
                let content: IdentityContent = serde_json::from_str(&r.content).ok()?;
                Some(FleetFile {
                    sha256: Sha256Hex::from_bytes(sha256).to_string(),
                    path: r.path,
                    computers: u64::try_from(r.computers).unwrap_or(0),
                    first_seen: Timestamp::from_unix_micros(r.first_stored_micros)?.to_string(),
                    facts: FileFacts::from_content(&content),
                })
            })
            .collect())
    }
}
