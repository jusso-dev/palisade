//! Policy for devices that cannot run their enrolled group's bundle.
//!
//! An agent accepts only bundles that name the group it enrolled into, with a
//! version above every one it has accepted. So a device that moved to another
//! group, is a canary, or is quarantined gets its own signed bundle in
//! `palisade.device_policy`: the policy it should run, addressed to its
//! enrolled group, numbered above both its own last bundle and the group's.
//! When the group's next bundle overtakes that number, the device returns to it.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::bundle::{PolicyBundle, Target, TargetScope};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::policy_bundle::content_hash;
use sha2::{Digest as _, Sha256};
use sqlx::types::Uuid;

use super::authority::Authority;
use super::pg_store::PgEnrolStore;
use super::publication::{uuid, verified};
use super::store::Published;
use crate::db::{DbError, TenantScope, TenantTx};

/// A policy for some of a group's devices.
#[derive(Clone, Debug)]
pub(crate) struct Canary {
    /// The share of the group's devices, in percent.
    pub(crate) percent: u8,
    /// What it holds, for [`Track::content`].
    pub(crate) content: [u8; 32],
    /// The policy. Its target and version are replaced.
    pub(crate) bundle: PolicyBundle,
    /// The mode, for `console_publication`.
    pub(crate) mode: &'static str,
    /// The policy revisions, for `console_publication`.
    pub(crate) revisions: serde_json::Value,
}

/// What one device should run instead of its enrolled group's bundle.
struct Track<'a> {
    content: [u8; 32],
    bundle: &'a PolicyBundle,
    from: From<'a>,
}

enum From<'a> {
    /// The bundle published for a group.
    Group(Sha256Hex),
    Canary(Uuid, &'a Canary),
    /// Quarantine, or no policy at all.
    Fixed(Uuid, &'static str),
}

#[derive(sqlx::FromRow)]
struct DeviceState {
    id: Uuid,
    group_id: Uuid,
    enrolled: Uuid,
    quarantined: bool,
    version: Option<i64>,
    content: Option<Vec<u8>>,
}

/// Reads [`DeviceState`].
const STATE: &str = "
    SELECT d.id, d.group_id, COALESCE(d.enrolled_group_id, d.group_id) AS enrolled,
        d.quarantined, t.version, t.content_sha256 AS content
    FROM palisade.device d
    LEFT JOIN palisade.device_policy t ON t.tenant_id = d.tenant_id AND t.device_id = d.id";

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
        h.update([0]);
    }
    h.finalize().into()
}

fn id7(id: Uuid) -> Result<Uuid7, DbError> {
    Uuid7::from_bytes(*id.as_bytes()).ok_or_else(|| DbError("invalid UUIDv7".to_owned()))
}

/// Gives every device of `tenant` that needs its own bundle the right one, and
/// returns the devices' groups that have something new to fetch.
///
/// `tx` must have the tenant in scope. `canaries` is by current group.
pub(crate) async fn sync(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: Uuid7,
    canaries: &BTreeMap<Uuid7, Canary>,
    now: Timestamp,
) -> Result<BTreeSet<Uuid7>, DbError> {
    let canary_groups: Vec<Uuid> = canaries.keys().map(|g| uuid(*g)).collect();
    // Lock first, then read. A statement that had to wait for the lock still
    // sees the joined row as it was before, and with it an old version.
    let mut devices: Vec<DeviceState> = Vec::new();
    for lock in ["FOR UPDATE OF d", ""] {
        devices = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{STATE} WHERE d.tenant_id = $1 AND NOT d.revoked
               AND (d.quarantined OR t.device_id IS NOT NULL OR d.group_id = ANY ($2)
                    OR d.group_id <> COALESCE(d.enrolled_group_id, d.group_id))
             ORDER BY d.id {lock}"
        )))
        .bind(uuid(tenant))
        .bind(&canary_groups)
        .fetch_all(tx.conn())
        .await?;
    }
    let mut changed = BTreeSet::new();
    if devices.is_empty() {
        return Ok(changed);
    }

    let mut groups: BTreeMap<Uuid, Option<(Published, PolicyBundle)>> = BTreeMap::new();
    for id in devices.iter().flat_map(|d| [d.group_id, d.enrolled]) {
        if groups.contains_key(&id) {
            continue;
        }
        let published = PgEnrolStore::published_in(tx, TenantId(tenant), id7(id)?).await?;
        let read = match published {
            Some(p) => {
                let bundle = verified(authority, &p.envelope, now).map_err(|_| {
                    DbError(format!(
                        "the published policy of group {id} does not verify"
                    ))
                })?;
                Some((p, bundle))
            }
            None => None,
        };
        groups.insert(id, read);
    }

    let quarantine = authority
        .fixed_bundle(TenantId(tenant), true, now)
        .map_err(|e| DbError(e.to_string()))?;
    let empty = authority
        .fixed_bundle(TenantId(tenant), false, now)
        .map_err(|e| DbError(e.to_string()))?;

    for d in &devices {
        let device = id7(d.id)?;
        let canary = canaries.get(&id7(d.group_id)?).filter(|c| {
            crate::mgmt::deploy::canary_bucket(&d.id.to_string(), &tenant.to_string())
                < u16::from(c.percent.min(100)) * 100
        });
        let current = groups.get(&d.group_id).and_then(Option::as_ref);
        let track = if d.quarantined {
            Track {
                content: digest(&[b"quarantine"]),
                bundle: &quarantine,
                from: From::Fixed(d.group_id, "enforce"),
            }
        } else if let Some(c) = canary {
            Track {
                content: digest(&[b"canary", &c.content]),
                bundle: &c.bundle,
                from: From::Canary(d.group_id, c),
            }
        } else if let Some((published, bundle)) = current {
            Track {
                content: digest(&[b"group", published.bundle_hash.as_bytes()]),
                bundle,
                from: From::Group(published.bundle_hash),
            }
        } else {
            Track {
                content: digest(&[b"none"]),
                bundle: &empty,
                from: From::Fixed(d.group_id, "audit"),
            }
        };

        let home = groups.get(&d.enrolled).and_then(Option::as_ref);
        let home_version = home.map_or(0, |(p, _)| p.version);
        let own_version = d.version.and_then(|v| u64::try_from(v).ok()).unwrap_or(0);
        let is_home = !d.quarantined && canary.is_none() && d.group_id == d.enrolled;
        if is_home && (d.version.is_none() || home_version > own_version) {
            if d.version.is_some() {
                sqlx::query(
                    "DELETE FROM palisade.device_policy WHERE tenant_id = $1 AND device_id = $2",
                )
                .bind(uuid(tenant))
                .bind(d.id)
                .execute(tx.conn())
                .await?;
                changed.insert(id7(d.group_id)?);
            }
            continue;
        }
        if d.content.as_deref() == Some(track.content.as_slice()) {
            continue;
        }

        let version = home_version
            .max(own_version)
            .checked_add(1)
            .ok_or_else(|| DbError("policy versions are exhausted".to_owned()))?;
        write(
            tx, authority, tenant, device, d.enrolled, &track, version, now,
        )
        .await?;
        changed.insert(id7(d.group_id)?);
    }
    Ok(changed)
}

#[allow(clippy::too_many_arguments)]
async fn write(
    tx: &mut TenantTx,
    authority: &Authority,
    tenant: Uuid7,
    device: Uuid7,
    enrolled: Uuid,
    track: &Track<'_>,
    version: u64,
    now: Timestamp,
) -> Result<(), DbError> {
    let mut header = track.bundle.header;
    header.target = Target {
        tenant,
        scope: TargetScope::Group(id7(enrolled)?),
    };
    header.policy_version = version;
    header.generated_at = now.unix_micros();
    let bytes = PolicyBundle::new(header, track.bundle.body.clone())
        .to_bytes()
        .map_err(|e| DbError(format!("cannot encode a device's policy: {e:?}")))?;
    let envelope = authority
        .sign_policy(&bytes)
        .map_err(|e| DbError(e.to_string()))?;
    let hash = content_hash(&bytes);
    let version = i64::try_from(version).map_err(|e| DbError(e.to_string()))?;
    sqlx::query(
        "INSERT INTO palisade.device_policy
             (tenant_id, device_id, version, bundle_hash, content_sha256, envelope, published_at)
         VALUES ($1, $2, $3, $4, $5, $6,
             'epoch'::timestamptz + $7::bigint * interval '1 microsecond')
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET version = EXCLUDED.version,
             bundle_hash = EXCLUDED.bundle_hash, content_sha256 = EXCLUDED.content_sha256,
             envelope = EXCLUDED.envelope, published_at = EXCLUDED.published_at",
    )
    .bind(uuid(tenant))
    .bind(uuid(device))
    .bind(version)
    .bind(hash.as_bytes().as_slice())
    .bind(track.content.as_slice())
    .bind(envelope)
    .bind(now.unix_micros())
    .execute(tx.conn())
    .await?;

    // Which revisions this is, for the console. The device's older bundles
    // are of no more use once it reports a newer one.
    sqlx::query(
        "DELETE FROM palisade.console_publication c
         WHERE c.tenant_id = $1 AND c.device_id = $2 AND c.version < $3 - 8",
    )
    .bind(uuid(tenant))
    .bind(uuid(device))
    .bind(version)
    .execute(tx.conn())
    .await?;
    let (group, mode, revisions) = match &track.from {
        From::Group(source) => {
            sqlx::query(
                "INSERT INTO palisade.console_publication (tenant_id, bundle_hash, group_id,
                     device_id, version, content_sha256, mode, revisions, published_at)
                 SELECT tenant_id, $3, group_id, $4, $5, content_sha256, mode, revisions,
                     'epoch'::timestamptz + $6::bigint * interval '1 microsecond'
                 FROM palisade.console_publication WHERE tenant_id = $1 AND bundle_hash = $2
                 ON CONFLICT DO NOTHING",
            )
            .bind(uuid(tenant))
            .bind(source.as_bytes().as_slice())
            .bind(hash.as_bytes().as_slice())
            .bind(uuid(device))
            .bind(version)
            .bind(now.unix_micros())
            .execute(tx.conn())
            .await?;
            return Ok(());
        }
        From::Canary(group, c) => (*group, c.mode, c.revisions.clone()),
        From::Fixed(group, mode) => (*group, *mode, serde_json::json!({})),
    };
    sqlx::query(
        "INSERT INTO palisade.console_publication (tenant_id, bundle_hash, group_id, device_id,
             version, content_sha256, mode, revisions, published_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8,
             'epoch'::timestamptz + $9::bigint * interval '1 microsecond')
         ON CONFLICT DO NOTHING",
    )
    .bind(uuid(tenant))
    .bind(hash.as_bytes().as_slice())
    .bind(group)
    .bind(uuid(device))
    .bind(version)
    .bind(track.content.as_slice())
    .bind(mode)
    .bind(revisions)
    .bind(now.unix_micros())
    .execute(tx.conn())
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct HeadRow {
    quarantined: bool,
    moved: bool,
    own_version: Option<i64>,
    own_hash: Option<Vec<u8>>,
    own_content: Option<Vec<u8>>,
    own_envelope: Option<Vec<u8>>,
}

/// The bundles that devices of `tenant` have of their own, with the group each
/// is addressed to.
pub(super) async fn stored(
    pg: &PgEnrolStore,
    tenant: TenantId,
) -> Result<BTreeMap<HostId, (Uuid7, Published)>, DbError> {
    type Row = (Uuid, Uuid, i64, Vec<u8>, Vec<u8>);
    let mut tx = pg.db.tenant_tx(&TenantScope::one(uuid(tenant.0))).await?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT d.id, COALESCE(d.enrolled_group_id, d.group_id), t.version, t.bundle_hash,
                t.envelope
         FROM palisade.device_policy t
         JOIN palisade.device d ON d.tenant_id = t.tenant_id AND d.id = t.device_id
         WHERE t.tenant_id = $1",
    )
    .bind(uuid(tenant.0))
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    rows.into_iter()
        .map(|(device, group, version, hash, envelope)| {
            Ok((
                HostId(id7(device)?),
                (id7(group)?, published(version, hash, envelope)?),
            ))
        })
        .collect()
}

fn published(version: i64, hash: Vec<u8>, envelope: Vec<u8>) -> Result<Published, DbError> {
    let hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| DbError("invalid device policy hash".to_owned()))?;
    Ok(Published {
        version: u64::try_from(version).map_err(|e| DbError(e.to_string()))?,
        bundle_hash: Sha256Hex::from_bytes(hash),
        envelope: envelope.into(),
    })
}

impl super::EnrolService {
    /// The bundle `device` should run, from `palisade.device_policy` or its
    /// group. A device quarantined since the last [`sync`] gets its bundle now.
    pub(super) async fn device_policy(
        &self,
        pg: &PgEnrolStore,
        device: &super::DeviceRecord,
    ) -> Result<Option<Published>, DbError> {
        let scope = TenantScope::one(uuid(device.tenant.0));
        for _ in 0..2 {
            let mut tx = pg.db.tenant_tx(&scope).await?;
            let row: Option<HeadRow> = sqlx::query_as(
                "SELECT d.quarantined, d.group_id <> COALESCE(d.enrolled_group_id, d.group_id) AS moved,
                        t.version AS own_version, t.bundle_hash AS own_hash,
                        t.content_sha256 AS own_content, t.envelope AS own_envelope
                 FROM palisade.device d
                 LEFT JOIN palisade.device_policy t
                     ON t.tenant_id = d.tenant_id AND t.device_id = d.id
                 WHERE d.tenant_id = $1 AND d.id = $2",
            )
            .bind(uuid(device.tenant.0))
            .bind(uuid(device.device.0))
            .fetch_optional(tx.conn())
            .await?;
            let Some(row) = row else {
                return Ok(None);
            };
            // Entering and leaving quarantine both take a new bundle.
            let locked = row.own_content.as_deref() == Some(digest(&[b"quarantine"]).as_slice());
            let ready = row.quarantined == locked;
            if let (true, Some(version), Some(hash), Some(envelope)) =
                (ready, row.own_version, row.own_hash, row.own_envelope)
            {
                tx.commit().await?;
                return published(version, hash, envelope).map(Some);
            }
            if ready && !row.moved {
                let published =
                    PgEnrolStore::published_in(&mut tx, device.tenant, device.group).await?;
                tx.commit().await?;
                return Ok(published);
            }
            tx.commit().await?;
            if !self.authority.can_sign_policy() {
                return Ok(None);
            }
            // Canaries are the console's; without them this can only write
            // the device's own bundle early, never a wrong one, because the
            // console's next pass corrects a canary's.
            let mut tx = pg.db.read_committed_tx(&scope).await?;
            sync_one(&mut tx, &self.authority, device, self.clock.now()).await?;
            tx.commit().await?;
        }
        Err(DbError(
            "the device's policy could not be settled".to_owned(),
        ))
    }
}

/// [`sync`] for one device that moved or was quarantined.
async fn sync_one(
    tx: &mut TenantTx,
    authority: &Authority,
    device: &super::DeviceRecord,
    now: Timestamp,
) -> Result<(), DbError> {
    let mut state: Option<DeviceState> = None;
    // Lock first, then read, as in `sync`.
    for lock in ["FOR UPDATE OF d", ""] {
        state = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{STATE} WHERE d.tenant_id = $1 AND d.id = $2 {lock}"
        )))
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .fetch_optional(tx.conn())
        .await?;
    }
    let Some(d) = state else {
        return Ok(());
    };
    let tenant = device.tenant;
    let home = PgEnrolStore::published_in(tx, tenant, id7(d.enrolled)?).await?;
    let version = home
        .map_or(0, |p| p.version)
        .max(d.version.and_then(|v| u64::try_from(v).ok()).unwrap_or(0))
        .checked_add(1)
        .ok_or_else(|| DbError("policy versions are exhausted".to_owned()))?;
    let fixed = |quarantine| {
        authority
            .fixed_bundle(tenant, quarantine, now)
            .map_err(|e| DbError(e.to_string()))
    };
    let current = PgEnrolStore::published_in(tx, tenant, id7(d.group_id)?).await?;
    let (content, bundle, from) = if d.quarantined {
        (
            digest(&[b"quarantine"]),
            fixed(true)?,
            From::Fixed(d.group_id, "enforce"),
        )
    } else if let Some(p) = current {
        let bundle = verified(authority, &p.envelope, now)
            .map_err(|_| DbError("the group's published policy does not verify".to_owned()))?;
        (
            digest(&[b"group", p.bundle_hash.as_bytes()]),
            bundle,
            From::Group(p.bundle_hash),
        )
    } else {
        (
            digest(&[b"none"]),
            fixed(false)?,
            From::Fixed(d.group_id, "audit"),
        )
    };
    if d.content.as_deref() == Some(content.as_slice()) {
        return Ok(());
    }
    let track = Track {
        content,
        bundle: &bundle,
        from,
    };
    let HostId(id) = device.device;
    write(
        tx, authority, tenant.0, id, d.enrolled, &track, version, now,
    )
    .await
}
