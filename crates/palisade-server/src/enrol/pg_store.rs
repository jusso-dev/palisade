//! Postgres-backed enrolment, device certificate and published policy store
//! (migration `0010_enrolment.sql`, #223, #127).
//!
//! Every tenant-owned query runs inside [`Database::tenant_tx`] so Postgres
//! enforces row-level security on `palisade.registration_code`,
//! `palisade.device`, `palisade.device_certificate`, and
//! `palisade.published_policy`.

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use palisade_proto::comms::KeyProtection;
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use sqlx::FromRow;
use sqlx::types::Uuid;

use super::store::{CodeRecord, CodeRefusal, DeviceRecord, IpNet, Published};
use crate::db::{Database, DbError, TenantScope, TenantTx};

/// A certificate lifecycle entry from `palisade.device_certificate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificateRecord {
    /// Device ID.
    pub device: HostId,
    /// Certificate serial number bytes.
    pub serial: Vec<u8>,
    /// SHA-256 of the certified key's SPKI.
    pub key_sha256: Sha256Hex,
    /// How the certified key is protected.
    pub key_protection: KeyProtection,
    /// When the certificate was issued.
    pub issued_at: Timestamp,
    /// When a newer certificate superseded this one, if any.
    pub superseded_at: Option<Timestamp>,
    /// When this certificate was revoked, if any.
    pub revoked_at: Option<Timestamp>,
}

/// Postgres-backed enrolment and device certificate store.
#[derive(Clone, Debug)]
pub struct PgEnrolStore {
    pub(super) db: Database,
}

fn uuid(u: Uuid7) -> Uuid {
    Uuid::from_bytes(*u.as_bytes())
}

fn uuid7(u: Uuid, field: &str) -> Result<Uuid7, DbError> {
    Uuid7::from_bytes(*u.as_bytes()).ok_or_else(|| DbError(format!("invalid {field} UUIDv7")))
}

fn scope(tenant: TenantId) -> TenantScope {
    TenantScope::one(uuid(tenant.0))
}

fn ts(micros: i64, field: &str) -> Result<Timestamp, DbError> {
    Timestamp::from_unix_micros(micros)
        .ok_or_else(|| DbError(format!("out-of-range {field} timestamp")))
}

fn sha256(bytes: &[u8], field: &str) -> Result<Sha256Hex, DbError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DbError(format!("invalid {field} digest length")))?;
    Ok(Sha256Hex::from_bytes(arr))
}

fn protection_str(p: KeyProtection) -> &'static str {
    match p {
        KeyProtection::Hardware => "hardware",
        KeyProtection::Software => "software",
    }
}

fn parse_protection(s: &str) -> Result<KeyProtection, DbError> {
    match s {
        "hardware" => Ok(KeyProtection::Hardware),
        "software" => Ok(KeyProtection::Software),
        other => Err(DbError(format!("unknown key_protection `{other}`"))),
    }
}

#[derive(FromRow)]
struct CodeRow {
    group_id: Uuid,
    expires_at_micros: Option<i64>,
    max_uses: Option<i64>,
    uses: i64,
    revoked: bool,
    allowed_sources: Vec<String>,
    require_hardware_key: bool,
    permit_replace: bool,
}

impl CodeRow {
    fn into_record(self, tenant: TenantId) -> Result<CodeRecord, DbError> {
        let expires_at = self
            .expires_at_micros
            .map(|m| ts(m, "registration_code.expires_at"))
            .transpose()?;
        let max_uses = self
            .max_uses
            .map(|m| u32::try_from(m).map_err(|_| DbError("invalid max_uses".to_owned())))
            .transpose()?;
        let uses = u32::try_from(self.uses).map_err(|_| DbError("invalid uses".to_owned()))?;
        let allowed_sources = self
            .allowed_sources
            .iter()
            .map(|s| IpNet::from_str(s).map_err(DbError))
            .collect::<Result<Vec<_>, _>>()?;

        let group = uuid7(self.group_id, "registration_code.group_id")?;
        Ok(CodeRecord {
            tenant,
            group,
            expires_at,
            max_uses,
            uses,
            revoked: self.revoked,
            allowed_sources,
            require_hardware_key: self.require_hardware_key,
            permit_replace: self.permit_replace,
        })
    }
}

#[derive(FromRow)]
struct DeviceRow {
    tenant_id: Uuid,
    id: Uuid,
    group_id: Uuid,
    key_sha256: Vec<u8>,
    cert_serial: Vec<u8>,
    key_protection: String,
    hostname: String,
    vdi_clone: bool,
    template_id: Option<Uuid>,
    enrolled_at_micros: i64,
    last_seen_micros: Option<i64>,
    revoked: bool,
    quarantined: bool,
    duplicate_suspected: bool,
    smbios_uuid: Option<String>,
    macs: Vec<String>,
    last_ip: Option<String>,
    cert_expires_at_micros: Option<i64>,
    stale_at_micros: Option<i64>,
    replaced_by: Option<Uuid>,
}

macro_rules! device_rows { () => { "SELECT tenant_id, id, group_id, key_sha256, cert_serial, key_protection,
                    hostname, vdi_clone, template_id,
                    (EXTRACT(EPOCH FROM enrolled_at) * 1000000)::bigint AS enrolled_at_micros,
                    (EXTRACT(EPOCH FROM last_seen) * 1000000)::bigint AS last_seen_micros,
                    revoked, quarantined, duplicate_suspected, smbios_uuid, macs, last_ip,
                    (EXTRACT(EPOCH FROM cert_expires_at) * 1000000)::bigint AS cert_expires_at_micros,
                    (EXTRACT(EPOCH FROM stale_at) * 1000000)::bigint AS stale_at_micros,
                    replaced_by
             FROM palisade.device" }; }

mod events;
mod hits;
mod identities;
pub(crate) mod learning_daily;
mod learning_expiry;
mod lifecycle;

impl DeviceRow {
    fn into_record(self) -> Result<DeviceRecord, DbError> {
        let last_ip = self
            .last_ip
            .as_deref()
            .map(|ip| {
                ip.parse::<IpAddr>()
                    .map_err(|_| DbError(format!("invalid device.last_ip `{ip}`")))
            })
            .transpose()?;
        Ok(DeviceRecord {
            device: HostId(uuid7(self.id, "device.id")?),
            tenant: TenantId(uuid7(self.tenant_id, "device.tenant_id")?),
            group: uuid7(self.group_id, "device.group_id")?,
            key_sha256: sha256(&self.key_sha256, "device.key_sha256")?,
            serial: self.cert_serial,
            key_protection: parse_protection(&self.key_protection)?,
            hostname: self.hostname,
            vdi_clone: self.vdi_clone,
            template_id: self
                .template_id
                .map(|id| uuid7(id, "device.template_id").map(HostId))
                .transpose()?,
            enrolled_at: ts(self.enrolled_at_micros, "device.enrolled_at")?,
            last_seen: self
                .last_seen_micros
                .map(|m| ts(m, "device.last_seen"))
                .transpose()?,
            revoked: self.revoked,
            quarantined: self.quarantined,
            duplicate_suspected: self.duplicate_suspected,
            smbios_uuid: self.smbios_uuid,
            macs: self.macs,
            last_ip,
            cert_expires_at: self
                .cert_expires_at_micros
                .map(|m| ts(m, "device.cert_expires_at"))
                .transpose()?,
            stale_at: self
                .stale_at_micros
                .map(|m| ts(m, "device.stale_at"))
                .transpose()?,
            replaced_by: self
                .replaced_by
                .map(|id| uuid7(id, "device.replaced_by").map(HostId))
                .transpose()?,
        })
    }
}

#[derive(FromRow)]
struct CertRow {
    device_id: Uuid,
    serial: Vec<u8>,
    key_sha256: Vec<u8>,
    key_protection: String,
    issued_at_micros: i64,
    superseded_at_micros: Option<i64>,
    revoked_at_micros: Option<i64>,
}

#[derive(FromRow)]
struct PublishedRow {
    version: i64,
    bundle_hash: Vec<u8>,
    envelope: Vec<u8>,
}

/// Optional agent-reported metadata persisted on initial enrolment.
#[derive(Debug, Default, Clone, Copy)]
pub(in crate::enrol) struct EnrolMetadata<'a> {
    pub(in crate::enrol) arch: Option<&'a str>,
    pub(in crate::enrol) domain: Option<&'a str>,
    pub(in crate::enrol) hardware_serial: Option<&'a str>,
}

impl PgEnrolStore {
    /// Recheck the authenticated certificate and hold membership stable until ingest commits.
    async fn lock_device_group(
        tx: &mut TenantTx,
        device: &DeviceRecord,
    ) -> Result<Option<(Uuid, Option<i64>)>, DbError> {
        Ok(sqlx::query_as(
            "SELECT group_id, counter_group_since FROM palisade.device WHERE tenant_id=$1 AND id=$2 AND NOT revoked
             AND cert_serial=$3 AND key_sha256=$4 FOR UPDATE",
        )
        .bind(uuid(device.tenant.0))
        .bind(uuid(device.device.0))
        .bind(&device.serial)
        .bind(device.key_sha256.as_bytes().as_slice())
        .fetch_optional(tx.conn())
        .await?)
    }

    /// Creates a store backed by `db` (runtime role).
    #[must_use]
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// The database.
    pub(crate) const fn db(&self) -> &Database {
        &self.db
    }

    /// Inserts or replaces a registration code inside `record.tenant`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database or constraint failure.
    pub async fn add_code(&self, hash: Sha256Hex, record: &CodeRecord) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&scope(record.tenant)).await?;
        Self::add_code_in(&mut tx, hash, record).await?;
        tx.commit().await
    }

    /// [`Self::add_code`] in the caller's transaction.
    pub(crate) async fn add_code_in(
        tx: &mut TenantTx,
        hash: Sha256Hex,
        record: &CodeRecord,
    ) -> Result<(), DbError> {
        let sources: Vec<String> = record
            .allowed_sources
            .iter()
            .map(ToString::to_string)
            .collect();
        sqlx::query(
            "INSERT INTO palisade.registration_code
                (tenant_id, code_hash, group_id, expires_at, max_uses, uses,
                 revoked, allowed_sources, require_hardware_key, permit_replace)
             VALUES ($1, $2, $3,
                 CASE WHEN $4::bigint IS NULL THEN NULL
                      ELSE 'epoch'::timestamptz + $4 * interval '1 microsecond' END,
                 $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, code_hash)
             DO UPDATE SET
                 group_id = EXCLUDED.group_id,
                 expires_at = EXCLUDED.expires_at,
                 max_uses = EXCLUDED.max_uses,
                 uses = EXCLUDED.uses,
                 revoked = EXCLUDED.revoked,
                 allowed_sources = EXCLUDED.allowed_sources,
                 require_hardware_key = EXCLUDED.require_hardware_key,
                 permit_replace = EXCLUDED.permit_replace,
                 updated_at = now()",
        )
        .bind(uuid(record.tenant.0))
        .bind(hash.as_bytes().to_vec())
        .bind(uuid(record.group))
        .bind(record.expires_at.map(Timestamp::unix_micros))
        .bind(record.max_uses.map(i64::from))
        .bind(i64::from(record.uses))
        .bind(record.revoked)
        .bind(&sources)
        .bind(record.require_hardware_key)
        .bind(record.permit_replace)
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    /// Revokes a registration code within `tenant`. Returns `true` if a row
    /// was updated.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn revoke_code(&self, tenant: TenantId, hash: &Sha256Hex) -> Result<bool, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let revoked = Self::revoke_code_in(&mut tx, tenant, hash).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    /// [`Self::revoke_code`] in the caller's transaction.
    pub(crate) async fn revoke_code_in(
        tx: &mut TenantTx,
        tenant: TenantId,
        hash: &Sha256Hex,
    ) -> Result<bool, DbError> {
        let res = sqlx::query(
            "UPDATE palisade.registration_code
             SET revoked = true, updated_at = now()
             WHERE tenant_id = $1 AND code_hash = $2",
        )
        .bind(uuid(tenant.0))
        .bind(hash.as_bytes().to_vec())
        .execute(tx.conn())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically checks and consumes one use of `hash` inside `tenant` using
    /// `SELECT ... FOR UPDATE`.
    ///
    /// # Errors
    ///
    /// `Err(Ok(refusal))` when the code was refused (no use taken), or
    /// `Err(Err(db_err))` on database failure.
    pub async fn consume_code(
        &self,
        tenant: TenantId,
        hash: &Sha256Hex,
        source: IpAddr,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<CodeRecord, Result<CodeRefusal, DbError>> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await.map_err(Err)?;
        let record = Self::consume_in(&mut tx, tenant, hash, source, protection, now).await?;
        tx.commit().await.map_err(Err)?;
        Ok(record)
    }

    pub(super) async fn consume_in(
        tx: &mut TenantTx,
        tenant: TenantId,
        hash: &Sha256Hex,
        source: IpAddr,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<CodeRecord, Result<CodeRefusal, DbError>> {
        let row: Option<CodeRow> = sqlx::query_as(
            "SELECT group_id,
                    (EXTRACT(EPOCH FROM expires_at) * 1000000)::bigint AS expires_at_micros,
                    max_uses, uses, revoked, allowed_sources, require_hardware_key, permit_replace
             FROM palisade.registration_code
             WHERE tenant_id = $1 AND code_hash = $2
             FOR UPDATE",
        )
        .bind(uuid(tenant.0))
        .bind(hash.as_bytes().to_vec())
        .fetch_optional(tx.conn())
        .await
        .map_err(|e| Err(DbError::from(e)))?;

        let Some(row) = row else {
            return Err(Ok(CodeRefusal::Rejected));
        };
        let mut record = row.into_record(tenant).map_err(Err)?;
        if record.revoked
            || record.expires_at.is_some_and(|e| now >= e)
            || record.max_uses.is_some_and(|m| record.uses >= m)
        {
            return Err(Ok(CodeRefusal::Rejected));
        }
        if !record.allowed_sources.is_empty()
            && !record.allowed_sources.iter().any(|n| n.contains(source))
        {
            return Err(Ok(CodeRefusal::Source));
        }
        if record.require_hardware_key && protection != KeyProtection::Hardware {
            return Err(Ok(CodeRefusal::HardwareKey));
        }
        record.uses = record.uses.saturating_add(1);
        sqlx::query(
            "UPDATE palisade.registration_code
             SET uses = $3, updated_at = now()
             WHERE tenant_id = $1 AND code_hash = $2",
        )
        .bind(uuid(tenant.0))
        .bind(hash.as_bytes().to_vec())
        .bind(i64::from(record.uses))
        .execute(tx.conn())
        .await
        .map_err(|e| Err(DbError::from(e)))?;

        Ok(record)
    }

    /// Records a replay-protection nonce until `expires`, pruning expired
    /// entries first. Returns `false` if the nonce is still active (replay).
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn remember_nonce(
        &self,
        nonce: &[u8],
        now: Timestamp,
        expires: Timestamp,
    ) -> Result<bool, DbError> {
        let mut tx = self.db.pool().begin().await?;
        sqlx::query(
            "DELETE FROM palisade.enrol_nonce
             WHERE expires_at <= 'epoch'::timestamptz + $1 * interval '1 microsecond'",
        )
        .bind(now.unix_micros())
        .execute(&mut *tx)
        .await?;
        let res = sqlx::query(
            "INSERT INTO palisade.enrol_nonce (nonce, expires_at)
             VALUES ($1, 'epoch'::timestamptz + $2 * interval '1 microsecond')
             ON CONFLICT (nonce) DO NOTHING",
        )
        .bind(nonce)
        .bind(expires.unix_micros())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    /// Stores a newly enrolled device and its initial certificate record in
    /// one tenant-scoped transaction.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database or constraint failure.
    pub async fn add_device(&self, device: &DeviceRecord) -> Result<(), DbError> {
        let mut tx = self.db.tenant_tx(&scope(device.tenant)).await?;
        Self::add_in(&mut tx, device, EnrolMetadata::default()).await?;
        tx.commit().await
    }

    pub(super) async fn add_in(
        tx: &mut TenantTx,
        device: &DeviceRecord,
        meta: EnrolMetadata<'_>,
    ) -> Result<(), DbError> {
        let t = uuid(device.tenant.0);
        let d = uuid(device.device.0);
        let g = uuid(device.group);
        let prot = protection_str(device.key_protection);
        sqlx::query(
            "INSERT INTO palisade.device
                (tenant_id, id, group_id, key_sha256, cert_serial, key_protection,
                 hostname, enrolled_at, last_seen, revoked, vdi_clone, template_id,
                 quarantined, duplicate_suspected, smbios_uuid, macs, last_ip,
                 cert_expires_at, stale_at, replaced_by, arch, domain, hardware_serial)
             VALUES ($1, $2, $3, $4, $5, $6, $7,
                 'epoch'::timestamptz + $8 * interval '1 microsecond',
                 CASE WHEN $9::bigint IS NULL THEN NULL
                      ELSE 'epoch'::timestamptz + $9 * interval '1 microsecond' END,
                 $10, $11, (SELECT id FROM palisade.device
                    WHERE $11 AND tenant_id=$1 AND group_id=$3 AND id=$12 AND id<>$2),
                 $13, $14, $15, $16, $17,
                 CASE WHEN $18::bigint IS NULL THEN NULL
                      ELSE 'epoch'::timestamptz + $18 * interval '1 microsecond' END,
                 CASE WHEN $19::bigint IS NULL THEN NULL
                      ELSE 'epoch'::timestamptz + $19 * interval '1 microsecond' END,
                 $20, $21, $22, $23)",
        )
        .bind(t)
        .bind(d)
        .bind(g)
        .bind(device.key_sha256.as_bytes().to_vec())
        .bind(&device.serial)
        .bind(prot)
        .bind(&device.hostname)
        .bind(device.enrolled_at.unix_micros())
        .bind(device.last_seen.map(Timestamp::unix_micros))
        .bind(device.revoked)
        .bind(device.vdi_clone)
        .bind(device.template_id.map(|id| uuid(id.0)))
        .bind(device.quarantined)
        .bind(device.duplicate_suspected)
        .bind(device.smbios_uuid.as_deref())
        .bind(&device.macs)
        .bind(device.last_ip.map(|ip| ip.to_string()))
        .bind(device.cert_expires_at.map(Timestamp::unix_micros))
        .bind(device.stale_at.map(Timestamp::unix_micros))
        .bind(device.replaced_by.map(|id| uuid(id.0)))
        .bind(meta.arch)
        .bind(meta.domain)
        .bind(meta.hardware_serial)
        .execute(tx.conn())
        .await?;

        sqlx::query(
            "INSERT INTO palisade.device_certificate
                (tenant_id, device_id, serial, key_sha256, key_protection, issued_at)
             VALUES ($1, $2, $3, $4, $5,
                 'epoch'::timestamptz + $6 * interval '1 microsecond')",
        )
        .bind(t)
        .bind(d)
        .bind(&device.serial)
        .bind(device.key_sha256.as_bytes().to_vec())
        .bind(prot)
        .bind(device.enrolled_at.unix_micros())
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    /// Loads one device inside `tenant`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn device(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Option<DeviceRecord>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let row: Option<DeviceRow> =
            sqlx::query_as(concat!(device_rows!(), " WHERE tenant_id = $1 AND id = $2"))
                .bind(uuid(tenant.0))
                .bind(uuid(device.0))
                .fetch_optional(tx.conn())
                .await?;
        tx.commit().await?;
        row.map(DeviceRow::into_record).transpose()
    }

    /// Looks up an active (non-revoked) device by its current certificate
    /// serial and SPKI SHA-256 within `tenant`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn device_by_certificate(
        &self,
        tenant: TenantId,
        serial: &[u8],
        key_sha256: &Sha256Hex,
    ) -> Result<Option<DeviceRecord>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let row: Option<DeviceRow> = sqlx::query_as(concat!(
            device_rows!(),
            " WHERE tenant_id = $1 AND cert_serial = $2 AND key_sha256 = $3 AND NOT revoked"
        ))
        .bind(uuid(tenant.0))
        .bind(serial)
        .bind(key_sha256.as_bytes().to_vec())
        .fetch_optional(tx.conn())
        .await?;
        tx.commit().await?;
        row.map(DeviceRow::into_record).transpose()
    }

    /// Atomically rotates an unrevoked device's active certificate, marking
    /// the previous certificate as superseded and inserting the new
    /// `device_certificate` row. Returns `false` if the device is unknown or
    /// revoked.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn rotate_certificate(
        &self,
        tenant: TenantId,
        device: HostId,
        new_key_sha256: Sha256Hex,
        new_serial: &[u8],
        key_protection: KeyProtection,
        now: Timestamp,
    ) -> Result<bool, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let t = uuid(tenant.0);
        let d = uuid(device.0);
        let prot = protection_str(key_protection);
        let res = sqlx::query(
            "UPDATE palisade.device
             SET key_sha256 = $3, cert_serial = $4, key_protection = $5
             WHERE tenant_id = $1 AND id = $2 AND NOT revoked",
        )
        .bind(t)
        .bind(d)
        .bind(new_key_sha256.as_bytes().to_vec())
        .bind(new_serial)
        .bind(prot)
        .execute(tx.conn())
        .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        Self::rotate_history(
            &mut tx,
            tenant,
            device,
            new_key_sha256,
            new_serial,
            key_protection,
            now,
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn rotate_history(
        tx: &mut TenantTx,
        tenant: TenantId,
        device: HostId,
        new_key_sha256: Sha256Hex,
        new_serial: &[u8],
        key_protection: KeyProtection,
        now: Timestamp,
    ) -> Result<(), DbError> {
        let t = uuid(tenant.0);
        let d = uuid(device.0);
        let prot = protection_str(key_protection);
        // Keep exactly one predecessor receipt, even if a later rotation reuses a key.
        sqlx::query(
            "UPDATE palisade.device_certificate SET recovery_until = NULL, renewal_response = NULL
             WHERE tenant_id = $1 AND device_id = $2 AND recovery_until IS NOT NULL",
        )
        .bind(t)
        .bind(d)
        .execute(tx.conn())
        .await?;
        sqlx::query(
            "UPDATE palisade.device_certificate
             SET superseded_at = 'epoch'::timestamptz + $3 * interval '1 microsecond'
             WHERE tenant_id = $1 AND device_id = $2
               AND superseded_at IS NULL AND revoked_at IS NULL",
        )
        .bind(t)
        .bind(d)
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await?;
        sqlx::query(
            "INSERT INTO palisade.device_certificate
                (tenant_id, device_id, serial, key_sha256, key_protection, issued_at)
             VALUES ($1, $2, $3, $4, $5,
                 'epoch'::timestamptz + $6 * interval '1 microsecond')",
        )
        .bind(t)
        .bind(d)
        .bind(new_serial)
        .bind(new_key_sha256.as_bytes().to_vec())
        .bind(prot)
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    /// Updates `last_seen` for `device`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn touch(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
    ) -> Result<bool, DbError> {
        self.touch_with_origin(tenant, device, now, None).await
    }

    /// Records an authenticated check-in and links its claimed template
    /// when the two enrolled devices share a tenant and group.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn touch_with_origin(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        origin: Option<palisade_proto::comms::ImageOrigin>,
    ) -> Result<bool, DbError> {
        let template = match origin {
            Some(palisade_proto::comms::ImageOrigin::Template(id)) => Some(uuid(id.0)),
            _ => None,
        };
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let res = sqlx::query(
            "UPDATE palisade.device AS child
             SET last_seen = GREATEST(child.last_seen, 'epoch'::timestamptz + $3 * interval '1 microsecond'),
                 vdi_clone = child.vdi_clone OR $4,
                 template_id = COALESCE(child.template_id, (SELECT t.id FROM palisade.device t
                    WHERE t.tenant_id=child.tenant_id AND t.group_id=child.group_id AND t.id=$5 AND t.id<>child.id))
             WHERE child.tenant_id = $1 AND child.id = $2 AND NOT child.revoked",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(device.0))
        .bind(now.unix_micros())
        .bind(origin.is_some())
        .bind(template)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Revokes `device` and stamps `revoked_at` on its active certificate row.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn revoke_device(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
    ) -> Result<bool, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let revoked = Self::revoke_device_in(&mut tx, tenant, device, now).await?;
        tx.commit().await?;
        Ok(revoked)
    }

    /// [`Self::revoke_device`] in the caller's transaction.
    pub(crate) async fn revoke_device_in(
        tx: &mut TenantTx,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
    ) -> Result<bool, DbError> {
        let t = uuid(tenant.0);
        let d = uuid(device.0);
        let res = sqlx::query(
            "UPDATE palisade.device
             SET revoked = true
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(t)
        .bind(d)
        .execute(tx.conn())
        .await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE palisade.device_certificate
             SET revoked_at = 'epoch'::timestamptz + $3 * interval '1 microsecond'
             WHERE tenant_id = $1 AND device_id = $2
               AND superseded_at IS NULL AND revoked_at IS NULL",
        )
        .bind(t)
        .bind(d)
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await?;
        Ok(true)
    }

    /// Lists certificate history for `device` in issue order.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn certificates(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Vec<DeviceCertificateRecord>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let rows: Vec<CertRow> = sqlx::query_as(
            "SELECT device_id, serial, key_sha256, key_protection,
                    (EXTRACT(EPOCH FROM issued_at) * 1000000)::bigint AS issued_at_micros,
                    (EXTRACT(EPOCH FROM superseded_at) * 1000000)::bigint AS superseded_at_micros,
                    (EXTRACT(EPOCH FROM revoked_at) * 1000000)::bigint AS revoked_at_micros
             FROM palisade.device_certificate
             WHERE tenant_id = $1 AND device_id = $2
             ORDER BY issued_at ASC, serial ASC",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(device.0))
        .fetch_all(tx.conn())
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|r| {
                Ok(DeviceCertificateRecord {
                    device: HostId(uuid7(r.device_id, "device_certificate.device_id")?),
                    serial: r.serial,
                    key_sha256: sha256(&r.key_sha256, "device_certificate.key_sha256")?,
                    key_protection: parse_protection(&r.key_protection)?,
                    issued_at: ts(r.issued_at_micros, "device_certificate.issued_at")?,
                    superseded_at: r
                        .superseded_at_micros
                        .map(|m| ts(m, "device_certificate.superseded_at"))
                        .transpose()?,
                    revoked_at: r
                        .revoked_at_micros
                        .map(|m| ts(m, "device_certificate.revoked_at"))
                        .transpose()?,
                })
            })
            .collect()
    }

    /// Publishes (upserts) a signed policy bundle envelope for `(tenant, group)`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn publish(
        &self,
        tenant: TenantId,
        group: Uuid7,
        published: &Published,
        now: Timestamp,
    ) -> Result<(), DbError> {
        let version = i64::try_from(published.version)
            .map_err(|_| DbError("policy version overflows i64".to_owned()))?;
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let written = sqlx::query(
            "INSERT INTO palisade.published_policy
                (tenant_id, group_id, version, bundle_hash, envelope, published_at)
             VALUES ($1, $2, $3, $4, $5,
                 'epoch'::timestamptz + $6 * interval '1 microsecond')
             ON CONFLICT (tenant_id, group_id)
             DO UPDATE SET
                 version = EXCLUDED.version,
                 bundle_hash = EXCLUDED.bundle_hash,
                 envelope = EXCLUDED.envelope,
                 published_at = CASE WHEN published_policy.version = EXCLUDED.version
                                     THEN published_policy.published_at ELSE EXCLUDED.published_at END
             WHERE published_policy.version < EXCLUDED.version
                OR (published_policy.version = EXCLUDED.version
                    AND published_policy.bundle_hash = EXCLUDED.bundle_hash
                    AND published_policy.envelope = EXCLUDED.envelope)",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .bind(version)
        .bind(published.bundle_hash.as_bytes().to_vec())
        .bind(published.envelope.as_ref())
        .bind(now.unix_micros())
        .execute(tx.conn())
        .await?;
        if written.rows_affected() != 1 {
            return Err(DbError(
                "group policy version already superseded or reused".into(),
            ));
        }
        tx.commit().await
    }

    /// Reads the published policy bundle envelope for `(tenant, group)`.
    ///
    /// # Errors
    ///
    /// [`DbError`] on database failure.
    pub async fn published(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Option<Published>, DbError> {
        let mut tx = self.db.tenant_tx(&scope(tenant)).await?;
        let published = Self::published_in(&mut tx, tenant, group).await?;
        tx.commit().await?;
        Ok(published)
    }

    /// Resolve an observed group digest to exactly one retained publication.
    /// The operator receipt bounds observations when the group ended early.
    async fn observed_policy_in(
        tx: &mut TenantTx,
        tenant: TenantId,
        group: Uuid7,
        hash: Sha256Hex,
    ) -> Result<Option<(Published, i64, Option<i64>)>, DbError> {
        let rows: Vec<(i64, Vec<u8>, i64, Option<i64>)> = sqlx::query_as(
            "SELECT p.version,p.envelope,(extract(epoch from p.published_at)*1000000)::bigint,
                    CASE WHEN c.base_hash IS NOT NULL THEN coalesce(
                        (extract(epoch from (c.receipt->>'published_at')::timestamptz)*1000000)::bigint,
                        '-9223372036854775808'::bigint) END
             FROM (
                SELECT tenant_id,group_id,bundle_hash,version,envelope,published_at FROM palisade.published_policy
                UNION ALL
                SELECT tenant_id,group_id,bundle_hash,version,envelope,published_at FROM palisade.group_policy_archive
             ) p LEFT JOIN palisade.group_learning_end c
               ON (c.tenant_id,c.group_id,c.base_hash)=(p.tenant_id,p.group_id,p.bundle_hash)
             WHERE p.tenant_id=$1 AND p.group_id=$2 AND p.bundle_hash=$3",
        )
        .bind(uuid(tenant.0)).bind(uuid(group)).bind(hash.as_bytes().as_slice())
        .fetch_all(tx.conn()).await?;
        let Ok([(version, envelope, published_at, closed_at)]) = <[_; 1]>::try_from(rows) else {
            return Ok(None);
        };
        let published = Published {
            version: u64::try_from(version)
                .map_err(|_| DbError("invalid publication version".into()))?,
            bundle_hash: hash,
            envelope: envelope.into(),
        };
        Ok(Some((published, published_at, closed_at)))
    }

    pub(crate) async fn published_in(
        tx: &mut TenantTx,
        tenant: TenantId,
        group: Uuid7,
    ) -> Result<Option<Published>, DbError> {
        let row: Option<PublishedRow> = sqlx::query_as(
            "SELECT version, bundle_hash, envelope
             FROM palisade.published_policy
             WHERE tenant_id = $1 AND group_id = $2",
        )
        .bind(uuid(tenant.0))
        .bind(uuid(group))
        .fetch_optional(tx.conn())
        .await?;
        row.map(|r| {
            let version = u64::try_from(r.version)
                .map_err(|_| DbError("negative published policy version".to_owned()))?;
            Ok(Published {
                version,
                bundle_hash: sha256(&r.bundle_hash, "published_policy.bundle_hash")?,
                envelope: Arc::from(r.envelope),
            })
        })
        .transpose()
    }
}
