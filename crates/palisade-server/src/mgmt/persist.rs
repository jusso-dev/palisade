//! Durable management state (ADR 0023).
//!
//! The stores in [`MgmtState`] are a checked copy of `palisade.mgmt_object`.
//! [`layer`] wraps every management and console request:
//!
//! - A request that can change state takes the row lock of
//!   `palisade.mgmt_head`, which orders changes across every server, catches
//!   up with other servers, runs the handler, and writes what the handler
//!   changed and its audit records in the same transaction. The client gets
//!   the handler's answer only after the commit.
//! - A read compares the version in `mgmt_head` with its copy and catches up
//!   first if another server changed something.
//! - Without the database, both are refused. A copy that cannot be checked
//!   may still hold an account another server disabled.
//!
//! When a change fails to commit, the memory copy is ahead of the database.
//! It is then marked stale and reloaded before the next request uses it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use palisade_proto::events::{TenantId, Uuid7};
use palisade_proto::secrets::envelope::{
    EncryptedField, KekId, KekProvider, RowContext, SoftwareKekProvider,
};
use sqlx::types::Uuid;
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::fleet::publish::PublishError;
use super::tenants::{Tenant, TenantKind, TenantStatus};
use super::tracked::{Part, RowChange};
use super::vault::Vault;
use super::{LiveEvent, MgmtState, audit};
use crate::db::{Database, DbError, TENANT_SETTING, TenantScope, TenantTx};
use crate::problem::Problem;
use crate::webhooks::delivery::Delivery;
use crate::webhooks::stored as webhooks;

/// The document shape this server writes and the newest it can read.
const FORMAT: i32 = 1;
/// How often changes made outside requests (delivery queues, last-activity
/// times) are saved.
const BACKGROUND_INTERVAL: Duration = Duration::from_secs(5);
/// Old files are deleted once in this many saves: every hour.
const EXPIRY_TICKS: u32 = 720;
/// Objects written in one statement.
const WRITE_BATCH: usize = 1000;

type Hash = [u8; 32];

fn sha256(bytes: &[u8]) -> Hash {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

fn read_key(path: &Path) -> Result<(KekId, zeroize::Zeroizing<[u8; 32]>), String> {
    let key = crate::enrol::production::load_32_byte_key(path, "management key")?;
    // Named after the key itself, so a row says which key it needs.
    let name = format!("mgmt-{}", hex(sha256(&*key).get(..6).unwrap_or_default()));
    let id = KekId::new(name).map_err(|e| e.to_string())?;
    Ok((id, key))
}

/// Validates `[management]` key settings before binding listeners
/// (`check-config` and `serve` preflight). Returns every problem found.
pub fn preflight(settings: &crate::config::ManagementSettings, has_database: bool) -> Vec<String> {
    let mut errors = Vec::new();
    let current = match &settings.kek_file {
        Some(path) => match read_key(path) {
            Ok(pair) => Some(pair),
            Err(e) => {
                errors.push(format!("management.kek_file: {e}"));
                None
            }
        },
        None => {
            if has_database {
                errors.push(crate::config::MISSING_KEK.to_owned());
            }
            None
        }
    };
    let previous = match &settings.previous_kek_file {
        Some(path) => match read_key(path) {
            Ok(pair) => Some(pair),
            Err(e) => {
                errors.push(format!("management.previous_kek_file: {e}"));
                None
            }
        },
        None => None,
    };
    match (current, previous) {
        (Some((id, key)), Some((old_id, old_key))) => {
            match SoftwareKekProvider::new(old_id, &old_key) {
                Ok(mut keys) => {
                    if let Err(e) = keys.rotate(id, &key) {
                        errors.push(format!("management.previous_kek_file: {e}"));
                    }
                }
                Err(e) => errors.push(format!("management.previous_kek_file: {e}")),
            }
        }
        (Some((id, key)), None) => {
            if let Err(e) = SoftwareKekProvider::new(id, &key) {
                errors.push(format!("management.kek_file: {e}"));
            }
        }
        (None, Some((old_id, old_key))) => {
            if let Err(e) = SoftwareKekProvider::new(old_id, &old_key) {
                errors.push(format!("management.previous_kek_file: {e}"));
            }
        }
        (None, None) => {}
    }
    errors
}

/// Reads `management.kek_file`: 32 bytes, raw, or as hex or base64 text. With
/// `previous`, objects encrypted under that key are still read, and are
/// encrypted again under the new one at start-up.
pub fn load_keys(path: &Path, previous: Option<&Path>) -> Result<Arc<dyn KekProvider>, String> {
    let (id, key) = read_key(path)?;
    let Some(previous) = previous else {
        return Ok(Arc::new(
            SoftwareKekProvider::new(id, &key).map_err(|e| e.to_string())?,
        ));
    };
    let (old_id, old_key) = read_key(previous)?;
    let mut keys = SoftwareKekProvider::new(old_id, &old_key).map_err(|e| e.to_string())?;
    keys.rotate(id, &key).map_err(|e| e.to_string())?;
    Ok(Arc::new(keys))
}

/// What the database held when this server last looked.
#[derive(Default)]
struct Saved {
    version: i64,
    /// Per kind: the change count of its store at the last comparison.
    compared: HashMap<&'static str, u64>,
    objects: HashMap<(&'static str, String), (Uuid, Hash)>,
    tenants: BTreeSet<Uuid>,
}

/// The connection between the stores and the database.
pub struct Persistence {
    db: Database,
    keys: Arc<dyn KekProvider>,
    /// Held while state is compared, written or caught up.
    saved: Arc<Mutex<Saved>>,
    /// `Saved::version`, readable without the lock.
    version: AtomicI64,
    /// Memory may hold changes that were never committed.
    stale: AtomicBool,
    /// Counts the times changes in memory were discarded, so a request that
    /// runs without the lock learns that its own may be among them.
    discards: AtomicU64,
    /// The tables besides `mgmt_object`.
    pub(crate) vault: Vault,
}

impl std::fmt::Debug for Persistence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Persistence")
            .field("version", &self.version)
            .field("stale", &self.stale)
            .finish_non_exhaustive()
    }
}

/// The transaction of the change request that is running.
struct Change {
    tx: Arc<Mutex<Option<TenantTx>>>,
    /// The handler changed something in the enrolment tables.
    devices: AtomicBool,
    tenants: StdMutex<BTreeSet<Uuid>>,
    audits: StdMutex<Vec<audit::AuditEntry>>,
    events: StdMutex<Vec<LiveEvent>>,
    deliveries: StdMutex<Vec<Delivery>>,
}

tokio::task_local! {
    static CHANGE: Arc<Change>;
}

fn locked<T>(m: &StdMutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn uuid(text: &str) -> Option<Uuid> {
    text.parse().ok()
}

/// Whether a change request is running in this task.
pub(super) fn in_change() -> bool {
    CHANGE.try_with(|_| ()).is_ok()
}

/// The transaction of the running change, for a handler that also changes the
/// enrolment tables. What the console publishes is worked out again before
/// the commit.
pub(super) struct ChangeTx(tokio::sync::OwnedMutexGuard<Option<TenantTx>>);

impl ChangeTx {
    pub(super) fn tx(&mut self) -> Result<&mut TenantTx, DbError> {
        self.0
            .as_mut()
            .ok_or_else(|| DbError("the change has already ended".to_owned()))
    }
}

/// See [`ChangeTx`]. Fails outside a change request.
pub(super) async fn change_tx() -> Result<ChangeTx, DbError> {
    let tx = change_tx_to_read().await?;
    let _ = CHANGE.try_with(|c| c.devices.store(true, Ordering::Release));
    Ok(tx)
}

/// [`change_tx`] for a handler that only reads.
pub(super) async fn change_tx_to_read() -> Result<ChangeTx, DbError> {
    let change = CHANGE
        .try_with(Arc::clone)
        .map_err(|_| DbError("no change is running".to_owned()))?;
    Ok(ChangeTx(Arc::clone(&change.tx).lock_owned().await))
}

/// Holds back a live event until the running change commits. Returns the
/// event if there is no such change.
pub(super) fn defer_event(event: LiveEvent) -> Option<LiveEvent> {
    let mut event = Some(event);
    let _ = CHANGE.try_with(|c| locked(&c.events).extend(event.take()));
    event
}

/// Holds back a webhook delivery until the running change writes it. Returns
/// the delivery if there is no such change.
pub(crate) fn defer_delivery(delivery: Delivery) -> Option<Delivery> {
    let mut delivery = Some(delivery);
    let _ = CHANGE.try_with(|c| locked(&c.deliveries).extend(delivery.take()));
    delivery
}

/// A transaction for the tables besides `mgmt_object`: the one of the running
/// change, so that both are kept or neither, or else one of its own.
pub(crate) enum StateTx {
    Shared(OwnedMutexGuard<Option<TenantTx>>),
    Own(TenantTx),
}

impl StateTx {
    /// Opens the transaction for rows of `tenant`. Drop it before the next
    /// audit record: a change has only one transaction.
    pub async fn open(state: &MgmtState, vault: &Vault, tenant: Uuid) -> Result<Self, DbError> {
        let Ok(change) = CHANGE.try_with(Arc::clone) else {
            let scope = TenantScope::one(tenant);
            return Ok(Self::Own(vault.db.read_committed_tx(&scope).await?));
        };
        let mut slot = Arc::clone(&change.tx).lock_owned().await;
        let tx = slot
            .as_mut()
            .ok_or_else(|| DbError("the change has already ended".to_owned()))?;
        know_tenant(state, &change, tx, tenant).await?;
        Ok(Self::Shared(slot))
    }

    pub fn conn(&mut self) -> Result<&mut sqlx::PgConnection, DbError> {
        match self {
            Self::Own(tx) => Ok(tx.conn()),
            Self::Shared(slot) => slot
                .as_mut()
                .map(TenantTx::conn)
                .ok_or_else(|| DbError("the change has already ended".to_owned())),
        }
    }

    /// Commits its own transaction. A shared one commits with the change.
    pub async fn done(self) -> Result<(), DbError> {
        match self {
            Self::Own(tx) => tx.commit().await,
            Self::Shared(_) => Ok(()),
        }
    }
}

/// Makes sure rows of `tenant` can be written in `tx`: something about a
/// tenant can come before the tenant itself is saved.
async fn know_tenant(
    state: &MgmtState,
    change: &Change,
    tx: &mut TenantTx,
    tenant: Uuid,
) -> Result<(), DbError> {
    if !locked(&change.tenants).contains(&tenant) {
        let scope = {
            let mut known = locked(&change.tenants);
            known.extend(state.tenants.list_all().iter().filter_map(|t| uuid(&t.id)));
            known.clone()
        };
        set_scope(tx, &scope).await?;
        write_tenants(tx, &state.tenants.list_all()).await?;
    }
    Ok(())
}

/// Appends an audit record in the transaction of the running change, or, with
/// none running, together with every change not saved yet.
pub(super) async fn record_audit(
    state: &MgmtState,
    persistence: &Persistence,
    record: audit::NewAuditRecord,
    id: Uuid7,
    occurred_at: String,
) -> Result<audit::AuditEntry, DbError> {
    let Ok(change) = CHANGE.try_with(Arc::clone) else {
        let entry = persistence
            .save(state, None, Some((record, id, occurred_at)))
            .await
            .map_err(SaveError::into_db)?;
        return entry.ok_or_else(|| DbError("the audit record was not written".to_owned()));
    };
    let mut slot = change.tx.lock().await;
    let tx = slot
        .as_mut()
        .ok_or_else(|| DbError("the change has already ended".to_owned()))?;
    let tenant = Uuid::from_bytes(*record.tenant_id.as_bytes());
    know_tenant(state, &change, tx, tenant).await?;
    let entry = audit::pg_append_audit(tx, record, id, occurred_at).await?;
    locked(&change.audits).push(entry.clone());
    Ok(entry)
}

/// Why a change was not saved.
#[derive(Debug)]
enum SaveError {
    /// Another server changed the same object first.
    Conflict,
    /// The database refused or could not be reached.
    Db(DbError),
}

impl From<DbError> for SaveError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

impl From<sqlx::Error> for SaveError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(e.into())
    }
}

impl SaveError {
    fn into_db(self) -> DbError {
        match self {
            Self::Conflict => DbError("another server changed the same object".to_owned()),
            Self::Db(e) => e,
        }
    }
}

struct Write {
    kind: &'static str,
    readable: bool,
    key: String,
    tenant: Uuid,
    /// `None` deletes the object.
    body: Option<Vec<u8>>,
}

/// What [`Saved`] becomes if the transaction commits.
struct Staged {
    version: i64,
    compared: Vec<(&'static str, u64)>,
    writes: Vec<Write>,
    tenants: BTreeSet<Uuid>,
}

impl Persistence {
    fn new(db: Database, keys: Arc<dyn KekProvider>) -> Self {
        Self {
            vault: Vault::new(db.clone(), Arc::clone(&keys)),
            db,
            keys,
            saved: Arc::default(),
            version: AtomicI64::new(0),
            stale: AtomicBool::new(true),
            discards: AtomicU64::new(0),
        }
    }

    /// Opens a transaction and takes the lock that orders changes.
    async fn begin(&self) -> Result<(TenantTx, i64), DbError> {
        let mut tx = self.db.read_committed_tx(&TenantScope::new([])?).await?;
        // A server that hangs or loses its network gives the lock back.
        sqlx::query(
            "SELECT pg_catalog.set_config('lock_timeout', '15s', true),
                    pg_catalog.set_config('idle_in_transaction_session_timeout', '60s', true)",
        )
        .execute(tx.conn())
        .await?;
        let (version,): (i64,) =
            sqlx::query_as("SELECT version FROM palisade.mgmt_head FOR UPDATE")
                .fetch_one(tx.conn())
                .await?;
        Ok((tx, version))
    }

    /// Makes the memory copy current with `version`, inside `tx`.
    async fn catch_up(
        &self,
        state: &MgmtState,
        saved: &mut Saved,
        tx: &mut TenantTx,
        version: i64,
    ) -> Result<(), DbError> {
        let reload = self.stale.load(Ordering::Acquire);
        let ids: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM palisade.tenant_index")
            .fetch_all(tx.conn())
            .await?;
        saved.tenants = ids.into_iter().map(|(id,)| id).collect();
        set_scope(tx, &saved.tenants).await?;
        if !reload && version == saved.version {
            return Ok(());
        }
        let since = if reload { 0 } else { saved.version };
        // Deletions first: an object that moved to another tenant has a
        // deleted row there and a live row here.
        let rows: Vec<StoredRow> = sqlx::query_as(
            "SELECT tenant_id, kind, key, format, deleted, doc::text AS doc, sealed
             FROM palisade.mgmt_object WHERE version > $1 ORDER BY deleted DESC",
        )
        .bind(since)
        .fetch_all(tx.conn())
        .await?;
        let mut by_kind: BTreeMap<String, Vec<(Uuid, RowChange)>> = BTreeMap::new();
        let mut old_key: BTreeSet<(String, String)> = BTreeSet::new();
        for row in rows {
            let (tenant, kind) = (row.tenant_id, row.kind.clone());
            let (change, current) = self.open(row)?;
            if !current {
                old_key.insert((kind.clone(), change.0.clone()));
            }
            by_kind.entry(kind).or_default().push((tenant, change));
        }

        if reload {
            saved.objects.clear();
            self.discards.fetch_add(1, Ordering::AcqRel);
        }
        for part in state.parts() {
            let changes = by_kind.remove(part.kind).unwrap_or_default();
            if changes.is_empty() && !reload {
                continue;
            }
            // A local change to an object that another server also changed
            // is lost, so whoever made it must be told.
            if !reload
                && saved.compared.get(part.kind) != Some(&part.objects.changes())
                && self.overlaps(&part, saved, &changes)?
            {
                self.discards.fetch_add(1, Ordering::AcqRel);
            }
            let mut owners: HashMap<String, Uuid> = HashMap::new();
            let mut list = Vec::with_capacity(changes.len());
            for (tenant, (key, body)) in changes {
                owners.insert(key.clone(), tenant);
                list.push((key, body));
            }
            let before = part.objects.changes();
            let written = if reload {
                list.retain(|(_, body)| body.is_some());
                part.objects.replace(list)
            } else {
                part.objects.apply(list)
            }
            .map_err(|e| {
                DbError(format!(
                    "stored management state, kind `{}`: {e}",
                    part.kind
                ))
            })?;
            if reload {
                saved.compared.insert(part.kind, before);
            }
            for (key, body) in written {
                match body {
                    Some(b) => {
                        let owner = owners.get(&key).copied().unwrap_or_default();
                        // An object under the previous key counts as changed,
                        // so the next save encrypts it under the new one.
                        let hash = if old_key.contains(&(part.kind.to_owned(), key.clone())) {
                            saved.compared.remove(part.kind);
                            Hash::default()
                        } else {
                            sha256(&b)
                        };
                        saved.objects.insert((part.kind, key), (owner, hash));
                    }
                    None => {
                        saved.objects.remove(&(part.kind, key));
                    }
                }
            }
        }
        for kind in by_kind.keys() {
            tracing::warn!(
                kind,
                "stored management objects of an unknown kind are ignored"
            );
        }
        saved.version = version;
        self.version.store(version, Ordering::Release);
        self.stale.store(false, Ordering::Release);
        Ok(())
    }

    /// Whether `changes` touch an object with a local change not saved yet.
    fn overlaps(
        &self,
        part: &Part<'_>,
        saved: &Saved,
        changes: &[(Uuid, RowChange)],
    ) -> Result<bool, DbError> {
        if let Some(since) = saved.compared.get(part.kind)
            && let Some((_, delta)) = part.objects.export_since(*since).map_err(DbError)?
        {
            return Ok(delta.iter().any(|(key, row)| {
                let was = saved.objects.get(&(part.kind, key.clone())).map(|o| o.1);
                row.as_ref().map(|r| sha256(&r.body)) != was
                    && changes.iter().any(|(_, (k, _))| k == key)
            }));
        }
        let (_, rows) = part.objects.export().map_err(DbError)?;
        let local: HashMap<&str, Hash> = rows
            .iter()
            .map(|r| (r.key.as_str(), sha256(&r.body)))
            .collect();
        Ok(changes.iter().any(|(_, (key, _))| {
            let was = saved.objects.get(&(part.kind, key.clone())).map(|o| &o.1);
            local.get(key.as_str()) != was
        }))
    }

    /// Writes every difference between memory and the database.
    async fn write(
        &self,
        state: &MgmtState,
        saved: &Saved,
        tx: &mut TenantTx,
    ) -> Result<Staged, DbError> {
        let root = Uuid::from_bytes(*state.root_tenant_id.as_bytes());
        let mut staged = Staged {
            version: saved.version,
            compared: Vec::new(),
            writes: Vec::new(),
            tenants: saved.tenants.clone(),
        };
        for part in state.parts() {
            if saved.compared.get(part.kind) == Some(&part.objects.changes()) {
                continue;
            }
            let bad = |e| DbError(format!("management state, kind `{}`: {e}", part.kind));
            // A store that knows what changed is asked for that only.
            let delta = match saved.compared.get(part.kind) {
                Some(since) => part.objects.export_since(*since).map_err(bad)?,
                None => None,
            };
            let whole = delta.is_none();
            let mut removed = Vec::new();
            let (changes, rows) = match delta {
                Some((changes, delta)) => {
                    let mut rows = Vec::with_capacity(delta.len());
                    for (key, row) in delta {
                        match row {
                            Some(row) => rows.push(row),
                            None => removed.push(key),
                        }
                    }
                    (changes, rows)
                }
                None => part.objects.export().map_err(bad)?,
            };
            staged.compared.push((part.kind, changes));
            let mut present = BTreeSet::new();
            for row in rows {
                let tenant = row.tenant.as_deref().and_then(uuid).unwrap_or(root);
                let old = saved.objects.get(&(part.kind, row.key.clone()));
                present.insert(row.key.clone());
                if old.is_some_and(|(t, h)| *t == tenant && *h == sha256(&row.body)) {
                    continue;
                }
                if let Some((moved_from, _)) = old.filter(|(t, _)| *t != tenant) {
                    staged.writes.push(Write {
                        kind: part.kind,
                        readable: part.readable,
                        key: row.key.clone(),
                        tenant: *moved_from,
                        body: None,
                    });
                }
                staged.writes.push(Write {
                    kind: part.kind,
                    readable: part.readable,
                    key: row.key,
                    tenant,
                    body: Some(row.body),
                });
            }
            if whole {
                removed.extend(
                    saved
                        .objects
                        .keys()
                        .filter(|(kind, key)| *kind == part.kind && !present.contains(key))
                        .map(|(_, key)| key.clone()),
                );
            }
            for key in removed {
                if let Some((tenant, _)) = saved.objects.get(&(part.kind, key.clone())) {
                    staged.writes.push(Write {
                        kind: part.kind,
                        readable: part.readable,
                        tenant: *tenant,
                        key,
                        body: None,
                    });
                }
            }
        }
        if staged.writes.is_empty() {
            return Ok(staged);
        }

        let tenants = state.tenants.list_all();
        staged
            .tenants
            .extend(tenants.iter().filter_map(|t| uuid(&t.id)));
        // Objects of a tenant that no longer exists cannot be stored.
        staged.writes.retain(|w| staged.tenants.contains(&w.tenant));
        set_scope(tx, &staged.tenants).await?;
        if staged.writes.iter().any(|w| w.kind == TENANT_KIND) {
            write_tenants(tx, &tenants).await?;
        }
        if staged.writes.iter().any(|w| w.kind == GROUP_KIND) {
            super::fleet::mirror::write_groups(tx, &state.groups.all_groups()).await?;
        }
        staged.version = saved.version + 1;
        for batch in staged.writes.chunks(WRITE_BATCH) {
            self.write_batch(tx, staged.version, batch).await?;
        }
        sqlx::query("UPDATE palisade.mgmt_head SET version = $1")
            .bind(staged.version)
            .execute(tx.conn())
            .await?;
        Ok(staged)
    }

    async fn write_batch(
        &self,
        tx: &mut TenantTx,
        version: i64,
        batch: &[Write],
    ) -> Result<(), DbError> {
        // One statement may not touch a row twice; within one version a key
        // appears once per tenant.
        let mut docs: Vec<Option<String>> = Vec::with_capacity(batch.len());
        let mut sealed: Vec<Option<Vec<u8>>> = Vec::with_capacity(batch.len());
        for w in batch {
            let (doc, seal) = match &w.body {
                None => (None, None),
                Some(b) if w.readable => (
                    Some(String::from_utf8(b.clone()).map_err(|e| DbError(e.to_string()))?),
                    None,
                ),
                Some(b) => (None, Some(self.seal(w.tenant, w.kind, &w.key, b)?)),
            };
            docs.push(doc);
            sealed.push(seal);
        }
        sqlx::query(
            "INSERT INTO palisade.mgmt_object
                 (tenant_id, kind, key, version, format, deleted, doc, sealed)
             SELECT t, k, i, $5, $6, d IS NULL AND s IS NULL, d::json, s
             FROM unnest($1::uuid[], $2::text[], $3::text[], $4::text[], $7::bytea[])
                  AS r (t, k, i, d, s)
             ON CONFLICT (tenant_id, kind, key) DO UPDATE SET
                 version = EXCLUDED.version, format = EXCLUDED.format,
                 deleted = EXCLUDED.deleted, doc = EXCLUDED.doc, sealed = EXCLUDED.sealed,
                 updated_at = now()",
        )
        .bind(batch.iter().map(|w| w.tenant).collect::<Vec<_>>())
        .bind(batch.iter().map(|w| w.kind.to_owned()).collect::<Vec<_>>())
        .bind(batch.iter().map(|w| w.key.clone()).collect::<Vec<_>>())
        .bind(docs)
        .bind(version)
        .bind(FORMAT)
        .bind(sealed)
        .execute(tx.conn())
        .await?;
        Ok(())
    }

    /// Records what a committed transaction wrote.
    fn committed(&self, saved: &mut Saved, staged: Staged) {
        saved.compared.extend(staged.compared);
        for w in staged.writes {
            match w.body {
                Some(b) => {
                    saved
                        .objects
                        .insert((w.kind, w.key), (w.tenant, sha256(&b)));
                }
                None => {
                    saved.objects.remove(&(w.kind, w.key));
                }
            }
        }
        saved.tenants = staged.tenants;
        saved.version = staged.version;
        self.version.store(staged.version, Ordering::Release);
    }

    /// Commits, and marks the memory copy stale if that fails. After a lost
    /// connection the commit may have happened; the reload finds out.
    async fn commit(&self, saved: &mut Saved, tx: TenantTx, staged: Staged) -> Result<(), DbError> {
        match tx.commit().await {
            Ok(()) => {
                self.committed(saved, staged);
                Ok(())
            }
            Err(e) => {
                self.stale.store(true, Ordering::Release);
                Err(e)
            }
        }
    }

    /// Saves changes made outside a change request, with an audit record if
    /// given. `since` is the caller's [`Persistence::discards`] count: if it
    /// moved, the caller's changes may be gone.
    async fn save(
        &self,
        state: &MgmtState,
        since: Option<u64>,
        record: Option<(audit::NewAuditRecord, Uuid7, String)>,
    ) -> Result<Option<audit::AuditEntry>, SaveError> {
        let mut saved = self.saved.lock().await;
        let lost = |p: &Self| since.is_some_and(|s| s != p.discards.load(Ordering::Acquire));
        let clean = !self.stale.load(Ordering::Acquire)
            && !state.webhooks.has_unsaved()
            && state
                .parts()
                .iter()
                .all(|p| saved.compared.get(p.kind) == Some(&p.objects.changes()));
        if clean && record.is_none() {
            return if lost(self) {
                Err(SaveError::Conflict)
            } else {
                Ok(None)
            };
        }
        let (mut tx, version) = self.begin().await?;
        self.catch_up(state, &mut saved, &mut tx, version).await?;
        if lost(self) {
            return Err(SaveError::Conflict);
        }
        let unsaved = state.webhooks.take_unsaved();
        let result = async {
            let staged = self.write(state, &saved, &mut tx).await?;
            let deliveries = &unsaved.deliveries;
            webhooks::insert_all(&self.vault, &mut tx, &staged.tenants, deliveries).await?;
            let entry = match record {
                Some((record, id, at)) => {
                    Some(audit::pg_append_audit(&mut tx, record, id, at).await?)
                }
                None => None,
            };
            Ok::<_, DbError>((staged, entry))
        }
        .await;
        match result {
            Ok((staged, entry)) => {
                self.commit(&mut saved, tx, staged).await?;
                unsaved.saved();
                Ok(entry)
            }
            Err(e) => {
                self.stale.store(true, Ordering::Release);
                Err(e.into())
            }
        }
    }

    /// Catches up if another server changed something.
    async fn refresh(&self, state: &MgmtState) -> Result<(), DbError> {
        let (version,): (i64,) = sqlx::query_as("SELECT version FROM palisade.mgmt_head")
            .fetch_one(self.db.pool())
            .await?;
        let current = |p: &Self| {
            !p.stale.load(Ordering::Acquire) && p.version.load(Ordering::Acquire) >= version
        };
        if current(self) {
            return Ok(());
        }
        let mut saved = self.saved.lock().await;
        if current(self) {
            return Ok(());
        }
        let (mut tx, version) = self.begin().await?;
        self.catch_up(state, &mut saved, &mut tx, version).await?;
        tx.commit().await
    }
}

/// Refreshes in-memory management stores from Postgres when persistence is
/// attached and another server has committed newer state.
pub(crate) async fn refresh_if_attached(state: &MgmtState) -> Result<(), DbError> {
    if let Some(persistence) = state.persistence.as_ref() {
        persistence.refresh(state).await?;
    }
    Ok(())
}

impl Persistence {
    fn context<'a>(tenant: Uuid, kind: &'a str, row: &'a str) -> Result<RowContext<'a>, DbError> {
        let id = Uuid7::from_bytes(*tenant.as_bytes())
            .ok_or_else(|| DbError(format!("tenant {tenant} is not a UUIDv7")))?;
        Ok(RowContext {
            tenant_id: TenantId(id),
            table: "mgmt_object",
            column: kind,
            row_id: row,
        })
    }

    fn seal(&self, tenant: Uuid, kind: &str, key: &str, body: &[u8]) -> Result<Vec<u8>, DbError> {
        let row = hex(&sha256(key.as_bytes()));
        EncryptedField::seal(
            &Self::context(tenant, kind, &row)?,
            body,
            self.keys.as_ref(),
        )
        .map(|f| f.encode())
        .map_err(|e| DbError(format!("cannot encrypt an object of kind `{kind}`: {e}")))
    }

    /// Reads a row. Also returns whether it needs no new encryption.
    fn open(&self, row: StoredRow) -> Result<(RowChange, bool), DbError> {
        if row.format > FORMAT {
            return Err(DbError(format!(
                "management state, kind `{}`, was written by a newer server (format {})",
                row.kind, row.format
            )));
        }
        let mut current = true;
        let body = match (row.deleted, row.doc, row.sealed) {
            (true, ..) => None,
            (false, Some(doc), _) => Some(doc.into_bytes()),
            (false, None, Some(sealed)) => {
                let id = hex(&sha256(row.key.as_bytes()));
                let plain = EncryptedField::decode(&sealed)
                    .and_then(|f| {
                        current = *f.kek_id() == self.keys.active_kek_id();
                        f.open(
                            &Self::context(row.tenant_id, &row.kind, &id).map_err(|_| {
                                palisade_proto::secrets::envelope::EnvelopeError::InvalidContext(
                                    "tenant",
                                )
                            })?,
                            self.keys.as_ref(),
                        )
                    })
                    .map_err(|e| {
                        DbError(format!(
                            "cannot decrypt a stored object of kind `{}` with management.kek_file: {e}",
                            row.kind
                        ))
                    })?;
                Some(plain.to_vec())
            }
            (false, None, None) => {
                return Err(DbError(format!(
                    "a stored object of kind `{}` is empty",
                    row.kind
                )));
            }
        };
        Ok(((row.key, body), current))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(sqlx::FromRow)]
struct StoredRow {
    tenant_id: Uuid,
    kind: String,
    key: String,
    format: i32,
    deleted: bool,
    doc: Option<String>,
    sealed: Option<Vec<u8>>,
}

async fn set_scope(tx: &mut TenantTx, tenants: &BTreeSet<Uuid>) -> Result<(), DbError> {
    let scope = TenantScope::new(tenants.iter().copied())?;
    sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
        .bind(TENANT_SETTING)
        .bind(scope.setting_value())
        .execute(tx.conn())
        .await?;
    Ok(())
}

/// The kind of tenant objects, which are also rows of `palisade.tenant`:
/// every tenant-owned table references it.
pub(super) const TENANT_KIND: &str = "tenant";
/// The kind of group objects, which are also rows of `palisade.computer_group`.
const GROUP_KIND: &str = "group";
/// The kinds that decide which policy devices get.
const POLICY_KINDS: &[&str] = &[
    TENANT_KIND,
    GROUP_KIND,
    "policy",
    "policy_revision",
    "deployment",
    "group_rollout",
    "lockdown",
];

async fn write_tenants(tx: &mut TenantTx, tenants: &[Tenant]) -> Result<(), DbError> {
    // Parents before children.
    let mut waiting: Vec<&Tenant> = tenants.iter().collect();
    let mut done: BTreeSet<&str> = BTreeSet::new();
    while !waiting.is_empty() {
        let (ready, rest): (Vec<&Tenant>, Vec<&Tenant>) = waiting
            .into_iter()
            .partition(|t| t.parent_id.as_deref().is_none_or(|p| done.contains(p)));
        if ready.is_empty() {
            return Err(DbError(
                "a tenant has a parent that does not exist".to_owned(),
            ));
        }
        for t in ready {
            let id = uuid(&t.id).ok_or_else(|| DbError("a tenant ID is not a UUID".to_owned()))?;
            sqlx::query(
                "INSERT INTO palisade.tenant (id, parent_id, kind, slug, display_name, status, settings)
                 VALUES ($1, $2, $3::text::palisade.tenant_kind, $4, $5,
                         $6::text::palisade.tenant_status, $7::text::jsonb)
                 ON CONFLICT (id) DO UPDATE SET parent_id = EXCLUDED.parent_id,
                     slug = EXCLUDED.slug, display_name = EXCLUDED.display_name,
                     status = EXCLUDED.status, settings = EXCLUDED.settings
                 WHERE (tenant.parent_id, tenant.slug, tenant.display_name, tenant.status, tenant.settings)
                     IS DISTINCT FROM
                     (EXCLUDED.parent_id, EXCLUDED.slug, EXCLUDED.display_name, EXCLUDED.status, EXCLUDED.settings)",
            )
            .bind(id)
            .bind(t.parent_id.as_deref().and_then(uuid))
            .bind(match t.kind {
                TenantKind::Root => "root",
                TenantKind::Organisation => "organisation",
                TenantKind::Template => "template",
            })
            .bind(&t.slug)
            .bind(&t.display_name)
            .bind(match t.status {
                TenantStatus::Active => "active",
                TenantStatus::Suspended | TenantStatus::Deleting => "suspended",
            })
            .bind(serde_json::to_string(&t.settings).map_err(|e| DbError(e.to_string()))?)
            .execute(tx.conn())
            .await?;
            done.insert(&t.id);
        }
        waiting = rest;
    }
    Ok(())
}

impl MgmtState {
    /// Loads management state from the database and keeps it there from now
    /// on. `keys` encrypts the objects that hold secrets.
    ///
    /// Accounts, roles and tenants that `palisade-server create-admin` or an
    /// earlier release wrote to their own tables are taken over once.
    pub async fn attach_persistence(&mut self, keys: Arc<dyn KekProvider>) -> Result<(), DbError> {
        let Some(db) = self.database.clone() else {
            return Err(DbError("management state needs a database".to_owned()));
        };
        let persistence = Arc::new(Persistence::new(db, keys));
        let placeholder = self.tenants.list_all();
        {
            let mut saved = persistence.saved.lock().await;
            let (mut tx, version) = persistence.begin().await?;
            persistence
                .catch_up(self, &mut saved, &mut tx, version)
                .await?;
            let known: Vec<(String, String)> = sqlx::query_as(
                "SELECT kind, key FROM palisade.mgmt_object
                 WHERE kind IN ('tenant', 'user', 'role', 'role_binding')",
            )
            .fetch_all(tx.conn())
            .await?;
            let known: BTreeSet<(String, String)> = known.into_iter().collect();
            let tenants: Vec<Uuid> = saved.tenants.iter().copied().collect();
            for tenant in tenants {
                self.take_over_rows(&mut tx, tenant, &known).await?;
            }
            // A new installation keeps the root tenant it just made.
            if !self
                .tenants
                .list_all()
                .iter()
                .any(|t| t.kind == TenantKind::Root)
            {
                for t in placeholder {
                    self.tenants.upsert_hydrated(t);
                }
            }
            for t in self.tenants.list_all() {
                if t.kind == TenantKind::Root
                    && let Some(id) = t.id.parse().ok()
                {
                    self.root_tenant_id = id;
                }
                self.seed_tenant_defaults(&t.id);
            }
            // After the defaults, which only a tenant without groups gets.
            let adopted = super::fleet::mirror::adopt_groups(&mut tx, &self.groups).await?;
            if adopted > 0 {
                tracing::info!(
                    adopted,
                    "groups made before the console managed them were taken over"
                );
            }
            // Still under the lock: the first server makes the keys of the
            // installation, and every later one has just loaded them.
            self.create_missing_keys().map_err(DbError)?;
            let staged = persistence.write(self, &saved, &mut tx).await?;
            // Groups stored by a release that did not mirror them.
            set_scope(&mut tx, &staged.tenants).await?;
            super::fleet::mirror::write_groups(&mut tx, &self.groups.all_groups()).await?;
            persistence.commit(&mut saved, tx, staged).await?;
            let scope = TenantScope::new(saved.tenants.iter().copied())?;
            persistence.vault.reseal(&scope).await?;
        }
        self.webhooks.attach_storage(persistence.vault.clone());
        self.persistence = Some(persistence);
        Ok(())
    }

    /// Saves changes made outside requests until the task is stopped.
    pub async fn run_background_saves(self) {
        let mut tick = tokio::time::interval(BACKGROUND_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut ticks = 0_u32;
        loop {
            tick.tick().await;
            if let Err(e) = self.save_now().await {
                tracing::warn!(error = %e, "management state was not saved; retrying");
                continue;
            }
            self.resume_background_work().await;
            if ticks.is_multiple_of(EXPIRY_TICKS) {
                let pruned_sessions = self.auth.prune_expired_sessions(self.now_secs());
                if pruned_sessions > 0 {
                    tracing::debug!(pruned_sessions, "pruned expired console sessions");
                }
                if let Err(e) = self.expire_files().await {
                    tracing::warn!(error = %e, "old files were not deleted; retrying");
                }
            }
            ticks = ticks.wrapping_add(1);
        }
    }

    /// Runs `work` as a change of its own, like a request: under the lock that
    /// orders changes, on state that is up to date, and saved with its audit
    /// records when it ends. Background jobs use it to claim work that another
    /// server must not do too. Inside a change it is part of that change.
    ///
    /// Nothing is kept if `work` returns an error.
    pub(crate) async fn change<T>(
        &self,
        work: impl Future<Output = Result<T, DbError>>,
    ) -> Result<T, DbError> {
        let Some(persistence) = self.persistence.as_ref().filter(|_| !in_change()) else {
            return work.await;
        };
        let saved = Arc::clone(&persistence.saved).lock_owned().await;
        run_change(
            self,
            persistence,
            saved,
            work,
            Result::is_ok,
            Publish::IfTouched,
        )
        .await
        .map_err(PublishError::into_db)?
    }

    /// Catches up with other servers.
    pub(crate) async fn catch_up(&self) -> Result<(), DbError> {
        match &self.persistence {
            Some(p) => p.refresh(self).await,
            None => Ok(()),
        }
    }

    async fn expire_files(&self) -> Result<(), DbError> {
        if let Some(vault) = self.vault() {
            super::vault::expire_blobs(vault, &self.every_tenant()?, self.now_secs()).await?;
        }
        Ok(())
    }

    /// The encrypted tables, when there is a database.
    pub(crate) fn vault(&self) -> Option<&Vault> {
        self.persistence.as_ref().map(|p| &p.vault)
    }

    /// Every tenant, for work across tenants.
    pub(crate) fn every_tenant(&self) -> Result<TenantScope, DbError> {
        TenantScope::new(self.tenants.list_all().iter().filter_map(|t| uuid(&t.id)))
    }

    /// Saves changes made outside requests. Called once more at shutdown.
    pub async fn save_now(&self) -> Result<(), DbError> {
        let Some(p) = &self.persistence else {
            return Ok(());
        };
        p.refresh(self).await?;
        p.save(self, None, None).await.map_err(SaveError::into_db)?;
        Ok(())
    }
}

/// Paths whose handler hashes a password or waits for another system. They
/// run without the change lock, which would hold up every other change, and
/// save when they finish.
fn runs_unlocked(path: &str) -> bool {
    const SIGN_IN: &[&str] = &["/login", "/api/v1/auth/login", "/api/v1/auth/step-up"];
    // Connection tests, repository synchronisation, ticket polling.
    const OUTBOUND: &[&str] = &["test", "sync", "poll"];
    SIGN_IN.contains(&path)
        || path
            .rsplit('/')
            .next()
            .is_some_and(|last| OUTBOUND.contains(&last))
}

/// The answer when management state cannot be read or saved.
pub(crate) fn unavailable(error: &dyn std::fmt::Display) -> Response {
    tracing::error!(error = %error, "management state is unavailable");
    Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
        .with_detail("Management state cannot be read or saved right now. Nothing was changed.")
        .into_response()
}

fn conflict() -> Response {
    Problem::for_status(StatusCode::CONFLICT)
        .with_detail(
            "Another server changed this at the same time. Nothing was changed; try again.",
        )
        .into_response()
}

/// Middleware that keeps management state durable. See the module docs.
pub async fn layer(State(state): State<MgmtState>, req: Request, next: Next) -> Response {
    let Some(persistence) = state.persistence.clone() else {
        return next.run(req).await;
    };
    let path = req.uri().path().to_owned();
    if path.starts_with("/static/") || path.starts_with("/assets/") {
        return next.run(req).await;
    }
    let reads = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if reads || runs_unlocked(&path) {
        if let Err(e) = persistence.refresh(&state).await {
            return unavailable(&e);
        }
        if let Some(fleet) = state.fleet.get()
            && let Err(e) = async {
                fleet.refresh(&state, false).await?;
                fleet.refresh_events(&state).await
            }
            .await
        {
            return unavailable(&e);
        }
        let discards = persistence.discards.load(Ordering::Acquire);
        let res = next.run(req).await;
        // A read saves only if it signed somebody in; the last-activity time
        // it touched can wait for the background save.
        if reads && !res.headers().contains_key(header::SET_COOKIE) {
            return res;
        }
        return match persistence.save(&state, Some(discards), None).await {
            Ok(_) => res,
            Err(SaveError::Conflict) => conflict(),
            Err(SaveError::Db(e)) => unavailable(&e),
        };
    }

    // Read the body before taking the lock, so a slow client holds up nobody.
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(e) => {
            let too_large = std::error::Error::source(&e)
                .is_some_and(|s| s.is::<http_body_util::LengthLimitError>());
            return Problem::for_status(if too_large {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            })
            .into_response();
        }
    };
    let req = Request::from_parts(parts, Body::from(body));
    // In its own task, so a client that disconnects cannot stop it half way.
    let task = tokio::spawn({
        let persistence = Arc::clone(&persistence);
        async move {
            // What is done to computers and groups needs to know who is there now.
            let now = ["computers", "groups", "assignment-rules", "deployments"]
                .iter()
                .any(|p| path.starts_with("/api/v1/") && path[8..].starts_with(p));
            if let Some(fleet) = state.fleet.get()
                && let Err(e) = fleet.refresh(&state, now).await
            {
                return unavailable(&e);
            }
            let saved = Arc::clone(&persistence.saved).lock_owned().await;
            change(&state, &persistence, saved, req, next).await
        }
    });
    match task.await {
        Ok(res) => res,
        Err(e) => {
            // The handler panicked with its change half made.
            persistence.stale.store(true, Ordering::Release);
            unavailable(&e)
        }
    }
}

/// Marks the memory copy stale unless told that all went well, so a change
/// that panics or is dropped half way is discarded.
struct Unfinished<'a>(&'a Persistence, bool);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.stale.store(true, Ordering::Release);
        }
    }
}

/// When a change publishes policy to devices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Publish {
    /// If it touched what policy is made of. Policy that cannot be published
    /// refuses the change.
    Strictly,
    /// If it touched what policy is made of. A group whose policy cannot be
    /// published keeps its last one.
    IfTouched,
    /// Always, like [`Publish::IfTouched`] otherwise.
    Always,
}

/// Runs `work` between catching up and saving, in one transaction with its
/// audit records and the policy it publishes. If `keep` refuses its result,
/// nothing is saved.
async fn run_change<T>(
    state: &MgmtState,
    persistence: &Persistence,
    mut saved: OwnedMutexGuard<Saved>,
    work: impl Future<Output = T>,
    keep: impl FnOnce(&T) -> bool,
    publish: Publish,
) -> Result<T, PublishError> {
    let (mut tx, version) = persistence.begin().await?;
    persistence
        .catch_up(state, &mut saved, &mut tx, version)
        .await?;
    let mut unfinished = Unfinished(persistence, true);
    let running = Arc::new(Change {
        tx: Arc::new(Mutex::new(Some(tx))),
        devices: AtomicBool::new(false),
        tenants: StdMutex::new(saved.tenants.clone()),
        audits: StdMutex::default(),
        events: StdMutex::default(),
        deliveries: StdMutex::default(),
    });
    let out = CHANGE.scope(Arc::clone(&running), work).await;
    let Some(mut tx) = running.tx.lock().await.take() else {
        return Err(DbError("the change ended twice".to_owned()).into());
    };
    // Work that failed part way leaves nothing behind.
    if !keep(&out) {
        return Ok(out);
    }
    let devices = running.devices.load(Ordering::Acquire);
    let touched = publish == Publish::Always
        || devices
        || state.parts().iter().any(|p| {
            POLICY_KINDS.contains(&p.kind)
                && saved.compared.get(p.kind) != Some(&p.objects.changes())
        });
    if touched {
        super::fleet::publish::settle(state);
    }
    let staged = persistence.write(state, &saved, &mut tx).await?;
    let deliveries = std::mem::take(&mut *locked(&running.deliveries));
    webhooks::insert_all(&persistence.vault, &mut tx, &staged.tenants, &deliveries).await?;
    let fleet = state.fleet.get().filter(|_| touched);
    let mut nudges = Vec::new();
    if let Some(fleet) = fleet {
        set_scope(&mut tx, &staged.tenants).await?;
        nudges = fleet
            .publish(state, &mut tx, publish == Publish::Strictly)
            .await?;
    }
    persistence.commit(&mut saved, tx, staged).await?;
    unfinished.1 = false;
    if let Some(fleet) = fleet {
        if (devices || !nudges.is_empty())
            && let Err(e) = fleet.refresh(state, true).await
        {
            tracing::warn!(error = %e, "the computers could not be read again");
        }
        fleet.nudge(nudges);
    }
    for entry in std::mem::take(&mut *locked(&running.audits)) {
        state.audit_committed(&entry);
    }
    for event in std::mem::take(&mut *locked(&running.events)) {
        let _ = state.events_tx.send(event);
    }
    Ok(out)
}

async fn change(
    state: &MgmtState,
    persistence: &Persistence,
    saved: OwnedMutexGuard<Saved>,
    req: Request,
    next: Next,
) -> Response {
    let keep = |res: &Response| {
        !matches!(
            res.status(),
            StatusCode::INTERNAL_SERVER_ERROR | StatusCode::SERVICE_UNAVAILABLE
        )
    };
    let work = next.run(req);
    match run_change(state, persistence, saved, work, keep, Publish::Strictly).await {
        Ok(res) => res,
        Err(PublishError::Db(e)) => unavailable(&e),
        Err(PublishError::Refused(status, detail)) => {
            tracing::info!(detail, "a change was refused");
            Problem::for_status(status)
                .with_detail(detail)
                .into_response()
        }
    }
}

impl MgmtState {
    /// Runs `work` as a change of the server's own, and publishes whatever the
    /// enrolment tables do not reflect yet.
    pub(super) async fn sync_fleet(
        &self,
        work: impl Future<Output = Result<(), DbError>>,
    ) -> Result<(), DbError> {
        let Some(persistence) = &self.persistence else {
            return Err(DbError("management state is not stored".to_owned()));
        };
        let saved = Arc::clone(&persistence.saved).lock_owned().await;
        run_change(
            self,
            persistence,
            saved,
            work,
            Result::is_ok,
            Publish::Always,
        )
        .await
        .map_err(PublishError::into_db)?
    }
}
