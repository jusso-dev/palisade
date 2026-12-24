//! Durable handoff between native channel bookmarks and the canonical event spool.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::Arc;

use palisade_proto::comms::health::NativeActivation;
use palisade_proto::events::{Event, Guid, HostId, TenantId};
use palisade_proto::mapping::Record;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use super::ingest::{Context, EnvelopeSource, EventSink, Ingest};
use super::script_block::{
    DEFAULT_SCRIPT_WAIT_MICROS, EVENT_SCRIPT_BLOCK, MAX_PARTS, ScriptBlockAssembler,
};
use super::{Source, decode, spec_for};
use crate::pipeline::core::{EventOwner, NativeHandoff, Pipeline};
use crate::pipeline::segment::StoredRecord;
use crate::policy_cache::Protector;

const PREPARED: &[u8] = b"palisade-eventlog-prepared-v1";
const MAPPED: &[u8] = b"palisade-eventlog-mapped-v1";
// Bind the protected raw XML to its original source, owner and reception time.
fn raw_purpose(channel: &str, owner: EventOwner, received: i64) -> Vec<u8> {
    format!(
        "palisade-eventlog-ingress-v1/{}/{}/{received}/{channel}",
        owner.tenant.0, owner.device.0
    )
    .into_bytes()
}
const BACKLOG_BYTES: i64 = 64 << 20;
const GROUP_LIMIT: i64 = 256;
const WAIT_US: i64 = 2_000_000;
const APP_ID: u32 = 0x50454c47;

fn err(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(e)
}

pub(crate) struct Journal {
    db: Connection,
    protector: Arc<dyn Protector>,
}

pub(crate) struct Observation<'a> {
    pub(crate) channel: &'a str,
    pub(crate) bookmark: &'a str,
    pub(crate) xml: Result<&'a str, &'static str>,
    pub(crate) owner: EventOwner,
    pub(crate) received: i64,
    pub(crate) owner_since: i64,
}

struct Group {
    ids: Vec<i64>,
    records: Vec<(i64, Vec<u8>)>,
    source: Source,
    owner: EventOwner,
}

fn count(tx: &Connection, reason: &str, n: u64) -> io::Result<()> {
    if n > 0 {
        tx.execute("INSERT INTO losses(reason, n) VALUES (?1,?2) ON CONFLICT(reason) DO UPDATE SET n=n+excluded.n", params![reason,i64::try_from(n).map_err(err)?]).map_err(err)?;
    }
    Ok(())
}

fn store_activation(
    tx: &Transaction<'_>,
    protector: &dyn Protector,
    owner: EventOwner,
    record: &Record,
) -> io::Result<()> {
    let Some(id) = record
        .fields
        .get("PolicyGUID")
        .and_then(|s| super::reconcile::guid(s).ok())
    else {
        return Ok(());
    };
    let at = record.time_created.unix_micros();
    let evidence = NativeActivation {
        observed_at: record.time_created,
        options: record
            .fields
            .get("Options")
            .and_then(|v| super::inventory::options(v))
            .map(|v| v.0),
        sha256: record
            .fields
            .get("PolicyHash")
            .and_then(|v| v.to_ascii_lowercase().parse().ok()),
    };
    let id = id.to_string();
    let sealed = protector.protect(
        &serde_json::to_vec(&evidence).map_err(err)?,
        &raw_purpose(&format!("activation/{id}"), owner, at),
    )?;
    tx.execute(
        "INSERT INTO activations(tenant,device,guid,at,body) VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(tenant,device,guid) DO UPDATE SET at=excluded.at,body=excluded.body
         WHERE excluded.at>=activations.at",
        params![
            owner.tenant.0.to_string(),
            owner.device.0.to_string(),
            id,
            at,
            sealed
        ],
    )
    .map_err(err)?;
    let removed = tx
        .execute(
            "DELETE FROM activations WHERE rowid IN
         (SELECT rowid FROM activations ORDER BY at DESC,rowid DESC LIMIT -1 OFFSET ?1)",
            [i64::try_from(super::inventory::MAX_POLICIES).map_err(err)?],
        )
        .map_err(err)?;
    count(
        tx,
        "evicted native policy activations",
        u64::try_from(removed).map_err(err)?,
    )
}

impl Journal {
    pub(crate) fn open(path: &Path, protector: Arc<dyn Protector>) -> io::Result<Self> {
        let mut db = Connection::open(path).map_err(err)?;
        db.busy_timeout(std::time::Duration::from_millis(100))
            .map_err(err)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA journal_mode=WAL; PRAGMA max_page_count=32768;").map_err(err)?;
        let schema = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(err)?;
        let id: u32 = schema
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(err)?;
        let version: u32 = schema
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(err)?;
        if (id, version) == (0, 0) {
            if schema
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table')",
                    [],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(err)?
            {
                return Err(io::Error::other(
                    "refusing to initialize an unrelated database",
                ));
            }
            schema.execute_batch("
                CREATE TABLE seen(id INTEGER PRIMARY KEY, channel TEXT NOT NULL, digest BLOB NOT NULL, UNIQUE(channel,digest));
                CREATE TABLE marks(channel TEXT PRIMARY KEY, bookmark TEXT NOT NULL, record_id INTEGER);
                CREATE TABLE raw(id INTEGER PRIMARY KEY, channel TEXT NOT NULL, activity TEXT, tenant TEXT NOT NULL, device TEXT NOT NULL, received INTEGER NOT NULL, body BLOB NOT NULL);
                CREATE INDEX grouping ON raw(channel,tenant,device,activity,id);
                CREATE TABLE outbox(id INTEGER PRIMARY KEY, body BLOB NOT NULL, prepared BLOB);
                CREATE TABLE losses(reason TEXT PRIMARY KEY,n INTEGER NOT NULL);
                CREATE TABLE size(n INTEGER NOT NULL); INSERT INTO size VALUES(0);
                CREATE TRIGGER raw_add AFTER INSERT ON raw BEGIN UPDATE size SET n=n+length(NEW.body); END;
                CREATE TRIGGER raw_del AFTER DELETE ON raw BEGIN UPDATE size SET n=n-length(OLD.body); END;
                CREATE TRIGGER out_add AFTER INSERT ON outbox BEGIN UPDATE size SET n=n+length(NEW.body); END;
                CREATE TRIGGER out_del AFTER DELETE ON outbox BEGIN UPDATE size SET n=n-length(OLD.body); END;
                PRAGMA application_id=0x50454c47; PRAGMA user_version=1;").map_err(err)?;
        } else if id != APP_ID || !(1..=2).contains(&version) {
            return Err(io::Error::other("unrecognised native event journal"));
        }
        if version < 2 {
            schema.execute_batch("CREATE TABLE activations(tenant TEXT NOT NULL,device TEXT NOT NULL,guid TEXT NOT NULL,at INTEGER NOT NULL,body BLOB NOT NULL,PRIMARY KEY(tenant,device,guid)); PRAGMA user_version=2;").map_err(err)?;
        }
        schema.commit().map_err(err)?;
        Ok(Self { db, protector })
    }

    pub(crate) fn activations(
        &self,
        owner: EventOwner,
    ) -> io::Result<BTreeMap<Guid, NativeActivation>> {
        let mut q = self
            .db
            .prepare("SELECT guid,at,body FROM activations WHERE tenant=?1 AND device=?2")
            .map_err(err)?;
        let mut rows = q
            .query(params![
                owner.tenant.0.to_string(),
                owner.device.0.to_string()
            ])
            .map_err(err)?;
        let mut found = BTreeMap::new();
        while let Some(row) = rows.next().map_err(err)? {
            let id: String = row.get(0).map_err(err)?;
            let at: i64 = row.get(1).map_err(err)?;
            let body: Vec<u8> = row.get(2).map_err(err)?;
            let bytes = self
                .protector
                .unprotect(&body, &raw_purpose(&format!("activation/{id}"), owner, at))?;
            found.insert(
                super::reconcile::guid(&id)?,
                serde_json::from_slice(&bytes).map_err(err)?,
            );
        }
        Ok(found)
    }

    pub(crate) fn bookmark(&self, channel: &str) -> io::Result<Option<String>> {
        self.db
            .query_row(
                "SELECT bookmark FROM marks WHERE channel=?1 AND bookmark<>''",
                [channel],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)
    }

    #[cfg(windows)]
    pub(crate) fn recovering(&self, channel: &str) -> io::Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM marks WHERE channel=?1 AND bookmark='')",
                [channel],
                |r| r.get(0),
            )
            .map_err(err)
    }

    /// A strict subscription proved that this bookmark is no longer seekable.
    /// Keep its last observed ID so the next retained record can quantify the gap.
    pub(crate) fn stale(&mut self, channel: &str) -> io::Result<()> {
        let tx = self.db.transaction().map_err(err)?;
        if tx
            .execute(
                "UPDATE marks SET bookmark='' WHERE channel=?1 AND bookmark<>''",
                [channel],
            )
            .map_err(err)?
            > 0
        {
            count(&tx, "stale channel bookmarks", 1)?;
        }
        tx.commit().map_err(err)
    }

    #[cfg(windows)]
    pub(crate) fn has_prepared(&self) -> io::Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE prepared IS NOT NULL)",
                [],
                |r| r.get(0),
            )
            .map_err(err)
    }

    pub(crate) fn loss(&self, reason: &str, occurrences: u64) -> io::Result<()> {
        count(&self.db, reason, occurrences)
    }

    pub(crate) fn losses(&self) -> io::Result<Vec<(String, i64)>> {
        let mut q = self
            .db
            .prepare("SELECT reason,n FROM losses ORDER BY reason")
            .map_err(err)?;
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)
    }

    /// Total number of pending records across `raw` and `outbox`, used for
    /// `agent.ingest.lagging` backpressure monitoring (#207).
    pub(crate) fn pending_depth(&self) -> io::Result<u64> {
        let total: i64 = self
            .db
            .query_row(
                "SELECT (SELECT count(*) FROM raw) + (SELECT count(*) FROM outbox)",
                [],
                |r| r.get(0),
            )
            .map_err(err)?;
        Ok(u64::try_from(total).unwrap_or(0))
    }

    /// Both the source cursor and the record (or its explicit terminal loss) are in one FULL transaction.
    pub(crate) fn capture(&mut self, frame: &Observation<'_>) -> io::Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(err)?;
        let prev: Option<i64> = tx
            .query_row(
                "SELECT record_id FROM marks WHERE channel=?1",
                [frame.channel],
                |r| r.get(0),
            )
            .optional()
            .map_err(err)?
            .flatten();
        let mut record_id = None;
        if frame.xml.is_err()
            && tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM marks WHERE channel=?1 AND bookmark=?2)",
                    params![frame.channel, frame.bookmark],
                    |r| r.get::<_, bool>(0),
                )
                .map_err(err)?
        {
            return Ok(());
        }
        match frame.xml {
            Ok(xml) => {
                let hash = crate::pipeline::chain::chain_value(xml.as_bytes());
                if tx
                    .execute(
                        "INSERT OR IGNORE INTO seen(channel,digest) VALUES(?1,?2)",
                        params![frame.channel, hash.as_slice()],
                    )
                    .map_err(err)?
                    == 0
                {
                    // A stale cursor can replay records. Retain the last high-water mark;
                    // overlapping records neither re-enter the spool nor move it backwards.
                    return Ok(());
                }
                let last = tx.last_insert_rowid();
                if last % 256 == 0 {
                    tx.execute("DELETE FROM seen WHERE id<=?1", [last - 65_536])
                        .map_err(err)?;
                }
                if let Ok(decoded) = decode::decode(xml.as_bytes())
                    && decoded
                        .record
                        .channel
                        .as_deref()
                        .is_none_or(|name| name.eq_ignore_ascii_case(frame.channel))
                {
                    let record = decoded.record;
                    let owner = if (frame.owner_since..=frame.received)
                        .contains(&record.time_created.unix_micros())
                    {
                        frame.owner
                    } else {
                        EventOwner::UNENROLLED
                    };
                    if record.event_id == super::inventory::POLICY_ACTIVATED
                        && spec_for(frame.channel)
                            .is_some_and(|spec| spec.source == Source::CodeIntegrity)
                    {
                        store_activation(&tx, self.protector.as_ref(), owner, &record)?;
                    }
                    record_id = record.record_id.and_then(|id| i64::try_from(id).ok());
                    let activity = match record.event_id {
                        EVENT_SCRIPT_BLOCK
                            if spec_for(frame.channel)
                                .is_some_and(|spec| spec.source == Source::PowerShell)
                                && record
                                    .fields
                                    .get("MessageTotal")
                                    .and_then(|total| total.trim().parse::<usize>().ok())
                                    .is_some_and(|total| (2..=MAX_PARTS).contains(&total)) =>
                        {
                            record
                                .fields
                                .get("ScriptBlockId")
                                .map(|id| id.trim())
                                .filter(|id| !id.is_empty())
                                .map(|id| {
                                    format!(
                                        "script/{}",
                                        palisade_proto::secrets::sha256_hex(id.as_bytes())
                                    )
                                })
                        }
                        3033 | 3034 | 3076 | 3077 | 3089 | 8028 | 8029 | 8038 => {
                            record.activity_id.map(|v| v.to_string())
                        }
                        _ => None,
                    };
                    let body = self.protector.protect(
                        xml.as_bytes(),
                        &raw_purpose(frame.channel, owner, frame.received),
                    )?;
                    let used: i64 = tx
                        .query_row("SELECT n FROM size", [], |r| r.get(0))
                        .map_err(err)?;
                    if used.saturating_add(i64::try_from(body.len()).map_err(err)?) > BACKLOG_BYTES
                    {
                        return Err(io::Error::other(
                            "native event journal backlog full; cursor retained",
                        ));
                    }
                    tx.execute("INSERT INTO raw(channel,activity,tenant,device,received,body) VALUES(?1,?2,?3,?4,?5,?6)",
                        params![frame.channel,activity,owner.tenant.0.to_string(),owner.device.0.to_string(),frame.received,body]).map_err(err)?;
                } else {
                    count(&tx, "undecodable event XML", 1)?;
                }
            }
            Err(reason) => count(&tx, reason, 1)?,
        }
        if record_id.is_none()
            && let Ok(root) = palisade_fileid::package::xml::parse(frame.bookmark.as_bytes())
            && root.name == "BookmarkList"
            && let [mark] = root.children.as_slice()
            && mark.name == "Bookmark"
            && mark
                .attr("Channel")
                .is_some_and(|name| name.eq_ignore_ascii_case(frame.channel))
        {
            // Windows renders the bookmark independently of the event body.
            record_id = mark
                .attr("RecordId")
                .and_then(|id| id.parse::<i64>().ok())
                .filter(|id| *id >= 0);
        }
        if let (Some(previous), Some(current)) = (prev, record_id) {
            if current > previous.saturating_add(1) {
                count(
                    &tx,
                    "unobserved channel record IDs",
                    current.abs_diff(previous) - 1,
                )?;
            } else if current <= previous {
                count(&tx, "channel record sequence resets", 1)?;
            }
        }
        tx.execute(
            "INSERT INTO marks(channel,bookmark,record_id) VALUES(?1,?2,?3) ON CONFLICT(channel)
            DO UPDATE SET bookmark=excluded.bookmark,record_id=excluded.record_id",
            params![frame.channel, frame.bookmark, record_id],
        )
        .map_err(err)?;
        tx.commit().map_err(err)
    }

    fn next_group(&self, now: i64) -> io::Result<Option<Group>> {
        let script_wait = i64::try_from(DEFAULT_SCRIPT_WAIT_MICROS).map_err(err)?;
        let mut candidates_stmt = self
            .db
            .prepare(
                "SELECT id,channel,activity,tenant,device,received FROM raw
                 ORDER BY CASE
                   WHEN received<=?2 AND activity GLOB 'script/*' AND received>?3 THEN 2
                   WHEN received<=?2 AND activity IS NOT NULL AND received>?1 THEN 1
                   ELSE 0 END,id",
            )
            .map_err(err)?;
        let mut candidates = candidates_stmt
            .query(params![
                now.saturating_sub(WAIT_US),
                now,
                now.saturating_sub(script_wait)
            ])
            .map_err(err)?;
        let mut deferred_ids = BTreeSet::new();
        while let Some(candidate) = candidates.next().map_err(err)? {
            let id: i64 = candidate.get(0).map_err(err)?;
            if deferred_ids.contains(&id) {
                continue;
            }
            let channel: String = candidate.get(1).map_err(err)?;
            let activity: Option<String> = candidate.get(2).map_err(err)?;
            let tenant: String = candidate.get(3).map_err(err)?;
            let device: String = candidate.get(4).map_err(err)?;
            let first: i64 = candidate.get(5).map_err(err)?;
            let source = spec_for(&channel)
                .ok_or_else(|| io::Error::other("invalid journal channel"))?
                .source;
            let owner = EventOwner {
                tenant: TenantId(tenant.parse().map_err(err)?),
                device: HostId(device.parse().map_err(err)?),
            };
            let wait = if source == Source::PowerShell {
                script_wait
            } else {
                WAIT_US
            };
            // Retain pending companions through restarts until their source-specific deadline.
            let still_waiting =
                activity.is_some() && now >= first && now.saturating_sub(first) < wait;
            let powershell_script = source == Source::PowerShell && activity.is_some();
            let sql_limit = if powershell_script { -1 } else { GROUP_LIMIT };
            let mut q = self
                .db
                .prepare(
                    "SELECT id,received,body FROM raw WHERE id=?1 OR
                (channel=?2 AND activity=?3 AND tenant=?4 AND device=?5 AND received BETWEEN ?6 AND ?7)
                ORDER BY id LIMIT ?8",
                )
                .map_err(err)?;
            let mut rows = q
                .query(params![
                    id,
                    channel,
                    activity,
                    tenant,
                    device,
                    first,
                    first.saturating_add(wait - 1),
                    sql_limit
                ])
                .map_err(err)?;
            let mut group = Group {
                ids: Vec::new(),
                records: Vec::new(),
                source,
                owner,
            };
            let mut seen_parts = BTreeSet::new();
            let mut expected_total: Option<usize> = None;
            let mut kept = 0i64;
            while let Some(row) = rows.next().map_err(err)? {
                let row_id: i64 = row.get(0).map_err(err)?;
                let received: i64 = row.get(1).map_err(err)?;
                let sealed: Vec<u8> = row.get(2).map_err(err)?;
                let xml = self
                    .protector
                    .unprotect(&sealed, &raw_purpose(&channel, owner, received))?;
                if powershell_script {
                    let record = decode::decode(&xml).map_err(err)?.record;
                    let part_key = (record.event_id == EVENT_SCRIPT_BLOCK)
                        .then(|| {
                            let num = record
                                .fields
                                .get("MessageNumber")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .filter(|&v| v > 0)?;
                            let tot = record
                                .fields
                                .get("MessageTotal")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .filter(|&v| (2..=MAX_PARTS).contains(&v) && num <= v)?;
                            record
                                .fields
                                .contains_key("ScriptBlockText")
                                .then_some((tot, num))
                        })
                        .flatten();
                    if let Some((tot, num)) = part_key {
                        let total = *expected_total.get_or_insert(tot);
                        if tot == total && !seen_parts.insert(num) {
                            // Repeated fragments for an already-collected part do not
                            // count toward GROUP_LIMIT and are removed with the group.
                            group.ids.push(row_id);
                            continue;
                        }
                    }
                    if kept >= GROUP_LIMIT {
                        break;
                    }
                    kept += 1;
                }
                group.ids.push(row_id);
                group.records.push((received, xml));
            }
            if still_waiting && source == Source::PowerShell {
                let mut probe = ScriptBlockAssembler::with_default_wait();
                for (received, xml) in &group.records {
                    probe.push(
                        decode::decode(xml).map_err(err)?.record,
                        u64::try_from(*received).unwrap_or(0),
                    );
                }
                if probe.pending() != 0 {
                    deferred_ids.extend(group.ids);
                    continue;
                }
            } else if still_waiting {
                let pairing = if source == Source::CodeIntegrity {
                    super::correlate::CODE_INTEGRITY
                } else {
                    super::correlate::SCRIPT_HOSTS
                };
                let mut probe =
                    super::correlate::Correlator::new(pairing, super::correlate::DEFAULT_WAIT);
                let mut ready = false;
                for (received, xml) in &group.records {
                    let record = decode::decode(xml).map_err(err)?.record;
                    ready |= probe
                        .push(record, u64::try_from(*received).unwrap_or(0))
                        .iter()
                        .any(|g| !g.incomplete);
                }
                if !ready || probe.pending() != 0 {
                    deferred_ids.extend(group.ids);
                    continue;
                }
            }
            return Ok(Some(group));
        }
        Ok(None)
    }

    fn project(
        &mut self,
        group: Group,
        ingest: &mut Ingest,
        envelopes: &mut dyn EnvelopeSource,
        tree: Option<&crate::telemetry::tree::ProcessTree>,
    ) -> io::Result<()> {
        ingest.begin_projection();
        let outcome = self.project_inner(group, ingest, envelopes, tree);
        if outcome.is_ok() {
            ingest.commit_projection();
        } else {
            ingest.abort_projection();
        }
        outcome
    }

    fn project_inner(
        &mut self,
        group: Group,
        ingest: &mut Ingest,
        envelopes: &mut dyn EnvelopeSource,
        tree: Option<&crate::telemetry::tree::ProcessTree>,
    ) -> io::Result<()> {
        #[derive(Default)]
        struct Output(Vec<Event>);
        impl EventSink for Output {
            fn offer(&mut self, e: Event) -> bool {
                self.0.push(e);
                true
            }
        }
        let mut output = Output::default();
        let before = ingest.stats();
        let prior = ingest.correlator_stats();
        let mut ctx = Context {
            now: 0,
            tree,
            envelopes,
            sink: &mut output,
        };
        for (received, xml) in &group.records {
            ctx.now = u64::try_from(*received).unwrap_or(0);
            ingest.admitted(group.source, xml, &mut ctx);
        }
        ingest.flush(&mut ctx);
        let after = ingest.stats();
        let tx = self.db.transaction().map_err(err)?;
        for mut event in output.0 {
            event.tenant_id = group.owner.tenant;
            event.host.id = group.owner.device;
            let body = self
                .protector
                .protect(event.to_canonical_json().map_err(err)?.as_bytes(), MAPPED)?;
            tx.execute("INSERT INTO outbox(body) VALUES(?1)", params![body])
                .map_err(err)?;
        }
        for id in group.ids {
            tx.execute("DELETE FROM raw WHERE id=?1", [id])
                .map_err(err)?;
        }
        for (reason, delta) in [
            ("unmapped native records", after.unmapped - before.unmapped),
            (
                "native mapping failures",
                after.map_failed - before.map_failed,
            ),
            (
                "incomplete native groups",
                after.incomplete - before.incomplete,
            ),
            (
                "malformed optional fields",
                after.dropped_fields - before.dropped_fields,
            ),
            (
                "rate-limited native records",
                after.rate_limited - before.rate_limited,
            ),
        ] {
            count(&tx, reason, delta)?;
        }
        for (a, b) in ingest.correlator_stats().into_iter().zip(prior) {
            for (reason, delta) in [
                (
                    "orphan native signatures",
                    a.orphan_signatures - b.orphan_signatures,
                ),
                (
                    "duplicate native signatures",
                    a.duplicate_signatures - b.duplicate_signatures,
                ),
                (
                    "invalid native signatures",
                    a.invalid_signatures - b.invalid_signatures,
                ),
                (
                    "excess native signatures",
                    a.excess_signatures - b.excess_signatures,
                ),
                ("evicted native groups", a.evicted - b.evicted),
            ] {
                count(&tx, reason, delta)?;
            }
        }
        tx.commit().map_err(err)
    }

    fn remove(tx: Transaction<'_>, id: i64, reason: Option<&str>) -> io::Result<()> {
        if let Some(reason) = reason {
            count(&tx, reason, 1)?;
        }
        tx.execute("DELETE FROM outbox WHERE id=?1", [id])
            .map_err(err)?;
        tx.commit().map_err(err)
    }

    /// Prepare exact chain bytes before append. A crash on either side of the segment sync is recoverable.
    fn deliver(
        &mut self,
        pipeline: &mut Pipeline,
        mono: u64,
        enricher: Option<&dyn super::enrich::FileIdentityEnricher>,
    ) -> io::Result<bool> {
        let Some((id, body, prepared)) = self
            .db
            .query_row(
                "SELECT id,body,prepared FROM outbox ORDER BY id LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(err)?
        else {
            return Ok(false);
        };
        let event = |body: &[u8], purpose: &[u8]| -> io::Result<Event> {
            let bytes = self.protector.unprotect(body, purpose)?;
            Event::from_json(std::str::from_utf8(&bytes).map_err(err)?).map_err(err)
        };
        let record = if let Some(prepared) = prepared {
            let e = event(&prepared, PREPARED)?;
            let payload = e.to_canonical_json().map_err(err)?.into_bytes();
            let record = StoredRecord {
                seq: e.seq,
                class: crate::pipeline::aggregate::classify(&e),
                time: e.ts.unix_micros(),
                chain: crate::pipeline::chain::chain_value(&payload),
                payload,
            };
            match pipeline.native_handoff(&record, &e)? {
                NativeHandoff::Due => record,
                NativeHandoff::Stored => {
                    Self::remove(self.db.transaction().map_err(err)?, id, None)?;
                    return Ok(true);
                }
                // Numbered again by the next delivery. The event keeps its ID.
                NativeHandoff::Superseded => {
                    self.db
                        .execute("UPDATE outbox SET prepared=NULL WHERE id=?1", [id])
                        .map_err(err)?;
                    return Ok(true);
                }
            }
        } else {
            let mut mapped = event(&body, MAPPED)?;
            if let Some(enr) = enricher {
                // Enrich in place before `prepare_native` so the captured
                // `EventOwner` (including `UNENROLLED`) is preserved and the
                // durable outbox row is kept until `commit_native` succeeds.
                let _ = super::enrich::enrich_ci_event_in_place(&mut mapped, enr);
            }
            let record = match pipeline.prepare_native(mapped, mono)? {
                Ok(r) => r,
                Err(reason) => {
                    Self::remove(self.db.transaction().map_err(err)?, id, Some(reason))?;
                    return Ok(true);
                }
            };
            let sealed = self.protector.protect(&record.payload, PREPARED)?;
            self.db
                .execute(
                    "UPDATE outbox SET prepared=?1 WHERE id=?2",
                    params![sealed, id],
                )
                .map_err(err)?;
            record
        };
        let stored = pipeline.commit_native(record)?;
        Self::remove(
            self.db.transaction().map_err(err)?,
            id,
            (!stored).then_some("native records refused by spool limit"),
        )?;
        Ok(true)
    }

    #[cfg(windows)]
    pub(super) fn finish_prepared(&mut self, pipeline: &mut Pipeline, mono: u64) -> io::Result<()> {
        if self.has_prepared()? {
            self.deliver(pipeline, mono, None)?;
        }
        Ok(())
    }

    /// The event pipeline is the sole consumer and pumps this before a later append or upload.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pump(
        &mut self,
        pipeline: &mut Pipeline,
        ingest: &mut Ingest,
        envelopes: &mut dyn EnvelopeSource,
        utc: i64,
        mono: u64,
        stopping: impl Fn() -> bool,
    ) -> io::Result<()> {
        self.pump_with_enrichment(pipeline, ingest, envelopes, None, None, utc, mono, stopping)
    }

    /// Like [`Self::pump`], enriching projected records with a live
    /// [`ProcessTree`] and enriching eligible `OsCiDecision` events in place
    /// via `enricher` before durable spool commit (#58).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pump_with_enrichment(
        &mut self,
        pipeline: &mut Pipeline,
        ingest: &mut Ingest,
        envelopes: &mut dyn EnvelopeSource,
        tree: Option<&crate::telemetry::tree::ProcessTree>,
        enricher: Option<&dyn super::enrich::FileIdentityEnricher>,
        utc: i64,
        mono: u64,
        stopping: impl Fn() -> bool,
    ) -> io::Result<()> {
        for _ in 0..64 {
            // Between transactions raw records and outbox rows are replayable.
            if stopping() {
                break;
            }
            if self.deliver(pipeline, mono, enricher)? {
                continue;
            }
            let Some(group) = self.next_group(utc)? else {
                break;
            };
            self.project(group, ingest, envelopes, tree)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
