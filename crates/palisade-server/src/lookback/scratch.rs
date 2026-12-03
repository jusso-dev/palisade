//! Private per-report scratch tables. Setting `temp_store = FILE` before
//! creating `TEMP` tables makes SQLite back them with a private temporary file
//! that disappears on close, even on builds configured with
//! `SQLITE_TEMP_STORE=2` where `Connection::open("")` would otherwise open
//! `main` in memory before any pragma runs. Its bounded page cache keeps RAM
//! constant even when every execution has a distinct ID, file, publisher or
//! path.

use super::{AnalysisError, Group, Item, MAX_DEVICE_BLOCKERS, MAX_TOP, Totals};
use palisade_policy::decision::Decision;
use palisade_policy::trace::simulate::FactsSnapshot;
use palisade_proto::events::Uuid7;
use rusqlite::{Connection, Result, params};

pub(super) struct Scratch(Connection);

impl From<rusqlite::Error> for AnalysisError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(format!("historical replay scratch storage: {e}"))
    }
}

impl Scratch {
    pub(super) fn open() -> Result<Self> {
        let db = Connection::open_in_memory()?;
        // No other readers or writers. Errors discard the entire report.
        // Set temp_store=FILE before creating TEMP tables so the temp database
        // opens on disk, then bound its page cache and commit each page so
        // dirty pages spill instead of accumulating in RAM.
        db.execute_batch(
            "PRAGMA temp_store=FILE;
             CREATE TEMP TABLE seen (id BLOB PRIMARY KEY) WITHOUT ROWID;
             PRAGMA temp.journal_mode=OFF;
             PRAGMA temp.synchronous=OFF;
             PRAGMA temp.cache_size=-8192;
             CREATE TEMP TABLE item (
                 key TEXT PRIMARY KEY, kind TEXT NOT NULL, publisher TEXT, path TEXT,
                 directory TEXT NOT NULL, rule_id TEXT, trace_ref TEXT, mode_source TEXT,
                 first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                 would INTEGER NOT NULL, blocked INTEGER NOT NULL
             ) WITHOUT ROWID;
             CREATE TEMP TABLE item_rule (
                 key TEXT NOT NULL, rule_id TEXT NOT NULL,
                 PRIMARY KEY (key, rule_id)
             ) WITHOUT ROWID;
             CREATE TEMP TABLE device_item (
                 device TEXT NOT NULL, key TEXT NOT NULL, would INTEGER NOT NULL,
                 PRIMARY KEY (device, key)
             ) WITHOUT ROWID;
             CREATE INDEX temp.device_item_key ON device_item(key);",
        )?;
        Ok(Self(db))
    }

    pub(super) fn begin_page(&self) -> Result<()> {
        self.0.execute_batch("BEGIN")
    }

    pub(super) fn commit_page(&self) -> Result<()> {
        self.0.execute_batch("COMMIT")
    }

    pub(super) fn first_event(&self, id: Uuid7) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached("INSERT OR IGNORE INTO seen VALUES (?1)")?
            .execute([id.as_bytes()])?
            == 1)
    }

    /// One actual or simulated block. Keep first available representative
    /// metadata, matching source order even when a later event is backdated.
    pub(super) fn block(
        &self,
        s: &FactsSnapshot,
        d: Option<&Decision>,
        device: &str,
        t: i64,
        would: bool,
        mode_source: &str,
    ) -> Result<()> {
        let key = super::item_key(s);
        let path = s.facts.path.as_ref().map(|p| &p.path);
        let directory = path
            .and_then(|p| p.rsplit_once('\\'))
            .map_or("(unknown)", |(d, _)| d);
        let rule_id = d
            .and_then(Decision::matched_rule)
            .map(|r| r.rule_id.to_string());
        let trace_ref = d.map(|d| d.trace_id().to_string());
        self.0.prepare_cached(
            "INSERT INTO item VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10,?11)
             ON CONFLICT(key) DO UPDATE SET
                 publisher=coalesce(item.publisher,excluded.publisher),
                 directory=CASE WHEN item.path IS NULL THEN excluded.directory ELSE item.directory END,
                 path=coalesce(item.path,excluded.path), rule_id=coalesce(item.rule_id,excluded.rule_id),
                 trace_ref=coalesce(item.trace_ref,excluded.trace_ref),
                 mode_source=coalesce(item.mode_source,excluded.mode_source),
                 first_seen=min(item.first_seen,excluded.first_seen), last_seen=max(item.last_seen,excluded.last_seen),
                 would=item.would+excluded.would, blocked=item.blocked+excluded.blocked",
        )?.execute(params![key, s.object_type.to_string(), super::publisher(s), path, directory,
            rule_id, trace_ref, mode_source, t, would, !would])?;
        if let Some(ref rid) = rule_id {
            self.0
                .prepare_cached("INSERT OR IGNORE INTO item_rule VALUES (?1,?2)")?
                .execute(params![key, rid])?;
        }
        self.0
            .prepare_cached(
                "INSERT INTO device_item VALUES (?1,?2,?3)
             ON CONFLICT(device,key) DO UPDATE SET would=device_item.would+excluded.would",
            )?
            .execute(params![device, key, would])?;
        Ok(())
    }

    pub(super) fn blockers(&self, device: &str) -> Result<(u64, Vec<String>)> {
        let count = self
            .0
            .prepare_cached("SELECT count(*) FROM device_item WHERE device=?1 AND would>0")?
            .query_row([device], |r| r.get(0))?;
        let top = self.0.prepare_cached(
            "SELECT key FROM device_item WHERE device=?1 AND would>0 ORDER BY would DESC,key LIMIT ?2",
        )?.query_map(params![device, MAX_DEVICE_BLOCKERS], |r| r.get(0))?.collect::<Result<_>>()?;
        Ok((count, top))
    }

    pub(super) fn top_items(&self) -> Result<Vec<Item>> {
        let mut query = self.0.prepare(
            "SELECT key,kind,publisher,path,rule_id,trace_ref,mode_source,first_seen,last_seen,would,blocked
             FROM item ORDER BY would DESC,blocked DESC,key LIMIT ?1",
        )?;
        // Count device membership and rule IDs only for the displayed keys.
        let mut items = query
            .query_map([MAX_TOP], |r| {
                let would: u64 = r.get(9)?;
                let blocked: u64 = r.get(10)?;
                Ok(Item {
                    key: r.get(0)?,
                    object_type: r.get(1)?,
                    publisher: r.get(2)?,
                    path: r.get(3)?,
                    rule_id: r.get(4)?,
                    decision_trace_ref: r.get(5)?,
                    mode_source: r.get(6)?,
                    first_seen: r.get(7)?,
                    last_seen: r.get(8)?,
                    totals: totals(would, blocked),
                    simulated: would > 0,
                    rule_ids: Vec::new(),
                    devices: 0,
                })
            })?
            .collect::<Result<Vec<_>>>()?;
        let mut count = self
            .0
            .prepare("SELECT count(*) FROM device_item WHERE key=?1")?;
        let mut rules = self
            .0
            .prepare("SELECT rule_id FROM item_rule WHERE key=?1 ORDER BY rule_id")?;
        for item in &mut items {
            item.devices = count.query_row([&item.key], |r| r.get(0))?;
            item.rule_ids = rules
                .query_map([&item.key], |r| r.get(0))?
                .collect::<Result<Vec<String>>>()?;
        }
        Ok(items)
    }

    pub(super) fn groups(&self, publisher: bool) -> Result<Vec<Group>> {
        let column = if publisher {
            "coalesce(publisher,'(unsigned or unknown)')"
        } else {
            "directory"
        };
        self.0
            .prepare(&format!(
                "SELECT {column} AS label,sum(would) AS w,sum(blocked) AS b,count(*)
             FROM item GROUP BY label ORDER BY w DESC,b DESC,label LIMIT ?1"
            ))?
            .query_map([MAX_TOP], |r| {
                Ok(Group {
                    key: r.get(0)?,
                    totals: totals(r.get(1)?, r.get(2)?),
                    items: r.get(3)?,
                })
            })?
            .collect()
    }
}

fn totals(would_block: u64, blocked: u64) -> Totals {
    Totals {
        events: would_block + blocked,
        would_block,
        blocked,
    }
}
