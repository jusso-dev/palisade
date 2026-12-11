//! The durable per-destination queue (#198): one SQLite file per syslog
//! destination, holding encoded messages in arrival order until they are
//! delivered.
//!
//! Messages are deleted only after the transport accepted them, so a
//! destination that is down keeps its backlog across restarts and receives
//! it in order when it recovers. The queue is bounded by age and by total
//! size; when either bound is hit the oldest messages are dropped and
//! counted.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rusqlite::{Connection, params};

/// One queued message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    /// The row ID; strictly increasing in arrival order.
    pub id: i64,
    /// When it was queued, in microseconds since the epoch.
    pub enqueued_micros: i64,
    /// The encoded message, without transport framing.
    pub message: String,
}

/// What [`Queue::prune`] or [`Queue::push`] dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dropped {
    /// Messages older than the maximum age.
    pub by_age: u64,
    /// Messages dropped to stay under the maximum size.
    pub by_size: u64,
}

#[derive(Debug)]
struct Inner {
    conn: Connection,
    count: u64,
    bytes: u64,
}

/// A durable FIFO of encoded messages.
#[derive(Debug)]
pub struct Queue {
    inner: Mutex<Inner>,
    max_bytes: u64,
}

fn db_err(e: &rusqlite::Error) -> String {
    format!("syslog queue: {e}")
}

impl Queue {
    /// Opens (or creates) the queue at `path`, holding at most `max_bytes`
    /// of messages.
    ///
    /// # Errors
    ///
    /// A message if the file cannot be opened or initialised.
    pub fn open(path: &Path, max_bytes: u64) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS queue_v1 (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 enqueued INTEGER NOT NULL,
                 message TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        let (count, bytes): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(message AS BLOB))), 0) FROM queue_v1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| db_err(&e))?;
        Ok(Self {
            inner: Mutex::new(Inner {
                conn,
                count: count.unsigned_abs(),
                bytes: bytes.unsigned_abs(),
            }),
            max_bytes,
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends `message`, dropping the oldest messages if the queue would
    /// exceed its size. A message larger than the whole queue is dropped
    /// itself.
    ///
    /// # Errors
    ///
    /// A message if the write fails.
    pub fn push(&self, message: &str, now_micros: i64) -> Result<Dropped, String> {
        self.push_many(&[message], now_micros)
    }

    /// Appends `messages` in order, in one transaction (one disk sync),
    /// dropping the oldest messages as [`Self::push`] does. Nothing is
    /// appended if the write fails.
    ///
    /// # Errors
    ///
    /// A message if the write fails.
    pub fn push_many(&self, messages: &[&str], now_micros: i64) -> Result<Dropped, String> {
        let mut dropped = Dropped::default();
        let mut inner = self.lock();
        let (mut count, mut bytes) = (inner.count, inner.bytes);
        let tx = inner.conn.transaction().map_err(|e| db_err(&e))?;
        for message in messages {
            let size = message.len() as u64;
            if size > self.max_bytes {
                dropped.by_size += 1;
                continue;
            }
            while bytes + size > self.max_bytes && count > 0 {
                let removed: Option<i64> = tx
                    .query_row(
                        "DELETE FROM queue_v1 WHERE id = (SELECT MIN(id) FROM queue_v1)
                         RETURNING LENGTH(CAST(message AS BLOB))",
                        [],
                        |r| r.get(0),
                    )
                    .map(Some)
                    .or_else(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        e => Err(db_err(&e)),
                    })?;
                let Some(len) = removed else { break };
                count -= 1;
                bytes = bytes.saturating_sub(len.unsigned_abs());
                dropped.by_size += 1;
            }
            tx.execute(
                "INSERT INTO queue_v1 (enqueued, message) VALUES (?1, ?2)",
                params![now_micros, message],
            )
            .map_err(|e| db_err(&e))?;
            count += 1;
            bytes += size;
        }
        tx.commit().map_err(|e| db_err(&e))?;
        (inner.count, inner.bytes) = (count, bytes);
        Ok(dropped)
    }

    /// Drops messages queued before `cutoff_micros`.
    ///
    /// # Errors
    ///
    /// A message if the delete fails.
    pub fn prune(&self, cutoff_micros: i64) -> Result<Dropped, String> {
        let mut inner = self.lock();
        let (n, bytes): (i64, i64) = inner
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(message AS BLOB))), 0)
                 FROM queue_v1 WHERE enqueued < ?1",
                params![cutoff_micros],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| db_err(&e))?;
        if n == 0 {
            return Ok(Dropped::default());
        }
        inner
            .conn
            .execute(
                "DELETE FROM queue_v1 WHERE enqueued < ?1",
                params![cutoff_micros],
            )
            .map_err(|e| db_err(&e))?;
        inner.count = inner.count.saturating_sub(n.unsigned_abs());
        inner.bytes = inner.bytes.saturating_sub(bytes.unsigned_abs());
        Ok(Dropped {
            by_age: n.unsigned_abs(),
            by_size: 0,
        })
    }

    /// The oldest `limit` messages, oldest first.
    ///
    /// # Errors
    ///
    /// A message if the read fails.
    pub fn peek(&self, limit: usize) -> Result<Vec<Queued>, String> {
        let inner = self.lock();
        let mut stmt = inner
            .conn
            .prepare_cached("SELECT id, enqueued, message FROM queue_v1 ORDER BY id LIMIT ?1")
            .map_err(|e| db_err(&e))?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![limit], |r| {
                Ok(Queued {
                    id: r.get(0)?,
                    enqueued_micros: r.get(1)?,
                    message: r.get(2)?,
                })
            })
            .map_err(|e| db_err(&e))?;
        rows.collect::<Result<_, _>>().map_err(|e| db_err(&e))
    }

    /// Removes every message up to and including `id`, after delivery.
    ///
    /// # Errors
    ///
    /// A message if the delete fails.
    pub fn ack(&self, id: i64) -> Result<(), String> {
        let mut inner = self.lock();
        let (n, bytes): (i64, i64) = inner
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(message AS BLOB))), 0)
                 FROM queue_v1 WHERE id <= ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| db_err(&e))?;
        inner
            .conn
            .execute("DELETE FROM queue_v1 WHERE id <= ?1", params![id])
            .map_err(|e| db_err(&e))?;
        inner.count = inner.count.saturating_sub(n.unsigned_abs());
        inner.bytes = inner.bytes.saturating_sub(bytes.unsigned_abs());
        Ok(())
    }

    /// The number of queued messages and their total size in bytes.
    #[must_use]
    pub fn len(&self) -> (u64, u64) {
        let inner = self.lock();
        (inner.count, inner.bytes)
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len().0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "palisade-syslog-queue-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("q.sqlite")
    }

    #[test]
    fn fifo_ack_and_reopen() {
        let path = temp("fifo");
        let q = Queue::open(&path, 1 << 20).unwrap();
        for i in 0..5 {
            q.push(&format!("m{i}"), i).unwrap();
        }
        assert_eq!(q.len(), (5, 10));
        let first = q.peek(2).unwrap();
        assert_eq!(
            first.iter().map(|m| m.message.as_str()).collect::<Vec<_>>(),
            ["m0", "m1"]
        );
        q.ack(first[1].id).unwrap();
        assert_eq!(q.len(), (3, 6));
        drop(q);
        let q = Queue::open(&path, 1 << 20).unwrap();
        assert_eq!(q.len(), (3, 6));
        assert_eq!(q.peek(10).unwrap()[0].message, "m2");
    }

    #[test]
    fn size_bound_drops_oldest() {
        let q = Queue::open(&temp("size"), 10).unwrap();
        assert_eq!(q.push("aaaa", 0).unwrap(), Dropped::default());
        assert_eq!(q.push("bbbb", 1).unwrap(), Dropped::default());
        assert_eq!(q.push("cccc", 2).unwrap().by_size, 1);
        let left: Vec<String> = q.peek(10).unwrap().into_iter().map(|m| m.message).collect();
        assert_eq!(left, ["bbbb", "cccc"]);
        assert_eq!(q.push(&"x".repeat(11), 3).unwrap().by_size, 1);
        assert_eq!(q.len(), (2, 8));
    }

    #[test]
    fn push_many_is_one_ordered_append() {
        let q = Queue::open(&temp("many"), 10).unwrap();
        let d = q
            .push_many(&["aaaa", "bbbb", "cccc", &"x".repeat(11)], 0)
            .unwrap();
        assert_eq!(d.by_size, 2);
        let left: Vec<String> = q.peek(10).unwrap().into_iter().map(|m| m.message).collect();
        assert_eq!(left, ["bbbb", "cccc"]);
        assert_eq!(q.len(), (2, 8));
    }

    #[test]
    fn age_bound_drops_old_messages() {
        let q = Queue::open(&temp("age"), 1 << 20).unwrap();
        q.push("old", 100).unwrap();
        q.push("new", 300).unwrap();
        assert_eq!(q.prune(200).unwrap().by_age, 1);
        assert_eq!(q.prune(200).unwrap().by_age, 0);
        assert_eq!(q.peek(10).unwrap()[0].message, "new");
        assert_eq!(q.len(), (1, 3));
    }
}
