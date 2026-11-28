//! Event ingest (#334, #63): `POST /v1/events` on the agent listener.
//!
//! This is the development ingest: it checks each event against the schema
//! and the authenticated device, de-duplicates by `(tenant, host, seq)`,
//! and keeps the events in an [`EventStore`]. The development server keeps
//! them in memory and appends each new one to a JSON-lines file, so a
//! developer can watch the fake agent's events arrive. The production
//! ingest, with the database, chain verification (#202) and the server's
//! `Throttle` answer, is the server's event pipeline (#126).
//!
//! The wire contract is `palisade_proto::comms::ingest`: the handler walks
//! the batch in order and acknowledges the longest prefix whose sequence
//! numbers it could read and that rise strictly. Every item in that prefix
//! is stored, a duplicate, or rejected (invalid, or naming another device),
//! and a rejected item is acknowledged so it cannot block the queue behind
//! it.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::comms::ingest::{
    EventAck, Item, MAX_BATCH_EVENTS, RejectReason, Rejected, read_batch,
};
use palisade_proto::events::{BoundedVec, Event, HostId, TenantId};

/// What storing one event did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// It is new and is now stored.
    New,
    /// An event with the same `(tenant, host, seq)` was stored before.
    Duplicate,
}

/// Where ingested events go. Implementations must make each call atomic.
pub trait EventStore: Send + Sync + std::fmt::Debug {
    /// Stores `event` for `device` of `tenant`, unless its sequence number
    /// is already stored for that device.
    ///
    /// # Errors
    ///
    /// A message if it could not be stored; the batch is acknowledged only
    /// up to the event before it.
    fn store(&self, tenant: TenantId, device: HostId, event: &Event) -> Result<Stored, String>;
}

/// The development event store: in memory, and appended as canonical JSON
/// lines to a file when one is given.
#[derive(Debug, Default)]
pub struct MemoryEvents {
    inner: Mutex<BTreeMap<(TenantId, HostId, u64), Event>>,
    file: Option<PathBuf>,
}

impl MemoryEvents {
    /// A store that also appends every new event to `file`.
    #[must_use]
    pub fn with_file(file: PathBuf) -> Self {
        Self {
            inner: Mutex::default(),
            file: Some(file),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<(TenantId, HostId, u64), Event>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every stored event, by tenant, device and sequence number.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.lock().values().cloned().collect()
    }
}

impl EventStore for MemoryEvents {
    fn store(&self, tenant: TenantId, device: HostId, event: &Event) -> Result<Stored, String> {
        let mut events = self.lock();
        let key = (tenant, device, event.seq);
        if events.contains_key(&key) {
            return Ok(Stored::Duplicate);
        }
        if let Some(path) = &self.file {
            let mut line = event.to_canonical_json().map_err(|e| e.to_string())?;
            line.push('\n');
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut f| f.write_all(line.as_bytes()))
                .map_err(|e| format!("cannot append to {}: {e}", path.display()))?;
        }
        events.insert(key, event.clone());
        Ok(Stored::New)
    }
}

/// Why a whole batch was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchRefusal {
    /// The body is over the limit.
    TooLarge,
    /// The body is not a batch.
    Malformed,
}

/// Ingests a batch body for `device` of `tenant`, and returns the
/// acknowledgement.
///
/// # Errors
///
/// [`BatchRefusal`] when the envelope itself is unusable; nothing is
/// stored then.
pub fn ingest(
    store: &dyn EventStore,
    tenant: TenantId,
    device: HostId,
    body: &[u8],
) -> Result<EventAck, BatchRefusal> {
    let items = read_batch(body).map_err(|e| match e {
        palisade_proto::comms::WireError::TooLarge => BatchRefusal::TooLarge,
        _ => BatchRefusal::Malformed,
    })?;
    let mut ack = EventAck {
        acked_seq: None,
        stored: 0,
        duplicates: 0,
        rejected: BoundedVec::default(),
    };
    let mut rejected = Vec::new();
    for item in &items {
        let Some(seq) = item.seq() else { break };
        if ack.acked_seq.is_some_and(|last| seq <= last) {
            break;
        }
        match item {
            Item::Event(event) if event.tenant_id != tenant || event.host.id != device => {
                tracing::warn!(event = "events.rejected", device = %device.0, seq, reason = "wrong_device", "an event that names another device was refused");
                rejected.push(Rejected {
                    seq,
                    reason: RejectReason::WrongDevice,
                });
            }
            Item::Event(event) => match store.store(tenant, device, event) {
                Ok(Stored::New) => {
                    ack.stored = ack.stored.saturating_add(1);
                    tracing::info!(
                        event = "events.ingested",
                        device = %device.0,
                        seq,
                        event_type = %event.event_type,
                        outcome = ?event.outcome,
                        "event"
                    );
                }
                Ok(Stored::Duplicate) => ack.duplicates = ack.duplicates.saturating_add(1),
                Err(e) => {
                    tracing::error!(error = %e, device = %device.0, seq, "an event could not be stored");
                    break;
                }
            },
            Item::Invalid { .. } | Item::Unreadable => {
                tracing::warn!(event = "events.rejected", device = %device.0, seq, reason = "invalid", "an event that is not valid was refused");
                rejected.push(Rejected {
                    seq,
                    reason: RejectReason::Invalid,
                });
            }
        }
        ack.acked_seq = Some(seq);
    }
    rejected.truncate(MAX_BATCH_EVENTS);
    ack.rejected = BoundedVec::new(rejected).unwrap_or_default();
    Ok(ack)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::str::FromStr;

    use palisade_proto::comms::ingest::write_batch;
    use palisade_proto::events::Uuid7;

    use super::*;

    const ME: &str = "019a0000-0000-7000-8000-000000000001";
    const OTHER: &str = "019a0000-0000-7000-8000-000000000002";
    const TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";

    fn ids() -> (TenantId, HostId) {
        (
            TenantId(Uuid7::from_str(TENANT).unwrap()),
            HostId(Uuid7::from_str(ME).unwrap()),
        )
    }

    fn event(seq: u64, host: &str) -> String {
        let prev = if seq == 0 {
            String::new()
        } else {
            format!(",\"prev_hash\":\"{}\"", "ab".repeat(32))
        };
        format!(
            "{{\"schema_version\":\"1.0.0\",\"event_id\":\"{ME}\",\"event_type\":\"agent.started\",\
             \"category\":\"agent\",\"action\":\"start\",\"outcome\":\"info\",\"severity\":2,\
             \"description\":\"Started.\",\"ts\":\"2026-11-24T03:15:22.123456Z\",\
             \"clock_synced\":true,\"tenant_id\":\"{TENANT}\",\"host\":{{\"id\":\"{host}\"}},\
             \"seq\":{seq}{prev}}}"
        )
    }

    fn batch(events: &[String]) -> Vec<u8> {
        write_batch(events.iter().map(String::as_bytes))
    }

    #[test]
    fn a_batch_is_stored_once_and_acknowledged_to_its_last_event() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME), event(2, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(2));
        assert_eq!((ack.stored, ack.duplicates), (3, 0));
        assert!(ack.rejected.is_empty());
        // Sent again after a lost reply: de-duplicated, still acknowledged.
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(2));
        assert_eq!((ack.stored, ack.duplicates), (0, 3));
        assert_eq!(store.events().len(), 3);
    }

    #[test]
    fn invalid_and_foreign_events_are_acknowledged_but_not_stored() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let broken = event(1, ME).replace("\"category\":\"agent\"", "\"category\":\"process\"");
        let body = batch(&[event(0, ME), broken, event(2, OTHER), event(3, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(3));
        assert_eq!(ack.stored, 2);
        assert_eq!(
            ack.rejected.as_slice(),
            &[
                Rejected {
                    seq: 1,
                    reason: RejectReason::Invalid
                },
                Rejected {
                    seq: 2,
                    reason: RejectReason::WrongDevice
                },
            ]
        );
        assert_eq!(store.events().len(), 2);
    }

    #[test]
    fn the_acknowledgement_stops_at_an_unreadable_or_out_of_order_item() {
        let store = MemoryEvents::default();
        let (tenant, device) = ids();
        let body = write_batch([
            event(0, ME).as_bytes(),
            event(1, ME).as_bytes(),
            b"{\"nope\":true}",
            event(2, ME).as_bytes(),
        ]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(1));
        assert_eq!(store.events().len(), 2);

        let body = batch(&[event(5, ME), event(4, ME)]);
        let ack = ingest(&store, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(5));
        assert_eq!(ack.stored, 1);

        let ack = ingest(&store, tenant, device, b"{\"events\":[]}").unwrap();
        assert_eq!(ack.acked_seq, None);
        assert_eq!(
            ingest(&store, tenant, device, b"nope").unwrap_err(),
            BatchRefusal::Malformed
        );
        let big = vec![b' '; palisade_proto::comms::ingest::MAX_EVENTS_BODY + 1];
        assert_eq!(
            ingest(&store, tenant, device, &big).unwrap_err(),
            BatchRefusal::TooLarge
        );
    }

    #[derive(Debug)]
    struct Failing;

    impl EventStore for Failing {
        fn store(&self, _: TenantId, _: HostId, event: &Event) -> Result<Stored, String> {
            if event.seq >= 1 {
                Err("disk full".into())
            } else {
                Ok(Stored::New)
            }
        }
    }

    #[test]
    fn a_store_failure_ends_the_acknowledged_prefix() {
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME), event(2, ME)]);
        let ack = ingest(&Failing, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, Some(0));
        assert_eq!(ack.stored, 1);
    }

    #[test]
    fn the_file_gets_one_canonical_line_per_new_event() {
        let dir = std::env::temp_dir().join(format!("palisade-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&path);
        let store = MemoryEvents::with_file(path.clone());
        let (tenant, device) = ids();
        let body = batch(&[event(0, ME), event(1, ME)]);
        ingest(&store, tenant, device, &body).unwrap();
        ingest(&store, tenant, device, &body).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(Event::from_json(text.lines().next().unwrap()).is_ok());

        let unwritable = MemoryEvents::with_file(dir.join("missing").join("events.jsonl"));
        let ack = ingest(&unwritable, tenant, device, &body).unwrap();
        assert_eq!(ack.acked_seq, None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
