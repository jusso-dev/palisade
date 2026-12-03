//! Event upload (#63, #62): `POST /v1/events` over mTLS.
//!
//! The agent sends a batch of canonical events ([`crate::events::Event`]),
//! all of one upload class, in ascending sequence order:
//!
//! ```text
//! {"events":[<event>,<event>,...]}
//! ```
//!
//! Each `<event>` is the event's canonical JSON exactly as the agent
//! chained it. [`write_batch`] copies those bytes from the spool. A server
//! advertising [`summary_chain::VERSION`] also accepts compact Summary batches.
//! The receiver reconstructs the complete canonical body and checks its digest
//! before passing any item to ingestion.
//!
//! The server reads the batch item by item ([`read_batch`]), so one bad
//! event does not hide the rest. It walks the batch in order and stops at
//! the first item whose sequence number cannot be read or is not above the
//! one before it. Every item before that point is either stored (or was
//! already stored: the server de-duplicates by `(host, seq)`), or
//! rejected with a [`RejectReason`]; the [`EventAck`] names the last of
//! them in `acked_seq`. The agent drops everything up to `acked_seq` from
//! its spool and sends the rest again later (at-least-once).
//!
//! A rejected event is acknowledged, not stored. Holding it back would
//! block every event behind it forever, and it cannot become valid by
//! being sent again: the agent built it wrongly, or it names another
//! device. The server logs every rejection, and the gap it leaves in the
//! sequence is visible to the chain verifier (#202).
//!
//! The device and tenant come from the client certificate (ADR 0016), never
//! from the body: an event whose `host.id` or `tenant_id` is not the
//! authenticated device's is rejected as [`RejectReason::WrongDevice`].

pub mod summary_chain;

use serde::{Deserialize, Serialize};

use crate::events::{BoundedVec, Event};

/// The event upload endpoint (POST, mTLS).
pub const PATH_EVENTS: &str = "/v1/events";
/// The most events in one batch (#63: batches of up to 1,000 events).
pub const MAX_BATCH_EVENTS: usize = 1000;
/// The largest batch body, in bytes. The agent's batches carry up to 1 MiB
/// of event payload (#63); this leaves room for one larger event alone.
pub const MAX_EVENTS_BODY: usize = 4 << 20;
/// The largest acknowledgement body the agent reads, in bytes.
pub const MAX_ACK_BODY: usize = 128 * 1024;

/// Why the server did not store an event it acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Not an event of a schema version the server reads, or an event
    /// that breaks a schema rule ([`Event::validate`]).
    Invalid,
    /// `host.id` or `tenant_id` is not the authenticated device's.
    WrongDevice,
}

/// One rejected event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejected {
    /// Its sequence number.
    pub seq: u64,
    /// Why.
    pub reason: RejectReason,
}

/// The reply to an event batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventAck {
    /// The last sequence number of the batch's handled prefix: every event
    /// up to and including it is stored, was already stored, or is listed
    /// in `rejected`. `None` when not even the first event was handled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acked_seq: Option<u64>,
    /// Events newly stored.
    pub stored: u32,
    /// Events already stored before this batch.
    pub duplicates: u32,
    /// Events acknowledged but not stored.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub rejected: BoundedVec<Rejected, MAX_BATCH_EVENTS>,
}

/// Writes a batch body from events already in canonical JSON, in order.
/// The events are copied as they are: the caller vouches that each is one
/// JSON object.
#[must_use]
pub fn write_batch<'a>(events: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut body = b"{\"events\":[".to_vec();
    for (i, event) in events.into_iter().enumerate() {
        if i > 0 {
            body.push(b',');
        }
        body.extend_from_slice(event);
    }
    body.extend_from_slice(b"]}");
    body
}

/// One item of a batch as the server reads it.
#[derive(Debug)]
pub enum Item {
    /// A parsed event that passed [`Event::validate`].
    Event(Box<Event>),
    /// The item names a sequence number, but is not a valid event.
    Invalid {
        /// Its `seq`.
        seq: u64,
    },
    /// Not even a sequence number could be read: the batch stops here.
    Unreadable,
}

impl Item {
    /// The item's sequence number, if it has one.
    #[must_use]
    pub fn seq(&self) -> Option<u64> {
        match self {
            Self::Event(e) => Some(e.seq),
            Self::Invalid { seq } => Some(*seq),
            Self::Unreadable => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBatch {
    events: BoundedVec<serde_json::Value, MAX_BATCH_EVENTS>,
}

/// Reads a batch body: the envelope must be well-formed with at most
/// [`MAX_BATCH_EVENTS`] items, then each item is read and validated on its
/// own.
///
/// # Errors
///
/// [`super::WireError::TooLarge`] for a body over [`MAX_EVENTS_BODY`], and
/// [`super::WireError::Malformed`] if the envelope is not a batch.
pub fn read_batch(body: &[u8]) -> Result<Vec<Item>, super::WireError> {
    if body.len() > MAX_EVENTS_BODY {
        return Err(super::WireError::TooLarge);
    }
    let expanded;
    let body = if body.starts_with(summary_chain::PREFIX) {
        expanded = summary_chain::expand(body)?;
        &expanded
    } else {
        body
    };
    let raw: RawBatch = serde_json::from_slice(body).map_err(|_| super::WireError::Malformed)?;
    Ok(raw.events.iter().map(read_item).collect())
}

fn read_item(value: &serde_json::Value) -> Item {
    let Some(seq) = value.get("seq").and_then(serde_json::Value::as_u64) else {
        return Item::Unreadable;
    };
    // `from_json` checks the schema version first, then the fields.
    let event = serde_json::to_string(value)
        .ok()
        .and_then(|text| Event::from_json(&text).ok());
    match event {
        Some(event) if event.validate().is_ok() => Item::Event(Box::new(event)),
        _ => Item::Invalid { seq },
    }
}
