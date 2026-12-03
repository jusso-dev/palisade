//! Event upload (#63, #62): `POST /v1/events` over mTLS.

pub mod summary_chain;

use serde::{Deserialize, Serialize};

use crate::events::{BoundedVec, Event};

/// The event upload endpoint (POST, mTLS).
pub const PATH_EVENTS: &str = "/v1/events";
/// The most events in one batch (#63: batches of up to 1,000 events).
pub const MAX_BATCH_EVENTS: usize = 1000;
/// The largest batch body, in bytes.
pub const MAX_EVENTS_BODY: usize = 4 << 20;
/// The largest acknowledgement body the agent reads, in bytes.
pub const MAX_ACK_BODY: usize = 128 * 1024;

/// Why the server did not store an event it acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Not an event of a schema version the server reads, or an event that breaks a schema rule ([`Event::validate`]).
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
    /// The last sequence number of the batch's handled prefix: every event up to and including it is stored, was already stored, or is listed in `rejected`.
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

/// Reads a batch body: the envelope must be well-formed with at most [`MAX_BATCH_EVENTS`] items, then each item is read and validated on its own.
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
    if let Some(items) = try_read_batch_fast(body) {
        return Ok(items);
    }
    let raw: RawBatch = serde_json::from_slice(body).map_err(|_| super::WireError::Malformed)?;
    Ok(raw.events.iter().map(read_item).collect())
}

/// Zero-DOM single-pass reader for standard `{"events":[...]}` UTF-8 payloads.
fn try_read_batch_fast(body: &[u8]) -> Option<Vec<Item>> {
    let text = core::str::from_utf8(body).ok()?.trim();
    let rest = text.strip_prefix('{')?.trim_start();
    let rest = rest.strip_prefix("\"events\"")?.trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('[')?.trim_start();
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut items = Vec::new();
    if bytes.get(i) == Some(&b']') {
        i += 1;
    } else {
        loop {
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            if bytes.get(i) != Some(&b'{') {
                return None;
            }
            let start = i;
            let mut depth = 0usize;
            let mut in_str = false;
            let mut escape = false;
            while let Some(&b) = bytes.get(i) {
                if in_str {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            if depth != 0 || items.len() >= MAX_BATCH_EVENTS {
                return None;
            }
            let slice = rest.get(start..i)?;
            items.push(read_item_str(slice)?);
            while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                i += 1;
            }
            match bytes.get(i) {
                Some(b',') => i += 1,
                Some(b']') => {
                    i += 1;
                    break;
                }
                _ => return None,
            }
        }
    }
    let tail = rest.get(i..)?.trim();
    if tail != "}" {
        return None;
    }
    Some(items)
}

fn read_item_str(text: &str) -> Option<Item> {
    if let Ok(event) = Event::from_json(text) {
        return Some(if event.validate().is_ok() {
            Item::Event(Box::new(event))
        } else {
            Item::Invalid { seq: event.seq }
        });
    }
    #[derive(Deserialize)]
    struct SeqOnly {
        seq: Option<serde_json::Value>,
    }
    // Validate JSON syntax strictly; malformed JSON returns `None` so caller
    // falls back to `RawBatch` and yields `WireError::Malformed`.
    let peek: SeqOnly = serde_json::from_str(text).ok()?;
    Some(match peek.seq.and_then(|v| v.as_u64()) {
        Some(seq) => Item::Invalid { seq },
        None => Item::Unreadable,
    })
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
