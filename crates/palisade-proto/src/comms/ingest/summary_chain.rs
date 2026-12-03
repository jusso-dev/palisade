//! Negotiated summary batches. Each row carries a bit mask in v1 field order
//! and the raw JSON values of its present fields. A null value in the
//! prev_hash slot references the SHA-256 of the preceding reconstructed row.
//! Each batch stands alone, including retries starting mid-segment.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::{MAX_BATCH_EVENTS, MAX_EVENTS_BODY, write_batch};
use crate::comms::WireError;
use crate::events::{BoundedVec, Sha256Hex};
use crate::secrets::sha256_hex;

/// Check-in response header (also gRPC metadata).
pub const HEADER: &str = "palisade-summary-format";
/// Version of the batch representation advertised by an authenticated server.
pub const VERSION: &str = "chain-v1";
pub(super) const PREFIX: &[u8] = br#"{"chain_v1":["#;
// Fixed wire order. New or differently ordered envelope fields use the literal format.
const FIELDS: [&str; 42] = [
    "schema_version",
    "event_id",
    "event_type",
    "category",
    "action",
    "outcome",
    "severity",
    "mode",
    "description",
    "ts",
    "ts_agent_monotonic",
    "clock_synced",
    "clock_skew_ms",
    "tenant_id",
    "host",
    "user",
    "policy",
    "seq",
    "prev_hash",
    "labels",
    "source",
    "process",
    "file",
    "script",
    "native",
    "agent",
    "network",
    "device",
    "registry",
    "elevation",
    "approval",
    "admin",
    "identity",
    "audit_policy",
    "restriction",
    "probe",
    "fim",
    "aggregate",
    "learning",
    "mode_change",
    "time_source",
    "local_ts",
];

/// Encode canonical spool payloads when hash references shrink the batch.
/// The original batch digest binds reconstructed bytes, field order and all
/// literal links, including gaps caused by interleaved priority delivery.
#[must_use]
pub fn encode(events: &[&[u8]]) -> Option<Vec<u8>> {
    if !(2..=MAX_BATCH_EVENTS).contains(&events.len()) {
        return None;
    }
    let framing = br#"{"events":[]}"#.len() + events.len() - 1;
    let size = events
        .iter()
        .try_fold(framing, |n, row| n.checked_add(row.len()))?;
    if size > MAX_EVENTS_BODY {
        return None;
    }
    let original = write_batch(events.iter().copied());
    let mut out = PREFIX.to_vec();
    let mut canonical = Vec::new();
    let mut previous = None;
    for (index, &row) in events.iter().enumerate() {
        let fields: BTreeMap<&str, &RawValue> = serde_json::from_slice(row).ok()?;
        let mut mask = 0_u64;
        let mut values = Vec::with_capacity(fields.len());
        for (bit, key) in FIELDS.iter().enumerate() {
            let Some(value) = fields.get(key) else {
                continue;
            };
            mask |= 1 << bit;
            let raw = value.get();
            let is_link = *key == "prev_hash"
                && previous.is_some_and(|prior: Sha256Hex| {
                    raw.strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .is_some_and(|literal| literal == prior.to_string())
                });
            values.push(if is_link { "null" } else { raw });
        }
        // Prove this layout preserves the stored bytes even for older schemas,
        // unknown fields, noncanonical spellings or a differently ordered object.
        canonical.clear();
        append_row(&mut canonical, mask, values.iter().copied(), previous).ok()?;
        if row != canonical {
            return None;
        }
        previous = Some(sha256_hex(row));
        if index != 0 {
            out.push(b',');
        }
        out.extend_from_slice(format!("[{mask},[").as_bytes());
        for (i, value) in values.iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            out.extend_from_slice(value.as_bytes());
        }
        out.extend_from_slice(b"]]");
    }
    out.extend_from_slice(
        format!(
            r#"],"sha256":"{}"}}"#,
            STANDARD_NO_PAD.encode(sha256_hex(&original).as_bytes())
        )
        .as_bytes(),
    );
    (out.len() < original.len()).then_some(out)
}

fn append_row<'a>(
    out: &mut Vec<u8>,
    mask: u64,
    mut values: impl ExactSizeIterator<Item = &'a str>,
    previous: Option<Sha256Hex>,
) -> Result<(), WireError> {
    if mask >> FIELDS.len() != 0 || mask.count_ones() as usize != values.len() {
        return Err(WireError::Malformed);
    }
    // Include an empty row and the batch close.
    if out.len() + 4 > MAX_EVENTS_BODY {
        return Err(WireError::TooLarge);
    }
    out.push(b'{');
    for (bit, key) in FIELDS.iter().enumerate() {
        if mask & (1 << bit) == 0 {
            continue;
        }
        let value = values.next().ok_or(WireError::Malformed)?;
        let link = *key == "prev_hash" && value == "null";
        let value_len = if link { 66 } else { value.len() };
        // Include quotes and colon, the row delimiter, and the outer close.
        if out.len() + key.len() + value_len + 6 > MAX_EVENTS_BODY {
            return Err(WireError::TooLarge);
        }
        out.push(b'"');
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(b"\":");
        if link {
            let digest = previous.ok_or(WireError::Malformed)?;
            out.extend_from_slice(format!(r#""{digest}""#).as_bytes());
        } else {
            out.extend_from_slice(value.as_bytes());
        }
        if values.len() > 0 {
            out.push(b',');
        }
    }
    out.push(b'}');
    Ok(())
}

type Values<'a> = BoundedVec<&'a RawValue, { FIELDS.len() }>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch<'a> {
    #[serde(borrow)]
    chain_v1: BoundedVec<(u64, Values<'a>), MAX_BATCH_EVENTS>,
    sha256: &'a str,
}

/// Recover the original batch for the normal ingestion and acknowledgement path.
///
/// # Errors
///
/// Rejects invalid references, digest mismatches and oversized expanded bodies.
pub fn expand(body: &[u8]) -> Result<Vec<u8>, WireError> {
    if body.len() > MAX_EVENTS_BODY {
        return Err(WireError::TooLarge);
    }
    let batch: Batch<'_> = serde_json::from_slice(body).map_err(|_| WireError::Malformed)?;
    let mut out = br#"{"events":["#.to_vec();
    let mut prior = None;
    for (mask, values) in batch.chain_v1.iter() {
        if prior.is_some() {
            out.push(b',');
        }
        let start = out.len();
        append_row(&mut out, *mask, values.iter().map(|v| v.get()), prior)?;
        prior = Some(sha256_hex(out.get(start..).ok_or(WireError::Malformed)?));
    }
    out.extend_from_slice(b"]}");
    if STANDARD_NO_PAD.encode(sha256_hex(&out).as_bytes()) != batch.sha256 {
        return Err(WireError::Malformed);
    }
    Ok(out)
}
