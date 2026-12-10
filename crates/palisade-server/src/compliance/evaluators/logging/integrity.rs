//! Event-store integrity verification (#202, ISM-1815/1985).
//!
//! Each device's events form a hash chain: an event's digest is the
//! SHA-256 of its stored canonical envelope, and the next event's
//! `prev_hash` must equal it. Verification recomputes every digest from the
//! stored envelope, so changing an envelope, a digest, a link or deleting a
//! row is detected at the next run.

use palisade_proto::events::Sha256Hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// One stored event row, as read from the event store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEventRow {
    /// The device's sequence number.
    pub seq: u64,
    /// The stored digest of `envelope`.
    pub digest: [u8; 32],
    /// The stored link to the previous event's digest.
    pub prev_hash: Option<[u8; 32]>,
    /// The stored canonical envelope.
    pub envelope: String,
}

/// What kind of integrity fault was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    /// The stored envelope no longer hashes to the stored digest: the event
    /// was modified after it was stored.
    Modified,
    /// `prev_hash` does not match the previous event's digest.
    BrokenLink,
    /// Sequence numbers are missing: events were deleted or never arrived.
    Gap,
    /// Rows are not in ascending sequence order, or a sequence repeats.
    OutOfOrder,
}

impl FaultKind {
    /// The display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::BrokenLink => "broken link",
            Self::Gap => "sequence gap",
            Self::OutOfOrder => "out of order",
        }
    }
}

/// One integrity fault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFault {
    /// The device.
    pub device_id: String,
    /// The sequence number where the fault was found.
    pub seq: u64,
    /// The kind of fault.
    pub kind: FaultKind,
    /// For gaps, how many sequence numbers are missing.
    pub missing: u64,
}

/// The verification result for one device's chain over a window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainCheck {
    /// The device.
    pub device_id: String,
    /// Rows checked.
    pub checked: u64,
    /// The first sequence number checked.
    pub first_seq: Option<u64>,
    /// The last sequence number checked.
    pub last_seq: Option<u64>,
    /// The digest of the last row, hex encoded.
    pub head_digest: Option<String>,
    /// Every fault found.
    pub faults: Vec<ChainFault>,
}

impl ChainCheck {
    /// Whether the chain verified with no faults.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        self.faults.is_empty()
    }
}

/// The SHA-256 of `envelope`.
#[must_use]
pub fn envelope_digest(envelope: &str) -> [u8; 32] {
    Sha256::digest(envelope.as_bytes()).into()
}

/// Verifies `rows` (one device, ascending `seq`) as a hash chain.
///
/// `anchor` is the digest of the event just before the window, when known,
/// so the first row's link can be checked too. Without it the first row's
/// link is trusted, because its predecessor is outside the window.
#[must_use]
pub fn verify_device_chain(
    device_id: &str,
    anchor: Option<(u64, [u8; 32])>,
    rows: &[StoredEventRow],
) -> ChainCheck {
    let mut check = ChainCheck {
        device_id: device_id.to_owned(),
        ..ChainCheck::default()
    };
    let fault = |seq, kind, missing| ChainFault {
        device_id: device_id.to_owned(),
        seq,
        kind,
        missing,
    };
    let mut prev = anchor;
    for row in rows {
        check.checked = check.checked.saturating_add(1);
        check.first_seq.get_or_insert(row.seq);
        check.last_seq = Some(row.seq);

        if envelope_digest(&row.envelope) != row.digest {
            check.faults.push(fault(row.seq, FaultKind::Modified, 0));
        }
        match prev {
            Some((prev_seq, _)) if row.seq <= prev_seq => {
                check.faults.push(fault(row.seq, FaultKind::OutOfOrder, 0));
            }
            Some((prev_seq, prev_digest)) => {
                let missing = row.seq - prev_seq - 1;
                if missing > 0 {
                    check.faults.push(fault(row.seq, FaultKind::Gap, missing));
                } else if row.prev_hash != Some(prev_digest) {
                    check.faults.push(fault(row.seq, FaultKind::BrokenLink, 0));
                }
            }
            None if row.seq == 0 && row.prev_hash.is_some() => {
                check.faults.push(fault(row.seq, FaultKind::BrokenLink, 0));
            }
            None => {}
        }
        prev = Some((row.seq, row.digest));
    }
    check.head_digest = prev.map(|(_, d)| Sha256Hex::from_bytes(d).to_string());
    check
}

/// The event-store integrity status over an evaluation window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityStatus {
    /// Per-device chain checks. Empty when verification has not run.
    pub chains: Vec<ChainCheck>,
    /// Whether the external anchors (#202) matched the chain heads. `None`
    /// when no anchors are configured.
    pub anchors_verified: Option<bool>,
}

impl IntegrityStatus {
    /// Every fault across all chains.
    pub fn faults(&self) -> impl Iterator<Item = &ChainFault> {
        self.chains.iter().flat_map(|c| c.faults.iter())
    }

    /// Rows checked across all chains.
    #[must_use]
    pub fn checked(&self) -> u64 {
        self.chains
            .iter()
            .fold(0_u64, |n, c| n.saturating_add(c.checked))
    }
}
