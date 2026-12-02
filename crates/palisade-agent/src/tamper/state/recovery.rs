//! Scoped recovery receipts share the tamper lock and protection backend.
//! A separate file keeps the v1 unlock state readable by the previous agent.

use std::io;

use palisade_core::platform::Clock;
use palisade_proto::{
    events::{Sha256Hex, Timestamp},
    pki::unlock::recovery::{RecoveryError, RecoveryScope, verify_grant},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::StateStore;
use crate::{
    policy_cache::{FileSlot, RecordSlot},
    tamper::redeem::Device,
};

const FILE: &str = "recovery-redemptions.sealed";
const PURPOSE: &[u8] = b"palisade-recovery-redemptions-v1";
// Bounded independently of v1 tokens. Even 64 maximum-size JSON entries
// leave room for the protection envelope under FileSlot's 16 KiB read cap.
const MAX_RECEIPTS: usize = 64;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    nonce: [u8; 16],
    payload_hash: Sha256Hex,
    expires: i64,
}

/// Identifies the local journal created for this attempt. Reapplying an old
/// plan must never turn an already consumed nonce into a new rollback.
#[derive(Clone, Copy, Debug)]
pub struct JournalRecovery {
    /// Locally generated when the detached helper first creates the journal.
    pub instance: [u8; 16],
    /// The installed MSI action requires the detached helper's prior receipt.
    pub receipt_required: bool,
}

/// Result of verifying an approval against the current rollback transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryRedemption {
    /// This call durably consumed the nonce.
    Redeemed,
    /// The same verified grant was consumed before this attempt.
    Retry,
}

fn denied(reason: RecoveryError) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

impl StateStore {
    /// Redeems a v2 approval, or verifies it again for interrupted rollback.
    /// Call under the updater's transaction lock, immediately before the
    /// downgrade of an active rollback. Derive `expected` from that journal
    /// and verified packages. A receipt permits retry only while that journal
    /// still requires the operation. Load enrollment at the supplied time.
    /// Every attempt checks the signature, time, exact scope and live revocations.
    ///
    /// # Errors
    /// Refuses unverifiable, revoked or conflicting grants and fails closed on
    /// missing enrollment, unreadable state, exhausted capacity or write failure.
    pub fn redeem_recovery(
        &self,
        text: &str,
        expected: &RecoveryScope,
        clock: &dyn Clock,
        enrolled: impl FnOnce(Timestamp) -> io::Result<Device>,
    ) -> io::Result<RecoveryRedemption> {
        self.check_recovery(text, expected, clock, enrolled, None)
    }

    /// The installed MSI may verify a helper's durable receipt but cannot
    /// initiate redemption. Keep this decision under the same revocation lock.
    pub(crate) fn check_recovery(
        &self,
        text: &str,
        expected: &RecoveryScope,
        clock: &dyn Clock,
        enrolled: impl FnOnce(Timestamp) -> io::Result<Device>,
        journal: Option<JournalRecovery>,
    ) -> io::Result<RecoveryRedemption> {
        let _lock = self.lock_exclusive()?;
        let state = self.load()?;
        let now = Timestamp::from_unix_micros(clock.now_utc().0.max(state.floor))
            .ok_or_else(|| denied(RecoveryError::OutsideWindow))?;
        let device = enrolled(now)?;
        let grant = verify_grant(
            text,
            &device.trust,
            device.tenant,
            device.device,
            expected,
            now.max(device.trust.issued_at()),
        )
        .map_err(denied)?;
        if state.was_revoked(&grant.nonce) || state.was_redeemed(&grant.nonce) {
            return Err(denied(RecoveryError::UnavailableNonce));
        }

        let payload_hash = journal.map_or(grant.payload_hash, |j| {
            Sha256Hex::from_bytes(
                Sha256::new()
                    .chain_update(b"palisade-installed-recovery-receipt-v1")
                    .chain_update(grant.payload_hash.as_bytes())
                    .chain_update(j.instance)
                    .finalize()
                    .into(),
            )
        });
        let slot = FileSlot::new(self.lock.with_file_name(FILE))?;
        let mut receipts: Vec<Receipt> = match slot.read()? {
            None => Vec::new(),
            Some(sealed) => serde_json::from_slice(&self.protector.unprotect(&sealed, PURPOSE)?)?,
        };
        if receipts.len() > MAX_RECEIPTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized recovery receipt list",
            ));
        }
        // Only a persisted trusted floor permits dropping a receipt. Moving
        // the wall clock forward and back must never erase consumption.
        receipts.retain(|r| r.expires > state.floor);
        if let Some(receipt) = receipts.iter().find(|r| r.nonce == grant.nonce) {
            return if receipt.payload_hash == payload_hash {
                Ok(RecoveryRedemption::Retry)
            } else {
                Err(denied(RecoveryError::UnavailableNonce))
            };
        }
        if journal.is_some_and(|j| j.receipt_required) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "missing helper recovery receipt",
            ));
        }
        if receipts.len() == MAX_RECEIPTS {
            return Err(io::Error::other("recovery receipt list is full"));
        }
        receipts.push(Receipt {
            nonce: grant.nonce,
            expires: grant.expires.unix_micros(),
            payload_hash,
        });
        let sealed = self
            .protector
            .protect(&serde_json::to_vec(&receipts)?, PURPOSE)?;
        slot.write(&sealed)?;
        Ok(RecoveryRedemption::Redeemed)
    }
}
