//! Licence seats and licence keys for catalogue items (#145).
//!
//! [`SeatLedger`] assigns seats under one lock, so a check and the
//! assignment that follows it are a single step: with one seat left and
//! two installs racing, exactly one gets the seat and the other is told
//! there are no licences ([`SeatOutcome::NoneAvailable`]) and can request
//! one. Seats unused for longer than an item's
//! `reclaim_after_days_unused` can be reclaimed.
//!
//! [`KeyVault`] seals licence keys with AES-256-GCM, bound to the tenant
//! and item, so a sealed key moved to another item or tenant does not
//! open. Keys are only ever returned through [`KeyVault::open`], to a
//! caller holding `catalogue.licence.view_key` or to the user after a
//! successful install, and are wiped from memory after use.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::model::SeatAssignment;

/// Seconds in a day.
const DAY_SECS: i64 = 86_400;

/// Who holds a seat: a device or a user, depending on the item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Assignee(pub String);

impl Assignee {
    /// The seat holder for `assignment`.
    #[must_use]
    pub fn for_install(assignment: SeatAssignment, device_id: &str, user_id: &str) -> Self {
        match assignment {
            SeatAssignment::PerDevice => Self(format!("device:{device_id}")),
            SeatAssignment::PerUser => Self(format!("user:{user_id}")),
        }
    }
}

/// One assigned seat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seat {
    /// Holder.
    pub assignee: Assignee,
    /// When the seat was assigned (Unix seconds).
    pub assigned_at: i64,
    /// Last execution seen in telemetry (Unix seconds).
    pub last_used: i64,
}

/// The result of asking for a seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatOutcome {
    /// A new seat was assigned.
    Assigned,
    /// The assignee already held a seat.
    AlreadyHeld,
    /// The item has unlimited seats.
    Unlimited,
    /// No seats left: show "No licences available – request".
    NoneAvailable,
}

impl SeatOutcome {
    /// Whether the install may proceed.
    #[must_use]
    pub const fn granted(self) -> bool {
        !matches!(self, Self::NoneAvailable)
    }
}

/// Seat usage for one item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatReport {
    /// Item identifier.
    pub item_id: String,
    /// Total seats; `None` is unlimited.
    pub total: Option<u32>,
    /// Seats in use.
    pub used: u32,
    /// Seats free; `None` is unlimited.
    pub available: Option<u32>,
    /// Current holders.
    pub assignees: Vec<Seat>,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Pool {
    /// `None` for unlimited.
    total: Option<u32>,
    seats: BTreeMap<Assignee, Seat>,
}

/// Seat assignments for every item in one tenant. Every operation holds
/// the ledger lock for its whole check-and-update.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SeatLedger {
    pools: Mutex<BTreeMap<String, Pool>>,
}

fn len_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl SeatLedger {
    /// Sets an item's seat count (`None` for unlimited). Existing seats
    /// are kept even if the new count is lower; no new seat is assigned
    /// until usage drops below it.
    pub fn configure(&self, item_id: &str, total: Option<u32>) {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        pools.entry(item_id.to_owned()).or_default().total = total;
    }

    /// Atomically assigns a seat to `assignee`, or reports that none is
    /// left.
    pub fn try_assign(&self, item_id: &str, assignee: &Assignee, now: i64) -> SeatOutcome {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        let pool = pools.entry(item_id.to_owned()).or_default();
        if let Some(seat) = pool.seats.get_mut(assignee) {
            seat.last_used = seat.last_used.max(now);
            return SeatOutcome::AlreadyHeld;
        }
        let Some(total) = pool.total else {
            return SeatOutcome::Unlimited;
        };
        if len_u32(pool.seats.len()) >= total {
            return SeatOutcome::NoneAvailable;
        }
        pool.seats.insert(
            assignee.clone(),
            Seat {
                assignee: assignee.clone(),
                assigned_at: now,
                last_used: now,
            },
        );
        SeatOutcome::Assigned
    }

    /// Releases `assignee`'s seat (on uninstall). Returns whether one was
    /// held.
    pub fn release(&self, item_id: &str, assignee: &Assignee) -> bool {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        pools
            .get_mut(item_id)
            .is_some_and(|p| p.seats.remove(assignee).is_some())
    }

    /// Whether `assignee` currently holds a seat for `item_id`.
    #[must_use]
    pub fn holds(&self, item_id: &str, assignee: &Assignee) -> bool {
        let pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        pools
            .get(item_id)
            .is_some_and(|p| p.seats.contains_key(assignee))
    }

    /// Records an execution seen in telemetry.
    pub fn touch(&self, item_id: &str, assignee: &Assignee, now: i64) {
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(seat) = pools
            .get_mut(item_id)
            .and_then(|p| p.seats.get_mut(assignee))
        {
            seat.last_used = seat.last_used.max(now);
        }
    }

    /// Reclaims seats unused for more than `days`, returning their
    /// holders.
    pub fn reclaim_unused(&self, item_id: &str, days: u32, now: i64) -> Vec<Assignee> {
        let cutoff = now.saturating_sub(i64::from(days).saturating_mul(DAY_SECS));
        let mut pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pool) = pools.get_mut(item_id) else {
            return Vec::new();
        };
        let stale: Vec<Assignee> = pool
            .seats
            .values()
            .filter(|s| s.last_used < cutoff)
            .map(|s| s.assignee.clone())
            .collect();
        for a in &stale {
            pool.seats.remove(a);
        }
        stale
    }

    /// The seat report for an item.
    #[must_use]
    pub fn report(&self, item_id: &str) -> SeatReport {
        let pools = self.pools.lock().unwrap_or_else(PoisonError::into_inner);
        let (total, seats) = pools
            .get(item_id)
            .map(|p| (p.total, p.seats.values().cloned().collect::<Vec<_>>()))
            .unwrap_or_default();
        let used = len_u32(seats.len());
        SeatReport {
            item_id: item_id.to_owned(),
            total,
            used,
            available: total.map(|t| t.saturating_sub(used)),
            assignees: seats,
        }
    }
}

/// A sealed licence key: nonce and ciphertext, base64url.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SealedKey(String);

impl fmt::Debug for SealedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealedKey([REDACTED])")
    }
}

/// Licence key sealing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// The random generator or AEAD failed.
    Crypto,
    /// The sealed key does not open for this tenant and item.
    Invalid,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Crypto => "licence key encryption failed",
            Self::Invalid => "licence key does not open for this item",
        })
    }
}

impl std::error::Error for KeyError {}

/// Seals and opens licence keys.
pub struct KeyVault {
    key: LessSafeKey,
    raw: Zeroizing<[u8; 32]>,
    rng: SystemRandom,
}

impl Serialize for KeyVault {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::mgmt::tracked::secret_bytes::serialize(&self.raw, serializer)
    }
}

impl<'de> Deserialize<'de> for KeyVault {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: Zeroizing<[u8; 32]> =
            crate::mgmt::tracked::secret_bytes::deserialize(deserializer)?;
        Self::new(&raw).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for KeyVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyVault(<redacted>)")
    }
}

fn aad(tenant: &str, item: &str) -> Vec<u8> {
    format!("palisade-catalogue-licence\0{tenant}\0{item}").into_bytes()
}

impl KeyVault {
    /// A vault with a 256-bit key.
    ///
    /// # Errors
    ///
    /// When the AEAD implementation refuses the key.
    pub fn new(key: &[u8; 32]) -> Result<Self, KeyError> {
        let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| KeyError::Crypto)?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            raw: Zeroizing::new(*key),
            rng: SystemRandom::new(),
        })
    }

    /// A vault with a fresh random key.
    ///
    /// # Errors
    ///
    /// When the system random generator fails.
    pub fn random() -> Result<Self, KeyError> {
        let mut key = Zeroizing::new([0_u8; 32]);
        SystemRandom::new()
            .fill(key.as_mut())
            .map_err(|_| KeyError::Crypto)?;
        Self::new(&key)
    }

    /// Seals `plaintext` for `tenant` and `item`.
    ///
    /// # Errors
    ///
    /// When the random generator or AEAD fails.
    pub fn seal(&self, tenant: &str, item: &str, plaintext: &str) -> Result<SealedKey, KeyError> {
        let mut nonce = [0_u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| KeyError::Crypto)?;
        let mut buf = Zeroizing::new(plaintext.as_bytes().to_vec());
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(tenant, item)),
                &mut *buf,
            )
            .map_err(|_| KeyError::Crypto)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(SealedKey(URL_SAFE_NO_PAD.encode(out)))
    }

    /// Opens a sealed key for `tenant` and `item`. The plaintext is wiped
    /// when the returned value is dropped.
    ///
    /// # Errors
    ///
    /// [`KeyError::Invalid`] for anything not sealed by this vault for
    /// exactly this tenant and item.
    pub fn open(
        &self,
        tenant: &str,
        item: &str,
        sealed: &SealedKey,
    ) -> Result<Zeroizing<String>, KeyError> {
        let raw = URL_SAFE_NO_PAD
            .decode(&sealed.0)
            .map_err(|_| KeyError::Invalid)?;
        if raw.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(KeyError::Invalid);
        }
        let (n, rest) = raw.split_at(NONCE_LEN);
        let mut nonce = [0_u8; NONCE_LEN];
        nonce.copy_from_slice(n);
        let mut buf = Zeroizing::new(rest.to_vec());
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad(tenant, item)),
                &mut buf,
            )
            .map_err(|_| KeyError::Invalid)?;
        let text = std::str::from_utf8(plain).map_err(|_| KeyError::Invalid)?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

/// A key redacted for display: the last four characters only.
#[must_use]
pub fn redact_key(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    if chars.len() <= 8 {
        return "****".to_owned();
    }
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("****{tail}")
}
