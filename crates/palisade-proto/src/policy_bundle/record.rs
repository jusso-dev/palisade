//! The anti-rollback record and its copies.

use std::fmt;

use palisade_core::Uuid7;

use super::{Scope, Target};
use crate::events::{HostId, TenantId};
use crate::pki::crypto::MacKey;

/// The record format version this module reads and writes.
pub const FORMAT_VERSION: u8 = 1;
const MAC_DOMAIN: &[u8] = b"palisade-policy-record-v1\0";
const TAG_LEN: usize = 32;
const BODY_LEN: usize = 1 + 16 + 1 + 16 + 8 + 1;
/// Length of a sealed copy with no fallback.
pub const SEALED_LEN: usize = BODY_LEN + TAG_LEN;
/// Length of a sealed copy with a fallback.
pub const SEALED_LEN_WITH_FALLBACK: usize = BODY_LEN + 8 + TAG_LEN;

/// The device's record key: 32 bytes that the agent keeps in protected storage (#220).
pub struct RecordKey(MacKey);

impl RecordKey {
    /// A key from its 32 bytes.
    #[must_use]
    pub fn from_bytes(key: &[u8; 32]) -> Self {
        Self(MacKey::new(key))
    }
}

impl fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordKey(..)")
    }
}

/// The anti-rollback record for one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Record {
    target: Target,
    floor: u64,
    fallback: Option<u64>,
}

impl Record {
    /// The record before any bundle was activated: floor 0, no fallback.
    #[must_use]
    pub const fn empty(target: Target) -> Self {
        Self {
            target,
            floor: 0,
            fallback: None,
        }
    }

    /// A record.
    pub const fn new(
        target: Target,
        floor: u64,
        fallback: Option<u64>,
    ) -> Result<Self, RecordError> {
        if let Some(f) = fallback
            && (f == 0 || f >= floor)
        {
            return Err(RecordError::InvalidFallback);
        }
        Ok(Self {
            target,
            floor,
            fallback,
        })
    }

    /// The target.
    #[must_use]
    pub const fn target(&self) -> Target {
        self.target
    }
    /// The highest version made `active`.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.floor
    }
    /// The `previous` version the current `active` directly replaced.
    #[must_use]
    pub const fn fallback(&self) -> Option<u64> {
        self.fallback
    }
    /// The same record without its fallback.
    #[must_use]
    pub const fn without_fallback(self) -> Self {
        Self {
            fallback: None,
            ..self
        }
    }

    /// One sealed copy.
    #[must_use]
    pub fn seal(&self, key: &RecordKey) -> Vec<u8> {
        let mut out = Vec::with_capacity(SEALED_LEN_WITH_FALLBACK);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.target.tenant.0.as_bytes());
        let (code, id) = match self.target.scope {
            Scope::Group(id) => (1u8, id),
            Scope::Device(host) => (2u8, host.0),
        };
        out.push(code);
        out.extend_from_slice(id.as_bytes());
        out.extend_from_slice(&self.floor.to_be_bytes());
        match self.fallback {
            None => out.push(0),
            Some(f) => {
                out.push(1);
                out.extend_from_slice(&f.to_be_bytes());
            }
        }
        out.extend_from_slice(&key.0.tag(&mac_input(&out)));
        out
    }

    /// Reads one sealed copy, checking its tag first.
    pub fn unseal(bytes: &[u8], key: &RecordKey, expected: Target) -> Result<Self, RecordError> {
        if bytes.len() != SEALED_LEN && bytes.len() != SEALED_LEN_WITH_FALLBACK {
            return Err(RecordError::Malformed);
        }
        let (body, tag) = bytes
            .split_at_checked(bytes.len() - TAG_LEN)
            .ok_or(RecordError::Malformed)?;
        if !key.0.verify(&mac_input(body), tag) {
            return Err(RecordError::BadTag);
        }
        let record = decode(body)?;
        (record.target == expected)
            .then_some(record)
            .ok_or(RecordError::WrongTarget)
    }
}

fn mac_input(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(MAC_DOMAIN.len() + body.len());
    m.extend_from_slice(MAC_DOMAIN);
    m.extend_from_slice(body);
    m
}

fn decode(body: &[u8]) -> Result<Record, RecordError> {
    const M: RecordError = RecordError::Malformed;
    let mut r = crate::ByteReader(body);
    if r.u8(M)? != FORMAT_VERSION {
        return Err(M);
    }
    let tenant = TenantId(Uuid7::from_bytes(r.array::<16, _>(M)?).ok_or(M)?);
    let scope_code = r.u8(M)?;
    let id = Uuid7::from_bytes(r.array::<16, _>(M)?).ok_or(M)?;
    let floor = r.u64_be(M)?;
    let fallback = match r.u8(M)? {
        0 => None,
        1 => Some(r.u64_be(M)?),
        _ => return Err(M),
    };
    r.finish(M)?;
    let scope = match scope_code {
        1 => Scope::Group(id),
        2 => Scope::Device(HostId(id)),
        _ => return Err(M),
    };
    Record::new(Target { tenant, scope }, floor, fallback).map_err(|_| M)
}

/// The state of one copy as read from storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyState {
    /// The copy does not exist.
    Missing,
    /// The copy exists but does not unseal.
    Corrupt(RecordError),
    /// The copy unsealed.
    Intact(Record),
}

/// Every copy of the record, read and compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordCopies {
    target: Target,
    copies: Vec<CopyState>,
}

impl RecordCopies {
    /// Unseals each copy (`None` for a copy that does not exist).
    #[must_use]
    pub fn read(copies: &[Option<&[u8]>], key: &RecordKey, target: Target) -> Self {
        let copies = copies
            .iter()
            .map(|c| match c {
                None => CopyState::Missing,
                Some(b) => Record::unseal(b, key, target)
                    .map_or_else(CopyState::Corrupt, CopyState::Intact),
            })
            .collect();
        Self { target, copies }
    }

    /// The target the copies were read for.
    #[must_use]
    pub const fn target(&self) -> Target {
        self.target
    }
    /// Each copy's state, in the order given.
    #[must_use]
    pub fn states(&self) -> &[CopyState] {
        &self.copies
    }

    fn intact(&self) -> impl Iterator<Item = &Record> {
        self.copies.iter().filter_map(|c| match c {
            CopyState::Intact(r) => Some(r),
            _ => None,
        })
    }

    /// The highest floor among intact copies, or 0.
    #[must_use]
    pub fn floor(&self) -> u64 {
        self.intact().map(|r| r.floor).max().unwrap_or(0)
    }

    /// The fallback, only if every intact copy records the same one.
    #[must_use]
    pub fn fallback(&self) -> Option<u64> {
        let mut intact = self.intact();
        let first = intact.next()?.fallback;
        intact
            .all(|r| r.fallback == first)
            .then_some(first)
            .flatten()
    }

    /// The record as read: [`Self::floor`] and [`Self::fallback`].
    #[must_use]
    pub fn record(&self) -> Record {
        Record::new(self.target, self.floor(), self.fallback())
            .unwrap_or_else(|_| Record::empty(self.target))
    }

    /// Whether any copy is missing.
    #[must_use]
    pub fn any_missing(&self) -> bool {
        self.copies.iter().any(|c| matches!(c, CopyState::Missing))
    }
    /// Whether any copy exists but does not unseal.
    #[must_use]
    pub fn any_corrupt(&self) -> bool {
        self.copies
            .iter()
            .any(|c| matches!(c, CopyState::Corrupt(_)))
    }

    /// Whether the intact copies hold different values.
    #[must_use]
    pub fn disagree(&self) -> bool {
        let mut intact = self.intact();
        intact
            .next()
            .is_some_and(|first| intact.any(|r| r != first))
    }

    /// Whether a disagreement is exactly what an interrupted activation leaves (ADR 0007).
    #[must_use]
    pub fn interrupted_activation(&self, active_version: Option<u64>) -> bool {
        if self.any_missing() || self.any_corrupt() || active_version != Some(self.floor()) {
            return false;
        }
        let mut distinct: Vec<&Record> = Vec::new();
        for r in self.intact() {
            if !distinct.contains(&r) {
                distinct.push(r);
            }
        }
        match distinct.as_slice() {
            [a, b] => {
                let key = |r: &Record| (r.floor, r.fallback.is_some());
                let (older, newer) = if key(a) <= key(b) { (a, b) } else { (b, a) };
                older.fallback.is_none()
                    && (older.floor == newer.floor
                        || newer.fallback.is_none_or(|f| f == older.floor))
            }
            _ => false,
        }
    }
}

/// A record or copy is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The fallback is 0 or not below the floor.
    InvalidFallback,
    /// The copy has the wrong length, format version or layout.
    Malformed,
    /// The copy's tag does not verify under this device's key.
    BadTag,
    /// The copy was sealed for another target.
    WrongTarget,
}

crate::impl_display_error!(RecordError {
    Self::InvalidFallback => "the fallback must be from 1 to below the floor",
    Self::Malformed => "the record copy is malformed",
    Self::BadTag => "the record copy's MAC does not verify",
    Self::WrongTarget => "the record copy is for another target",
});
