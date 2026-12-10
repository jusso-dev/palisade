//! Providers that answer from data the server holds: imported hash lists
//! (`local_list`), a known-software reference set (`known_good_set`), and
//! the tenant's own fleet prevalence (`fleet_prevalence`).
//!
//! Lists are pinned: an import gives the SHA-256 of the exact bytes it
//! expects, and a list whose bytes do not match is refused, whether it came
//! from a file or a URL sync.

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{
    FileHash, HashKind, Prevalence, ProviderError, ProviderId, ProviderKind, RateLimit,
    ReputationProvider, Status, Verdict,
};
use crate::apps::Evidence;

/// The largest list accepted, in bytes.
pub const MAX_LIST_BYTES: usize = 256 * 1024 * 1024;

/// A list's format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListFormat {
    /// `sha256,status[,threat name]` lines; `#` starts a comment, and a
    /// header line starting `sha256` is skipped.
    Csv,
    /// `[{"sha256": "…", "status": "…", "threat_name": "…"}]`.
    Json,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonItem {
    sha256: String,
    status: String,
    #[serde(default)]
    threat_name: Option<String>,
}

/// One list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListEntry {
    /// The status.
    pub status: Status,
    /// The threat name, for known-bad entries.
    pub threat_name: Option<String>,
}

fn pinned(bytes: &[u8], pin: &Sha256Hex) -> Result<(), String> {
    if bytes.len() > MAX_LIST_BYTES {
        return Err("the list is larger than the limit".into());
    }
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    if Sha256Hex::from_bytes(digest) == *pin {
        Ok(())
    } else {
        Err("the list does not match its pinned SHA-256".into())
    }
}

/// Reads a pinned list.
///
/// # Errors
///
/// The bytes do not match `pin`, or a line or item cannot be read (its
/// number is given).
pub fn parse_list(
    bytes: &[u8],
    pin: &Sha256Hex,
    format: ListFormat,
) -> Result<BTreeMap<Sha256Hex, ListEntry>, String> {
    pinned(bytes, pin)?;
    let text = std::str::from_utf8(bytes).map_err(|_| "the list is not UTF-8".to_owned())?;
    let mut out = BTreeMap::new();
    let mut add = |n: usize, h: &str, s: &str, t: Option<&str>| -> Result<(), String> {
        let hash: Sha256Hex = h
            .trim()
            .to_ascii_lowercase()
            .parse()
            .map_err(|_| format!("entry {n}: not a SHA-256"))?;
        let status = Status::parse(s).ok_or_else(|| format!("entry {n}: unknown status {s:?}"))?;
        let threat_name = t
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| t.chars().filter(|c| !c.is_control()).take(256).collect());
        out.insert(
            hash,
            ListEntry {
                status,
                threat_name,
            },
        );
        Ok(())
    };
    match format {
        ListFormat::Csv => {
            for (i, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty()
                    || line.starts_with('#')
                    || (i == 0 && line.starts_with("sha256"))
                {
                    continue;
                }
                let mut f = line.splitn(3, ',');
                let (Some(h), Some(s)) = (f.next(), f.next()) else {
                    return Err(format!("entry {}: expected sha256,status", i + 1));
                };
                add(i + 1, h, s, f.next())?;
            }
        }
        ListFormat::Json => {
            let items: Vec<JsonItem> =
                serde_json::from_str(text).map_err(|e| format!("not a JSON list: {e}"))?;
            for (i, it) in items.iter().enumerate() {
                add(i + 1, &it.sha256, &it.status, it.threat_name.as_deref())?;
            }
        }
    }
    Ok(out)
}

/// `local_list`: imported known-bad and known-good hash lists.
pub struct LocalList {
    id: ProviderId,
    entries: BTreeMap<Sha256Hex, ListEntry>,
    confidence: u8,
}

impl LocalList {
    /// A provider over parsed entries. Its answers are as sure as the
    /// administrator who imported them says (`confidence`, at most 100).
    #[must_use]
    pub fn new(id: ProviderId, entries: BTreeMap<Sha256Hex, ListEntry>, confidence: u8) -> Self {
        Self {
            id,
            entries,
            confidence: confidence.min(100),
        }
    }
}

impl ReputationProvider for LocalList {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::LocalList
    }
    fn supports(&self, kind: HashKind) -> bool {
        kind == HashKind::Sha256
    }
    fn rate_limit(&self) -> RateLimit {
        RateLimit::UNLIMITED
    }
    fn public(&self) -> bool {
        false
    }
    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        Ok(hashes
            .iter()
            .map(|h| match self.entries.get(&h.sha256) {
                Some(e) => {
                    let mut v =
                        Verdict::new(self.id.clone(), h.sha256, e.status, self.confidence, now);
                    v.threat_names.extend(e.threat_name.clone());
                    v
                }
                None => Verdict::new(
                    self.id.clone(),
                    h.sha256,
                    Status::Unknown,
                    self.confidence,
                    now,
                ),
            })
            .collect())
    }
}

/// The confidence of a known-good set match: low, because known software is
/// not the same as safe software.
pub const KNOWN_GOOD_CONFIDENCE: u8 = 30;

/// `known_good_set`: a reference set of known software hashes. A match is
/// `clean` with [`KNOWN_GOOD_CONFIDENCE`]; anything else is left out.
pub struct KnownGoodSet {
    id: ProviderId,
    hashes: BTreeSet<Sha256Hex>,
}

impl KnownGoodSet {
    /// Reads a pinned set: one SHA-256 per line, `#` comments, and an
    /// optional CSV header line starting `sha256` (only the first column is
    /// read).
    ///
    /// # Errors
    ///
    /// The bytes do not match `pin`, or a line is not a SHA-256.
    pub fn import(id: ProviderId, bytes: &[u8], pin: &Sha256Hex) -> Result<Self, String> {
        pinned(bytes, pin)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "the set is not UTF-8".to_owned())?;
        let mut hashes = BTreeSet::new();
        for (i, line) in text.lines().enumerate() {
            let first = line
                .split(',')
                .next()
                .unwrap_or_default()
                .trim()
                .trim_matches('"');
            if first.is_empty()
                || first.starts_with('#')
                || (i == 0 && first.eq_ignore_ascii_case("sha256"))
            {
                continue;
            }
            let h = first
                .to_ascii_lowercase()
                .parse()
                .map_err(|_| format!("line {}: not a SHA-256", i + 1))?;
            hashes.insert(h);
        }
        Ok(Self { id, hashes })
    }
}

impl ReputationProvider for KnownGoodSet {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::KnownGoodSet
    }
    fn supports(&self, kind: HashKind) -> bool {
        kind == HashKind::Sha256
    }
    fn rate_limit(&self) -> RateLimit {
        RateLimit::UNLIMITED
    }
    fn public(&self) -> bool {
        true
    }
    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        Ok(hashes
            .iter()
            .filter(|h| self.hashes.contains(&h.sha256))
            .map(|h| {
                Verdict::new(
                    self.id.clone(),
                    h.sha256,
                    Status::Clean,
                    KNOWN_GOOD_CONFIDENCE,
                    now,
                )
            })
            .collect())
    }
}

/// `fleet_prevalence`: how many of the tenant's devices reported a file and
/// when it was first seen. It gives no opinion (`unknown`, confidence 0), so
/// it never changes the combined status; it adds prevalence to the view.
pub struct FleetPrevalence {
    id: ProviderId,
    seen: BTreeMap<Sha256Hex, Prevalence>,
}

impl FleetPrevalence {
    /// Prevalence from the tenant's evidence.
    #[must_use]
    pub fn from_evidence(id: ProviderId, evidence: &Evidence) -> Self {
        let seen = evidence
            .sightings
            .iter()
            .map(|(h, s)| {
                let hosts: BTreeSet<_> = s.iter().map(|x| x.device).collect();
                (
                    *h,
                    Prevalence {
                        hosts: u32::try_from(hosts.len()).unwrap_or(u32::MAX),
                        first_seen: s.iter().filter_map(|x| x.first_seen).min(),
                    },
                )
            })
            .collect();
        Self { id, seen }
    }
}

impl ReputationProvider for FleetPrevalence {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn kind(&self) -> ProviderKind {
        ProviderKind::FleetPrevalence
    }
    fn supports(&self, kind: HashKind) -> bool {
        kind == HashKind::Sha256
    }
    fn rate_limit(&self) -> RateLimit {
        RateLimit::UNLIMITED
    }
    fn public(&self) -> bool {
        false
    }
    fn lookup(&self, hashes: &[FileHash], now: Timestamp) -> Result<Vec<Verdict>, ProviderError> {
        Ok(hashes
            .iter()
            .filter_map(|h| {
                let p = self.seen.get(&h.sha256)?;
                let mut v = Verdict::new(self.id.clone(), h.sha256, Status::Unknown, 0, now);
                v.prevalence = Some(*p);
                v.first_seen = p.first_seen;
                Some(v)
            })
            .collect())
    }
}
