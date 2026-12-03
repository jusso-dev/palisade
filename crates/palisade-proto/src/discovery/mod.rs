//! Imported and offline discovery sources (#73): evidence about what runs
//! that does not come from a live Palisade agent.
//!
//! Each importer reads one untrusted upload and produces
//! [`DiscoveryItem`]s, one per file event or sighting, labelled with its
//! [`DiscoverySource`]:
//!
//! - [`evtx`]: an exported OS code integrity or rule-collection log
//!   (`.evtx`). Records go through the same decoder, correlator and mapping
//!   files as the agent's live ingestion (#58), so 3076/3077 are paired with
//!   their 3089 signature records by activity ID.
//! - [`csv`]: an endpoint telemetry export, read through a column
//!   [`csv::Profile`]. The built-in profile is the documented column set
//!   (`Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `FileName`,
//!   `FolderPath`, `SHA1`, `SHA256`, `IssuerName`, `IssuerTBSHash`,
//!   `PublisherName`, `PublisherTBSHash`, `AuthenticodeHash`, `PolicyId`,
//!   `PolicyName`). Columns may come in any order; values are strict.
//! - [`osquery`]: osquery results for the `file`, `hash`, `authenticode`,
//!   `processes` and `programs` tables (or joins of them), as the JSON
//!   logger writes them or as an `osqueryi --json` export. osquery is never
//!   part of the agent.
//! - [`scan`]: an offline baseline, the `palisade.offline-scan.v1` file an
//!   air-gapped scan produces.
//! - [`forwarded`]: events forwarded over syslog/CEF/LEEF or HTTP from
//!   external collectors, tagged [`DiscoverySource::Forwarded`].
//!
//! # What an item may claim
//!
//! An item is evidence, not an identity. SHA-1 digests are kept as
//! evidence only and never identify a file (ADR 0008, ADR 0017): an item
//! needs a SHA-256 (flat or Authenticode) to be kept at all. Signer names
//! and TBS hashes are reported as the source wrote them; nothing here
//! checks a signature, so a reader must never treat them as a trusted
//! signer. Every item is `identity_partial` until the server finds the
//! file's own identity in its repository.
//!
//! # Limits
//!
//! Every importer takes [`Limits`]: the upload size (2 GiB by default, as
//! #73 asks), the items kept, and the rejected rows listed (the rest are
//! counted). A row that breaks a rule is rejected with its reason, and the
//! rest of the file is still read. A file that is not of the format at all
//! is an [`ImportError`].

#![forbid(unsafe_code)]

pub mod csv;
pub mod evtx;
pub mod forwarded;
pub mod osquery;
pub mod scan;

use std::fmt;
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::comms::repo::IdentityContent;
use crate::events::{Event, Sha1Hex, Sha256Hex, SourceKind, Timestamp};

/// Label key stamped onto canonical events arriving via forwarded ingest
/// (inbound syslog or HTTP collector endpoints, #73).
pub const FORWARDED_SOURCE_LABEL_KEY: &str = "discovery.source";
/// Label value paired with [`FORWARDED_SOURCE_LABEL_KEY`] for forwarded events.
pub const FORWARDED_SOURCE_LABEL_VALUE: &str = "forwarded";

/// Returns `true` when `event` arrived via forwarded ingest rather than a
/// live Palisade endpoint agent (either explicitly tagged
/// `discovery.source=forwarded` or marked [`SourceKind::ThirdParty`]).
#[must_use]
pub fn is_forwarded_event(event: &Event) -> bool {
    let tagged = event.labels.as_map().iter().any(|(k, v)| {
        k.as_str() == FORWARDED_SOURCE_LABEL_KEY && v.as_str() == FORWARDED_SOURCE_LABEL_VALUE
    });
    let third_party = event
        .source
        .as_ref()
        .is_some_and(|s| s.kind == SourceKind::ThirdParty);
    tagged || third_party
}

/// Where an imported item came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    /// An exported OS event log.
    Evtx,
    /// A CSV telemetry export.
    Csv,
    /// osquery results.
    Osquery,
    /// An offline baseline scan.
    OfflineScan,
    /// Events forwarded over syslog/CEF or HTTP from external collectors.
    Forwarded,
}

impl DiscoverySource {
    /// Every source.
    pub const ALL: [Self; 5] = [
        Self::Evtx,
        Self::Csv,
        Self::Osquery,
        Self::OfflineScan,
        Self::Forwarded,
    ];

    /// The text form, as stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evtx => "evtx",
            Self::Csv => "csv",
            Self::Osquery => "osquery",
            Self::OfflineScan => "offline_scan",
            Self::Forwarded => "forwarded",
        }
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// What the source says happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// It ran or loaded, and was allowed.
    Allowed,
    /// It ran or loaded; an audit-mode policy would have blocked it.
    Audited,
    /// It was blocked.
    Blocked,
    /// It was seen on disk or in an inventory, not run.
    Observed,
}

/// A signer, as the source reported it. Never verified.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedSigner {
    /// The leaf certificate's subject (publisher) name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The issuer name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The leaf certificate's TBS hash, lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_tbs: Option<String>,
    /// The issuer certificate's TBS hash, lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_tbs: Option<String>,
}

impl ReportedSigner {
    /// Whether nothing is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// One imported file event or sighting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryItem {
    /// The source.
    pub source: DiscoverySource,
    /// What happened.
    pub action: Action,
    /// When, if the source says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<Timestamp>,
    /// The device's name, as the source wrote it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The source's own device ID, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// The file's full path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
    /// The Authenticode (signed image) SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<Sha256Hex>,
    /// The file's SHA-1: evidence only, never an identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<Sha1Hex>,
    /// The Authenticode SHA-1: evidence only, never an identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha1: Option<Sha1Hex>,
    /// The leaf signer, as reported.
    #[serde(default, skip_serializing_if = "ReportedSigner::is_empty")]
    pub signer: ReportedSigner,
    /// The OS-native policy that decided, by ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// The OS-native policy that decided, by name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    /// The acting user, by SID or name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The process that ran or loaded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    /// The version resource's product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// The version resource's file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// The version resource's original file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    /// The file's `fileid.v1` identity, from an offline scan. Never
    /// verified: the scan file is not signed yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityContent>,
    /// The source does not carry the file's full identity. The server
    /// clears it when its repository has the file.
    pub identity_partial: bool,
}

impl DiscoveryItem {
    /// An item with only its source and action.
    #[must_use]
    pub const fn new(source: DiscoverySource, action: Action) -> Self {
        Self {
            source,
            action,
            time: None,
            device_name: None,
            device_id: None,
            path: None,
            sha256: None,
            authenticode_sha256: None,
            sha1: None,
            authenticode_sha1: None,
            signer: ReportedSigner {
                publisher: None,
                issuer: None,
                publisher_tbs: None,
                issuer_tbs: None,
            },
            policy_id: None,
            policy_name: None,
            user: None,
            process_path: None,
            product_name: None,
            file_version: None,
            original_file_name: None,
            identity: None,
            identity_partial: true,
        }
    }

    /// The deduplication key: the flat SHA-256, else the Authenticode
    /// SHA-256. Never a SHA-1.
    #[must_use]
    pub fn key(&self) -> Option<Sha256Hex> {
        self.sha256.or(self.authenticode_sha256)
    }
}

/// A software installation record (osquery `programs`), kept with the
/// import for reading: it names no file, so it is not evidence about one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledProgram {
    /// The device's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The program's display name.
    pub name: String,
    /// Its version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its publisher, as registered (free text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Where it is installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
}

/// A row or record that was not imported, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    /// Where: the CSV line, the event record ID, the osquery line or row,
    /// or the scan entry index (all 1-based except record IDs).
    pub at: u64,
    /// Why.
    pub reason: String,
}

/// What an import read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// The items kept.
    pub items: Vec<DiscoveryItem>,
    /// Software records (osquery `programs`).
    pub programs: Vec<InstalledProgram>,
    /// The first [`Limits::max_rejected_listed`] rejected rows.
    pub rejected: Vec<Rejected>,
    /// Every rejected row, listed or not.
    pub rejected_total: u64,
    /// Records that contribute no item, including unrelated events, orphan or duplicate
    /// signature companions, other tables and `removed` results.
    pub skipped: u64,
    /// [`Limits::max_items`] stopped the read: later rows were not read.
    pub truncated: bool,
}

impl Outcome {
    fn reject(&mut self, limits: &Limits, at: u64, reason: impl Into<String>) {
        self.rejected_total = self.rejected_total.saturating_add(1);
        if self.rejected.len() < limits.max_rejected_listed {
            self.rejected.push(Rejected {
                at,
                reason: reason.into(),
            });
        }
    }

    /// Keeps `item`; `false` when [`Limits::max_items`] is reached (and the
    /// outcome is marked truncated).
    fn keep(&mut self, limits: &Limits, item: DiscoveryItem) -> bool {
        if self.items.len() >= limits.max_items {
            self.truncated = true;
            return false;
        }
        self.items.push(item);
        true
    }
}

/// What an import may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest upload, in bytes.
    pub max_bytes: usize,
    /// The most items kept.
    pub max_items: usize,
    /// The most rejected rows listed; the rest are counted.
    pub max_rejected_listed: usize,
}

impl Limits {
    /// 2 GiB (#73's default), a million items, 1,000 rejections listed.
    pub const DEFAULT: Self = Self {
        max_bytes: 2 * 1024 * 1024 * 1024,
        max_items: 1_000_000,
        max_rejected_listed: 1000,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a whole upload was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// Larger than [`Limits::max_bytes`].
    TooLarge(usize),
    /// Not of the format: why.
    Format(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "{n} bytes is larger than the import limit"),
            Self::Format(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ImportError {}

fn check_size(data: &[u8], limits: &Limits) -> Result<(), ImportError> {
    if data.len() > limits.max_bytes {
        return Err(ImportError::TooLarge(data.len()));
    }
    Ok(())
}

/// Reads an untrusted stream up to [`Limits::max_bytes`], failing closed
/// with [`ImportError::TooLarge`] as soon as one extra byte is observed so
/// callers never buffer unbounded uploads in memory.
///
/// # Errors
///
/// [`ImportError::TooLarge`] when the stream yields more than
/// `limits.max_bytes` bytes, or [`ImportError::Format`] on an I/O read error.
pub fn read_bounded<R: Read>(reader: R, limits: &Limits) -> Result<Vec<u8>, ImportError> {
    let cap_u64 = u64::try_from(limits.max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    let mut limited = reader.take(cap_u64);
    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|e| ImportError::Format(format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > limits.max_bytes {
            return Err(ImportError::TooLarge(next_len));
        }
        if let Some(slice) = chunk.get(..n) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

/// The longest path kept, in characters.
pub const MAX_PATH_CHARS: usize = 32_767;
/// The longest name or other short text kept, in characters.
pub const MAX_NAME_CHARS: usize = 256;

/// Trimmed text, `None` when blank.
fn text(raw: &str) -> Option<&str> {
    let t = raw.trim();
    (!t.is_empty()).then_some(t)
}

/// Checks a text value's length and characters.
fn bounded(field: &str, raw: &str, max: usize) -> Result<Option<String>, String> {
    let Some(t) = text(raw) else {
        return Ok(None);
    };
    if t.chars().count() > max {
        return Err(format!("{field} is longer than {max} characters"));
    }
    if t.chars().any(char::is_control) {
        return Err(format!("{field} contains a control character"));
    }
    Ok(Some(t.to_owned()))
}

/// Reads a fixed-length hex digest, either case, no prefix.
fn digest<const N: usize>(field: &str, raw: &str) -> Result<Option<crate::events::Hex<N>>, String> {
    let Some(t) = text(raw) else {
        return Ok(None);
    };
    t.to_ascii_lowercase()
        .parse()
        .map(Some)
        .map_err(|_| format!("{field} is not {} hex digits", N * 2))
}

/// Reads a TBS hash: hex of a SHA-1, SHA-256, SHA-384 or SHA-512 digest.
fn tbs(field: &str, raw: &str) -> Result<Option<String>, String> {
    let Some(t) = text(raw) else {
        return Ok(None);
    };
    if matches!(t.len(), 40 | 64 | 96 | 128) && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(Some(t.to_ascii_lowercase()))
    } else {
        Err(format!(
            "{field} is not the hex of a SHA-1, SHA-256, SHA-384 or SHA-512 digest"
        ))
    }
}

/// Joins a folder and a file name with one backslash.
fn join_path(folder: Option<&str>, name: Option<&str>) -> Option<String> {
    match (folder, name) {
        (Some(f), Some(n)) => {
            let lower_f = f.to_lowercase();
            let lower_n = n.to_lowercase();
            // Some exports put the full path in the folder column already.
            if lower_f.ends_with(&lower_n)
                && lower_f
                    .len()
                    .checked_sub(lower_n.len())
                    .and_then(|i| lower_f.get(..i))
                    .is_some_and(|head| head.ends_with(['\\', '/']))
            {
                return Some(f.to_owned());
            }
            let sep = if f.ends_with(['\\', '/']) { "" } else { "\\" };
            Some(format!("{f}{sep}{n}"))
        }
        (Some(f), None) => Some(f.to_owned()),
        (None, Some(n)) => Some(n.to_owned()),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests;
