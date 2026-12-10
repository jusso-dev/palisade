//! Golden-image and reference baselines, and drift reports (#77).
//!
//! A [`Baseline`] is a named, versioned, immutable snapshot of file
//! identities: captured from a reference device's inventory (a plain
//! snapshot, or a sealed golden image from #68), or imported from an
//! offline scan (`palisade.offline-scan.v1`, #73). A new capture under the
//! same name is a new version; nothing is ever rewritten.
//!
//! - [`capture`] builds one from an [`Inventory`], with the exclusion
//!   [`Filter`] (user profiles and temporary folders are left out by
//!   default). Paths are normalised with variables ([`normalise_path`]),
//!   so `C:\Windows\System32\x.dll` and `D:\WINDOWS\system32\X.DLL` are
//!   the same entry.
//! - [`drift`] compares a device's or group's inventory with a baseline:
//!   added, changed, missing and moved files, each with its identity and a
//!   severity, the drift metrics, group-consensus baselines, schedules and
//!   threshold alerts.
//! - [`source`] turns a baseline into rule proposals through the normal
//!   recommendation engine (#74) and review (#75). Nothing here allows
//!   anything.
//! - [`store`] keeps baselines, drift definitions and runs, in memory or
//!   in Postgres (migration `0008_baseline.sql`, row-level security).
//! - [`routes`] are the development server's routes.
//!
//! # Imported baselines are weaker
//!
//! An offline scan (#73) is outside the enrolled agent trust boundary. A baseline imported from one
//! carries the offline-scan confidence (60, below the agent's 100), never
//! records a trusted signer, and its proposals are never auto-approvable:
//! [`source`] holds every one of them for review.
//!
//! # Agent inventories are partial today
//!
//! The server learns a device's files from the file repository's
//! observations (#64) and from events. A device uploads an observation
//! only with an identity the repository lacked, so a file another device
//! reported first is missing from the later device's inventory. Every
//! inventory built that way is marked [`Inventory::partial`], and so are
//! baselines and drift results built from one. A full per-device
//! inventory report from the agent is a follow-up.

pub mod assignment;
pub mod drift;
mod live;
pub(crate) mod pdf;
pub mod routes;
pub(crate) mod scheduled;
pub mod signed;
pub mod simulation;
pub mod source;
pub mod store;
pub(crate) mod transfer;

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::discovery::scan::Scan;
use palisade_proto::events::{HostId, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use crate::apps::{FileFacts, FileKind};
use crate::discovery::{self, AGENT_CONFIDENCE};

/// The most entries one baseline holds.
pub const MAX_ENTRIES: usize = 250_000;

/// The longest name, description, uploader, OS or tag kept, in characters.
pub const MAX_TEXT_CHARS: usize = 256;

/// The most tags on a baseline.
pub const MAX_TAGS: usize = 32;

/// Where a baseline came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineSource {
    /// An enrolled device's inventory.
    DeviceSnapshot,
    /// An enrolled device an administrator names as a sealed golden image
    /// (#68 `--seal-image`). The server cannot see the seal yet, so this is
    /// a label on a device snapshot, with the same confidence.
    TemplateImage,
    /// An imported offline scan (#73), always subject to manual review.
    OfflineScan,
}

impl BaselineSource {
    /// The text form, as stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceSnapshot => "device_snapshot",
            Self::TemplateImage => "template_image",
            Self::OfflineScan => "offline_scan",
        }
    }

    /// Reads the text form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [Self::DeviceSnapshot, Self::TemplateImage, Self::OfflineScan]
            .into_iter()
            .find(|v| v.as_str() == s)
    }

    /// Whether an enrolled agent collected it.
    #[must_use]
    pub const fn agent_collected(self) -> bool {
        matches!(self, Self::DeviceSnapshot | Self::TemplateImage)
    }

    /// How far it is trusted, in percent: the agent's for agent-collected
    /// baselines, the offline scan's (#73) for imported ones.
    #[must_use]
    pub const fn confidence(self) -> u8 {
        if self.agent_collected() {
            AGENT_CONFIDENCE
        } else {
            discovery::confidence(palisade_proto::discovery::DiscoverySource::OfflineScan)
        }
    }
}

/// One file of a baseline.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Entry {
    /// The file's SHA-256.
    pub sha256: Sha256Hex,
    /// Its Authenticode SHA-256, when the identity has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<Sha256Hex>,
    /// The path, normalised with variables ([`normalise_path`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The kind of file.
    pub kind: FileKind,
    /// For a script, its language (`power_shell`, `batch`, ...), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_kind: Option<String>,
    /// The trusted signer's publisher. Never set from an import.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// The product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The version-resource `ProductName` when it differs from [`Self::product`]
    /// (including `Some("")` when only the Authenticode signer product was set
    /// and the file has no version-resource `ProductName`), so trust-source rule
    /// compilation matches `Field::MetaProductName` on the live evaluator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_product: Option<String>,
    /// The file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The size in bytes, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Whether the file resides on a fixed local volume (#480).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_volume: Option<bool>,
    /// Whether a non-administrator can write it, when the device said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_writable: Option<bool>,
    /// The masquerade score, 0 to 100.
    #[serde(default)]
    pub masquerade: u8,
}

impl InventoryFile {
    /// A file known only by its hash.
    #[must_use]
    pub fn new(sha256: Sha256Hex) -> Self {
        Self {
            sha256,
            authenticode_sha256: None,
            path: None,
            facts: FileFacts::default(),
            size: None,
            fixed_volume: None,
            user_writable: None,
            executed: false,
            blocked: false,
        }
    }
}

impl Entry {
    /// The PE version-resource ProductName used by the policy evaluator.
    fn resource_product(&self) -> Option<&str> {
        self.version_product
            .as_deref()
            .or(self.product.as_deref())
            .filter(|p| !p.is_empty())
    }

    // Template paths can alias physical copies. Claim a safe location only
    // when every copy attests it. A single observed risk survives aggregation.
    fn merge_location(&mut self, other: &Self) {
        self.fixed_volume = match (self.fixed_volume, other.fixed_volume) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
        self.user_writable = match (self.user_writable, other.user_writable) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
    }

    /// The entry for one inventory file.
    #[must_use]
    pub fn from_file(f: &InventoryFile) -> Self {
        let facts = &f.facts;
        let map_kind = facts.kind.unwrap_or_else(|| {
            f.path
                .as_deref()
                .map_or(FileKind::Other, |p| discovery::kind_from_path(p).0)
        });
        let script_kind = (map_kind == FileKind::Script)
            .then(|| {
                facts.script_kind.clone().or_else(|| {
                    f.path
                        .as_deref()
                        .and_then(|p| discovery::kind_from_path(p).1)
                        .map(str::to_owned)
                })
            })
            .flatten();
        Self {
            sha256: f.sha256,
            authenticode_sha256: f.authenticode_sha256,
            path: f.path.as_deref().map(normalise_path),
            kind: map_kind,
            script_kind,
            signer: facts.publisher.clone(),
            product: facts.product().map(str::to_owned),
            version_product: match (facts.product(), facts.product_name.as_deref()) {
                (Some(p), Some(vp)) if p != vp => Some(vp.to_owned()),
                (Some(_), None) => Some(String::new()),
                _ => None,
            },
            version: facts.file_version.clone(),
            size: f.size,
            fixed_volume: f.fixed_volume,
            user_writable: f.user_writable,
            masquerade: facts.masquerade,
        }
    }
}

/// One file a device holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryFile {
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// Its Authenticode SHA-256.
    pub authenticode_sha256: Option<Sha256Hex>,
    /// The path on the device, as reported.
    pub path: Option<String>,
    /// What its identity says.
    pub facts: FileFacts,
    /// Its size, when known.
    pub size: Option<u64>,
    /// Whether the file resides on a fixed local volume (#480).
    pub fixed_volume: Option<bool>,
    /// Whether a non-administrator can write it.
    pub user_writable: Option<bool>,
    /// It ran or loaded on the device.
    pub executed: bool,
    /// Policy blocked or would-block an execution attempt of this file on the device.
    pub blocked: bool,
}

/// What one device holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    /// The device: enrolled, or virtual for an offline scan.
    pub device: HostId,
    /// Its name.
    pub name: Option<String>,
    /// Its group, when enrolled.
    pub group: Option<Uuid7>,
    /// Its CPU architecture, when known (for example `x64` or `arm64`).
    pub arch: Option<String>,
    /// Its files.
    pub files: Vec<InventoryFile>,
    /// The list is known to be incomplete (see the module docs).
    pub partial: bool,
}

/// The inventory an offline scan describes. Its identities are reported evidence.
/// Every file is unexecuted and any reported signer is untrusted. A scan
/// that was cut short or had entries rejected is partial: the rejected
/// files are on the device but not in the list.
#[must_use]
pub fn scan_inventory(tenant: palisade_proto::events::TenantId, scan: &Scan) -> Inventory {
    let device = discovery::virtual_device(
        tenant,
        palisade_proto::discovery::DiscoverySource::OfflineScan,
        Some(&scan.device.name),
    );
    let files = scan
        .outcome
        .items
        .iter()
        .filter_map(|it| {
            let facts = discovery::facts(it);
            let size = it.identity.as_ref().and_then(|c| identity_extras(c).0);
            Some(InventoryFile {
                sha256: it.sha256?,
                authenticode_sha256: it.authenticode_sha256,
                path: it.path.clone(),
                size,
                fixed_volume: None,
                user_writable: None,
                executed: false,
                blocked: false,
                facts,
            })
        })
        .collect();
    Inventory {
        device,
        name: Some(scan.device.name.clone()),
        group: None,
        arch: scan.device.arch.clone(),
        files,
        partial: scan.partial || scan.outcome.truncated || scan.outcome.rejected_total > 0,
    }
}

/// The variable a path prefix is written as, longest prefix first. Each
/// prefix is matched below the drive root.
const VARIABLES: [(&str, &str); 8] = [
    ("\\windows\\system32", "%system32%"),
    ("\\windows\\syswow64", "%system32%"),
    ("\\windows", "%windir%"),
    ("\\program files (x86)", "%programfiles%"),
    ("\\program files", "%programfiles%"),
    ("\\programdata", "%programdata%"),
    ("\\users\\public", "%public%"),
    ("\\users", ""),
];

/// `rest` below `prefix`, when it is `prefix` or starts with `prefix\`.
fn below<'a>(rest: &'a str, prefix: &str) -> Option<&'a str> {
    let r = rest.strip_prefix(prefix)?;
    (r.is_empty() || r.starts_with('\\')).then_some(r)
}

/// A path as baselines compare it: normalised (`palisade_core::path`),
/// lower case, and with the well-known folders written as variables:
/// `%system32%`, `%windir%`, `%programfiles%`, `%programdata%`,
/// `%public%`, `%temp%`, `%localappdata%`, `%appdata%` and
/// `%userprofile%` (any user's). A path that is not a drive path is only
/// normalised and lowered.
#[must_use]
pub fn normalise_path(raw: &str) -> String {
    let p = palisade_core::path::normalize(raw.trim())
        .as_str()
        .to_lowercase();
    let (Some(drive), Some(rest)) = (p.get(..2), p.get(2..)) else {
        return p;
    };
    if !drive.ends_with(':') || !rest.starts_with('\\') {
        return p;
    }
    for (prefix, var) in VARIABLES {
        let Some(r) = below(rest, prefix) else {
            continue;
        };
        if !var.is_empty() {
            return format!("{var}{r}");
        }
        // `\users` itself is no profile.
        if r.is_empty() {
            return p;
        }
        // Under \users\<name>: the per-user folders. `r` is `\<name>` or
        // `\<name>\...`.
        let user = r.get(1..).unwrap_or_default();
        let after_user = user
            .find('\\')
            .and_then(|i| user.get(i..))
            .unwrap_or_default();
        for (sub, var) in [
            ("\\appdata\\local\\temp", "%temp%"),
            ("\\appdata\\local", "%localappdata%"),
            ("\\appdata\\roaming", "%appdata%"),
        ] {
            if let Some(x) = below(after_user, sub) {
                return format!("{var}{x}");
            }
        }
        return format!("%userprofile%{after_user}");
    }
    p
}

/// What each variable stands for, without a drive, so that ancestry
/// survives the substitution: `%system32%` is under `%windir%`, and every
/// per-user folder is under `%userprofile%` (any user's, `%user%`).
const EXPANSIONS: [(&str, &str); 9] = [
    ("%system32%", "\\windows\\system32"),
    ("%windir%", "\\windows"),
    ("%programfiles%", "\\program files"),
    ("%programdata%", "\\programdata"),
    ("%public%", "\\users\\public"),
    ("%temp%", "\\users\\%user%\\appdata\\local\\temp"),
    ("%localappdata%", "\\users\\%user%\\appdata\\local"),
    ("%appdata%", "\\users\\%user%\\appdata\\roaming"),
    ("%userprofile%", "\\users\\%user%"),
];

/// A normalised path with its variable written out ([`EXPANSIONS`]), or
/// `None` when it starts with none.
fn expand(path: &str) -> Option<String> {
    EXPANSIONS
        .iter()
        .find_map(|(var, folder)| below(path, var).map(|r| format!("{folder}{r}")))
}

/// Whether a normalised `path` is `prefix` or below it. `prefix` is
/// normalised here, and both sides are compared with their variables
/// written out, so `C:\Windows` covers `%system32%\x.dll` and `C:\Users`
/// covers `%appdata%\x.exe`, while `C:\Windowsx` covers neither.
#[must_use]
pub fn path_under(path: &str, prefix: &str) -> bool {
    let prefix = normalise_path(prefix);
    let prefix = prefix.trim_end_matches('\\');
    match (expand(path), expand(prefix)) {
        (Some(p), Some(x)) => below(&p, &x).is_some(),
        (None, None) => below(path, prefix).is_some(),
        // A variable path has lost its drive: a drive prefix covers it by
        // its folders alone.
        (Some(p), None) => prefix
            .get(2..)
            .filter(|_| prefix.get(1..2) == Some(":"))
            .is_some_and(|rest| below(&p, rest).is_some()),
        // A drive path is never under a variable folder: normalising would
        // have written it with the variable.
        (None, Some(_)) => false,
    }
}

/// A normalised path is in a user profile or the shared profile.
#[must_use]
pub fn in_user_profile(path: &str) -> bool {
    [
        "%userprofile%",
        "%appdata%",
        "%localappdata%",
        "%public%",
        "%temp%",
    ]
    .iter()
    .any(|v| below(path, v).is_some())
}

/// A normalised path is in a temporary folder.
#[must_use]
pub fn in_temp(path: &str) -> bool {
    below(path, "%temp%").is_some()
        || below(path, "%windir%\\temp").is_some()
        || path.contains("\\temp\\")
        || path.contains("\\tmp\\")
}

/// A normalised path is under the Windows or program-files folders, and
/// not in a temporary folder there: where only administrators install.
#[must_use]
pub fn in_protected_location(path: &str) -> bool {
    !in_temp(path)
        && ["%windir%", "%system32%", "%programfiles%"]
            .iter()
            .any(|v| below(path, v).is_some())
}

/// Which files a capture keeps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filter {
    /// Leave out user profiles (the default).
    pub exclude_user_profiles: bool,
    /// Leave out temporary folders (the default).
    pub exclude_temp: bool,
    /// Leave out `%programdata%`.
    pub exclude_data: bool,
    /// Keep only these kinds; empty keeps every kind.
    pub kinds: BTreeSet<FileKind>,
    /// Keep only files under one of these paths (normalised like entries);
    /// empty keeps every path.
    pub path_prefixes: Vec<String>,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            exclude_user_profiles: true,
            exclude_temp: true,
            exclude_data: false,
            kinds: BTreeSet::new(),
            path_prefixes: Vec::new(),
        }
    }
}

impl Filter {
    /// Whether the filter keeps `e`.
    #[must_use]
    pub fn keeps(&self, e: &Entry) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&e.kind) {
            return false;
        }
        let Some(p) = e.path.as_deref() else {
            return self.path_prefixes.is_empty();
        };
        if (self.exclude_user_profiles && in_user_profile(p))
            || (self.exclude_temp && in_temp(p))
            || (self.exclude_data && below(p, "%programdata%").is_some())
        {
            return false;
        }
        self.path_prefixes.is_empty() || self.path_prefixes.iter().any(|x| path_under(p, x))
    }
}

/// Why a baseline could not be made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaselineError {
    /// A name, description, uploader, OS field or tag is not usable text.
    Text(String),
    /// More than [`MAX_ENTRIES`] files.
    TooLarge(usize),
    /// Nothing is left after the filter.
    Empty,
}

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(m) => f.write_str(m),
            Self::TooLarge(n) => write!(f, "{n} files is over the limit of {MAX_ENTRIES}"),
            Self::Empty => f.write_str("no file is left to put in the baseline"),
        }
    }
}

impl std::error::Error for BaselineError {}

/// Checked text: trimmed, 1 to [`MAX_TEXT_CHARS`] characters, no control
/// characters.
///
/// # Errors
///
/// [`BaselineError::Text`] naming `what`.
pub fn check_text(what: &str, s: &str) -> Result<String, BaselineError> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > MAX_TEXT_CHARS || t.chars().any(char::is_control) {
        return Err(BaselineError::Text(format!(
            "{what} must be 1 to {MAX_TEXT_CHARS} characters with no control characters"
        )));
    }
    Ok(t.to_owned())
}

fn check_opt(what: &str, s: Option<&str>) -> Result<Option<String>, BaselineError> {
    s.map(|s| check_text(what, s)).transpose()
}

/// A stored baseline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    /// Its ID.
    pub id: Uuid7,
    /// Its name; versions share it.
    pub name: String,
    /// Its version, from 1.
    pub version: u32,
    /// What it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Where it came from.
    pub source: BaselineSource,
    /// The device it was captured from, or the imported file's SHA-256.
    pub source_ref: String,
    /// The OS, as given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// The OS build, as given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
    /// The architecture, as given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Free tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// When it was made.
    pub created_at: Timestamp,
    /// Who made it.
    pub created_by: String,
    /// The SHA-256 of its entries ([`digest`]), authenticated on signed export.
    pub digest: Sha256Hex,
    /// How far it is trusted ([`BaselineSource::confidence`]).
    pub confidence: u8,
    /// It was built from an incomplete inventory.
    pub partial: bool,
    /// The filter it was captured with. Drift applies it to the device's
    /// side too, so files the capture left out are not reported as added.
    pub filter: Filter,
    /// Its files, sorted by path and hash.
    pub entries: Vec<Entry>,
}

impl Baseline {
    /// The record without its entries, for lists.
    #[must_use]
    pub fn summary(&self) -> BaselineSummary {
        BaselineSummary {
            id: self.id,
            name: self.name.clone(),
            version: self.version,
            description: self.description.clone(),
            source: self.source,
            source_ref: self.source_ref.clone(),
            os: self.os.clone(),
            os_build: self.os_build.clone(),
            arch: self.arch.clone(),
            tags: self.tags.clone(),
            created_at: self.created_at,
            created_by: self.created_by.clone(),
            digest: self.digest,
            confidence: self.confidence,
            partial: self.partial,
            entries: self.entries.len() as u64,
        }
    }

    /// Validates that this baseline's recorded architecture (if present) is
    /// compatible with `target_arch` (if present) (#481).
    ///
    /// # Errors
    ///
    /// [`signed::ArchMismatch`] when both architectures are present and differ
    /// after normalisation.
    pub fn validate_arch(&self, target_arch: Option<&str>) -> Result<(), signed::ArchMismatch> {
        signed::validate_arch_assignment(self.arch.as_deref(), target_arch)
    }

    /// Returns the known-good file SHA-256 set for `ReferenceOnly`
    /// recommendation friction lowering (`G013`), or `None` if the baseline
    /// was not collected by an enrolled agent (#481).
    #[must_use]
    pub fn known_good_hashes(&self) -> Option<BTreeSet<Sha256Hex>> {
        if !self.source.agent_collected() {
            return None;
        }
        Some(self.entries.iter().map(|e| e.sha256).collect())
    }
}

/// A baseline without its entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSummary {
    /// Its ID.
    pub id: Uuid7,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: u32,
    /// What it is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Where it came from.
    pub source: BaselineSource,
    /// The device or imported file.
    pub source_ref: String,
    /// The OS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// The OS build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_build: Option<String>,
    /// The architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Free tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// When it was made.
    pub created_at: Timestamp,
    /// Who made it.
    pub created_by: String,
    /// The SHA-256 of its entries.
    pub digest: Sha256Hex,
    /// How far it is trusted.
    pub confidence: u8,
    /// Built from an incomplete inventory.
    pub partial: bool,
    /// How many files it holds.
    pub entries: u64,
}

/// What a capture is called and who makes it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Meta {
    /// The baseline's name.
    pub name: String,
    /// What it is for.
    pub description: Option<String>,
    /// The OS.
    pub os: Option<String>,
    /// The OS build.
    pub os_build: Option<String>,
    /// The architecture.
    pub arch: Option<String>,
    /// Free tags.
    pub tags: Vec<String>,
}

/// One capture.
#[derive(Clone, Debug)]
pub struct Capture<'a> {
    /// The ID to store it under.
    pub id: Uuid7,
    /// Its version: one past the newest stored under the name.
    pub version: u32,
    /// Its name and labels.
    pub meta: &'a Meta,
    /// Where it comes from.
    pub source: BaselineSource,
    /// The device or imported file.
    pub source_ref: String,
    /// When.
    pub at: Timestamp,
    /// Who.
    pub by: &'a str,
    /// Which files to keep.
    pub filter: &'a Filter,
}

/// The SHA-256 of a sorted entry list, as JSON.
#[must_use]
pub fn digest(entries: &[Entry]) -> Sha256Hex {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for e in entries {
        // An entry always serialises; a failure would only shorten the
        // input, which changes the digest rather than hiding a change.
        if let Ok(b) = serde_json::to_vec(e) {
            h.update(&b);
        }
        h.update(b"\n");
    }
    Sha256Hex::from_bytes(h.finalize().into())
}

// A device used directly as a reference has the same entries as its capture.
fn reference_entries(inventory: &Inventory, filter: &Filter) -> Vec<Entry> {
    let mut by: BTreeMap<(Option<String>, Sha256Hex), Entry> = BTreeMap::new();
    for e in inventory
        .files
        .iter()
        .map(Entry::from_file)
        .filter(|e| filter.keeps(e))
    {
        by.entry((e.path.clone(), e.sha256))
            .and_modify(|prior| prior.merge_location(&e))
            .or_insert(e);
    }
    by.into_values().collect()
}

/// Builds a baseline from `inventory`: each file through the filter, one
/// entry per hash and path, sorted.
///
/// # Errors
///
/// [`BaselineError`] when a label is not usable text, the inventory is too
/// large, or nothing is left after the filter.
pub fn capture(c: &Capture<'_>, inventory: &Inventory) -> Result<Baseline, BaselineError> {
    let name = check_text("the name", &c.meta.name)?;
    let created_by = check_text("the creator", c.by)?;
    if c.meta.tags.len() > MAX_TAGS {
        return Err(BaselineError::Text(format!(
            "a baseline has at most {MAX_TAGS} tags"
        )));
    }
    let tags = c
        .meta
        .tags
        .iter()
        .map(|t| check_text("a tag", t))
        .collect::<Result<BTreeSet<_>, _>>()?
        .into_iter()
        .collect();
    if inventory.files.len() > MAX_ENTRIES {
        return Err(BaselineError::TooLarge(inventory.files.len()));
    }
    let entries = reference_entries(inventory, c.filter);
    if entries.is_empty() {
        return Err(BaselineError::Empty);
    }
    let source = c.source;
    Ok(Baseline {
        id: c.id,
        name,
        version: c.version.max(1),
        description: check_opt("the description", c.meta.description.as_deref())?,
        source,
        source_ref: c.source_ref.clone(),
        os: check_opt("the OS", c.meta.os.as_deref())?,
        os_build: check_opt("the OS build", c.meta.os_build.as_deref())?,
        arch: check_opt(
            "the architecture",
            c.meta.arch.as_deref().or(inventory.arch.as_deref()),
        )?,
        tags,
        created_at: c.at,
        created_by,
        digest: digest(&entries),
        confidence: source.confidence(),
        partial: inventory.partial,
        filter: c.filter.clone(),
        entries,
    })
}

/// Captures a device-local implicit baseline from a device's initial-scan
/// inventory, matching [`signed::BaselineUsageMode::Implicit`] (#69, #481).
///
/// The baseline is tagged `"implicit"`, attributed to [`BaselineSource::DeviceSnapshot`],
/// and records the device's architecture when present on `inventory`.
///
/// # Errors
///
/// [`BaselineError`] when the inventory is empty after filtering, exceeds
/// [`MAX_ENTRIES`], or `by` is invalid text.
pub fn capture_implicit(
    id: Uuid7,
    inventory: &Inventory,
    at: Timestamp,
    by: &str,
    filter: &Filter,
) -> Result<Baseline, BaselineError> {
    let label = inventory
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(
            || format!("implicit:{}", inventory.device.0),
            |name| format!("implicit:{name}"),
        );
    let meta = Meta {
        name: label.chars().take(MAX_TEXT_CHARS).collect(),
        description: Some("Device-local initial-scan implicit baseline".to_owned()),
        os: None,
        os_build: None,
        arch: inventory.arch.clone(),
        tags: vec!["implicit".to_owned()],
    };
    capture(
        &Capture {
            id,
            version: 1,
            meta: &meta,
            source: BaselineSource::DeviceSnapshot,
            source_ref: inventory.device.0.to_string(),
            at,
            by,
            filter,
        },
        inventory,
    )
}

/// The size and Authenticode SHA-256 a stored identity records, which
/// [`FileFacts`] does not carry.
#[must_use]
pub fn identity_extras(
    content: &palisade_proto::comms::repo::IdentityContent,
) -> (Option<u64>, Option<Sha256Hex>) {
    let hashes = content
        .as_map()
        .get("hashes")
        .filter(|h| h.get("status").and_then(serde_json::Value::as_str) == Some("computed"))
        .and_then(|h| h.get("value"));
    let size = hashes
        .and_then(|h| h.get("size"))
        .and_then(serde_json::Value::as_u64);
    let authenticode = hashes
        .and_then(|h| h.get("authenticode"))
        .filter(|a| a.get("status").and_then(serde_json::Value::as_str) == Some("computed"))
        .and_then(|a| a.get("value"))
        .filter(|a| a.get("conformant").and_then(serde_json::Value::as_bool) == Some(true))
        .and_then(|a| a.get("sha256"))
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.to_ascii_lowercase().parse().ok());
    (size, authenticode)
}

/// One device's inventory as the server knows it: the repository's
/// observations from `device` (`observed`), and the files `evidence` saw
/// on it (sightings and executions from events). `identity` looks up the
/// stored identity of a hash. Always [`Inventory::partial`] (see the module
/// docs).
///
/// A file is listed once per location it was seen at, so two copies of one
/// file are two records sharing its identity facts. Writability belongs to
/// a location and is never carried from one to another. A hash seen only
/// without a path is listed once, without one. A file is `executed` when
/// it ran or loaded and was not stopped by enforcement (an audited run
/// still ran).
pub fn device_inventory(
    device: HostId,
    name: Option<String>,
    group: Option<Uuid7>,
    observed: &[(Sha256Hex, palisade_proto::comms::repo::Observation)],
    evidence: &crate::apps::Evidence,
    identity: &dyn Fn(&Sha256Hex) -> Option<palisade_proto::comms::repo::IdentityContent>,
) -> Inventory {
    // The identity facts, once per hash.
    let mut known: BTreeMap<Sha256Hex, InventoryFile> = BTreeMap::new();
    // Keep physical paths distinct until capture applies cross-device variables.
    let mut files: BTreeMap<(Sha256Hex, Option<String>), InventoryFile> = BTreeMap::new();
    let mut add = |sha: Sha256Hex, path: Option<String>, writable, fixed| {
        let base = known.entry(sha).or_insert_with(|| {
            let mut f = InventoryFile::new(sha);
            if let Some(c) = identity(&sha) {
                f.facts = FileFacts::from_content(&c);
                (f.size, f.authenticode_sha256) = identity_extras(&c);
            } else if let Some(facts) = evidence.files.get(&sha) {
                f.facts = facts.clone();
            }
            f.facts.sha256 = Some(sha);
            f
        });
        let key = (
            sha,
            path.as_deref()
                .map(crate::enrol::inventory::device_path_key),
        );
        let f = files.entry(key).or_insert_with(|| InventoryFile {
            path,
            ..base.clone()
        });
        // At one physical location, known evidence fills a gap. Retain the
        // observed risk if sources disagree about that location.
        if f.user_writable.is_none() || writable == Some(true) {
            f.user_writable = writable;
        }
        if f.fixed_volume.is_none() || fixed == Some(false) {
            f.fixed_volume = fixed;
        }
    };
    for (sha, o) in observed {
        add(
            *sha,
            o.path.as_ref().map(|p| p.as_str().to_owned()),
            o.user_writable,
            None,
        );
    }
    for (sha, list) in &evidence.sightings {
        for s in list.iter().filter(|s| s.device == device) {
            add(*sha, s.path.clone(), s.user_writable, s.fixed_volume);
        }
    }
    let mine = || evidence.executions.iter().filter(|x| x.device == device);
    for x in mine() {
        add(x.sha256, None, None, None);
    }
    let ran: BTreeSet<Sha256Hex> = mine().filter(|x| !x.prevented).map(|x| x.sha256).collect();
    let blocked: BTreeSet<Sha256Hex> = mine().filter(|x| x.blocked).map(|x| x.sha256).collect();
    // A path-less record only stands for a hash no location is known for.
    let located: BTreeSet<Sha256Hex> = files
        .keys()
        .filter(|(_, p)| p.is_some())
        .map(|(sha, _)| *sha)
        .collect();
    files.retain(|(sha, p), _| p.is_some() || !located.contains(sha));
    for ((sha, _), f) in &mut files {
        f.executed = ran.contains(sha);
        f.blocked = blocked.contains(sha);
    }
    Inventory {
        device,
        name,
        group,
        arch: None,
        files: files.into_values().collect(),
        partial: true,
    }
}

/// Builds a complete (`partial: false`) [`Inventory`] for `device` from its
/// uploaded [`crate::enrol::DeviceInventorySnapshot`] (#480), enriching each
/// file's identity from `identity` (the content-keyed file repository) and
/// `evidence`, and marking `executed` from non-prevented executions.
///
/// Tombstoned (removed) files are absent from `snapshot.files`, so baseline
/// drift can report `missing` accurately (`missing_unknown: false`).
pub fn full_device_inventory(
    device: HostId,
    name: Option<String>,
    group: Option<Uuid7>,
    snapshot: &crate::enrol::DeviceInventorySnapshot,
    evidence: &crate::apps::Evidence,
    identity: &dyn Fn(&Sha256Hex) -> Option<palisade_proto::comms::repo::IdentityContent>,
) -> Inventory {
    Inventory {
        device,
        name,
        group,
        arch: None,
        files: uploaded_files(device, &snapshot.files, evidence, identity),
        partial: !snapshot.complete,
    }
}

// Apply the same identity and execution evidence to a whole snapshot or just
// the live rows touched since a cached report.
fn uploaded_files(
    device: HostId,
    entries: &[crate::enrol::DeviceInventoryEntry],
    evidence: &crate::apps::Evidence,
    identity: &dyn Fn(&Sha256Hex) -> Option<palisade_proto::comms::repo::IdentityContent>,
) -> Vec<InventoryFile> {
    let mut known: BTreeMap<Sha256Hex, InventoryFile> = BTreeMap::new();
    let ran: BTreeSet<Sha256Hex> = evidence
        .executions
        .iter()
        .filter(|x| x.device == device && !x.prevented)
        .map(|x| x.sha256)
        .collect();
    let blocked: BTreeSet<Sha256Hex> = evidence
        .executions
        .iter()
        .filter(|x| x.device == device && x.blocked)
        .map(|x| x.sha256)
        .collect();
    let mut files = Vec::with_capacity(entries.len());
    for entry in entries {
        let base = known.entry(entry.sha256).or_insert_with(|| {
            let mut f = InventoryFile::new(entry.sha256);
            if let Some(c) = identity(&entry.sha256) {
                f.facts = FileFacts::from_content(&c);
                (f.size, f.authenticode_sha256) = identity_extras(&c);
            } else if let Some(facts) = evidence.files.get(&entry.sha256) {
                f.facts = facts.clone();
            }
            f.facts.sha256 = Some(entry.sha256);
            f
        });
        let mut f = base.clone();
        f.path = Some(entry.path.clone());
        if entry.authenticode_sha256.is_some() {
            f.authenticode_sha256 = entry.authenticode_sha256;
        }
        if entry.size.is_some() {
            f.size = entry.size;
        }
        f.fixed_volume = entry.fixed_volume;
        f.user_writable = entry.user_writable;
        f.executed = ran.contains(&entry.sha256);
        f.blocked = blocked.contains(&entry.sha256);
        files.push(f);
    }
    files
}

#[cfg(test)]
mod tests;
