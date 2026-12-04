//! Imported and offline discovery sources (#73): EVTX, CSV, osquery and
//! offline-scan uploads, fed into the same grouping (#72) and
//! recommendation (#74) pipeline as agent evidence.
//!
//! The parsers are in [`palisade_proto::discovery`]; this module runs
//! them, keeps what they read ([`store`]), and turns it into evidence:
//!
//! - [`run`] imports one upload into an [`Import`]: its source, who
//!   uploaded which file, its size and digest, the items kept and the
//!   rejected rows with reasons (the audit record #73 asks for).
//! - [`merge`] adds a tenant's imported items to its [`Evidence`]: each
//!   item becomes a sighting, and each allowed, audited or blocked one an
//!   execution, on a *virtual device* named after the source's device name
//!   ([`virtual_device`]). It returns the [`Provenance`] of every file:
//!   how much evidence each source gave, agent evidence included.
//! - [`label`] marks each recommendation with its sources, a confidence,
//!   and whether it may ever be approved automatically.
//! - [`files`] deduplicates the items by SHA-256 (else Authenticode
//!   SHA-256), with each source's count.
//!
//! # Imported evidence is weaker than agent evidence
//!
//! - **Never a trusted signer.** A signer name or TBS hash an import
//!   reports was not verified by Palisade, so it never becomes a file's
//!   trusted publisher: imported-only files get no publisher rules. An
//!   offline scan's `fileid.v1` identity is unsigned, so its trusted-signer
//!   facts are dropped too.
//! - **Never a path identity.** Imported sightings do not say whether the
//!   volume is fixed or users can write the folder, so path rules are
//!   refused for them. With both, a recommendation built from imported
//!   evidence alone can only be a hash rule.
//! - **Never auto-approved on its own.** [`Labelled::auto_approvable`] is
//!   `false` unless every file of the recommendation has agent evidence.
//!   The guardrails and auto-apply of #75 must honour it.
//! - **Lower confidence.** Each source has a confidence below the agent's
//!   ([`confidence`]), and a recommendation's is that of its weakest file.
//! - **Agent facts win.** A file the repository already knows keeps the
//!   facts from its stored identity; an import only adds sightings and
//!   executions to it.

pub mod routes;
pub mod store;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use palisade_proto::discovery::{
    self as parse, Action, DiscoveryItem, DiscoverySource, ImportError, InstalledProgram, Limits,
    Rejected,
};
use palisade_proto::events::{Event, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::MappingSet;
use serde::{Deserialize, Serialize};

use crate::apps::evidence::{Execution, Sighting};
use crate::apps::{Evidence, FileFacts, FileKind};
use crate::recommend::{Recommendation, Report, Subject};

/// The confidence of agent evidence, in percent.
pub const AGENT_CONFIDENCE: u8 = 100;

/// How far an imported source is trusted, in percent: always below the
/// agent's. EVTX records are the OS's own decisions, read by the agent's
/// decoders; an offline scan saw every file but no run; osquery reports
/// the OS's view but through another product; a CSV export is the least
/// checked.
#[must_use]
pub const fn confidence(source: DiscoverySource) -> u8 {
    match source {
        DiscoverySource::Evtx => 70,
        DiscoverySource::OfflineScan => 60,
        DiscoverySource::Osquery | DiscoverySource::Forwarded => 50,
        DiscoverySource::Csv => 40,
    }
}

/// Extracts [`DiscoveryItem`]s tagged [`DiscoverySource::Forwarded`] from any
/// forwarded canonical events stored in an event journal (#73).
#[must_use]
pub fn forwarded_items_from_events<'a>(
    events: impl IntoIterator<Item = &'a Event>,
) -> Vec<DiscoveryItem> {
    events
        .into_iter()
        .filter(|e| parse::is_forwarded_event(e))
        .filter_map(parse::forwarded::item_from_event)
        .collect()
}

/// One stored upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Import {
    /// Group selected on the authenticated upload route. Legacy uploads have no scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Uuid7>,
    /// Its ID.
    pub id: Uuid7,
    /// The source format.
    pub source: DiscoverySource,
    /// The uploaded file's name, as given.
    pub file_name: String,
    /// Who uploaded it.
    pub uploaded_by: String,
    /// When.
    pub uploaded_at: Timestamp,
    /// Its size in bytes.
    pub bytes: u64,
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// The device the upload names, for sources whose rows do not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// The items kept.
    pub items: Vec<DiscoveryItem>,
    /// Software records (osquery `programs`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<InstalledProgram>,
    /// The rejected rows listed.
    pub rejected: Vec<Rejected>,
    /// Every rejected row.
    pub rejected_total: u64,
    /// Rows skipped, including unrelated events and unused signature companions.
    pub skipped: u64,
    /// The import stopped early, leaving input unread or items beyond the limit.
    pub truncated: bool,
    /// The offline scanner reported incomplete coverage (distinct from server truncation).
    #[serde(default)]
    pub partial: bool,
}

impl Import {
    /// The record without its items, rejections and programs, for lists.
    #[must_use]
    pub fn summary(&self) -> ImportSummary {
        ImportSummary {
            group: self.group,
            id: self.id,
            source: self.source,
            file_name: self.file_name.clone(),
            uploaded_by: self.uploaded_by.clone(),
            uploaded_at: self.uploaded_at,
            bytes: self.bytes,
            sha256: self.sha256,
            device_name: self.device_name.clone(),
            items: self.items.len() as u64,
            rejected: self.rejected_total,
            skipped: self.skipped,
            truncated: self.truncated,
            partial: self.partial,
        }
    }
}

/// An upload's audit line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    /// Group selected on the authenticated upload route. Legacy uploads have no scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Uuid7>,
    /// Its ID.
    pub id: Uuid7,
    /// The source format.
    pub source: DiscoverySource,
    /// The uploaded file's name.
    pub file_name: String,
    /// Who uploaded it.
    pub uploaded_by: String,
    /// When.
    pub uploaded_at: Timestamp,
    /// Its size in bytes.
    pub bytes: u64,
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// The device it names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// Items kept.
    pub items: u64,
    /// Rows rejected.
    pub rejected: u64,
    /// Rows skipped.
    pub skipped: u64,
    /// Whether the import stopped early with unread input or items beyond the limit.
    pub truncated: bool,
    /// Whether the offline scanner reported incomplete coverage.
    #[serde(default)]
    pub partial: bool,
}

/// What an upload is and who sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload<'a> {
    /// The ID to store it under.
    pub id: Uuid7,
    /// Its format.
    pub source: DiscoverySource,
    /// The file name, as given.
    pub file_name: &'a str,
    /// Who sent it.
    pub uploaded_by: &'a str,
    /// When.
    pub at: Timestamp,
    /// A device name, for an `osqueryi --json` export (its rows name none).
    pub device_name: Option<&'a str>,
    /// A CSV column profile; `None` is the built-in one.
    pub csv_profile: Option<&'a parse::csv::Profile>,
    /// Optional out-of-band pin for the public key of a signed offline scan.
    pub scan_key_sha256: Option<Sha256Hex>,
}

/// The longest file name or uploader kept, in characters.
pub const MAX_LABEL_CHARS: usize = 256;

fn label_text(what: &str, s: &str) -> Result<String, ImportError> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > MAX_LABEL_CHARS || t.chars().any(char::is_control) {
        return Err(ImportError::Format(format!(
            "{what} must be 1 to {MAX_LABEL_CHARS} characters with no control characters"
        )));
    }
    Ok(t.to_owned())
}

/// Imports one upload.
///
/// # Errors
///
/// [`ImportError`] when the upload is too large or not of its format, or
/// the file name, uploader or device name is not usable text.
pub fn run(
    upload: &Upload<'_>,
    data: &[u8],
    mappings: &MappingSet,
    limits: Limits,
) -> Result<Import, ImportError> {
    if upload.scan_key_sha256.is_some() && upload.source != DiscoverySource::OfflineScan {
        return Err(ImportError::Format(
            "a scan key pin requires an offline scan".into(),
        ));
    }
    let file_name = label_text("the file name", upload.file_name)?;
    let uploaded_by = label_text("the uploader", upload.uploaded_by)?;
    let device_name = upload
        .device_name
        .map(|d| label_text("the device name", d))
        .transpose()?;
    let (outcome, device_name, partial) = match upload.source {
        DiscoverySource::Evtx => (
            parse::evtx::import(data, mappings, limits)?,
            device_name,
            false,
        ),
        DiscoverySource::Csv => {
            let builtin;
            let profile = match upload.csv_profile {
                Some(p) => p,
                None => {
                    builtin = parse::csv::Profile::builtin();
                    &builtin
                }
            };
            (
                parse::csv::import(data, profile, limits)?,
                device_name,
                false,
            )
        }
        DiscoverySource::Osquery => (
            parse::osquery::import(data, device_name.as_deref(), limits)?,
            device_name,
            false,
        ),
        DiscoverySource::OfflineScan => {
            let scan = parse::scan::import_with_key(data, limits, upload.scan_key_sha256)?;
            (scan.outcome, Some(scan.device.name), scan.partial)
        }
        DiscoverySource::Forwarded => (
            parse::forwarded::import(data, device_name.as_deref(), upload.at, limits)?,
            device_name,
            false,
        ),
    };
    Ok(Import {
        group: None,
        id: upload.id,
        source: upload.source,
        file_name,
        uploaded_by,
        uploaded_at: upload.at,
        bytes: data.len() as u64,
        sha256: Sha256Hex::from_bytes(digest(data)),
        device_name,
        items: outcome.items,
        programs: outcome.programs,
        rejected: outcome.rejected,
        rejected_total: outcome.rejected_total,
        skipped: outcome.skipped,
        truncated: outcome.truncated,
        partial,
    })
}

fn digest(data: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).into()
}

/// The virtual device an imported device name stands for in `tenant`: a
/// UUIDv7-shaped ID derived from the tenant and the lowercased name, so
/// every import naming the same device counts as one device. It is an
/// evidence key, not an enrolled device, and never authenticates
/// anything. Items with no device name share one unnamed device per
/// source.
#[must_use]
pub fn virtual_device(tenant: TenantId, source: DiscoverySource, name: Option<&str>) -> HostId {
    let label = match name {
        Some(n) => format!("device:{}", n.trim().to_lowercase()),
        None => format!("unnamed:{}", source.as_str()),
    };
    let mut input = tenant.0.as_bytes().to_vec();
    input.extend_from_slice(label.as_bytes());
    let d = digest(&input);
    let mut b = [0_u8; 16];
    for (o, i) in b.iter_mut().zip(d) {
        *o = i;
    }
    // A timestamp of zero keeps virtual devices apart from real ones,
    // which carry their enrolment time.
    b[0] = 0;
    b[1] = 0;
    b[2] = 0;
    b[3] = 0;
    b[4] = 0;
    b[5] = 0;
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    Uuid7::from_bytes(b).map_or(HostId(tenant.0), HostId)
}

/// The kind of file a path names, by its extension: imports carry no
/// content, so this is all there is. Anything else is
/// [`FileKind::Other`], which no allow rule is recommended for.
#[must_use]
pub fn kind_from_path(path: &str) -> (FileKind, Option<&'static str>) {
    let lower = path.to_lowercase();
    let ext = lower.rsplit_once('.').map_or("", |(_, e)| e);
    match ext {
        "exe" | "scr" | "com" => (FileKind::Exe, None),
        "dll" | "ocx" | "cpl" | "pyd" | "winmd" => (FileKind::Dll, None),
        "sys" => (FileKind::Driver, None),
        "msi" | "msp" | "mst" | "msm" => (FileKind::Installer, None),
        "msix" | "appx" | "msixbundle" | "appxbundle" => (FileKind::Package, None),
        "ps1" | "psm1" | "psd1" => (FileKind::Script, Some("power_shell")),
        "bat" | "cmd" => (FileKind::Script, Some("batch")),
        "vbs" | "vbe" => (FileKind::Script, Some("vb_script")),
        "js" | "jse" => (FileKind::Script, Some("j_script")),
        "wsf" => (FileKind::Script, Some("wsf")),
        "py" => (FileKind::Script, Some("python")),
        _ => (FileKind::Other, None),
    }
}

/// The facts an imported item gives a file the repository does not know.
/// Only the item's own file SHA-256 is the file's: an Authenticode digest
/// covers part of the image, never the whole file, so an item known by it
/// alone has no file SHA-256 and gets no hash rule.
pub(crate) fn facts(it: &DiscoveryItem) -> FileFacts {
    let mut f = match &it.identity {
        Some(id) => FileFacts::from_content(id),
        None => FileFacts::default(),
    };
    // Unsigned or unverified: never a trusted signer.
    f.publisher = None;
    f.signer_product = None;
    f.signer_tbs = None;
    f.package_verified = false;
    f.installer_verified = false;
    f.sha256 = it.sha256;
    if f.kind.is_none() {
        let (kind, script) = it
            .path
            .as_deref()
            .map_or((FileKind::Other, None), kind_from_path);
        f.kind = Some(kind);
        f.script_kind = script.map(str::to_owned);
    }
    f.product_name = f.product_name.or_else(|| it.product_name.clone());
    f.file_version = f.file_version.or_else(|| it.file_version.clone());
    f.file_name = f.file_name.or_else(|| {
        it.original_file_name.clone().or_else(|| {
            it.path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .map(str::to_owned)
        })
    });
    f
}

/// How much evidence each source gave one file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Agent sightings and executions.
    pub agent: u64,
    /// Imported items, by source.
    pub imported: BTreeMap<DiscoverySource, u64>,
}

impl Provenance {
    /// Whether only imports speak for the file.
    #[must_use]
    pub fn imported_only(&self) -> bool {
        self.agent == 0
    }

    /// The confidence of the strongest source.
    #[must_use]
    pub fn confidence(&self) -> u8 {
        if self.agent > 0 {
            return AGENT_CONFIDENCE;
        }
        self.imported
            .keys()
            .map(|s| confidence(*s))
            .max()
            .unwrap_or(0)
    }
}

/// Adds `tenant`'s imported items to `evidence`, and returns the
/// provenance of every file in it afterwards.
pub fn merge<'a>(
    evidence: &mut Evidence,
    tenant: TenantId,
    items: impl IntoIterator<Item = &'a DiscoveryItem>,
) -> BTreeMap<Sha256Hex, Provenance> {
    let mut prov: BTreeMap<Sha256Hex, Provenance> = BTreeMap::new();
    for (sha, list) in &evidence.sightings {
        prov.entry(*sha).or_default().agent += list.len() as u64;
    }
    for x in &evidence.executions {
        prov.entry(x.sha256).or_default().agent += 1;
    }
    for sha in evidence.files.keys() {
        prov.entry(*sha).or_default();
    }
    // The sightings already held, per file, as a set: an import repeats a
    // file many times, and a list scan per item would be quadratic.
    let mut seen: HashMap<Sha256Hex, HashSet<Sighting>> = HashMap::new();
    for it in items {
        let Some(sha) = it.key() else {
            continue;
        };
        let device = virtual_device(tenant, it.source, it.device_name.as_deref());
        evidence.files.entry(sha).or_insert_with(|| facts(it));
        let sighting = Sighting {
            device,
            path: it.path.clone(),
            // Imports cannot say: path rules stay out of reach.
            user_writable: None,
            fixed_volume: None,
            first_seen: it.time,
        };
        let held = seen.entry(sha).or_insert_with(|| {
            evidence
                .sightings
                .get(&sha)
                .into_iter()
                .flatten()
                .cloned()
                .collect()
        });
        if !held.contains(&sighting) {
            held.insert(sighting.clone());
            evidence.sightings.entry(sha).or_default().push(sighting);
        }
        if let (Some(at), true) = (it.time, it.action != Action::Observed) {
            evidence.executions.push(Execution {
                device,
                at,
                sha256: sha,
                load: matches!(
                    evidence.files.get(&sha).and_then(|f| f.kind),
                    Some(FileKind::Dll)
                ),
                host: None,
                user: it.user.clone(),
                blocked: matches!(it.action, Action::Audited | Action::Blocked),
                prevented: it.action == Action::Blocked,
                path: it.path.clone(),
                aggregate: None,
            });
        }
        let p = prov.entry(sha).or_default();
        let n = p.imported.entry(it.source).or_default();
        *n = n.saturating_add(1);
    }
    prov
}

/// A recommendation with where its evidence came from.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Labelled {
    /// The recommendation.
    #[serde(flatten)]
    pub recommendation: Recommendation,
    /// Every source that gave evidence for its files: `agent` and the
    /// imported sources.
    pub sources: Vec<String>,
    /// The confidence of its weakest file.
    pub confidence: u8,
    /// A file of it has imported evidence only.
    pub imported_only: bool,
    /// Whether it may ever be approved without an administrator: only when
    /// every file has agent evidence. Imported evidence never
    /// auto-approves a rule on its own.
    pub auto_approvable: bool,
}

/// Labels each recommendation of `report` from `provenance`.
#[must_use]
pub fn label(report: &Report, provenance: &BTreeMap<Sha256Hex, Provenance>) -> Vec<Labelled> {
    report
        .recommendations
        .iter()
        .map(|r| {
            let files: Vec<Sha256Hex> = match &r.subject {
                Subject::File { sha256 } if r.evidence.files.is_empty() => vec![*sha256],
                _ => r.evidence.files.clone(),
            };
            let empty = Provenance::default();
            let provs: Vec<&Provenance> = files
                .iter()
                .map(|s| provenance.get(s).unwrap_or(&empty))
                .collect();
            let mut sources = BTreeSet::new();
            for p in &provs {
                if p.agent > 0 {
                    sources.insert("agent".to_owned());
                }
                sources.extend(p.imported.keys().map(|s| s.as_str().to_owned()));
            }
            // A file with no recorded provenance counts as imported-only:
            // fail closed.
            let imported_only = provs.is_empty() || provs.iter().any(|p| p.imported_only());
            Labelled {
                recommendation: r.clone(),
                sources: sources.into_iter().collect(),
                confidence: provs.iter().map(|p| p.confidence()).min().unwrap_or(0),
                imported_only,
                auto_approvable: !imported_only,
            }
        })
        .collect()
}

/// One file across every import, deduplicated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DiscoveredFile {
    /// The SHA-256 (flat, else Authenticode).
    pub sha256: Sha256Hex,
    /// Items by source.
    pub sources: BTreeMap<DiscoverySource, u64>,
    /// Devices named.
    pub devices: Vec<String>,
    /// Paths seen, lowercased.
    pub paths: Vec<String>,
    /// Signers as reported (never verified).
    pub reported_publishers: Vec<String>,
    /// Allowed, audited and blocked counts.
    pub allowed: u64,
    /// Audited.
    pub audited: u64,
    /// Blocked.
    pub blocked: u64,
    /// The first and last time.
    pub first_seen: Option<Timestamp>,
    /// The last time.
    pub last_seen: Option<Timestamp>,
    /// The repository has no identity for it. An identity an import
    /// carries (an offline scan's) is unsigned and may be partial, so it
    /// never clears this.
    pub identity_partial: bool,
}

/// The most entries listed per field of a [`DiscoveredFile`].
const MAX_LISTED: usize = 32;

/// Deduplicates items by SHA-256 (else Authenticode SHA-256), with each
/// source's count. `known` says which files the repository has an
/// identity for: those are not partial. It is asked once per file, and
/// only for a whole-file SHA-256 (the repository's key).
pub fn files<'a>(
    items: impl IntoIterator<Item = &'a DiscoveryItem>,
    known: &dyn Fn(&Sha256Hex) -> bool,
) -> Vec<DiscoveredFile> {
    let mut by: BTreeMap<Sha256Hex, DiscoveredFile> = BTreeMap::new();
    let mut asked: BTreeSet<Sha256Hex> = BTreeSet::new();
    for it in items {
        let Some(sha) = it.key() else {
            continue;
        };
        let f = by.entry(sha).or_insert_with(|| DiscoveredFile {
            sha256: sha,
            sources: BTreeMap::new(),
            devices: Vec::new(),
            paths: Vec::new(),
            reported_publishers: Vec::new(),
            allowed: 0,
            audited: 0,
            blocked: 0,
            first_seen: None,
            last_seen: None,
            identity_partial: true,
        });
        if it.sha256 == Some(sha) && asked.insert(sha) && known(&sha) {
            f.identity_partial = false;
        }
        *f.sources.entry(it.source).or_default() += 1;
        let add = |list: &mut Vec<String>, v: Option<String>| {
            if let Some(v) = v
                && list.len() < MAX_LISTED
                && !list.contains(&v)
            {
                list.push(v);
            }
        };
        add(&mut f.devices, it.device_name.clone());
        add(&mut f.paths, it.path.as_ref().map(|p| p.to_lowercase()));
        add(&mut f.reported_publishers, it.signer.publisher.clone());
        match it.action {
            Action::Allowed => f.allowed += 1,
            Action::Audited => f.audited += 1,
            Action::Blocked => f.blocked += 1,
            Action::Observed => {}
        }
        f.first_seen = match (f.first_seen, it.time) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        f.last_seen = f.last_seen.max(it.time);
    }
    by.into_values().collect()
}

#[cfg(test)]
mod tests;
