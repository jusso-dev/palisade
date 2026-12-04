//! What grouping and recommendation read about one file: the identity the
//! file repository stores (#64), every device's sighting of it, and the
//! executions and module loads seen in events.
//!
//! [`FileFacts`] is read from the stored `fileid.v1` JSON, not a typed
//! record: the repository keeps the JSON as the agent sent it, and readers
//! ignore members they do not know (`fileid.v1` only ever adds fields). A
//! member that is missing, of the wrong type, or not `computed` is simply
//! not a fact, so a malformed record yields fewer facts and never a
//! stronger identity than the evidence holds.

mod lifetimes;

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::comms::repo::{IdentityContent, Observation};
use palisade_proto::events::{
    DeviceType, Event, EventType, HostId, ObjectType, Outcome, Sha256Hex, Timestamp, Uuid7,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The kind of file, as far as grouping and rules care.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// A PE program.
    Exe,
    /// A PE library (including `.ocx` and `.cpl` images).
    Dll,
    /// A kernel driver.
    Driver,
    /// A script.
    Script,
    /// A Windows Installer package, patch, transform or merge module.
    Installer,
    /// A packaged app or bundle.
    Package,
    /// Anything else.
    Other,
}

/// Evidence of an embedded signature or a listing in a signing catalog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignaturePresence {
    /// Signature presence was not established.
    #[default]
    Unknown,
    /// A signature or catalog listing was observed, irrespective of trust.
    Signed,
    /// Both embedded signatures and catalog listings were ruled out.
    Unsigned,
}

impl SignaturePresence {
    fn from_signing_state(state: Option<&Map<String, Value>>) -> Self {
        let Some(state) = state else {
            return Self::Unknown;
        };
        match state.get("state").and_then(Value::as_str) {
            Some("trusted" | "untrusted") => Self::Signed,
            Some("unsigned") => Self::Unsigned,
            // A revoked hash can be invalid even without a signature. An incomplete
            // embedded check can leave an observed catalog listing unverified.
            Some("invalid" | "unverified") => {
                let embedded = state.get("embedded").and_then(Value::as_str);
                let catalog = state.get("catalog").and_then(Value::as_str);
                match (embedded, catalog) {
                    (Some("valid" | "invalid"), _)
                    | (
                        _,
                        Some("listed_untrusted" | "listed_trusted_sha1_only" | "listed_trusted"),
                    ) => Self::Signed,
                    (Some("unsigned"), Some("not_listed")) => Self::Unsigned,
                    _ => Self::Unknown,
                }
            }
            _ => Self::Unknown,
        }
    }
}

/// What the stored identity says about the content, for grouping and rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    /// The content's SHA-256 (the repository key).
    pub sha256: Option<Sha256Hex>,
    /// The file's kind. `None` when the record does not say.
    pub kind: Option<FileKind>,
    /// For a script, the classifier's script kind (`power_shell`,
    /// `batch`, `vb_script` and so on).
    pub script_kind: Option<String>,
    /// Signature presence from the computed signing state.
    #[serde(default)]
    pub signature: SignaturePresence,
    /// Positive signer evidence reported at fileid verification time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_issue: Option<palisade_fileid::authenticode::SignerIssue>,
    /// The publisher of the trusted signer, if one vouches for the file.
    pub publisher: Option<String>,
    /// The product name the trusted signer's rule would use.
    pub signer_product: Option<String>,
    /// The leaf certificate's TBS hash (SHA-256), for the trusted signer.
    pub signer_tbs: Option<String>,
    /// Whether the trusted signer vouches for the file via a signed catalog.
    #[serde(default)]
    pub catalog_signed: bool,
    /// Dotted EKU OIDs on the trusted signer's leaf certificate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_ekus: Vec<String>,
    /// The version resource's `ProductName`.
    pub product_name: Option<String>,
    /// The version resource's `CompanyName`: free text, never a publisher.
    pub company_name: Option<String>,
    /// `FileVersion`, preferring the numeric quad.
    pub file_version: Option<String>,
    /// `ProductVersion`, preferring the numeric quad.
    pub product_version: Option<String>,
    /// The effective file name (version-resource chain).
    pub file_name: Option<String>,
    /// The Windows Installer `ProductCode`.
    pub product_code: Option<String>,
    /// The Windows Installer `UpgradeCode`.
    pub upgrade_code: Option<String>,
    /// The installer's signature covers the database containing its upgrade code.
    #[serde(default)]
    pub installer_verified: bool,
    /// The packaged app's family name.
    pub pfn: Option<String>,
    /// The package signature binds the family name and manifest.
    #[serde(default)]
    pub package_verified: bool,
    /// The package is a framework package (a shared runtime).
    pub framework_package: bool,
    /// The masquerade score (0 to 100).
    pub masquerade: u8,
    /// The content is empty: its digests identify nothing.
    pub empty: bool,
}

impl FileFacts {
    /// Reads the facts from a stored identity.
    #[must_use]
    pub fn from_content(content: &IdentityContent) -> Self {
        Self::from_map(content.as_map())
    }

    /// Reads the facts from a `fileid.v1` JSON object.
    #[must_use]
    pub fn from_map(m: &Map<String, Value>) -> Self {
        let hashes = computed(m.get("hashes"));
        let signing = computed(m.get("signing_state"));
        let signature = SignaturePresence::from_signing_state(signing);
        let signer = signing
            .filter(|s| s.get("state").and_then(Value::as_str) == Some("trusted"))
            .and_then(|s| s.get("signer"))
            .and_then(Value::as_object);
        let version = computed(m.get("pe"))
            .and_then(|p| p.get("version"))
            .and_then(Value::as_object);
        let installer = computed(m.get("installer"));
        let package = computed(m.get("package"));
        let kind = computed(m.get("kind"));
        let derived = m.get("derived").and_then(Value::as_object);
        let pe_driver = computed(m.get("pe"))
            .and_then(|p| p.get("is_kernel_driver"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let file_kind = kind.map(|k| {
            let content = text(k.get("content_kind"));
            let sub = text(k.get("pe_sub_kind"));
            match (content.as_deref(), sub.as_deref()) {
                (Some("pe"), _) if pe_driver => FileKind::Driver,
                (Some("pe"), Some("driver")) => FileKind::Driver,
                (Some("pe"), Some("exe" | "scr")) => FileKind::Exe,
                (Some("pe"), Some("dll" | "ocx" | "cpl" | "resource_only")) => FileKind::Dll,
                (Some("script"), _) => FileKind::Script,
                (Some("msi" | "msp" | "mst" | "msm"), _) => FileKind::Installer,
                (Some("msix" | "appx" | "msix_bundle" | "appx_bundle"), _) => FileKind::Package,
                _ => FileKind::Other,
            }
        });
        let quad = |v: Option<&Map<String, Value>>, quad: &str, plain: &str| {
            v.and_then(|v| text(v.get(quad)).or_else(|| text(v.get(plain))))
        };
        Self {
            sha256: content_sha256(m),
            kind: file_kind,
            signature,
            signer_issue: signing
                .filter(|_| signature == SignaturePresence::Signed)
                .and_then(|s| s.get("signer_issue"))
                .filter(|v| v.is_string())
                .and_then(|v| Deserialize::deserialize(v).ok()),
            script_kind: kind.and_then(|k| text(k.get("script_kind"))),
            publisher: signer.and_then(|s| text(s.get("publisher_name"))),
            signer_product: signer.and_then(|s| text(s.get("product_name"))),
            signer_tbs: signer
                .and_then(|s| s.get("leaf"))
                .and_then(|l| text(l.get("tbs_hash_sha256")))
                .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|h| h.to_ascii_lowercase()),
            catalog_signed: signer.and_then(|s| s.get("source")).and_then(Value::as_str)
                == Some("catalog")
                || signing
                    .and_then(|s| s.get("catalog"))
                    .and_then(Value::as_str)
                    == Some("listed_trusted"),
            signer_ekus: signer
                .and_then(|s| s.get("leaf"))
                .and_then(|l| l.get("extended_key_usage"))
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|v| text(Some(v))).collect())
                .unwrap_or_default(),
            product_name: version.and_then(|v| text(v.get("product_name"))),
            company_name: version.and_then(|v| text(v.get("company_name"))),
            file_version: quad(version, "file_version_quad", "file_version"),
            product_version: quad(version, "product_version_quad", "product_version")
                .or_else(|| installer.and_then(|i| text(i.get("product_version")))),
            file_name: derived
                .and_then(|d| d.get("effective_file_name"))
                .and_then(|e| text(e.get("value"))),
            product_code: installer.and_then(|i| text(i.get("product_code"))),
            upgrade_code: installer.and_then(|i| text(i.get("upgrade_code"))),
            installer_verified: installer
                .and_then(|i| i.get("signature_valid"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            pfn: package.and_then(|p| text(p.get("pfn"))),
            package_verified: package
                .and_then(|p| p.get("signature_valid"))
                .and_then(Value::as_bool)
                == Some(true),
            framework_package: package
                .and_then(|p| p.get("is_framework"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            masquerade: m
                .get("masquerade")
                .and_then(|q| q.get("score"))
                .and_then(Value::as_u64)
                .map_or(0, |s| u8::try_from(s.min(100)).unwrap_or(100)),
            empty: hashes
                .and_then(|h| h.get("empty"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }
    }

    /// The product this file belongs to: the signer's product name when a
    /// trusted signer vouches for it, else the version resource's.
    #[must_use]
    pub fn product(&self) -> Option<&str> {
        self.signer_product
            .as_deref()
            .or(self.product_name.as_deref())
    }

    pub(crate) fn matches_product(&self, publisher: &str, product: &str) -> bool {
        self.publisher.as_deref() == Some(publisher) && self.product() == Some(product)
    }
}

/// The value of a `{ "status": "computed", "value": ... }` member.
pub(super) fn computed(v: Option<&Value>) -> Option<&Map<String, Value>> {
    let v = v?.as_object()?;
    if v.get("status").and_then(Value::as_str) != Some("computed") {
        return None;
    }
    v.get("value")?.as_object()
}

/// Non-blank text, trimmed.
fn text(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_owned())
}

fn content_sha256(m: &Map<String, Value>) -> Option<Sha256Hex> {
    text(m.get("content_sha256"))
        .or_else(|| {
            computed(m.get("hashes"))
                .and_then(|h| h.get("sha256"))
                .and_then(|v| text(Some(v)))
        })
        .and_then(|s| s.parse().ok())
}

/// One device's copy of a file, from the repository's [`Observation`] or an
/// event's `file` field set.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sighting {
    /// The device.
    pub device: HostId,
    /// The path on the device, as reported.
    pub path: Option<String>,
    /// Whether a non-administrator can write the file or a folder above it.
    pub user_writable: Option<bool>,
    /// The volume is a fixed local disk. `None` when not reported.
    pub fixed_volume: Option<bool>,
    /// When the device first saw it.
    pub first_seen: Option<Timestamp>,
}

impl Sighting {
    /// A sighting from the repository.
    #[must_use]
    pub fn from_observation(device: HostId, o: &Observation) -> Self {
        Self {
            device,
            path: o.path.as_ref().map(|p| p.as_str().to_owned()),
            user_writable: o.user_writable,
            fixed_volume: None,
            first_seen: o.first_seen,
        }
    }

    /// The folder holding the file: the path without its last component,
    /// lowercased (Windows paths compare case-insensitively).
    #[must_use]
    pub fn folder(&self) -> Option<String> {
        let p = self.path.as_deref()?;
        let cut = p.rfind(['\\', '/'])?;
        Some(p.get(..cut)?.to_lowercase())
    }
}

/// Counts and observation bounds carried by a Summary or Repeat event (#63).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountedWindow {
    /// Occurrences represented by this envelope.
    pub count: std::num::NonZeroU64,
    /// Start of the reported observation window.
    pub first: Timestamp,
    /// End of the reported observation window.
    pub last: Timestamp,
}

/// One execution or module load seen in an event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Execution {
    /// The device.
    pub device: HostId,
    /// When.
    pub at: Timestamp,
    /// The file that ran or loaded.
    pub sha256: Sha256Hex,
    /// Path reported for this decision, preferring the normalised path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `true` for a module load into `host`, `false` for a process start.
    pub load: bool,
    /// For a load, the process image it loaded into; for a start, the
    /// parent process image.
    pub host: Option<Sha256Hex>,
    /// The user, by SID.
    pub user: Option<String>,
    /// Whether it was blocked (or would have been, in audit).
    pub blocked: bool,
    /// Enforcement stopped it, so it did not run (an audited block still
    /// ran). Unlike `blocked`, never set in audit mode.
    #[serde(default)]
    pub prevented: bool,
    /// Present when the agent reported multiple observations in one envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate: Option<CountedWindow>,
}

impl Execution {
    /// Observation bounds and exact number of occurrences on the wire.
    pub(crate) fn observations(&self) -> (Timestamp, Timestamp, u64) {
        self.aggregate
            .map_or((self.at, self.at, 1), |w| (w.first, w.last, w.count.get()))
    }

    /// The execution an event records, if it records one: an execution,
    /// library, driver, script or installer decision with the file's
    /// SHA-256. Other events give `None`.
    #[must_use]
    pub fn from_event(e: &Event) -> Option<(Self, Option<Sighting>)> {
        let load = match e.event_type {
            EventType::LibraryDecision => true,
            EventType::ExecDecision
            | EventType::DriverDecision
            | EventType::InstallerDecision
            | EventType::PackagedAppDecision
            | EventType::ScriptDecision => false,
            _ => return None,
        };
        let file = e.file.as_ref()?;
        let sha256 = file.hashes.sha256?;
        let process = e.process.as_ref();
        let parent = process.and_then(|p| p.parent.as_deref());
        let host = if load {
            process.and_then(|p| p.hashes.sha256)
        } else {
            parent.and_then(|p| p.hashes.sha256)
        };
        let sighting = Sighting {
            device: e.host.id,
            path: file.path.as_ref().map(|p| p.as_str().to_owned()),
            user_writable: file.user_writable_location,
            fixed_volume: file.device_type.map(|d| d == DeviceType::Fixed),
            first_seen: Some(e.aggregate.as_ref().map_or(e.ts, |a| a.first_seen)),
        };
        Some((
            Self {
                device: e.host.id,
                at: e.ts,
                sha256,
                path: file
                    .path_normalised
                    .as_ref()
                    .or(file.path.as_ref())
                    .map(|path| path.as_str().to_owned()),
                load,
                host,
                user: e
                    .user
                    .as_ref()
                    .and_then(|u| u.sid.as_ref())
                    .map(|s| s.as_str().to_owned()),
                blocked: matches!(e.outcome, Outcome::Blocked | Outcome::Audited),
                prevented: e.outcome == Outcome::Blocked,
                aggregate: e.aggregate.as_ref().map(|a| CountedWindow {
                    count: a.count,
                    first: a.first_seen,
                    last: a.last_seen,
                }),
            },
            Some(sighting),
        ))
    }
}

/// Observed parent and grandparent process context for a file's execution (#74, #75).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AncestorObservation {
    /// Immediate parent image SHA-256, when known.
    pub parent_sha256: Option<Sha256Hex>,
    /// Immediate parent normalised image path, when known.
    pub parent_path: Option<String>,
    /// Immediate parent trusted signer publisher, when known.
    pub parent_publisher: Option<String>,
    /// Grandparent image SHA-256, when known.
    pub grandparent_sha256: Option<Sha256Hex>,
    /// Grandparent normalised image path, when known.
    pub grandparent_path: Option<String>,
    /// Grandparent trusted signer publisher, when known.
    pub grandparent_publisher: Option<String>,
}

/// Everything grouping and recommendation know about one tenant's files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// The facts of each file, by SHA-256.
    pub files: BTreeMap<Sha256Hex, FileFacts>,
    /// Tenant inventory flags for hashes observed in this group.
    pub(crate) tenant_file_rarity: BTreeMap<Sha256Hex, crate::analytics::rarity::FileRarity>,
    /// Where each file was seen.
    pub sightings: BTreeMap<Sha256Hex, Vec<Sighting>>,
    /// Server edition in each host's latest OS report, ordered by event time and ID.
    server_os: BTreeMap<HostId, (Timestamp, Uuid7, bool)>,
    /// Observed process endpoints for software metering.
    pub(crate) lifetimes: lifetimes::Lifetimes,
    /// Executions and loads, in any order.
    pub executions: Vec<Execution>,
    /// Observed parent and grandparent execution context per file (#74, #75).
    pub ancestors: BTreeMap<Sha256Hex, Vec<AncestorObservation>>,
}

impl Evidence {
    /// Whether the device's last reported OS identifies a Windows Server edition.
    #[must_use]
    pub fn is_server(&self, device: HostId) -> bool {
        self.server_os
            .get(&device)
            .is_some_and(|(_, _, server)| *server)
    }

    /// Adds inventory-only sightings and registered identities for the scoped devices.
    pub(crate) fn add_inventory(
        &mut self,
        tenant: palisade_proto::events::TenantId,
        devices: impl IntoIterator<Item = HostId>,
        inventory: &crate::enrol::MemoryDeviceInventory,
        repo: &impl crate::enrol::FileRepository,
    ) {
        for device in devices {
            if let Some(snapshot) = inventory.snapshot(tenant, device) {
                for file in snapshot.files {
                    self.add_sighting(
                        file.sha256,
                        Sighting {
                            device,
                            path: Some(file.path),
                            user_writable: file.user_writable,
                            fixed_volume: file.fixed_volume,
                            first_seen: Some(file.observed_at),
                        },
                    );
                }
            } else {
                for (sha, observation) in repo.device_files(tenant, device) {
                    self.add_sighting(sha, Sighting::from_observation(device, &observation));
                }
            }
        }
        let hashes: BTreeSet<_> = self
            .files
            .keys()
            .chain(self.sightings.keys())
            .copied()
            .collect();
        for sha in hashes {
            if let Some(identity) = repo.identity(tenant, &sha) {
                self.add_identity(sha, &identity.content);
            }
        }
    }

    /// A learning observation is a sighting. Counting it as a run would invent execution history.
    pub(crate) fn add_learning_sighting(&mut self, event: &Event) {
        let (EventType::LearningItem, Some(learning), Some(file)) =
            (event.event_type, &event.learning, &event.file)
        else {
            return;
        };
        let Some(hash) = file.hashes.sha256 else {
            return;
        };
        self.add_sighting(
            hash,
            Sighting {
                device: event.host.id,
                path: file
                    .path_normalised
                    .as_ref()
                    .or(file.path.as_ref())
                    .map(|p| p.as_str().to_owned()),
                fixed_volume: file.device_type.map(|v| v == DeviceType::Fixed),
                user_writable: file.user_writable_location,
                first_seen: Some(learning.first_seen),
            },
        );
        let (kind, script_kind) = match file.object_type {
            Some(ObjectType::Executable) => (FileKind::Exe, None),
            Some(ObjectType::Library) => (FileKind::Dll, None),
            Some(ObjectType::Driver) => (FileKind::Driver, None),
            Some(ObjectType::Installer) => (FileKind::Installer, None),
            Some(ObjectType::PackagedApp) => (FileKind::Package, None),
            Some(ObjectType::Script(kind)) => (FileKind::Script, Some(kind.as_str().to_owned())),
            _ => return,
        };
        self.files.entry(hash).or_insert_with(|| FileFacts {
            sha256: Some(hash),
            kind: Some(kind),
            script_kind,
            ..FileFacts::default()
        });
    }

    /// Adds a stored identity.
    pub fn add_identity(&mut self, sha256: Sha256Hex, content: &IdentityContent) {
        let mut facts = FileFacts::from_content(content);
        facts.sha256 = Some(sha256);
        self.files.insert(sha256, facts);
    }

    /// Adds a sighting.
    pub fn add_sighting(&mut self, sha256: Sha256Hex, sighting: Sighting) {
        let list = self.sightings.entry(sha256).or_default();
        if !list.contains(&sighting) {
            list.push(sighting);
        }
    }

    /// Adds what an event records, if anything. A file seen only in events
    /// gets a minimal record from the event's version info and signer, which
    /// is never trusted as a publisher: only the repository's identity can
    /// say a signer vouches for the file.
    pub fn add_event(&mut self, e: &Event) {
        if palisade_proto::discovery::is_forwarded_event(e) {
            // Forwarded collector events never impersonate live agent evidence;
            // they enter recommendation and triage pipelines via
            // `crate::discovery::merge` with `DiscoverySource::Forwarded`.
            return;
        }
        self.lifetimes.observe(e);
        if let Some(os) = &e.host.os {
            let mut words = os.as_str().split_ascii_whitespace();
            let server = words.any(|word| word.eq_ignore_ascii_case("windows"))
                && words
                    .next()
                    .is_some_and(|w| w.eq_ignore_ascii_case("server"));
            let sample = (e.ts, e.event_id, server);
            let latest = self.server_os.entry(e.host.id).or_insert(sample);
            if (e.ts, e.event_id) > (latest.0, latest.1) {
                *latest = sample;
            }
        }
        let Some((exec, sighting)) = Execution::from_event(e) else {
            return;
        };
        if let Some(f) = e.file.as_ref() {
            self.files.entry(exec.sha256).or_insert_with(|| {
                let v = &f.version_info;
                let name = |t: &Option<palisade_proto::events::Name>| {
                    t.as_ref().map(|n| n.as_str().to_owned())
                };
                FileFacts {
                    sha256: Some(exec.sha256),
                    kind: Some(match e.event_type {
                        EventType::LibraryDecision => FileKind::Dll,
                        EventType::DriverDecision => FileKind::Driver,
                        EventType::ScriptDecision => FileKind::Script,
                        EventType::InstallerDecision => FileKind::Installer,
                        EventType::PackagedAppDecision => FileKind::Package,
                        _ => FileKind::Exe,
                    }),
                    product_name: name(&v.product_name),
                    company_name: name(&v.company),
                    file_version: name(&v.file_version),
                    product_version: name(&v.product_version),
                    file_name: name(&v.original_filename),
                    ..FileFacts::default()
                }
            });
        }
        if let Some(s) = sighting {
            self.add_sighting(exec.sha256, s);
        }
        if !exec.load
            && let Some(proc_info) = e.process.as_ref()
        {
            let parent = proc_info.parent.as_deref();
            let obs = AncestorObservation {
                parent_sha256: parent.and_then(|p| p.hashes.sha256),
                parent_path: parent
                    .and_then(|p| p.image_path_normalised.as_ref().or(p.image_path.as_ref()))
                    .map(|p| p.as_str().to_owned()),
                parent_publisher: parent.and_then(|p| {
                    p.signers
                        .as_slice()
                        .iter()
                        .find(|s| {
                            s.chain_valid == Some(true)
                                && matches!(s.verification_error, None | Some(0))
                        })
                        .and_then(|s| s.publisher.as_ref())
                        .map(|n| n.as_str().to_owned())
                }),
                grandparent_sha256: None,
                grandparent_path: proc_info
                    .grandparent
                    .as_ref()
                    .and_then(|g| g.image_path.as_ref())
                    .map(|p| p.as_str().to_owned()),
                grandparent_publisher: None,
            };
            if obs.parent_sha256.is_some()
                || obs.parent_path.is_some()
                || obs.parent_publisher.is_some()
                || obs.grandparent_path.is_some()
            {
                let list = self.ancestors.entry(exec.sha256).or_default();
                if !list.contains(&obs) {
                    list.push(obs);
                }
            }
        }
        self.executions.push(exec);
    }

    /// The devices each file was seen or ran on.
    #[must_use]
    pub fn devices_of(&self, sha256: &Sha256Hex) -> BTreeSet<HostId> {
        let mut out: BTreeSet<HostId> = self
            .sightings
            .get(sha256)
            .into_iter()
            .flatten()
            .map(|s| s.device)
            .collect();
        out.extend(
            self.executions
                .iter()
                .filter(|x| x.sha256 == *sha256)
                .map(|x| x.device),
        );
        out
    }
}

#[cfg(test)]
mod tests;
