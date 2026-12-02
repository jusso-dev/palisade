//! Bounded offline install capture. Inventory proves content at the scanned
//! location. Canonical events separately prove who wrote, ran or loaded it.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;

use base64::Engine as _;
use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_fileid::catalog::{CatalogEntry, EntryKind, build_catalog};
use palisade_fileid::hash::{Digest, HashAlgorithm};
use palisade_proto::events::{
    Event, EventType, FimChange, HostId, Outcome, Sha256Hex, TenantId, Timestamp, Uuid7,
};
use serde::Serialize;

use super::capture::{CaptureFile, CaptureKind, RescanStatus, application, is_os_noise, rescan};
use super::evidence::computed;
use super::folder::{Root, scan_folder};
use super::{Evidence, model};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Debug, clap::Args)]
pub(crate) struct InstallArgs {
    /// Signed inventory taken after the session, using absolute paths.
    scan: PathBuf,
    /// Scan key SHA-256 printed by pal for the post-install archive.
    #[arg(long)]
    key_sha256: Sha256Hex,
    /// Signed inventory of the same folder, completed before starting the installer.
    #[arg(long)]
    before: PathBuf,
    /// Scan key SHA-256 printed by pal for the pre-install archive.
    #[arg(long)]
    before_key_sha256: Sha256Hex,
    /// Absolute installation folder covered by both inventories.
    #[arg(long)]
    root: String,
    /// Name of the captured application.
    #[arg(long)]
    name: String,
    /// Trusted canonical event export (JSON Lines, at most 32 MiB and 50000 records).
    #[arg(long)]
    events: PathBuf,
    /// Enrolled host ID of the packaging machine.
    #[arg(long)]
    host_id: Uuid7,
    /// Installer instance from process.created, PID-creation_microseconds.
    #[arg(long)]
    root_process: ProcessKey,
    /// Exclusive session end in UTC, before the final scan.
    #[arg(long)]
    until: Timestamp,
    /// Include an unsigned catalog definition for the captured members with this Windows OSAttr.
    #[arg(long, value_name = "OSATTR")]
    catalog_os_attr: Option<String>,
    /// Later signed inventory of the same folder, for a member-by-member rescan.
    #[arg(long, requires = "rescan_key_sha256")]
    rescan: Option<PathBuf>,
    /// Pinned SHA-256 of the later scan key.
    #[arg(long, requires = "rescan")]
    rescan_key_sha256: Option<Sha256Hex>,
}

#[derive(Clone, Copy)]
struct Start {
    creator: Option<ProcessKey>,
    id: Uuid7,
}

struct Observation {
    id: Uuid7,
    actor: Option<ProcessKey>,
    path: Option<String>,
    sha256: Option<Sha256Hex>,
    written: bool,
    event_type: EventType,
    at: Timestamp,
}

#[derive(Default)]
struct Session {
    tenant: Option<TenantId>,
    starts: BTreeMap<ProcessKey, Start>,
    observations: Vec<Observation>,
    unresolved: BTreeSet<Gap>,
}

#[derive(Serialize, PartialOrd, Ord, PartialEq, Eq)]
struct Gap {
    path: Option<String>,
    event: Option<Uuid7>,
    reason: &'static str,
}

#[derive(Serialize)]
struct Attribution {
    path: String,
    actor: String,
    event: Uuid7,
    event_type: &'static str,
}

fn patch_report(
    now: &CaptureFile,
    patched: &CaptureFile,
    members: &BTreeMap<String, bool>,
) -> serde_json::Value {
    let captured: BTreeSet<_> = members.keys().map(|path| path.to_lowercase()).collect();
    let mut member_changes = Vec::new();
    let mut new_paths = Vec::new();
    for row in rescan(now, patched) {
        if captured.contains(&row.path) {
            member_changes.push(row);
        } else if row.status == RescanStatus::New {
            new_paths.push(row);
        }
    }
    serde_json::json!({"at": patched.captured_at, "member_changes": member_changes, "unattributed_new_paths": new_paths})
}

fn catalog(capture: &CaptureFile, os_attr: &str) -> Result<serde_json::Value> {
    let mut entries = Vec::new();
    for file in capture.executable_files() {
        let hashes =
            computed(file.identity.as_map().get("hashes")).ok_or("missing catalog hashes")?;
        let (kind, digest) = match hashes.get("authoritative").and_then(|v| v.as_str()) {
            Some("authenticode_sha256") => {
                let image = computed(hashes.get("authenticode"))
                    .filter(|i| i.get("conformant").and_then(|v| v.as_bool()) == Some(true))
                    .ok_or("missing conformant PE image hashes")?;
                let hash = image
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .ok_or("missing PE SHA-256")?;
                (
                    EntryKind::PeImage,
                    Digest::parse(HashAlgorithm::Sha256, hash)?,
                )
            }
            Some("sha256")
                if computed(file.identity.as_map().get("kind"))
                    .and_then(|k| k.get("content_kind"))
                    .and_then(|k| k.as_str())
                    != Some("pe")
                    || computed(hashes.get("authenticode"))
                        .and_then(|a| a.get("conformant"))
                        .and_then(|v| v.as_bool())
                        == Some(false) =>
            {
                (
                    EntryKind::Flat,
                    Digest::new(HashAlgorithm::Sha256, file.sha256.as_bytes())?,
                )
            }
            _ => return Err("missing authoritative catalog digest".into()),
        };
        entries.push(CatalogEntry {
            kind,
            digest,
            file_name: file
                .path
                .rsplit('\\')
                .next()
                .unwrap_or(&file.path)
                .to_owned(),
        });
    }
    let ctl = build_catalog(
        &entries,
        &capture.name,
        os_attr,
        capture.captured_at.unix_micros().div_euclid(1_000_000),
    )?;
    Ok(
        serde_json::json!({"members": ctl.members, "der_base64": base64::engine::general_purpose::STANDARD.encode(ctl.der)}),
    )
}

impl Observation {
    fn from_event(e: &Event, actor: Option<ProcessKey>, root: &Root) -> Option<Self> {
        let written = match (e.event_type, e.outcome) {
            (EventType::IntegrityFimChanged, Outcome::Info)
                if matches!(
                    e.fim.as_ref().and_then(|f| f.change),
                    Some(FimChange::Created | FimChange::Modified)
                ) =>
            {
                true
            }
            (
                EventType::ExecDecision
                | EventType::LibraryDecision
                | EventType::ScriptDecision
                | EventType::InstallerDecision,
                Outcome::Allowed | Outcome::Audited,
            )
            | (EventType::ProcessCreated, Outcome::Info) => false,
            _ => return None,
        };
        let file = e.file.as_ref();
        let path = file
            .and_then(|f| f.path_normalised.as_ref().or(f.path.as_ref()))
            .or_else(|| {
                (e.event_type == EventType::ProcessCreated)
                    .then_some(e.process.as_ref())
                    .flatten()
                    .and_then(|p| p.image_path_normalised.as_ref().or(p.image_path.as_ref()))
            });
        let path = if let Some(p) = path {
            if !written && is_os_noise(p.as_str()) {
                return None;
            }
            match root.relative(p.as_str()) {
                Ok(Some(relative)) => Some(relative),
                Ok(None) => return None,
                Err(_) => None,
            }
        } else {
            None
        };
        Some(Self {
            path,
            actor,
            id: e.event_id,
            written,
            event_type: e.event_type,
            at: e.ts,
            sha256: file.and_then(|f| f.hashes.sha256),
        })
    }
}

// ProcessKey orders by PID, then creation time. A later start for this PID
// closes its previous incarnation even when that instance's stop was lost.
fn current_at(starts: &BTreeMap<ProcessKey, Start>, key: ProcessKey, at: UtcTime) -> bool {
    starts
        .range(
            ..=ProcessKey {
                pid: key.pid,
                created: at,
            },
        )
        .next_back()
        .is_some_and(|(latest, _)| *latest == key)
}

#[derive(Default)]
struct Matches {
    // Original scan path and whether the installer wrote this content.
    members: BTreeMap<String, bool>,
    attribution: Vec<Attribution>,
}

impl Session {
    fn attribute(
        &mut self,
        tree: &BTreeSet<ProcessKey>,
        now: &CaptureFile,
        root: &Root,
    ) -> Result<Matches> {
        let path_key = |path: &str| match root {
            Root::Windows(_) => palisade_core::upcase::fold(path),
            Root::Posix(_) => path.to_owned(),
        };
        let mut inventory = BTreeMap::new();
        for f in &now.files {
            if inventory.insert(path_key(&f.path), f).is_some() {
                return Err(format!("ambiguous inventory path {:?}", f.path).into());
            }
        }
        let mut matches = Matches::default();
        for obs in self.observations.drain(..) {
            let matched = obs
                .path
                .as_deref()
                .and_then(|p| inventory.get(&path_key(p)));
            let scoped = obs.actor.filter(|a| {
                tree.contains(a) && current_at(&self.starts, *a, UtcTime(obs.at.unix_micros()))
            });
            let reason = match (matched, scoped, obs.sha256) {
                (None, _, _) if obs.path.is_none() => "missing absolute file path",
                (_, None, _) => "actor has no verified chain to the installer",
                (_, _, None) => "missing observed SHA-256",
                (Some(file), Some(actor), Some(hash)) if file.sha256 == hash => {
                    matches
                        .members
                        .entry(file.path.clone())
                        .and_modify(|w| *w |= obs.written)
                        .or_insert(obs.written);
                    matches.attribution.push(Attribution {
                        path: file.path.clone(),
                        actor: actor.to_string(),
                        event: obs.id,
                        event_type: obs.event_type.as_str(),
                    });
                    continue;
                }
                _ => "observed file and SHA-256 absent from final inventory",
            };
            self.unresolved.insert(Gap {
                path: obs.path,
                event: Some(obs.id),
                reason,
            });
        }
        matches
            .attribution
            .sort_by(|a, b| (&a.path, a.event).cmp(&(&b.path, b.event)));
        Ok(matches)
    }

    fn descendants(&self, root: ProcessKey) -> BTreeSet<ProcessKey> {
        let mut starts: Vec<_> = self.starts.iter().collect();
        starts.sort_by_key(|(key, _)| (key.created, key.pid));
        let mut tree = BTreeSet::from([root]);
        for (key, start) in starts {
            if start.creator.is_some_and(|c| {
                c.created < key.created
                    && tree.contains(&c)
                    && current_at(&self.starts, c, key.created)
            }) {
                tree.insert(*key);
            }
        }
        tree
    }
}

impl InstallArgs {
    fn session(&self, device: &str, from: Timestamp, root: &Root) -> Result<Session> {
        const MAX_BYTES: usize = 32 * 1024 * 1024;
        let mut data = String::new();
        File::open(&self.events)?
            .take(MAX_BYTES as u64 + 1)
            .read_to_string(&mut data)?;
        if data.len() > MAX_BYTES {
            return Err("event export exceeds 32 MiB".into());
        }
        let mut session = Session::default();
        for (i, line) in data.lines().enumerate() {
            if i >= 50_000 {
                return Err("event export exceeds 50000 records".into());
            }
            let e = Event::from_json(line).map_err(|err| format!("event line {}: {err}", i + 1))?;
            if e.host.id.0 != self.host_id || e.ts < from || e.ts >= self.until {
                continue;
            }
            e.validate()
                .map_err(|err| format!("invalid event line {}: {err:?}", i + 1))?;
            if session
                .tenant
                .replace(e.tenant_id)
                .is_some_and(|t| t != e.tenant_id)
                || e.host
                    .name
                    .as_ref()
                    .is_some_and(|n| !n.as_str().eq_ignore_ascii_case(device))
            {
                return Err("event host or tenant conflicts with the packaging device".into());
            }
            if e.mode == Some(palisade_proto::events::EventMode::Simulate) {
                continue;
            }
            let process = e.process.as_ref();
            let actor = process.and_then(|p| {
                let key = p
                    .process_key
                    .as_ref()?
                    .as_str()
                    .parse::<ProcessKey>()
                    .ok()?;
                let at = e.ts.unix_micros();
                let valid_time = if e.event_type == EventType::ProcessCreated {
                    key.created.0 == at
                } else {
                    key.created.0 <= at
                };
                (p.pid == Some(key.pid) && valid_time).then_some(key)
            });
            if !e.clock_synced || e.aggregate.is_some() || e.event_type == EventType::AgentDropped {
                session.unresolved.insert(Gap {
                    path: None,
                    event: Some(e.event_id),
                    reason: "clock, aggregation or event loss prevents individual attribution",
                });
                continue;
            }
            if e.event_type == EventType::ProcessCreated
                && e.outcome == Outcome::Info
                && let Some(key) = actor
            {
                if key == self.root_process && e.host.name.is_none() {
                    return Err("root start needs a host name matching the signed scan".into());
                }
                let creator = process
                    .and_then(|p| p.creator_key.as_ref())
                    .and_then(|k| k.as_str().parse::<ProcessKey>().ok());
                if session
                    .starts
                    .insert(
                        key,
                        Start {
                            creator,
                            id: e.event_id,
                        },
                    )
                    .is_some()
                {
                    return Err(format!("duplicate process creation identity {key}").into());
                }
            }

            if let Some(observation) = Observation::from_event(&e, actor, root) {
                session.observations.push(observation);
            }
        }
        Ok(session)
    }

    pub(crate) fn run(&self, mut out: impl Write) -> Result<()> {
        let name = model::check_name(&self.name)?;
        let root = Root::parse(&self.root)?;
        let scan =
            |path: &std::path::Path, pin| scan_folder(path, pin, &self.root, false, &root, &name);
        let (device, mut now) = scan(&self.scan, self.key_sha256)?;
        let (old_device, before) = scan(&self.before, self.before_key_sha256)?;
        let from = Timestamp::from_unix_micros(self.root_process.created.0)
            .ok_or("invalid root creation time")?;
        if !old_device.eq_ignore_ascii_case(&device)
            || before.captured_at > from
            || from >= self.until
            || self.until > now.captured_at
        {
            return Err("session must fit between signed scans of the same device".into());
        }
        let mut session = self.session(&device, from, &root)?;
        let root_start = *session
            .starts
            .get(&self.root_process)
            .ok_or("missing exact root process.created in session")?;
        let tree = session.descendants(self.root_process);
        let changes = rescan(&before, &now);
        let Matches {
            members,
            attribution,
        } = session.attribute(&tree, &now, &root)?;
        // Inventory alone never identifies a writer, even inside the application folder.
        let writes: BTreeSet<_> = now
            .files
            .iter()
            .filter(|f| members.get(&f.path) == Some(&true))
            .map(|f| f.path.to_lowercase())
            .collect();
        for change in &changes {
            if matches!(change.status, RescanStatus::Changed | RescanStatus::New)
                && !writes.contains(&change.path)
            {
                session.unresolved.insert(Gap {
                    path: Some(change.path.clone()),
                    event: None,
                    reason: "inventory change has no attributed write",
                });
            }
        }
        let patch = if let Some((path, pin)) = self.rescan.as_deref().zip(self.rescan_key_sha256) {
            let (patch_device, patched) = scan(path, pin)?;
            if !patch_device.eq_ignore_ascii_case(&device) || patched.captured_at < now.captured_at
            {
                return Err("rescan needs a later inventory of the same device".into());
            }
            Some(patch_report(&now, &patched, &members))
        } else {
            None
        };
        now.kind = CaptureKind::Install;
        now.files.retain_mut(|f| {
            if let Some(written) = members.get(&f.path) {
                f.written = *written;
                true
            } else {
                false
            }
        });
        now.files.sort_by(|a, b| a.path.cmp(&b.path));
        let app = if now.files.is_empty() {
            None
        } else {
            now.check()?;
            let mut evidence = Evidence::default();
            now.add_to(&mut evidence, HostId(self.host_id));
            let mut app = application(&now, root_start.id, &evidence)?;
            app.install_locations = vec![self.root.clone()];
            Some(app)
        };
        let catalog = self
            .catalog_os_attr
            .as_deref()
            .filter(|_| app.is_some())
            .map(|attr| catalog(&now, attr))
            .transpose()?;
        let processes: Vec<_> = tree.iter().map(|key| serde_json::json!({
            "process_key": key.to_string(), "creator_key": session.starts[key].creator.map(|c| c.to_string()),
            "event": session.starts[key].id,
        })).collect();
        serde_json::to_writer_pretty(
            &mut out,
            &serde_json::json!({
                "device": device, "host_id": self.host_id, "tenant_id": session.tenant,
                "root_process": self.root_process.to_string(), "from": from, "until": self.until,
                "processes": processes, "attribution": attribution, "unresolved": session.unresolved,
                "inventory_changes": changes, "unsigned_catalog": catalog, "duplicates": now.duplicates(),
                "rescan": patch, "capture": app.as_ref().map(|_| &now), "application": app,
            }),
        )?;
        writeln!(out)?;
        Ok(())
    }
}
