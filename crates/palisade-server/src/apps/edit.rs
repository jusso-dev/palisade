//! Administrator edits of applications (#72): merge, split, move, rename,
//! confirm and remove, plus the per-version view and the dependency check.
//!
//! Every edit pins the files it places, so the heuristics never move them
//! back (a sticky manual assignment), and records what it did as an
//! [`EditRecord`] for the audit trail (#229 stores it). The functions here
//! are pure: they change [`Application`] values, and the caller stores the
//! result through [`super::ApplicationStore`].

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::ops::Version;
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::Serialize;

use super::evidence::{Evidence, FileKind};
use super::grouping::{LOAD_RATIO_PERCENT, describe};
use super::model::{Application, Member, Role, Source, check_name};

/// What an edit did, for the audit trail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EditRecord {
    /// Who.
    pub actor: String,
    /// When.
    pub at: Timestamp,
    /// `merge`, `split`, `move`, `rename`, `confirm` or `remove`.
    pub action: &'static str,
    /// The applications it touched.
    pub applications: Vec<Uuid7>,
    /// The files it moved, if any.
    pub files: Vec<Sha256Hex>,
    /// Anything else, for reading.
    pub detail: String,
}

/// Why an edit was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditError {
    /// An application named in the edit does not exist.
    UnknownApplication(Uuid7),
    /// A file named in the edit is not a member of the application.
    NotAMember(Sha256Hex),
    /// The edit would leave an application with no files.
    WouldEmpty(Uuid7),
    /// An application cannot be merged into itself.
    SameApplication,
    /// A bad name.
    Name(String),
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownApplication(id) => write!(f, "no application {id}"),
            Self::NotAMember(s) => write!(f, "file {s} is not a member of the application"),
            Self::WouldEmpty(id) => write!(f, "the edit would leave application {id} empty"),
            Self::SameApplication => f.write_str("an application cannot be merged into itself"),
            Self::Name(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for EditError {}

fn record(
    actor: &str,
    at: Timestamp,
    action: &'static str,
    applications: Vec<Uuid7>,
    files: Vec<Sha256Hex>,
    detail: String,
) -> EditRecord {
    EditRecord {
        actor: actor.to_owned(),
        at,
        action,
        applications,
        files,
        detail,
    }
}

fn made_manual(app: &mut Application) {
    if app.source == Source::Heuristic {
        app.source = Source::Manual;
    }
}

/// Merges `from` into `into`: members are de-duplicated (the higher
/// confidence wins, and a pin is kept), keys, tags and exclusions are
/// combined, and every member is pinned. `from` is removed by the caller.
///
/// # Errors
///
/// [`EditError::SameApplication`].
pub fn merge(
    into: &mut Application,
    from: &Application,
    evidence: &Evidence,
    actor: &str,
    at: Timestamp,
) -> Result<EditRecord, EditError> {
    if into.id == from.id {
        return Err(EditError::SameApplication);
    }
    let mut members: BTreeMap<Sha256Hex, Member> = BTreeMap::new();
    for m in into.members.iter().chain(&from.members) {
        let e = members.entry(m.sha256).or_insert_with(|| m.clone());
        e.confidence = e.confidence.max(m.confidence);
        e.pinned = true;
        if e.version.is_none() {
            e.version.clone_from(&m.version);
        }
    }
    into.members = members.into_values().collect();
    for m in &mut into.members {
        m.confidence = 100;
    }
    union_into(&mut into.keys, &from.keys);
    union_into(&mut into.tags, &from.tags);
    let mut excluded: BTreeSet<Sha256Hex> = into
        .excluded
        .iter()
        .chain(&from.excluded)
        .copied()
        .collect();
    for m in &into.members {
        excluded.remove(&m.sha256);
    }
    into.excluded = excluded.into_iter().collect();
    if into.category.is_none() {
        into.category.clone_from(&from.category);
    }
    into.shared_component &= from.shared_component;
    made_manual(into);
    describe(into, evidence);
    Ok(record(
        actor,
        at,
        "merge",
        vec![into.id, from.id],
        Vec::new(),
        format!("merged {:?} into {:?}", from.name, into.name),
    ))
}

fn union_into(a: &mut Vec<String>, b: &[String]) {
    let all: BTreeSet<String> = a.iter().chain(b).cloned().collect();
    *a = all.into_iter().collect();
}

/// How to split an application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitBy {
    /// The members whose version starts with this text (for example `2.`)
    /// go to the new application.
    VersionPrefix(String),
    /// The members seen under this folder (lowercase, no trailing `\`) go
    /// to the new application.
    Folder(String),
    /// These members go to the new application.
    Files(Vec<Sha256Hex>),
}

/// Splits members of `app` into a new application with ID `new_id`, named
/// `name`. Both keep their keys (the new one takes none, so regrouping
/// keeps the split), and every moved member is pinned.
///
/// # Errors
///
/// [`EditError::WouldEmpty`] when the split takes every member or none,
/// [`EditError::NotAMember`] for a listed file that is not a member, and
/// [`EditError::Name`].
pub fn split(
    app: &mut Application,
    by: &SplitBy,
    new_id: Uuid7,
    name: &str,
    evidence: &Evidence,
    actor: &str,
    at: Timestamp,
) -> Result<(Application, EditRecord), EditError> {
    let name = check_name(name).map_err(EditError::Name)?;
    let take: BTreeSet<Sha256Hex> = match by {
        SplitBy::VersionPrefix(p) => app
            .members
            .iter()
            .filter(|m| {
                m.version
                    .as_deref()
                    .is_some_and(|v| v.starts_with(p.as_str()))
            })
            .map(|m| m.sha256)
            .collect(),
        SplitBy::Folder(folder) => {
            let folder = folder.trim_end_matches('\\').to_lowercase();
            app.members
                .iter()
                .filter(|m| {
                    evidence
                        .sightings
                        .get(&m.sha256)
                        .into_iter()
                        .flatten()
                        .filter_map(super::evidence::Sighting::folder)
                        .any(|f| f == folder || f.starts_with(&format!("{folder}\\")))
                })
                .map(|m| m.sha256)
                .collect()
        }
        SplitBy::Files(files) => {
            for f in files {
                if app.member(f).is_none() {
                    return Err(EditError::NotAMember(*f));
                }
            }
            files.iter().copied().collect()
        }
    };
    if take.is_empty() || take.len() == app.members.len() {
        return Err(EditError::WouldEmpty(app.id));
    }
    let (moved, kept): (Vec<Member>, Vec<Member>) = app
        .members
        .drain(..)
        .partition(|m| take.contains(&m.sha256));
    app.members = kept;
    let mut new = Application {
        id: new_id,
        keys: Vec::new(),
        name,
        custom_name: true,
        members: moved
            .into_iter()
            .map(|mut m| {
                m.pinned = true;
                m.confidence = 100;
                m
            })
            .collect(),
        source: Source::Manual,
        excluded: Vec::new(),
        tags: app.tags.clone(),
        ..app.clone()
    };
    for m in &mut app.members {
        m.pinned = true;
    }
    made_manual(app);
    describe(app, evidence);
    describe(&mut new, evidence);
    let files = new.members.iter().map(|m| m.sha256).collect();
    let rec = record(
        actor,
        at,
        "split",
        vec![app.id, new.id],
        files,
        format!("split {:?} out of {:?}", new.name, app.name),
    );
    Ok((new, rec))
}

/// Moves `files` from `from` to `to`. They are pinned in `to` and excluded
/// from `from`, so the heuristics do not put them back.
///
/// # Errors
///
/// [`EditError::NotAMember`], [`EditError::SameApplication`].
pub fn move_members(
    from: &mut Application,
    to: &mut Application,
    files: &[Sha256Hex],
    evidence: &Evidence,
    actor: &str,
    at: Timestamp,
) -> Result<EditRecord, EditError> {
    if from.id == to.id {
        return Err(EditError::SameApplication);
    }
    for f in files {
        if from.member(f).is_none() {
            return Err(EditError::NotAMember(*f));
        }
    }
    let take: BTreeSet<Sha256Hex> = files.iter().copied().collect();
    let (moved, kept): (Vec<Member>, Vec<Member>) = from
        .members
        .drain(..)
        .partition(|m| take.contains(&m.sha256));
    from.members = kept;
    for f in &take {
        if !from.excluded.contains(f) {
            from.excluded.push(*f);
        }
    }
    from.excluded.sort_unstable();
    to.excluded.retain(|f| !take.contains(f));
    to.members.retain(|m| !take.contains(&m.sha256));
    for mut m in moved {
        m.pinned = true;
        m.confidence = 100;
        to.members.push(m);
    }
    made_manual(from);
    made_manual(to);
    describe(from, evidence);
    describe(to, evidence);
    Ok(record(
        actor,
        at,
        "move",
        vec![from.id, to.id],
        take.into_iter().collect(),
        format!("moved files from {:?} to {:?}", from.name, to.name),
    ))
}

/// Adds `file` to `app` as a confirmed member (a suggestion accepted, or a
/// dependency added), pinned at confidence 100.
pub fn confirm(
    app: &mut Application,
    file: Sha256Hex,
    evidence: &Evidence,
    actor: &str,
    at: Timestamp,
) -> EditRecord {
    let facts = evidence.files.get(&file);
    app.excluded.retain(|f| *f != file);
    app.members.retain(|m| m.sha256 != file);
    app.members.push(Member {
        sha256: file,
        role: match facts.and_then(|f| f.kind) {
            Some(FileKind::Dll) => Role::Dll,
            Some(FileKind::Driver) => Role::Driver,
            Some(FileKind::Script) => Role::Script,
            Some(FileKind::Installer) => Role::Installer,
            Some(FileKind::Package) => Role::Package,
            _ => Role::Exe,
        },
        confidence: 100,
        version: facts.and_then(|f| f.product_version.clone().or_else(|| f.file_version.clone())),
        pinned: true,
    });
    made_manual(app);
    describe(app, evidence);
    record(
        actor,
        at,
        "confirm",
        vec![app.id],
        vec![file],
        String::new(),
    )
}

/// Removes `file` from `app` and excludes it, so the heuristics do not
/// add it back.
///
/// # Errors
///
/// [`EditError::NotAMember`], and [`EditError::WouldEmpty`] for the last
/// member (remove the application instead).
pub fn remove_member(
    app: &mut Application,
    file: Sha256Hex,
    evidence: &Evidence,
    actor: &str,
    at: Timestamp,
) -> Result<EditRecord, EditError> {
    if app.member(&file).is_none() {
        return Err(EditError::NotAMember(file));
    }
    if app.members.len() == 1 {
        return Err(EditError::WouldEmpty(app.id));
    }
    app.members.retain(|m| m.sha256 != file);
    if !app.excluded.contains(&file) {
        app.excluded.push(file);
        app.excluded.sort_unstable();
    }
    made_manual(app);
    describe(app, evidence);
    Ok(record(
        actor,
        at,
        "remove",
        vec![app.id],
        vec![file],
        String::new(),
    ))
}

/// Renames `app`; regrouping keeps the name.
///
/// # Errors
///
/// [`EditError::Name`].
pub fn rename(
    app: &mut Application,
    name: &str,
    actor: &str,
    at: Timestamp,
) -> Result<EditRecord, EditError> {
    let name = check_name(name).map_err(EditError::Name)?;
    let detail = format!("renamed {:?} to {name:?}", app.name);
    app.name = name;
    app.custom_name = true;
    Ok(record(
        actor,
        at,
        "rename",
        vec![app.id],
        Vec::new(),
        detail,
    ))
}

/// The members of one version of an application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VersionView {
    /// The version, or `None` for members without one.
    pub version: Option<String>,
    /// Its members.
    pub members: Vec<Sha256Hex>,
    /// Files this version has that the previous one lacks, by file name
    /// (a file whose content changed between versions is neither added nor
    /// removed).
    pub added: Vec<String>,
    /// Files the previous version has that this one lacks.
    pub removed: Vec<String>,
}

/// The application's members per version, oldest first, with what each
/// version adds and removes compared with the one before: "version X adds
/// N files". Files are compared by their effective file name, lowercase.
#[must_use]
pub fn versions(app: &Application, evidence: &Evidence) -> Vec<VersionView> {
    let name_of = |s: &Sha256Hex| {
        evidence
            .files
            .get(s)
            .and_then(|f| f.file_name.clone())
            .map_or_else(|| s.to_string(), |n| n.to_lowercase())
    };
    let mut by: BTreeMap<(Option<Version>, Option<String>), Vec<Sha256Hex>> = BTreeMap::new();
    for m in &app.members {
        let v = m
            .version
            .as_deref()
            .and_then(Version::parse_fact)
            .map(|v| v.0);
        // Members of the same numeric version under different spellings
        // are one version, shown with the first spelling.
        let key = by
            .keys()
            .find(|(n, _)| n.is_some() && *n == v)
            .cloned()
            .unwrap_or((v, m.version.clone()));
        by.entry(key).or_default().push(m.sha256);
    }
    let mut out = Vec::new();
    let mut prev: Option<BTreeSet<String>> = None;
    for ((_, version), mut members) in by {
        members.sort_unstable();
        let names: BTreeSet<String> = members.iter().map(name_of).collect();
        let (added, removed) = match (&prev, &version) {
            (Some(p), Some(_)) => (
                names.difference(p).cloned().collect(),
                p.difference(&names).cloned().collect(),
            ),
            _ => (Vec::new(), Vec::new()),
        };
        if version.is_some() {
            prev = Some(names);
        }
        out.push(VersionView {
            version,
            members,
            added,
            removed,
        });
    }
    out
}

/// A library the application's programs load that is not one of its
/// members: allowing the programs alone would leave it blocked ("the exe
/// is allowed but its DLL is blocked").
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MissingDependency {
    /// The library.
    pub sha256: Sha256Hex,
    /// Its file name, if known.
    pub file_name: Option<String>,
    /// Loads of it into the application's programs.
    pub loads: u64,
    /// Of the hosting programs' runs, the share that loaded it, in percent.
    pub ratio_percent: u64,
    /// The shared component it belongs to, if any: allow that instead of
    /// adding the library to this application.
    pub shared_component: Option<Uuid7>,
    /// Whether it was blocked (or would have been) at least once.
    pub blocked: bool,
}

/// The libraries the application's programs load that are not members,
/// most loaded first. `all` is every application of the tenant, so a
/// library in a shared component is reported with that component.
#[must_use]
pub fn missing_dependencies(
    app: &Application,
    all: &[Application],
    evidence: &Evidence,
) -> Vec<MissingDependency> {
    let members: BTreeSet<Sha256Hex> = app.members.iter().map(|m| m.sha256).collect();
    let programs: BTreeSet<Sha256Hex> = app
        .members
        .iter()
        .filter(|m| {
            matches!(
                m.role,
                Role::MainExe | Role::Exe | Role::Updater | Role::Uninstaller
            )
        })
        .map(|m| m.sha256)
        .collect();
    let runs = evidence
        .executions
        .iter()
        .filter(|x| !x.load && programs.contains(&x.sha256))
        .count() as u64;
    let mut found: BTreeMap<Sha256Hex, (u64, bool)> = BTreeMap::new();
    for x in &evidence.executions {
        if x.load
            && !members.contains(&x.sha256)
            && x.host.as_ref().is_some_and(|h| programs.contains(h))
        {
            let e = found.entry(x.sha256).or_default();
            e.0 += 1;
            e.1 |= x.blocked;
        }
    }
    let shared_of: BTreeMap<Sha256Hex, Uuid7> = all
        .iter()
        .filter(|a| a.shared_component)
        .flat_map(|a| a.members.iter().map(move |m| (m.sha256, a.id)))
        .collect();
    let mut out: Vec<MissingDependency> = found
        .into_iter()
        .map(|(sha256, (loads, blocked))| MissingDependency {
            sha256,
            file_name: evidence
                .files
                .get(&sha256)
                .and_then(|f| f.file_name.clone()),
            loads,
            ratio_percent: loads
                .min(runs)
                .saturating_mul(100)
                .checked_div(runs)
                .unwrap_or(0),
            shared_component: shared_of.get(&sha256).copied(),
            blocked,
        })
        .collect();
    out.sort_by(|a, b| b.loads.cmp(&a.loads).then(a.sha256.cmp(&b.sha256)));
    out
}

/// Whether a missing dependency is loaded consistently enough that adding
/// it is the expected fix (the grouping's own threshold).
#[must_use]
pub const fn is_consistent(d: &MissingDependency) -> bool {
    d.ratio_percent >= LOAD_RATIO_PERCENT
}

#[cfg(test)]
mod tests;
