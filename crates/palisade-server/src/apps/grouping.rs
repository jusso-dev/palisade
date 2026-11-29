//! Heuristic grouping of files into applications (#72).
//!
//! [`group`] is a pure function of a tenant's [`Evidence`] and its current
//! applications: the same inputs always give the same output, so it can be
//! re-run whenever evidence arrives. It works like this:
//!
//! 1. **Candidates.** Every file of an executable kind, except empty files,
//!    files whose masquerade score is at least
//!    [`palisade_fileid::identity::MASQUERADE_THRESHOLD`] (held for review,
//!    never grouped into a trusted application), and files an administrator
//!    pinned to an application (manual assignments are sticky).
//! 2. **Signals.** Each file gets keys, each with a score:
//!    the installer's `UpgradeCode` or `ProductCode` and the package family
//!    name (100), the install root under `Program Files` or
//!    `%LOCALAPPDATA%\Programs` (90), and the trusted signer's publisher
//!    with the product name (80). These are *strong*: at or above
//!    [`MEMBERSHIP_THRESHOLD`]. The version resource's company and product
//!    names of an unsigned file (40) and a shared folder outside the
//!    Windows directory (50) are *weak*: they only make a [`Suggestion`].
//!    A library with no strong key of its own joins the program that loads
//!    it on at least [`LOAD_RATIO_PERCENT`] of that program's runs, scored
//!    by the ratio.
//! 3. **Shared components.** A framework package, a file seen in two or
//!    more install roots, or a library loaded by programs of
//!    [`SHARED_MIN_HOSTS`] or more otherwise unrelated applications is a
//!    shared component, and so is every file that shares a signer and
//!    product, installer code or package name with one: they are grouped
//!    together, never into each application that uses them, so a runtime
//!    cannot glue unrelated applications together.
//! 4. **Components.** Files that share a strong key are joined
//!    (union-find). Each member's confidence is the best score of a key it
//!    shares with another member (or its own best key in a one-file
//!    application).
//! 5. **Stable IDs.** A component keeps the ID of the current application
//!    it shares a grouping key with, or else the one holding more than half
//!    of its files. Names, tags and categories an administrator set are
//!    kept, as are pinned members and exclusions.
//!
//! The whole tenant is regrouped each time; the output is stable, so only
//! the applications whose files changed differ. Doing only the affected
//! components is an optimisation for large tenants, tracked in #72.

use std::collections::{BTreeMap, BTreeSet};

use palisade_fileid::identity::MASQUERADE_THRESHOLD;
use palisade_policy::ops::Version;
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::Serialize;

use super::evidence::{Evidence, FileFacts, FileKind};
use super::model::{Application, MEMBERSHIP_THRESHOLD, Member, Role, Source};

/// A library loaded into a program on at least this share of the program's
/// runs, in percent, joins the program's application.
pub const LOAD_RATIO_PERCENT: u64 = 80;

/// A library loaded by programs of at least this many otherwise unrelated
/// applications is a shared component.
pub const SHARED_MIN_HOSTS: usize = 3;

/// The most install locations kept per application.
const MAX_LOCATIONS: usize = 16;

/// A file the heuristics could place only with a weak signal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Suggestion {
    /// The file.
    pub sha256: Sha256Hex,
    /// The application it may belong to.
    pub application: Uuid7,
    /// The signal's score, below [`MEMBERSHIP_THRESHOLD`].
    pub confidence: u8,
    /// Why, for reading.
    pub reason: String,
}

/// The result of a grouping run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Grouping {
    /// Every application, new, changed or unchanged.
    pub applications: Vec<Application>,
    /// IDs of current applications that no longer exist.
    pub removed: Vec<Uuid7>,
    /// Files placed only by a weak signal: confirm to add.
    pub suggestions: Vec<Suggestion>,
    /// Candidate files in no application.
    pub ungrouped: Vec<Sha256Hex>,
    /// Files held back because they look like a masquerade.
    pub held: Vec<Sha256Hex>,
}

/// One grouping signal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Upgrade(String),
    Product(String),
    Pfn(String),
    Root(String),
    Signer(String, String),
    Company(String, String),
    Folder(String),
}

impl Key {
    const fn score(&self) -> u8 {
        match self {
            Self::Upgrade(_) | Self::Product(_) | Self::Pfn(_) => 100,
            Self::Root(_) => 90,
            Self::Signer(..) => 80,
            Self::Folder(_) => 50,
            Self::Company(..) => 40,
        }
    }

    const fn strong(&self) -> bool {
        self.score() >= MEMBERSHIP_THRESHOLD
    }

    fn text(&self) -> String {
        match self {
            Self::Upgrade(c) => format!("upgrade:{c}"),
            Self::Product(c) => format!("product:{c}"),
            Self::Pfn(p) => format!("pfn:{p}"),
            Self::Root(r) => format!("root:{r}"),
            Self::Signer(p, n) => format!("signer:{p}|{n}"),
            Self::Company(c, n) => format!("company:{c}|{n}"),
            Self::Folder(f) => format!("folder:{f}"),
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::Company(c, n) => {
                format!("unsigned, with company {c:?} and product {n:?} in its version resource")
            }
            Self::Folder(f) => format!("in the same folder ({f})"),
            other => other.text(),
        }
    }
}

/// Union-find over candidate indexes.
struct Uf(Vec<usize>);

impl Uf {
    fn new(n: usize) -> Self {
        Self((0..n).collect())
    }

    fn find(&mut self, mut i: usize) -> usize {
        while self.0[i] != i {
            self.0[i] = self.0[self.0[i]];
            i = self.0[i];
        }
        i
    }

    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a != b {
            // The smaller index is the root, so components are named
            // deterministically.
            let (lo, hi) = if a < b { (a, b) } else { (b, a) };
            self.0[hi] = lo;
        }
    }
}

/// An install root: `programfiles\<a>` or `localprograms\<a>`, with the
/// next folder down when there is one. Drive letters and the `(x86)`
/// variant are dropped, so the same install on two devices has one root.
fn install_root(path: &str) -> Option<(String, Option<String>)> {
    let lower = path.to_lowercase().replace('/', "\\");
    let rest = lower.strip_prefix("\\\\?\\").unwrap_or(&lower);
    let rest = match rest.as_bytes() {
        [_, b':', ..] => rest.get(2..)?,
        _ => rest,
    };
    let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    // The last part is the file name.
    let dirs = parts.get(..parts.len().checked_sub(1)?)?;
    let (base, under) = match dirs {
        ["program files" | "program files (x86)", under @ ..] => ("programfiles", under),
        ["users", _, "appdata", "local", "programs", under @ ..] => ("localprograms", under),
        _ => return None,
    };
    let first = under.first()?;
    let level1 = format!("{base}\\{first}");
    let level2 = under.get(1).map(|second| format!("{level1}\\{second}"));
    Some((level1, level2))
}

/// The folder for a weak folder signal: lowercase, without the drive,
/// and never under the Windows directory, where unrelated files sit side by
/// side.
fn weak_folder(path: &str) -> Option<String> {
    let lower = path.to_lowercase().replace('/', "\\");
    let rest = lower.strip_prefix("\\\\?\\").unwrap_or(&lower);
    let rest = match rest.as_bytes() {
        [_, b':', ..] => rest.get(2..)?,
        _ => rest,
    };
    let cut = rest.rfind('\\')?;
    let folder = rest.get(..cut)?;
    (!folder.is_empty() && !folder.starts_with("\\windows")).then(|| folder.to_owned())
}

fn is_candidate(f: &FileFacts) -> bool {
    !f.empty && f.kind.is_some_and(|k| k != FileKind::Other)
}

fn role_of(f: &FileFacts) -> Role {
    let name = f.file_name.as_deref().unwrap_or_default().to_lowercase();
    match f.kind {
        Some(FileKind::Exe) if name.contains("unins") => Role::Uninstaller,
        Some(FileKind::Exe) if name.contains("update") => Role::Updater,
        Some(FileKind::Dll) => Role::Dll,
        Some(FileKind::Driver) => Role::Driver,
        Some(FileKind::Script) => Role::Script,
        Some(FileKind::Installer) => Role::Installer,
        Some(FileKind::Package) => Role::Package,
        _ => Role::Exe,
    }
}

/// Groups the tenant's files. `new_id` makes IDs for new applications.
#[must_use]
pub fn group(
    evidence: &Evidence,
    existing: &[Application],
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Grouping {
    let mut out = Grouping::default();
    let pinned: BTreeSet<Sha256Hex> = existing
        .iter()
        .flat_map(|a| a.members.iter().filter(|m| m.pinned).map(|m| m.sha256))
        .collect();

    // 1. Candidates.
    let mut files: Vec<Sha256Hex> = Vec::new();
    for (sha, f) in &evidence.files {
        if !is_candidate(f) || pinned.contains(sha) {
            continue;
        }
        if f.masquerade >= MASQUERADE_THRESHOLD {
            out.held.push(*sha);
            continue;
        }
        files.push(*sha);
    }
    let n = files.len();
    let pos: BTreeMap<Sha256Hex, usize> = files.iter().enumerate().map(|(i, s)| (*s, i)).collect();
    let facts = |i: usize| evidence.files.get(&files[i]);

    // 2. Signals. Install roots are split one level further where one
    // top-level folder holds several products (a vendor folder).
    let roots: Vec<BTreeSet<(String, Option<String>)>> = files
        .iter()
        .map(|s| {
            evidence
                .sightings
                .get(s)
                .into_iter()
                .flatten()
                .filter_map(|x| x.path.as_deref().and_then(install_root))
                .collect()
        })
        .collect();
    let mut products_in: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (i, rs) in roots.iter().enumerate() {
        if let Some(p) = facts(i).and_then(FileFacts::product) {
            for (l1, _) in rs {
                products_in.entry(l1.as_str()).or_default().insert(p);
            }
        }
    }
    let mut keys: Vec<BTreeSet<Key>> = vec![BTreeSet::new(); n];
    let mut shared = vec![false; n];
    for i in 0..n {
        let Some(f) = facts(i) else { continue };
        let k = &mut keys[i];
        if let Some(c) = &f.upgrade_code {
            k.insert(Key::Upgrade(c.to_uppercase()));
        }
        if let Some(c) = &f.product_code {
            k.insert(Key::Product(c.to_uppercase()));
        }
        if let Some(p) = &f.pfn {
            k.insert(Key::Pfn(p.to_lowercase()));
        }
        match (&f.publisher, f.product(), &f.company_name) {
            (Some(p), Some(n), _) => {
                k.insert(Key::Signer(p.clone(), n.to_owned()));
            }
            (None, Some(n), Some(c)) => {
                k.insert(Key::Company(c.clone(), n.to_owned()));
            }
            _ => {}
        }
        let level1: BTreeSet<&str> = roots[i].iter().map(|(l1, _)| l1.as_str()).collect();
        for (l1, l2) in &roots[i] {
            let split = products_in.get(l1.as_str()).is_some_and(|p| p.len() > 1);
            let root = match l2 {
                Some(l2) if split => l2.clone(),
                _ => l1.clone(),
            };
            k.insert(Key::Root(root));
        }
        for x in evidence.sightings.get(&files[i]).into_iter().flatten() {
            if let Some(folder) = x.path.as_deref().and_then(weak_folder) {
                k.insert(Key::Folder(folder));
            }
        }
        // 3a/3b. Framework packages and files installed under two roots.
        shared[i] = f.framework_package || level1.len() > 1;
    }

    // 3c. Libraries loaded by several otherwise unrelated applications.
    let mut uf0 = Uf::new(n);
    join_by_keys(&mut uf0, &keys, &shared, false);
    let mut hosts_of: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut runs: BTreeMap<usize, u64> = BTreeMap::new();
    let mut loads: BTreeMap<(usize, usize), u64> = BTreeMap::new();
    for x in &evidence.executions {
        let Some(&i) = pos.get(&x.sha256) else {
            continue;
        };
        if !x.load {
            *runs.entry(i).or_default() += 1;
            continue;
        }
        if let Some(&h) = x.host.as_ref().and_then(|h| pos.get(h)) {
            hosts_of.entry(i).or_default().insert(h);
            *loads.entry((i, h)).or_default() += 1;
        }
    }
    for (&d, hosts) in &hosts_of {
        if shared[d] || facts(d).and_then(|f| f.kind) != Some(FileKind::Dll) {
            continue;
        }
        let own = uf0.find(d);
        let apps: BTreeSet<usize> = hosts
            .iter()
            .filter(|&&h| !shared[h])
            .map(|&h| uf0.find(h))
            .filter(|&c| c != own)
            .collect();
        if apps.len() >= SHARED_MIN_HOSTS {
            shared[d] = true;
        }
    }

    // 3d. A file with a non-root strong key of a shared file is part of
    // the same shared component (the rest of a runtime's files).
    let shared_keys: BTreeSet<&Key> = keys
        .iter()
        .zip(&shared)
        .filter(|(_, s)| **s)
        .flat_map(|(ks, _)| {
            ks.iter()
                .filter(|k| k.strong() && !matches!(k, Key::Root(_)))
        })
        .collect();
    for (i, ks) in keys.iter().enumerate() {
        if ks.iter().any(|k| shared_keys.contains(k)) {
            shared[i] = true;
        }
    }

    // 4. Components: strong keys, then load edges for libraries with no
    // strong key of their own. Shared files are joined only with each
    // other, and never by install root.
    let mut uf = Uf::new(n);
    join_by_keys(&mut uf, &keys, &shared, false);
    join_by_keys(&mut uf, &keys, &shared, true);
    let mut load_score: BTreeMap<usize, u8> = BTreeMap::new();
    for (&d, hosts) in &hosts_of {
        let lone = !shared[d] && !keys[d].iter().any(Key::strong);
        if !lone || facts(d).and_then(|f| f.kind) != Some(FileKind::Dll) {
            continue;
        }
        let best = hosts
            .iter()
            .filter(|&&h| !shared[h])
            .filter_map(|&h| {
                let r = *runs.get(&h)?;
                let l = loads.get(&(d, h)).copied().unwrap_or(0).min(r);
                let pct = l.checked_mul(100)?.checked_div(r)?;
                (pct >= LOAD_RATIO_PERCENT).then_some((pct, std::cmp::Reverse(h)))
            })
            .max();
        if let Some((pct, std::cmp::Reverse(h))) = best {
            uf.union(d, h);
            load_score.insert(d, u8::try_from(pct.min(100)).unwrap_or(100));
        }
    }

    let mut comps: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, ks) in keys.iter().enumerate() {
        let grouped = ks.iter().any(Key::strong) || load_score.contains_key(&i);
        if grouped {
            comps.entry(uf.find(i)).or_default().push(i);
        }
    }
    // A component of shared files needs a key other than a root.
    comps.retain(|_, members| {
        members.iter().any(|&i| {
            !shared[i]
                || keys[i]
                    .iter()
                    .any(|k| k.strong() && !matches!(k, Key::Root(_)))
        })
    });

    // Member confidence.
    let mut confidence: BTreeMap<usize, u8> = BTreeMap::new();
    for members in comps.values() {
        let mut count: BTreeMap<&Key, usize> = BTreeMap::new();
        for &i in members {
            for k in keys[i].iter().filter(|k| usable(k, shared[i])) {
                *count.entry(k).or_default() += 1;
            }
        }
        for &i in members {
            let usable_keys = keys[i].iter().filter(|k| usable(k, shared[i]));
            let shared_with = usable_keys
                .clone()
                .filter(|k| members.len() == 1 || count.get(k).copied().unwrap_or(0) > 1)
                .map(Key::score)
                .max();
            let c = shared_with
                .into_iter()
                .chain(load_score.get(&i).copied())
                .max()
                .or_else(|| usable_keys.map(Key::score).max())
                .unwrap_or(MEMBERSHIP_THRESHOLD);
            confidence.insert(i, c);
        }
    }

    // 5. Match components to current applications, best match first.
    let comp_list: Vec<(Vec<usize>, BTreeSet<String>, bool)> = comps
        .into_values()
        .map(|members| {
            let ks: BTreeSet<String> = members
                .iter()
                .flat_map(|&i| {
                    let sh = shared[i];
                    keys[i].iter().filter(move |k| usable(k, sh)).map(Key::text)
                })
                .collect();
            let is_shared = members.iter().all(|&i| shared[i]);
            (members, ks, is_shared)
        })
        .collect();
    let mut pairs: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (ci, (members, ks, _)) in comp_list.iter().enumerate() {
        for (ai, app) in existing.iter().enumerate() {
            let key_hits = app.keys.iter().filter(|k| ks.contains(*k)).count();
            let overlap = members
                .iter()
                .filter(|&&i| app.member(&files[i]).is_some())
                .count();
            if key_hits > 0 || overlap * 2 > members.len() {
                pairs.push((key_hits, overlap, ci, ai));
            }
        }
    }
    pairs.sort_by(|a, b| {
        (b.0, b.1)
            .cmp(&(a.0, a.1))
            .then((a.2, a.3).cmp(&(b.2, b.3)))
    });
    let mut comp_app: BTreeMap<usize, usize> = BTreeMap::new();
    let mut taken: BTreeSet<usize> = BTreeSet::new();
    for (_, _, ci, ai) in pairs {
        if !comp_app.contains_key(&ci) && taken.insert(ai) {
            comp_app.insert(ci, ai);
        }
    }

    let mut placed: BTreeSet<Sha256Hex> = BTreeSet::new();
    for (ci, (members, ks, is_shared)) in comp_list.iter().enumerate() {
        let base = comp_app.get(&ci).map(|&ai| &existing[ai]);
        let mut app = base.map_or_else(
            || Application {
                id: new_id(),
                keys: Vec::new(),
                name: String::new(),
                custom_name: false,
                vendor: None,
                version_range: None,
                members: Vec::new(),
                publishers: Vec::new(),
                install_locations: Vec::new(),
                product_codes: Vec::new(),
                pfns: Vec::new(),
                source: Source::Heuristic,
                confidence: 0,
                shared_component: *is_shared,
                first_seen: None,
                last_active: None,
                last_seen: None,
                device_count: 0,
                user_count: 0,
                tags: Vec::new(),
                category: None,
                excluded: Vec::new(),
            },
            Clone::clone,
        );
        app.members.retain(|m| m.pinned);
        app.keys = ks.iter().cloned().collect();
        app.shared_component = *is_shared;
        for &i in members {
            let sha = files[i];
            if app.excluded.contains(&sha) {
                continue;
            }
            let Some(f) = facts(i) else { continue };
            app.members.push(Member {
                sha256: sha,
                role: role_of(f),
                confidence: confidence.get(&i).copied().unwrap_or(MEMBERSHIP_THRESHOLD),
                version: f.product_version.clone().or_else(|| f.file_version.clone()),
                pinned: false,
            });
            placed.insert(sha);
        }
        if app.members.is_empty() {
            if let Some(b) = base {
                out.removed.push(b.id);
            }
            continue;
        }
        describe(&mut app, evidence);
        out.applications.push(app);
    }

    // Current applications no component matched: those with pinned members
    // or that the heuristics did not make are kept, with their pinned
    // members; the rest are gone.
    for (ai, app) in existing.iter().enumerate() {
        if taken.contains(&ai) {
            continue;
        }
        let mut kept = app.clone();
        kept.members.retain(|m| m.pinned);
        if kept.members.is_empty() && app.source == Source::Heuristic {
            out.removed.push(app.id);
            continue;
        }
        describe(&mut kept, evidence);
        out.applications.push(kept);
    }
    out.applications.sort_by_key(|a| a.id);
    out.removed.sort_unstable();
    out.removed.dedup();

    // Weak signals for the files left over.
    let mut by_key: BTreeMap<&Key, BTreeSet<Uuid7>> = BTreeMap::new();
    let app_of: BTreeMap<Sha256Hex, Uuid7> = out
        .applications
        .iter()
        .flat_map(|a| a.members.iter().map(move |m| (m.sha256, a.id)))
        .collect();
    for (i, ks) in keys.iter().enumerate() {
        if let Some(&id) = app_of.get(&files[i]) {
            for k in ks.iter().filter(|k| !k.strong()) {
                by_key.entry(k).or_default().insert(id);
            }
        }
    }
    for (i, sha) in files.iter().enumerate() {
        if placed.contains(sha) {
            continue;
        }
        out.ungrouped.push(*sha);
        let mut best: BTreeMap<Uuid7, &Key> = BTreeMap::new();
        for k in keys[i].iter().filter(|k| !k.strong()) {
            for &id in by_key.get(k).into_iter().flatten() {
                let excluded = out
                    .applications
                    .iter()
                    .any(|a| a.id == id && a.excluded.contains(sha));
                if excluded {
                    continue;
                }
                let e = best.entry(id).or_insert(k);
                if k.score() > e.score() {
                    *e = k;
                }
            }
        }
        for (id, k) in best {
            out.suggestions.push(Suggestion {
                sha256: *sha,
                application: id,
                confidence: k.score(),
                reason: k.reason(),
            });
        }
    }
    out
}

/// Whether `k` may join a file to others: strong, and for a shared file
/// not its install root.
fn usable(k: &Key, shared: bool) -> bool {
    k.strong() && !(shared && matches!(k, Key::Root(_)))
}

/// Joins files that share a usable key, among unshared files
/// (`shared_pass` false) or among shared files (`shared_pass` true).
fn join_by_keys(uf: &mut Uf, keys: &[BTreeSet<Key>], shared: &[bool], shared_pass: bool) {
    let mut first: BTreeMap<&Key, usize> = BTreeMap::new();
    for (i, ks) in keys.iter().enumerate() {
        if shared[i] != shared_pass {
            continue;
        }
        for k in ks.iter().filter(|k| usable(k, shared[i])) {
            match first.get(k) {
                Some(&j) => uf.union(i, j),
                None => {
                    first.insert(k, i);
                }
            }
        }
    }
}

/// Fills in what is derived from the members and the evidence: the main
/// program and the name, vendor, versions, publishers, locations, codes,
/// activity and counts. A name an administrator chose is kept.
pub fn describe(app: &mut Application, evidence: &Evidence) {
    let facts = |s: &Sha256Hex| evidence.files.get(s);
    let runs = |s: &Sha256Hex| {
        evidence
            .executions
            .iter()
            .filter(|x| x.sha256 == *s && !x.load)
            .count()
    };
    // The main program: the most-run program, then the one on most
    // devices, then the lowest hash.
    for m in &mut app.members {
        if m.role == Role::MainExe {
            m.role = Role::Exe;
        }
    }
    let main = app
        .members
        .iter()
        .filter(|m| m.role == Role::Exe)
        .max_by_key(|m| {
            (
                runs(&m.sha256),
                evidence.devices_of(&m.sha256).len(),
                std::cmp::Reverse(m.sha256),
            )
        })
        .map(|m| m.sha256);
    if let Some(main) = main
        && let Some(m) = app.members.iter_mut().find(|m| m.sha256 == main)
    {
        m.role = Role::MainExe;
    }
    app.members.sort_by_key(|a| (a.role, a.sha256));

    let main_facts = main.as_ref().and_then(facts);
    let any_facts = || app.members.iter().find_map(|m| facts(&m.sha256));
    let locations = locations(app, evidence);
    if !app.custom_name {
        app.name = main_facts
            .and_then(FileFacts::product)
            .map(str::to_owned)
            .or_else(|| {
                app.members
                    .iter()
                    .find_map(|m| facts(&m.sha256).and_then(FileFacts::product))
                    .map(str::to_owned)
            })
            .or_else(|| {
                locations
                    .first()
                    .and_then(|l| l.rsplit('\\').next())
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| main_facts.and_then(|f| f.file_name.clone()))
            .unwrap_or_else(|| "Unnamed application".to_owned());
        app.name = app
            .name
            .chars()
            .take(super::model::MAX_NAME_CHARS)
            .collect();
    }
    app.vendor = main_facts
        .or_else(any_facts)
        .and_then(|f| f.publisher.clone().or_else(|| f.company_name.clone()));
    app.install_locations = locations;

    let mut versions: Vec<(Version, String)> = app
        .members
        .iter()
        .filter(|m| matches!(m.role, Role::MainExe | Role::Exe))
        .filter_map(|m| {
            let v = m.version.as_ref()?;
            Some((Version::parse_fact(v)?.0, v.clone()))
        })
        .collect();
    versions.sort();
    app.version_range = match (versions.first(), versions.last()) {
        (Some(lo), Some(hi)) => Some((lo.1.clone(), hi.1.clone())),
        _ => None,
    };

    let set = |f: &dyn Fn(&FileFacts) -> Option<String>| -> Vec<String> {
        app.members
            .iter()
            .filter_map(|m| facts(&m.sha256).and_then(f))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    app.publishers = set(&|f| f.publisher.clone());
    let mut codes = set(&|f| f.upgrade_code.clone());
    codes.extend(set(&|f| f.product_code.clone()));
    codes.sort();
    codes.dedup();
    app.product_codes = codes;
    app.pfns = set(&|f| f.pfn.clone());

    let shas: BTreeSet<Sha256Hex> = app.members.iter().map(|m| m.sha256).collect();
    let mut devices = BTreeSet::new();
    let mut users = BTreeSet::new();
    let (mut first, mut active, mut seen): (
        Option<Timestamp>,
        Option<Timestamp>,
        Option<Timestamp>,
    ) = (None, None, None);
    for s in &shas {
        devices.extend(evidence.devices_of(s));
        for x in evidence.sightings.get(s).into_iter().flatten() {
            if let Some(t) = x.first_seen {
                first = Some(first.map_or(t, |f| f.min(t)));
                seen = Some(seen.map_or(t, |f| f.max(t)));
            }
        }
    }
    for x in evidence
        .executions
        .iter()
        .filter(|x| shas.contains(&x.sha256))
    {
        first = Some(first.map_or(x.at, |f| f.min(x.at)));
        active = Some(active.map_or(x.at, |f| f.max(x.at)));
        seen = Some(seen.map_or(x.at, |f| f.max(x.at)));
        if let Some(u) = &x.user {
            users.insert(u.clone());
        }
    }
    app.first_seen = first;
    app.last_active = active;
    app.last_seen = seen;
    app.device_count = u32::try_from(devices.len()).unwrap_or(u32::MAX);
    app.user_count = u32::try_from(users.len()).unwrap_or(u32::MAX);
    app.refresh_confidence();
}

/// The folders the members were seen in, lowercase, without folders below
/// another one in the list, at most [`MAX_LOCATIONS`].
fn locations(app: &Application, evidence: &Evidence) -> Vec<String> {
    let all: BTreeSet<String> = app
        .members
        .iter()
        .flat_map(|m| evidence.sightings.get(&m.sha256).into_iter().flatten())
        .filter_map(super::evidence::Sighting::folder)
        .collect();
    let mut out: Vec<String> = Vec::new();
    for f in &all {
        let below = out.iter().any(|o| {
            f.strip_prefix(o.as_str())
                .is_some_and(|r| r.starts_with('\\'))
        });
        if !below {
            out.push(f.clone());
        }
        if out.len() == MAX_LOCATIONS {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests;
