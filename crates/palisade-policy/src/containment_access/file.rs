//! The `file` section of a containment profile (#174).
//!
//! # Patterns
//!
//! A path pattern is expanded and normalised before it is compared:
//!
//! 1. `%NAME%` and `{Name}` macros are replaced with the acting user's
//!    values ([`Environment`]), so one profile serves every user.
//! 2. `*:\` becomes one pattern per fixed volume (`C:\`, `D:\`, ...).
//! 3. The result is lexically normalised ([`palisade_core::path`]): `\\?\`
//!    and `\??\` are stripped, `\\?\UNC\` becomes `\\`, separators collapse
//!    and `.`/`..` are resolved.
//! 4. It is folded with the NTFS upper-case table.
//!
//! Device patterns are written as the kernel reports them:
//! `\Device\HarddiskVolume*\`, `\Device\CdRom*\`, `\\server\share\`.
//!
//! A target path goes through the agent's [`PathResolver`] first, so 8.3
//! short names are expanded and symlinks and junctions resolved to the
//! final path (the driver supplies the `FltGetFileNameInformation`
//! normalised name), then the same normalisation. A named stream
//! (`file.txt:stream`) is decided as the file that holds it. The target is
//! compared in each of its spellings: the drive form, the NT device form of
//! a local drive, and the UNC form of a mapped network drive (or the mapped
//! drive of a UNC path), so `\\*\*` catches a share however it was reached.
//!
//! # Monitored locations
//!
//! The section is only consulted for operations on an organisation-managed
//! [`MonitoredLocations`] list, merged from tenant, group and computer
//! scope, unless the section sets `monitor_all` (which the linter flags as
//! a performance risk). Outside them every operation is allowed with
//! [`MatchedBy::NotMonitored`] and nothing is reported.

use palisade_core::Mode;
use palisade_core::path::{PathKind, normalize_with};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::env::{DeviceType, Environment, ExpandError, PathResolver, expand};
use super::glob::{Glob, fold};
use super::{AccessDecision, Actor, MatchedBy, Section, Verdict, critical_exempt};

/// Allow or deny.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionAction {
    /// The operation is allowed.
    #[default]
    Allow,
    /// The operation is denied.
    Deny,
}

/// The accesses a file exception covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileAccess {
    /// Reading data (and listing a directory).
    Read,
    /// Changing data, attributes, the DACL or the owner, and deleting.
    Write,
    /// `read` and `write`.
    ReadWrite,
    /// Deleting only.
    Delete,
    /// Running or mapping as an image.
    Execute,
    /// Everything.
    Any,
}

/// One kind of access an operation needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessKind {
    /// Read data.
    Read,
    /// Change data or metadata.
    Write,
    /// Delete.
    Delete,
    /// Execute.
    Execute,
}

impl AccessKind {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Execute => "execute",
        }
    }
}

impl FileAccess {
    /// Whether an exception with this access applies to `kind`.
    #[must_use]
    pub const fn covers(self, kind: AccessKind) -> bool {
        match self {
            Self::Any => true,
            Self::Read => matches!(kind, AccessKind::Read),
            Self::Write => matches!(kind, AccessKind::Write | AccessKind::Delete),
            Self::ReadWrite => matches!(
                kind,
                AccessKind::Read | AccessKind::Write | AccessKind::Delete
            ),
            Self::Delete => matches!(kind, AccessKind::Delete),
            Self::Execute => matches!(kind, AccessKind::Execute),
        }
    }
}

const fn yes() -> bool {
    true
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
fn is_true(b: &bool) -> bool {
    *b
}

/// One file exception.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileException {
    /// Allow or deny.
    pub action: ExceptionAction,
    /// What the exception covers.
    pub access: FileAccess,
    /// The path pattern (see the [module docs](self)).
    pub path_pattern: String,
    /// File extensions the exception is limited to (`docx`, `.docx` or
    /// `*.docx`). Empty: every file. Never limits a directory.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_filter: Vec<String>,
    /// Whether the pattern also covers everything below a matching folder.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub include_subdirs: bool,
    /// Only volumes of this device type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<DeviceType>,
    /// Only these users (SIDs). Empty: every user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applies_to_users: Vec<String>,
}

impl FileException {
    /// An exception with no filters.
    #[must_use]
    pub fn new(action: ExceptionAction, access: FileAccess, path_pattern: &str) -> Self {
        Self {
            action,
            access,
            path_pattern: path_pattern.to_owned(),
            extension_filter: Vec::new(),
            include_subdirs: true,
            device_type: None,
            applies_to_users: Vec::new(),
        }
    }

    /// The built-in exception that blocks writing shortcut files (`.lnk`,
    /// `.url`) anywhere, for templates. Pair it with
    /// [`MonitoredLocations::with_shortcuts`] so those extensions are
    /// monitored.
    #[must_use]
    pub fn shortcut_write_block() -> Self {
        Self {
            extension_filter: SHORTCUT_EXTENSIONS
                .iter()
                .map(|e| (*e).to_owned())
                .collect(),
            ..Self::new(ExceptionAction::Deny, FileAccess::Write, "**")
        }
    }
}

/// The shortcut extensions [`FileException::shortcut_write_block`] covers.
pub const SHORTCUT_EXTENSIONS: &[&str] = &["lnk", "url"];

/// The `file` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSection {
    /// The exceptions. The most specific match wins (see the
    /// [parent module](super)).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<FileException>,
    /// What happens to a monitored operation no exception matches.
    #[serde(default)]
    pub default_action: ExceptionAction,
    /// Evaluate every file operation, not just monitored ones. Slow.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub monitor_all: bool,
    /// Listing a directory the process may not read returns an empty
    /// listing instead of access denied.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_denied_listing: bool,
}

/// The organisation-managed monitored paths and extensions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MonitoredLocations {
    /// Path patterns. Everything below each is monitored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Extension patterns (`*.docx`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

impl MonitoredLocations {
    /// Merges the lists of each scope (tenant, group, computer), keeping
    /// the first spelling of each entry.
    #[must_use]
    pub fn merge<'a>(scopes: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut out = Self::default();
        for scope in scopes {
            for p in &scope.paths {
                if !out.paths.iter().any(|q| fold(q) == fold(p)) {
                    out.paths.push(p.clone());
                }
            }
            for e in &scope.extensions {
                let e = extension_glob(e);
                if !out.extensions.iter().any(|q| fold(q) == fold(&e)) {
                    out.extensions.push(e);
                }
            }
        }
        out
    }

    /// This list with the shortcut extensions added.
    #[must_use]
    pub fn with_shortcuts(mut self) -> Self {
        for ext in SHORTCUT_EXTENSIONS {
            let e = extension_glob(ext);
            if !self.extensions.iter().any(|q| fold(q) == fold(&e)) {
                self.extensions.push(e);
            }
        }
        self
    }

    fn contains(&self, target: &Target, env: &Environment) -> bool {
        let in_path = self.paths.iter().any(|p| {
            CompiledPattern::new(p, true, Some(env)).is_ok_and(|c| c.best_match(target).is_some())
        });
        in_path
            || target.file_name.as_ref().is_some_and(|name| {
                self.extensions
                    .iter()
                    .any(|e| Glob::new(&fold(&extension_glob(e))).matches(name))
            })
    }
}

/// `docx`, `.docx` or `*.docx` as `*.docx`.
fn extension_glob(e: &str) -> String {
    let e = e.trim();
    if e.starts_with('*') {
        e.to_owned()
    } else {
        format!("*.{}", e.trim_start_matches('.'))
    }
}

/// Why a path pattern is invalid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatternError {
    /// The pattern is empty.
    Empty,
    /// A macro is malformed or unknown.
    Macro(ExpandError),
    /// The pattern is relative and does not start with `**`.
    Relative,
}

/// A path pattern compiled for one environment.
struct CompiledPattern {
    /// One glob per spelling (`*:\` gives one per fixed volume).
    globs: Vec<Glob>,
    /// The same with `\**` appended, when subfolders are included.
    sub: Vec<Glob>,
}

/// Expands, normalises and folds `raw` into one or more patterns. With
/// `env` `None` it only checks the pattern.
///
/// # Errors
///
/// An empty pattern, a bad macro, or a relative pattern.
pub fn normalise_pattern(
    raw: &str,
    env: Option<&Environment>,
) -> Result<Vec<String>, PatternError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(PatternError::Empty);
    }
    let expanded = expand(raw, env).map_err(PatternError::Macro)?;
    let expanded = expanded.replace('/', "\\");
    let roots: Vec<String> = match expanded.strip_prefix("*:") {
        Some(rest) => {
            let drives: Vec<char> = match env {
                Some(env) => env.fixed_drives().collect(),
                None => vec!['C'],
            };
            drives.into_iter().map(|d| format!("{d}:{rest}")).collect()
        }
        None => vec![expanded],
    };
    let empty = palisade_core::path::VolumeMap::new();
    let volumes = env.map_or(&empty, |e| &e.volumes);
    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
        if root.starts_with("**") {
            out.push(fold(&root));
            continue;
        }
        let n = normalize_with(&root, volumes);
        if n.kind() == PathKind::Relative {
            return Err(PatternError::Relative);
        }
        out.push(fold(n.as_str()));
    }
    Ok(out)
}

impl CompiledPattern {
    fn new(
        raw: &str,
        include_subdirs: bool,
        env: Option<&Environment>,
    ) -> Result<Self, PatternError> {
        let pats = normalise_pattern(raw, env)?;
        let sub = if include_subdirs {
            pats.iter()
                .map(|p| {
                    if p.ends_with('\\') {
                        Glob::new(&format!("{p}**"))
                    } else {
                        Glob::new(&format!("{p}\\**"))
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            globs: pats.iter().map(|p| Glob::new(p)).collect(),
            sub,
        })
    }

    /// The specificity of the best spelling that matches, if any.
    fn best_match(&self, target: &Target) -> Option<usize> {
        self.globs
            .iter()
            .chain(&self.sub)
            .filter(|g| target.spellings.iter().any(|s| g.matches_chars(s)))
            .map(Glob::specificity)
            .max()
    }
}

/// A target path in every spelling it can be matched in.
struct Target {
    /// The normalised path, not folded (for reports).
    display: String,
    /// Folded spellings as characters.
    spellings: Vec<Vec<char>>,
    /// The folded file name, for extension filters.
    file_name: Option<String>,
    /// The device type of its volume.
    device: Option<DeviceType>,
}

impl Target {
    fn new(raw: &str, env: &Environment, resolver: &dyn PathResolver) -> Self {
        let resolved = resolver.resolve(raw);
        let n = normalize_with(resolved.as_deref().unwrap_or(raw), &env.volumes);
        let display = n.without_stream().to_owned();
        let folded = fold(&display);
        let mut spellings = vec![folded.clone()];
        let drive = n
            .root()
            .chars()
            .next()
            .filter(|_| n.kind() == PathKind::Drive)
            .map(|c| c.to_ascii_uppercase());
        let rest = display.get(2..).unwrap_or_default();
        if let Some(d) = drive {
            if let Some(dev) = env.volume_devices.get(&d) {
                spellings.push(fold(&format!("{dev}{rest}")));
            }
            if let Some(unc) = env.mapped_drives.get(&d) {
                spellings.push(fold(&format!("{unc}{rest}")));
            }
        }
        if n.kind() == PathKind::Unc {
            for (d, unc) in &env.mapped_drives {
                let unc = fold(unc);
                if let Some(tail) = folded.strip_prefix(unc.as_str())
                    && (tail.is_empty() || tail.starts_with('\\'))
                {
                    let tail = if tail.is_empty() { "\\" } else { tail };
                    spellings.push(format!("{d}:{tail}"));
                }
            }
        }
        let device = drive
            .and_then(|d| env.drive_types.get(&d).copied())
            .or_else(|| env.device_type_of(&display));
        Self {
            display,
            spellings: spellings.iter().map(|s| s.chars().collect()).collect(),
            file_name: n.file_name().map(fold),
            device,
        }
    }
}

// NT access-mask bits a file open asks for.
const FILE_READ_DATA: u32 = 0x0001;
const FILE_WRITE_DATA: u32 = 0x0002;
const FILE_APPEND_DATA: u32 = 0x0004;
const FILE_READ_EA: u32 = 0x0008;
const FILE_WRITE_EA: u32 = 0x0010;
const FILE_EXECUTE: u32 = 0x0020;
const FILE_DELETE_CHILD: u32 = 0x0040;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

const ALL_OF: u32 = MAXIMUM_ALLOWED | GENERIC_ALL;
const READ_BITS: u32 = FILE_READ_DATA | FILE_READ_EA | GENERIC_READ | ALL_OF;
const WRITE_BITS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | ALL_OF;
const DELETE_BITS: u32 = DELETE | FILE_DELETE_CHILD | ALL_OF;
const EXECUTE_BITS: u32 = FILE_EXECUTE | GENERIC_EXECUTE | ALL_OF;

/// The accesses an open with `mask` needs. Attribute and security-descriptor
/// reads and `SYNCHRONIZE` need nothing: they do not reveal data. On a
/// directory `FILE_EXECUTE` is traverse, which needs nothing either.
#[must_use]
pub fn kinds_for_mask(mask: u32, is_directory: bool) -> Vec<AccessKind> {
    let mut out = Vec::new();
    if mask & READ_BITS != 0 {
        out.push(AccessKind::Read);
    }
    if mask & WRITE_BITS != 0 {
        out.push(AccessKind::Write);
    }
    if mask & DELETE_BITS != 0 {
        out.push(AccessKind::Delete);
    }
    if !is_directory && mask & EXECUTE_BITS != 0 {
        out.push(AccessKind::Execute);
    }
    out
}

/// A file operation, as the minifilter sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOperation {
    /// `IRP_MJ_CREATE`: open or create.
    Open {
        /// The desired access mask.
        access_mask: u32,
        /// The disposition creates, supersedes or overwrites.
        creates: bool,
        /// `FILE_DELETE_ON_CLOSE` is set.
        delete_on_close: bool,
    },
    /// Rename or move. The source needs read and delete, the destination
    /// write, so a move into a denied folder and a move out of an unreadable
    /// one are both blocked.
    Rename {
        /// The new path.
        destination: String,
    },
    /// Hard-link creation. The source needs read and write (the content
    /// gains a name), the destination write.
    HardLink {
        /// The new link's path.
        destination: String,
    },
    /// Set disposition: delete.
    SetDisposition,
    /// Set end of file: truncate or extend.
    SetEndOfFile,
    /// `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`: map a section.
    MapSection {
        /// Mapped writable.
        write: bool,
        /// Mapped executable.
        execute: bool,
    },
    /// Directory enumeration.
    EnumerateDirectory,
}

impl FileOperation {
    /// The token an event reports.
    #[must_use]
    pub const fn token(&self) -> &'static str {
        match self {
            Self::Open { creates: true, .. } => "create",
            Self::Open { .. } => "open",
            Self::Rename { .. } => "rename",
            Self::HardLink { .. } => "hard_link",
            Self::SetDisposition => "delete",
            Self::SetEndOfFile => "set_end_of_file",
            Self::MapSection { .. } => "map_section",
            Self::EnumerateDirectory => "enumerate_directory",
        }
    }
}

/// One file operation to decide.
#[derive(Clone, Debug)]
pub struct FileRequest {
    /// The contained process.
    pub actor: Actor,
    /// The operation.
    pub operation: FileOperation,
    /// The path, as reported.
    pub path: String,
    /// The path is a directory.
    pub is_directory: bool,
}

/// The result for one path and set of accesses.
struct PathResult {
    denied: Option<(AccessKind, MatchedBy)>,
    matched: MatchedBy,
}

impl FileSection {
    /// The best exception for `kind` on `target`: the most specific match,
    /// a deny winning a tie, then list order.
    fn best(
        &self,
        target: &Target,
        kind: AccessKind,
        user: Option<&str>,
        is_directory: bool,
        env: &Environment,
    ) -> Option<(usize, ExceptionAction)> {
        let mut best: Option<(usize, bool, usize, ExceptionAction)> = None;
        for (i, ex) in self.exceptions.iter().enumerate() {
            if !ex.access.covers(kind) {
                continue;
            }
            if !ex.applies_to_users.is_empty()
                && !user.is_some_and(|u| {
                    ex.applies_to_users
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(u))
                })
            {
                continue;
            }
            if let Some(dt) = ex.device_type
                && target.device != Some(dt)
            {
                continue;
            }
            if !ex.extension_filter.is_empty() {
                if is_directory {
                    continue;
                }
                let Some(name) = &target.file_name else {
                    continue;
                };
                if !ex
                    .extension_filter
                    .iter()
                    .any(|e| Glob::new(&fold(&extension_glob(e))).matches(name))
                {
                    continue;
                }
            }
            let Ok(compiled) =
                CompiledPattern::new(&ex.path_pattern, ex.include_subdirs, Some(env))
            else {
                continue;
            };
            let Some(spec) = compiled.best_match(target) else {
                continue;
            };
            let deny = ex.action == ExceptionAction::Deny;
            let better = best.is_none_or(|(_, bdeny, bspec, _)| (spec, deny) > (bspec, bdeny));
            if better {
                best = Some((i, deny, spec, ex.action));
            }
        }
        best.map(|(i, _, _, a)| (i, a))
    }

    fn check(
        &self,
        target: &Target,
        kinds: &[AccessKind],
        user: Option<&str>,
        is_directory: bool,
        env: &Environment,
    ) -> PathResult {
        let mut matched = MatchedBy::Default;
        for &kind in kinds {
            let (action, by) = match self.best(target, kind, user, is_directory, env) {
                Some((i, a)) => (a, MatchedBy::Exception(i)),
                None => (self.default_action, MatchedBy::Default),
            };
            if action == ExceptionAction::Deny {
                return PathResult {
                    denied: Some((kind, by.clone())),
                    matched: by,
                };
            }
            if matches!(matched, MatchedBy::Default) {
                matched = by;
            }
        }
        PathResult {
            denied: None,
            matched,
        }
    }

    /// Decides `req` in enforce mode. Apply the effective mode with
    /// [`AccessDecision::in_mode`].
    #[must_use]
    pub fn evaluate(
        &self,
        req: &FileRequest,
        monitored: &MonitoredLocations,
        env: &Environment,
        resolver: &dyn PathResolver,
    ) -> AccessDecision {
        let target = Target::new(&req.path, env, resolver);
        let user = req.actor.user_sid.as_deref().or(env.user_sid.as_deref());
        let (source_kinds, dest): (Vec<AccessKind>, Option<(&str, Vec<AccessKind>)>) =
            match &req.operation {
                FileOperation::Open {
                    access_mask,
                    creates,
                    delete_on_close,
                } => {
                    let mut k = kinds_for_mask(*access_mask, req.is_directory);
                    if *creates && !k.contains(&AccessKind::Write) {
                        k.push(AccessKind::Write);
                    }
                    if *delete_on_close && !k.contains(&AccessKind::Delete) {
                        k.push(AccessKind::Delete);
                    }
                    k.sort();
                    (k, None)
                }
                FileOperation::Rename { destination } => (
                    vec![AccessKind::Read, AccessKind::Delete],
                    Some((destination.as_str(), vec![AccessKind::Write])),
                ),
                FileOperation::HardLink { destination } => (
                    vec![AccessKind::Read, AccessKind::Write],
                    Some((destination.as_str(), vec![AccessKind::Write])),
                ),
                FileOperation::SetDisposition => (vec![AccessKind::Delete], None),
                FileOperation::SetEndOfFile => (vec![AccessKind::Write], None),
                FileOperation::MapSection { write, execute } => {
                    let mut k = Vec::new();
                    if *write {
                        k.push(AccessKind::Write);
                    }
                    if *execute {
                        k.push(AccessKind::Execute);
                    }
                    (k, None)
                }
                FileOperation::EnumerateDirectory => (vec![AccessKind::Read], None),
            };
        let requested_access = match req.operation {
            FileOperation::Open { access_mask, .. } => Some(access_mask),
            _ => None,
        };
        let dest_target = dest.as_ref().map(|(p, _)| Target::new(p, env, resolver));
        let mut requested: Vec<String> =
            source_kinds.iter().map(|k| k.as_str().to_owned()).collect();
        if let Some((_, k)) = &dest {
            for kind in k {
                let name = format!("destination_{}", kind.as_str());
                requested.push(name);
            }
        }
        let token = req.operation.token();
        if req.actor.is_critical(env) {
            return critical_exempt(
                Section::File,
                token,
                target.display,
                requested,
                requested_access,
            );
        }
        let mut decision = AccessDecision {
            section: Section::File,
            operation: token.to_owned(),
            resource: target.display.clone(),
            secondary: dest_target.as_ref().map(|t| t.display.clone()),
            requested,
            denied: None,
            requested_access,
            granted_access: None,
            verdict: Verdict::Allow,
            matched: MatchedBy::NotMonitored,
            mode: Mode::Enforce,
        };
        let src_monitored = self.monitor_all || monitored.contains(&target, env);
        let dst_monitored = dest_target
            .as_ref()
            .is_some_and(|t| self.monitor_all || monitored.contains(t, env));
        if src_monitored && !source_kinds.is_empty() {
            let r = self.check(&target, &source_kinds, user, req.is_directory, env);
            decision.matched = r.matched;
            if let Some((kind, by)) = r.denied {
                decision.matched = by;
                decision.denied = Some(kind.as_str().to_owned());
                decision.verdict = if req.operation == FileOperation::EnumerateDirectory
                    && self.hide_denied_listing
                {
                    Verdict::HideListing
                } else {
                    Verdict::Deny
                };
                return decision;
            }
        }
        if let (Some(t), Some((_, kinds)), true) = (&dest_target, &dest, dst_monitored) {
            let r = self.check(t, kinds, user, req.is_directory, env);
            if !src_monitored || matches!(decision.matched, MatchedBy::Default) {
                decision.matched = r.matched;
            }
            if let Some((kind, by)) = r.denied {
                decision.matched = by;
                decision.denied = Some(format!("destination_{}", kind.as_str()));
                decision.verdict = Verdict::Deny;
            }
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::super::env::{NoResolve, TableResolver};
    use super::*;

    fn env() -> Environment {
        let mut env = Environment::for_user("alice", "S-1-5-21-1-2-3-1001");
        env.add_volume(r"\Device\HarddiskVolume3", 'C', DeviceType::Fixed);
        env.add_volume(r"\Device\HarddiskVolume7", 'E', DeviceType::Removable);
        env.add_volume(r"\Device\HarddiskVolume4", 'D', DeviceType::Fixed);
        env.map_drive('S', r"\\fs01\finance");
        env
    }

    fn open_read(path: &str) -> FileRequest {
        FileRequest {
            actor: Actor::new(r"C:\Tools\remote.exe"),
            operation: FileOperation::Open {
                access_mask: FILE_READ_DATA,
                creates: false,
                delete_on_close: false,
            },
            path: path.to_owned(),
            is_directory: false,
        }
    }

    fn all_monitored() -> MonitoredLocations {
        MonitoredLocations {
            paths: vec![r"*:\".to_owned(), r"\\*\*".to_owned(), r"E:\".to_owned()],
            extensions: Vec::new(),
        }
    }

    fn verdict(section: &FileSection, req: &FileRequest) -> Verdict {
        section
            .evaluate(req, &all_monitored(), &env(), &NoResolve)
            .verdict
    }

    #[test]
    fn macros_expand_per_user() {
        let pats = normalise_pattern(r"{Documents}\*", Some(&env())).unwrap();
        assert_eq!(pats, vec![fold(r"C:\Users\alice\Documents\*")]);
        let pats = normalise_pattern(r"%APPDATA%\x", Some(&env())).unwrap();
        assert_eq!(pats, vec![fold(r"C:\Users\alice\AppData\Roaming\x")]);
        assert!(normalise_pattern("%NOPE%", None).is_err());
        assert!(normalise_pattern("{Documents", None).is_err());
        assert!(normalise_pattern(r"relative\x", None).is_err());
    }

    #[test]
    fn all_fixed_volumes_pattern() {
        let pats = normalise_pattern(r"*:\secret", Some(&env())).unwrap();
        assert_eq!(pats, vec![fold(r"C:\secret"), fold(r"D:\secret")]);
    }

    #[test]
    fn prefix_stripping_and_unc() {
        let pats = normalise_pattern(r"\\?\UNC\srv\share\x", None).unwrap();
        assert_eq!(pats, vec![fold(r"\\srv\share\x")]);
        let pats = normalise_pattern(r"\\?\C:\a\..\b", None).unwrap();
        assert_eq!(pats, vec![fold(r"C:\b")]);
    }

    #[test]
    fn most_specific_wins_whatever_the_order() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            r"{Documents}\accounting",
        ));
        s.exceptions.push(FileException::new(
            ExceptionAction::Allow,
            FileAccess::ReadWrite,
            r"{Documents}",
        ));
        s.default_action = ExceptionAction::Deny;
        assert_eq!(
            verdict(&s, &open_read(r"C:\Users\alice\Documents\notes.txt")),
            Verdict::Allow
        );
        assert_eq!(
            verdict(
                &s,
                &open_read(r"C:\Users\alice\Documents\Accounting\q3.xlsx")
            ),
            Verdict::Deny
        );
        s.exceptions.reverse();
        assert_eq!(
            verdict(
                &s,
                &open_read(r"C:\Users\alice\Documents\Accounting\q3.xlsx")
            ),
            Verdict::Deny
        );
    }

    #[test]
    fn deny_wins_a_tie() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Allow,
            FileAccess::Read,
            r"C:\x",
        ));
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Read,
            r"C:\x",
        ));
        assert_eq!(verdict(&s, &open_read(r"C:\x\y")), Verdict::Deny);
    }

    #[test]
    fn path_spellings() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Read,
            r"C:\Secret",
        ));
        for p in [
            r"c:\SECRET\a.txt",
            r"\\?\C:\Secret\a.txt",
            r"\??\C:\Secret\a.txt",
            r"\Device\HarddiskVolume3\Secret\a.txt",
            r"C:\Secret\.\x\..\a.txt",
            r"C:\Secret\a.txt:hidden",
            r"C:/Secret/a.txt",
        ] {
            assert_eq!(verdict(&s, &open_read(p)), Verdict::Deny, "{p}");
        }
        assert_eq!(verdict(&s, &open_read(r"C:\Secrets\a.txt")), Verdict::Allow);
    }

    #[test]
    fn short_names_and_links_through_resolver() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Read,
            r"C:\Users\alice\Documents",
        ));
        let resolver = TableResolver(vec![
            (
                r"C:\Users\alice\DOCUME~1".to_owned(),
                r"C:\Users\alice\Documents".to_owned(),
            ),
            (
                r"C:\link".to_owned(),
                r"C:\Users\alice\Documents".to_owned(),
            ),
        ]);
        for p in [r"C:\Users\alice\DOCUME~1\a.txt", r"C:\link\a.txt"] {
            let d = s.evaluate(&open_read(p), &all_monitored(), &env(), &resolver);
            assert_eq!(d.verdict, Verdict::Deny, "{p}");
            assert_eq!(d.resource, r"C:\Users\alice\Documents\a.txt");
        }
    }

    #[test]
    fn device_patterns_match_drive_paths() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            r"\Device\HarddiskVolume*\Private",
        ));
        assert_eq!(verdict(&s, &open_read(r"D:\Private\x")), Verdict::Deny);
        let mut s = FileSection::default();
        s.exceptions.push(FileException {
            device_type: Some(DeviceType::Removable),
            ..FileException::new(ExceptionAction::Deny, FileAccess::Write, r"*:\")
        });
        s.exceptions.push(FileException {
            device_type: Some(DeviceType::Removable),
            ..FileException::new(ExceptionAction::Deny, FileAccess::Write, r"E:\")
        });
        let mut w = open_read(r"E:\out.bin");
        w.operation = FileOperation::Open {
            access_mask: FILE_WRITE_DATA,
            creates: true,
            delete_on_close: false,
        };
        assert_eq!(verdict(&s, &w), Verdict::Deny);
        w.path = r"D:\out.bin".to_owned();
        assert_eq!(verdict(&s, &w), Verdict::Allow);
    }

    #[test]
    fn unc_through_mapped_drive() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            r"\\*\*",
        ));
        assert_eq!(verdict(&s, &open_read(r"S:\budget.xlsx")), Verdict::Deny);
        assert_eq!(
            verdict(&s, &open_read(r"\\?\UNC\fs01\finance\budget.xlsx")),
            Verdict::Deny
        );
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            r"S:\",
        ));
        assert_eq!(
            verdict(&s, &open_read(r"\\fs01\finance\budget.xlsx")),
            Verdict::Deny
        );
    }

    #[test]
    fn only_monitored_locations_are_evaluated() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Any,
            r"C:\Data",
        ));
        let monitored = MonitoredLocations {
            paths: vec![r"C:\Users".to_owned()],
            extensions: vec!["*.docx".to_owned()],
        };
        let d = s.evaluate(&open_read(r"C:\Data\a.txt"), &monitored, &env(), &NoResolve);
        assert_eq!(
            (d.verdict, d.matched),
            (Verdict::Allow, MatchedBy::NotMonitored)
        );
        let d = s.evaluate(
            &open_read(r"C:\Data\a.docx"),
            &monitored,
            &env(),
            &NoResolve,
        );
        assert_eq!(d.verdict, Verdict::Deny);
        s.monitor_all = true;
        let d = s.evaluate(&open_read(r"C:\Data\a.txt"), &monitored, &env(), &NoResolve);
        assert_eq!(d.verdict, Verdict::Deny);
    }

    #[test]
    fn extension_filter_and_shortcut_template() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::shortcut_write_block());
        let monitored = MonitoredLocations::default().with_shortcuts();
        let mut req = open_read(r"C:\Users\alice\Desktop\evil.LNK");
        req.operation = FileOperation::Open {
            access_mask: GENERIC_WRITE,
            creates: true,
            delete_on_close: false,
        };
        let d = s.evaluate(&req, &monitored, &env(), &NoResolve);
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.matched, MatchedBy::Exception(0));
        req.path = r"C:\Users\alice\Desktop\a.url".to_owned();
        assert_eq!(
            s.evaluate(&req, &monitored, &env(), &NoResolve).verdict,
            Verdict::Deny
        );
        req.path = r"C:\Users\alice\Desktop\a.txt".to_owned();
        assert_eq!(
            s.evaluate(&req, &monitored, &env(), &NoResolve).verdict,
            Verdict::Allow
        );
        // Reading a shortcut is fine.
        let d = s.evaluate(
            &open_read(r"C:\Users\alice\Desktop\evil.lnk"),
            &monitored,
            &env(),
            &NoResolve,
        );
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn operations_map_to_accesses() {
        assert_eq!(kinds_for_mask(0x0012_0089, false), vec![AccessKind::Read]);
        assert!(kinds_for_mask(0x0010_0080, false).is_empty());
        assert_eq!(kinds_for_mask(WRITE_DAC, false), vec![AccessKind::Write]);
        assert_eq!(kinds_for_mask(DELETE, false), vec![AccessKind::Delete]);
        assert_eq!(kinds_for_mask(FILE_EXECUTE, true), Vec::<AccessKind>::new());
        assert_eq!(
            kinds_for_mask(MAXIMUM_ALLOWED, false),
            vec![
                AccessKind::Read,
                AccessKind::Write,
                AccessKind::Delete,
                AccessKind::Execute
            ]
        );
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Write,
            r"C:\ro",
        ));
        let mut req = open_read(r"C:\ro\f");
        for op in [
            FileOperation::SetDisposition,
            FileOperation::SetEndOfFile,
            FileOperation::MapSection {
                write: true,
                execute: false,
            },
            FileOperation::Open {
                access_mask: FILE_READ_DATA,
                creates: false,
                delete_on_close: true,
            },
            FileOperation::HardLink {
                destination: r"C:\elsewhere\f".to_owned(),
            },
        ] {
            req.operation = op.clone();
            assert_eq!(verdict(&s, &req), Verdict::Deny, "{op:?}");
        }
        req.operation = FileOperation::MapSection {
            write: false,
            execute: true,
        };
        assert_eq!(verdict(&s, &req), Verdict::Allow);
    }

    #[test]
    fn hide_denied_listing() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException::new(
            ExceptionAction::Deny,
            FileAccess::Read,
            r"C:\hidden",
        ));
        let mut req = open_read(r"C:\hidden");
        req.is_directory = true;
        req.operation = FileOperation::EnumerateDirectory;
        assert_eq!(verdict(&s, &req), Verdict::Deny);
        s.hide_denied_listing = true;
        assert_eq!(verdict(&s, &req), Verdict::HideListing);
    }

    #[test]
    fn applies_to_users() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException {
            applies_to_users: vec!["S-1-5-21-9-9-9-500".to_owned()],
            ..FileException::new(ExceptionAction::Deny, FileAccess::Read, r"C:\x")
        });
        assert_eq!(verdict(&s, &open_read(r"C:\x\a")), Verdict::Allow);
        let mut req = open_read(r"C:\x\a");
        req.actor.user_sid = Some("S-1-5-21-9-9-9-500".to_owned());
        assert_eq!(verdict(&s, &req), Verdict::Deny);
    }

    #[test]
    fn include_subdirs_off_matches_only_the_pattern() {
        let mut s = FileSection::default();
        s.exceptions.push(FileException {
            include_subdirs: false,
            ..FileException::new(ExceptionAction::Deny, FileAccess::Read, r"C:\top\*")
        });
        assert_eq!(verdict(&s, &open_read(r"C:\top\a")), Verdict::Deny);
        assert_eq!(verdict(&s, &open_read(r"C:\top\sub\a")), Verdict::Allow);
    }

    #[test]
    fn merge_dedups_across_scopes() {
        let tenant = MonitoredLocations {
            paths: vec![r"C:\Users".to_owned()],
            extensions: vec!["docx".to_owned()],
        };
        let computer = MonitoredLocations {
            paths: vec![r"c:\users".to_owned(), r"D:\Data".to_owned()],
            extensions: vec!["*.DOCX".to_owned(), ".pdf".to_owned()],
        };
        let m = MonitoredLocations::merge([&tenant, &computer]);
        assert_eq!(m.paths, vec![r"C:\Users".to_owned(), r"D:\Data".to_owned()]);
        assert_eq!(m.extensions, vec!["*.docx".to_owned(), "*.pdf".to_owned()]);
    }

    #[test]
    fn rename_and_hard_link_preserve_is_directory_for_destination_extension_filters() {
        // Default deny on C:\Docs, with an extension-filtered Allow for *.docx only.
        let mut s = FileSection {
            default_action: ExceptionAction::Deny,
            ..FileSection::default()
        };
        s.exceptions.push(FileException::new(
            ExceptionAction::Allow,
            FileAccess::Any,
            r"C:\Work",
        ));
        s.exceptions.push(FileException {
            extension_filter: vec!["docx".to_owned()],
            ..FileException::new(ExceptionAction::Allow, FileAccess::Write, r"C:\Docs")
        });

        // Renaming a directory to `C:\Docs\dir.docx` must NOT match the file-only extension filter.
        let mut dir_rename = FileRequest {
            actor: Actor::new(r"C:\Tools\remote.exe"),
            operation: FileOperation::Rename {
                destination: r"C:\Docs\dir.docx".to_owned(),
            },
            path: r"C:\Work\staging".to_owned(),
            is_directory: true,
        };
        let d_dir = s.evaluate(&dir_rename, &all_monitored(), &env(), &NoResolve);
        assert_eq!(d_dir.verdict, Verdict::Deny);
        assert_eq!(d_dir.denied.as_deref(), Some("destination_write"));

        // Renaming a regular file to `C:\Docs\report.docx` DOES match the extension filter.
        dir_rename.is_directory = false;
        dir_rename.operation = FileOperation::Rename {
            destination: r"C:\Docs\report.docx".to_owned(),
        };
        assert_eq!(verdict(&s, &dir_rename), Verdict::Allow);

        // HardLink destination also honors `req.is_directory`.
        let mut dir_link = FileRequest {
            actor: Actor::new(r"C:\Tools\remote.exe"),
            operation: FileOperation::HardLink {
                destination: r"C:\Docs\dir.docx".to_owned(),
            },
            path: r"C:\Work\staging".to_owned(),
            is_directory: true,
        };
        assert_eq!(verdict(&s, &dir_link), Verdict::Deny);
        dir_link.is_directory = false;
        assert_eq!(verdict(&s, &dir_link), Verdict::Allow);

        // Shortcut write block (Deny + extension_filter) does not falsely block a directory rename.
        let mut s_lnk = FileSection::default();
        s_lnk.exceptions.push(FileException::shortcut_write_block());
        let mut lnk_rename = FileRequest {
            actor: Actor::new(r"C:\Tools\remote.exe"),
            operation: FileOperation::Rename {
                destination: r"C:\Users\alice\Desktop\folder.lnk".to_owned(),
            },
            path: r"C:\Work\folder".to_owned(),
            is_directory: true,
        };
        assert_eq!(verdict(&s_lnk, &lnk_rename), Verdict::Allow);
        lnk_rename.is_directory = false;
        assert_eq!(verdict(&s_lnk, &lnk_rename), Verdict::Deny);
    }
}
