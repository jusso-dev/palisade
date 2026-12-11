//! Write protection (#183): files, folders, volumes and registry keys that
//! only trusted writers may change.
//!
//! # What is protected
//!
//! An entry names a path (a file or a folder), a volume or a registry key.
//! A folder or key entry is recursive unless `recursive` is `false`, which
//! protects only its direct children. A volume is always protected whole.
//!
//! For a protected file or folder these operations are refused (`block`) or
//! reported (`report`):
//!
//! | Operation | Token |
//! |---|---|
//! | Creating a file inside a protected folder | `create` |
//! | Writing, appending, truncating (`FileEndOfFileInformation`) and setting the allocation size (`FileAllocationInformation`) | `write`, `append`, `truncate`, `set_allocation` |
//! | Deleting the item, *or any ancestor folder of a protected item* | `delete` |
//! | Renaming or moving the item, *or any ancestor folder of it*, and moving or replacing a file *into* a protected folder | `rename` |
//! | Creating a hard link to a protected file, or a link inside a protected folder | `hard_link` |
//! | Changing the owner, DACL or SACL | `set_owner`, `set_dacl`, `set_sacl` |
//! | Changing the read-only, hidden or system attributes | `set_attributes` |
//! | Mapping the file for writing | `map_write` |
//! | Creating or writing an alternate data stream (`file:stream`) | `ads_create`, `ads_write` |
//!
//! A registry entry protects the key's values and subkeys: `create_subkey`,
//! `delete_subkey` and `rename_subkey` (of the key or an ancestor of it),
//! `set_value`, `delete_value` and `set_security`.
//!
//! `skip` lists exceptions inside an entry, relative to it: `Logs` (and
//! everything below it) or `*\cache`. For a registry entry, `@name` skips a
//! value name in any key of the entry.
//!
//! # Who may write
//!
//! - **Trusted writers** ([`WriteProtection::trusted_writers`]): a signed
//!   publisher and product or an image hash (E02), or a trusted updater or
//!   installer from the E09 catalogue. With `inherit = true` the processes
//!   they start are trusted too. A path is never a trusted writer.
//! - **Maintenance windows**: inside an active E09 `update` or `install`
//!   window every entry is lifted.
//! - **`writable_only_by_updaters`** entries ignore every trusted writer
//!   that is not an updater, so even an administrator's tools are refused,
//!   unless the process is a designated trusted updater or a maintenance
//!   window is active.
//! - **Self-protection** ([`SelfProtection`]): Palisade's install folder,
//!   policy cache, event spool, driver and service keys, registry
//!   configuration and the `.evtx` files of protected channels. These
//!   cannot be removed by policy, and only Palisade itself, or anyone
//!   inside an E09 `tamper_off` window, may change them.
//! - **Approved-set protection** ([`ApprovedSet`]): files that the policy
//!   allows by hash or path in the approved folders (Program Files and
//!   the OS folder) may only be changed by trusted writers, so an approved
//!   binary in a path-rule folder cannot be swapped (ISM-1392, ISM-1746).
//!   It is on by default in enforce mode.
//!
//! When several protections apply, the strictest verdict wins
//! (`block` over `report`).

use palisade_core::Mode;
use palisade_core::path::normalize;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{
    Actor, Finding, Identity, ProtectVerdict, ProtectionMode, Severity, TrustedProcess,
    WindowState, first_trusting, is_absolute, is_ancestor, normalise_path, os_ids, relative,
    within,
};
use crate::containment_access::env::{Environment, expand};
use crate::containment_access::glob::{Glob, fold};
use crate::containment_access::registry::{kernel_forms, normalise_key};

const fn yes() -> bool {
    true
}

/// What an entry protects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedTarget {
    /// A file or folder. `%NAME%` and `{Name}` macros are expanded; no
    /// wildcards.
    Path(String),
    /// A volume: a drive (`D:`) or an NT device (`\Device\HarddiskVolume3`).
    Volume(String),
    /// A registry key (`HKLM\SOFTWARE\Example`).
    RegistryKey(String),
}

/// Who may write to an entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    /// Trusted writers, or anyone inside a maintenance window.
    #[default]
    Standard,
    /// Only designated trusted updaters, or anyone inside a maintenance
    /// window. Other trusted writers are refused.
    WritableOnlyByUpdaters,
}

/// One write-protection entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WriteProtectionEntry {
    /// What is protected.
    #[serde(flatten)]
    pub target: ProtectedTarget,
    /// Whether everything below a folder or key is protected, rather than
    /// only its direct children.
    #[serde(default = "yes")]
    pub recursive: bool,
    /// Report or block.
    #[serde(default)]
    pub mode: ProtectionMode,
    /// Exceptions inside the entry (see the [module docs](self)).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<String>,
    /// Who may write.
    #[serde(default)]
    pub class: PathClass,
}

impl WriteProtectionEntry {
    /// A recursive blocking entry for `target`.
    #[must_use]
    pub const fn new(target: ProtectedTarget) -> Self {
        Self {
            target,
            recursive: true,
            mode: ProtectionMode::Block,
            skip: Vec::new(),
            class: PathClass::Standard,
        }
    }
}

/// Whether approved-set protection is on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovedSet {
    /// On when the effective mode is `enforce`.
    #[default]
    Auto,
    /// Always on.
    On,
    /// Off.
    Off,
}

impl ApprovedSet {
    /// Whether the protection applies in `mode`.
    #[must_use]
    pub fn active(self, mode: Mode) -> bool {
        match self {
            Self::Auto => mode == Mode::Enforce,
            Self::On => true,
            Self::Off => false,
        }
    }
}

/// The default approved folders: Program Files (both views) and the OS
/// folder.
#[must_use]
pub fn default_approved_folders() -> Vec<String> {
    vec![
        r"%SYSTEMDRIVE%\Program Files".to_owned(),
        r"%SYSTEMDRIVE%\Program Files (x86)".to_owned(),
        r"%SYSTEMROOT%".to_owned(),
    ]
}

/// The `write_protection` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WriteProtection {
    /// The protected items.
    #[serde(default)]
    pub entries: Vec<WriteProtectionEntry>,
    /// The processes that may write to them.
    #[serde(default)]
    pub trusted_writers: Vec<TrustedProcess>,
    /// Approved-set protection.
    #[serde(default)]
    pub approved_set: ApprovedSet,
    /// The folders approved-set protection covers.
    #[serde(default = "default_approved_folders")]
    pub approved_folders: Vec<String>,
}

impl Default for WriteProtection {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            trusted_writers: Vec::new(),
            approved_set: ApprovedSet::Auto,
            approved_folders: default_approved_folders(),
        }
    }
}

/// Palisade's own files and keys, which are always protected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfProtection {
    /// Files and folders (macros allowed).
    pub paths: Vec<String>,
    /// Registry keys.
    pub registry_keys: Vec<String>,
}

/// The install folder.
pub const INSTALL_DIR: &str = r"%SYSTEMDRIVE%\Program Files\Palisade";
/// The data folder, which holds the policy cache and the event spool.
pub const DATA_DIR: &str = r"%PROGRAMDATA%\Palisade";
/// The policy cache.
pub const POLICY_CACHE_DIR: &str = r"%PROGRAMDATA%\Palisade\policy";
/// The event spool.
pub const SPOOL_DIR: &str = r"%PROGRAMDATA%\Palisade\spool";
/// The agent's registry configuration.
pub const CONFIG_KEY: &str = r"HKLM\SOFTWARE\Palisade";
/// The service keys of the agent, the watchdog and the minifilter driver.
pub const SERVICE_KEYS: &[&str] = &[
    r"HKLM\SYSTEM\CurrentControlSet\Services\PalisadeAgent",
    r"HKLM\SYSTEM\CurrentControlSet\Services\PalisadeWatchdog",
    r"HKLM\SYSTEM\CurrentControlSet\Services\PalisadeMiniFilter",
];

/// The file name the event log gives a channel: `/` becomes `%4`.
#[must_use]
pub fn evtx_file_name(channel: &str) -> String {
    format!("{}.evtx", channel.replace('/', "%4"))
}

impl SelfProtection {
    /// The defaults, with the `.evtx` files of `protected_channels` (#179).
    #[must_use]
    pub fn defaults(protected_channels: &[&str]) -> Self {
        let mut paths = vec![
            INSTALL_DIR.to_owned(),
            DATA_DIR.to_owned(),
            POLICY_CACHE_DIR.to_owned(),
            SPOOL_DIR.to_owned(),
        ];
        // `%4` in the file name is not a macro, so it is appended after
        // expansion ([`CompiledWriteProtection::compile`] splits on `|`).
        paths.extend(
            protected_channels
                .iter()
                .map(|c| format!("{}|{}", os_ids::EVENT_LOG_FOLDER, evtx_file_name(c))),
        );
        let mut registry_keys = vec![CONFIG_KEY.to_owned()];
        registry_keys.extend(SERVICE_KEYS.iter().map(|k| (*k).to_owned()));
        Self {
            paths,
            registry_keys,
        }
    }
}

/// A file operation to decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOperation {
    /// Create a file (or a stream).
    Create,
    /// Write data.
    Write,
    /// Append data.
    Append,
    /// Set the end of file (`FileEndOfFileInformation`).
    Truncate,
    /// Set the allocation size (`FileAllocationInformation`).
    SetAllocation,
    /// Delete.
    Delete,
    /// Rename or move to `to` (with or without replace).
    Rename {
        /// The destination.
        to: String,
    },
    /// Create a hard link named `link` to the file.
    HardLink {
        /// The new name.
        link: String,
    },
    /// Change the owner.
    SetOwner,
    /// Change the DACL.
    SetDacl,
    /// Change the SACL.
    SetSacl,
    /// Change the read-only, hidden or system attributes.
    SetAttributes,
    /// Map the file for writing.
    MapWrite,
}

impl FileOperation {
    /// The token an event reports, given whether the target is a named
    /// stream.
    #[must_use]
    pub const fn token(&self, stream: bool) -> &'static str {
        match self {
            Self::Create if stream => "ads_create",
            Self::Write | Self::Append | Self::Truncate | Self::SetAllocation if stream => {
                "ads_write"
            }
            Self::Create => "create",
            Self::Write => "write",
            Self::Append => "append",
            Self::Truncate => "truncate",
            Self::SetAllocation => "set_allocation",
            Self::Delete => "delete",
            Self::Rename { .. } => "rename",
            Self::HardLink { .. } => "hard_link",
            Self::SetOwner => "set_owner",
            Self::SetDacl => "set_dacl",
            Self::SetSacl => "set_sacl",
            Self::SetAttributes => "set_attributes",
            Self::MapWrite => "map_write",
        }
    }

    /// Whether the operation changes an existing file (rather than adding
    /// a new one), which approved-set protection covers.
    #[must_use]
    pub const fn modifies_existing(&self) -> bool {
        !matches!(self, Self::Create)
    }

    /// Whether the operation is also refused on an ancestor of a protected
    /// item.
    #[must_use]
    pub const fn guards_ancestors(&self) -> bool {
        matches!(self, Self::Delete | Self::Rename { .. })
    }
}

/// A file operation and who asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileWriteRequest {
    /// The process.
    pub actor: Actor,
    /// The file or folder, in any spelling (`file:stream` for a stream).
    pub path: String,
    /// The operation.
    pub operation: FileOperation,
    /// Whether the policy allows the file by a hash or path rule, for
    /// approved-set protection.
    pub approved: bool,
}

/// A registry operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegistryOperation {
    /// Create the key.
    CreateSubkey,
    /// Delete the key.
    DeleteSubkey,
    /// Rename the key.
    RenameSubkey,
    /// Set a value of the key.
    SetValue,
    /// Delete a value of the key.
    DeleteValue,
    /// Change the key's security descriptor.
    SetSecurity,
}

impl RegistryOperation {
    /// The `snake_case` token.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::CreateSubkey => "create_subkey",
            Self::DeleteSubkey => "delete_subkey",
            Self::RenameSubkey => "rename_subkey",
            Self::SetValue => "set_value",
            Self::DeleteValue => "delete_value",
            Self::SetSecurity => "set_security",
        }
    }

    const fn guards_ancestors(self) -> bool {
        matches!(self, Self::DeleteSubkey | Self::RenameSubkey)
    }
}

/// A registry operation and who asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryWriteRequest {
    /// The process.
    pub actor: Actor,
    /// The key, in any spelling. For `create_subkey`, the new key.
    pub key: String,
    /// The value name, for value operations.
    pub value: Option<String>,
    /// The operation.
    pub operation: RegistryOperation,
}

/// What protection applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionSource {
    /// Self-protection.
    SelfProtection,
    /// The policy entry at this index.
    Entry(usize),
    /// Approved-set protection.
    ApprovedSet,
}

/// Why a protection did not apply to the actor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Override {
    /// The trusted writer at this index.
    TrustedWriter(usize),
    /// The process is a designated trusted updater.
    DesignatedUpdater,
    /// An E09 `update` or `install` window is active.
    MaintenanceWindow,
    /// An E09 `tamper_off` window is active.
    TamperWindow,
    /// The process is Palisade itself.
    Palisade,
}

/// The decision for one operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteDecision {
    /// The enforce-mode verdict.
    pub verdict: ProtectVerdict,
    /// The effective policy mode.
    pub mode: Mode,
    /// The operation token.
    pub operation: &'static str,
    /// The resource, normalised.
    pub resource: String,
    /// The protection that decided (or that was overridden).
    pub source: Option<ProtectionSource>,
    /// Whether the resource is an ancestor of the protected item (a rename
    /// or delete of a parent folder or key).
    pub via_ancestor: bool,
    /// Why the protection was lifted, when the verdict is `allow` despite
    /// a protection.
    pub overridden_by: Option<Override>,
}

impl WriteDecision {
    /// The verdict that takes effect in [`mode`](Self::mode).
    #[must_use]
    pub fn effective(&self) -> ProtectVerdict {
        self.verdict.in_mode(self.mode)
    }

    /// Whether the decision is reported.
    #[must_use]
    pub fn reportable(&self) -> bool {
        self.effective() != ProtectVerdict::Allow
    }
}

/// A protection that matched an operation.
#[derive(Clone, Copy, Debug)]
struct Hit {
    source: ProtectionSource,
    mode: ProtectionMode,
    class: PathClass,
    via_ancestor: bool,
}

#[derive(Clone, Debug)]
enum CompiledTarget {
    /// A normalised folder or file (or volume root, ending in `\`).
    File(String),
    /// Kernel forms of a key, folded.
    Registry(Vec<String>),
}

#[derive(Clone, Debug)]
struct CompiledEntry {
    source: ProtectionSource,
    target: CompiledTarget,
    recursive: bool,
    mode: ProtectionMode,
    class: PathClass,
    skip_paths: Vec<Glob>,
    skip_values: Vec<Glob>,
}

/// Why an entry could not be compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetError {
    /// The target is empty.
    Empty,
    /// A macro is unterminated or has no value.
    Macro,
    /// A file path has a wildcard.
    Wildcard,
    /// The path is not absolute.
    NotAbsolute,
    /// The volume is neither `X:` nor an NT device.
    BadVolume,
    /// The registry key could not be read.
    BadKey,
}

fn compile_path(raw: &str, env: Option<&Environment>) -> Result<String, TargetError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(TargetError::Empty);
    }
    let (head, tail) = raw.split_once('|').unwrap_or((raw, ""));
    let mut expanded = expand(head, env).map_err(|_| TargetError::Macro)?;
    if !tail.is_empty() {
        expanded.push('\\');
        expanded.push_str(tail);
    }
    if expanded.contains(['*', '?']) {
        return Err(TargetError::Wildcard);
    }
    if !is_absolute(&expanded) {
        return Err(TargetError::NotAbsolute);
    }
    Ok(normalise_path(&expanded))
}

fn compile_volume(raw: &str) -> Result<String, TargetError> {
    let v = raw.trim().trim_end_matches('\\');
    let bytes = v.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Ok(format!("{}:\\", char::from(bytes[0].to_ascii_uppercase())));
    }
    if v.len() > r"\Device\".len() && v[..r"\Device\".len()].eq_ignore_ascii_case(r"\Device\") {
        return Ok(format!("{}\\", normalise_path(v)));
    }
    Err(TargetError::BadVolume)
}

/// The folded kernel forms of key pattern `raw` for `env`.
fn compile_key(raw: &str, env: &Environment) -> Result<Vec<String>, TargetError> {
    let forms =
        kernel_forms(raw, env.user_sid.as_deref(), true).map_err(|_| TargetError::BadKey)?;
    let mut out: Vec<String> = forms.iter().filter_map(|f| normalise_key(f, env)).collect();
    out.dedup();
    Ok(out)
}

fn compile_target(
    target: &ProtectedTarget,
    env: &Environment,
) -> Result<CompiledTarget, TargetError> {
    match target {
        ProtectedTarget::Path(p) => compile_path(p, Some(env)).map(CompiledTarget::File),
        ProtectedTarget::Volume(v) => compile_volume(v).map(CompiledTarget::File),
        ProtectedTarget::RegistryKey(k) => compile_key(k, env).map(CompiledTarget::Registry),
    }
}

fn compile_skip(skip: &[String]) -> (Vec<Glob>, Vec<Glob>) {
    let mut paths = Vec::new();
    let mut values = Vec::new();
    for s in skip {
        let s = s.trim().trim_matches('\\');
        if let Some(value) = s.strip_prefix('@') {
            values.push(Glob::new(&fold(value)));
        } else if !s.is_empty() {
            let folded = fold(s);
            paths.push(Glob::new(&folded));
            paths.push(Glob::new(&format!("{folded}\\**")));
        }
    }
    (paths, values)
}

/// [`WriteProtection`] compiled for one device and user.
#[derive(Clone, Debug)]
pub struct CompiledWriteProtection {
    entries: Vec<CompiledEntry>,
    approved_folders: Vec<String>,
    approved_set: ApprovedSet,
    trusted: Vec<TrustedProcess>,
    /// The indices of entries that could not be compiled, with why.
    pub skipped: Vec<(usize, TargetError)>,
}

impl WriteProtection {
    /// Compiles the section, and `self_protection`, for `env`. Entries that
    /// cannot be compiled are left out and listed in
    /// [`CompiledWriteProtection::skipped`]; the linter reports them.
    #[must_use]
    pub fn compile(
        &self,
        env: &Environment,
        self_protection: &SelfProtection,
    ) -> CompiledWriteProtection {
        let mut entries = Vec::new();
        let builtin = self_protection
            .paths
            .iter()
            .map(|p| ProtectedTarget::Path(p.clone()))
            .chain(
                self_protection
                    .registry_keys
                    .iter()
                    .map(|k| ProtectedTarget::RegistryKey(k.clone())),
            );
        for target in builtin {
            if let Ok(target) = compile_target(&target, env) {
                entries.push(CompiledEntry {
                    source: ProtectionSource::SelfProtection,
                    target,
                    recursive: true,
                    mode: ProtectionMode::Block,
                    class: PathClass::Standard,
                    skip_paths: Vec::new(),
                    skip_values: Vec::new(),
                });
            }
        }
        let mut skipped = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            match compile_target(&e.target, env) {
                Ok(target) => {
                    let (skip_paths, skip_values) = compile_skip(&e.skip);
                    entries.push(CompiledEntry {
                        source: ProtectionSource::Entry(i),
                        target,
                        recursive: e.recursive || matches!(e.target, ProtectedTarget::Volume(_)),
                        mode: e.mode,
                        class: e.class,
                        skip_paths,
                        skip_values,
                    });
                }
                Err(err) => skipped.push((i, err)),
            }
        }
        let approved_folders = self
            .approved_folders
            .iter()
            .filter_map(|p| compile_path(p, Some(env)).ok())
            .collect();
        CompiledWriteProtection {
            entries,
            approved_folders,
            approved_set: self.approved_set,
            trusted: self.trusted_writers.clone(),
            skipped,
        }
    }

    /// The linter's findings for the section.
    #[must_use]
    pub fn lint(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let location = format!("write_protection.entries[{i}]");
            let err = match &e.target {
                ProtectedTarget::Path(p) => compile_path(p, None).err(),
                ProtectedTarget::Volume(v) => compile_volume(v).err(),
                ProtectedTarget::RegistryKey(k) => kernel_forms(k, Some("S-1-5-18"), true)
                    .err()
                    .map(|_| TargetError::BadKey),
            };
            if let Some(err) = err {
                out.push(Finding::new(
                    Severity::Error,
                    "invalid_protected_target",
                    location.clone(),
                    format!("the protected target cannot be used: {err:?}"),
                ));
            }
            if !matches!(e.target, ProtectedTarget::RegistryKey(_))
                && e.skip.iter().any(|s| s.trim().starts_with('@'))
            {
                out.push(Finding::new(
                    Severity::Warning,
                    "value_skip_on_file_entry",
                    location,
                    "`@value` skips only apply to registry entries".to_owned(),
                ));
            }
        }
        lint_trusted(
            &self.trusted_writers,
            "write_protection.trusted_writers",
            &mut out,
        );
        out
    }
}

/// Reports trusted-process entries that can never match.
pub(crate) fn lint_trusted(list: &[TrustedProcess], section: &str, out: &mut Vec<Finding>) {
    for (i, t) in list.iter().enumerate() {
        let bad = match &t.identity {
            Identity::PublisherProduct { publisher, product } => {
                publisher.trim().is_empty() || product.as_ref().is_some_and(|p| p.trim().is_empty())
            }
            Identity::Sha256(h) => h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()),
            Identity::Updater(n) => n.trim().is_empty(),
        };
        if bad {
            out.push(Finding::new(
                Severity::Error,
                "invalid_trusted_identity",
                format!("{section}[{i}]"),
                "the identity is empty or malformed and can never match".to_owned(),
            ));
        }
    }
}

impl CompiledEntry {
    /// Whether `resource` is covered by the entry (not skipped), and how.
    /// `Some(false)` is a direct hit, `Some(true)` an ancestor hit.
    fn covers(&self, resource: &str, value: Option<&str>, ancestors: bool) -> Option<bool> {
        let bases: &[String] = match &self.target {
            CompiledTarget::File(b) => std::slice::from_ref(b),
            CompiledTarget::Registry(keys) => keys,
        };
        for base in bases {
            if let Some(rel) = relative(resource, base) {
                if !self.recursive && rel.contains('\\') {
                    continue;
                }
                if self.skip_paths.iter().any(|g| g.matches(rel)) {
                    return None;
                }
                if let Some(v) = value
                    && self.skip_values.iter().any(|g| g.matches(&fold(v)))
                {
                    return None;
                }
                return Some(false);
            }
            if ancestors && is_ancestor(resource, base) {
                return Some(true);
            }
        }
        None
    }
}

impl CompiledWriteProtection {
    fn hits(&self, resource: &str, value: Option<&str>, ancestors: bool, out: &mut Vec<Hit>) {
        for e in &self.entries {
            if let Some(via_ancestor) = e.covers(resource, value, ancestors) {
                out.push(Hit {
                    source: e.source,
                    mode: e.mode,
                    class: e.class,
                    via_ancestor,
                });
            }
        }
    }

    /// Decides a file operation.
    #[must_use]
    pub fn evaluate_file(
        &self,
        req: &FileWriteRequest,
        windows: WindowState,
        mode: Mode,
    ) -> WriteDecision {
        let stream = normalize(req.path.trim()).stream().is_some();
        let resource = normalise_path(&req.path);
        let op = &req.operation;
        let mut hits = Vec::new();
        self.hits(&resource, None, op.guards_ancestors(), &mut hits);
        match op {
            FileOperation::Rename { to } => {
                self.hits(&normalise_path(to), None, false, &mut hits);
            }
            FileOperation::HardLink { link } => {
                self.hits(&normalise_path(link), None, false, &mut hits);
            }
            _ => {}
        }
        if req.approved
            && op.modifies_existing()
            && self.approved_set.active(mode)
            && self
                .approved_folders
                .iter()
                .any(|f| within(&resource, f, true))
        {
            hits.push(Hit {
                source: ProtectionSource::ApprovedSet,
                mode: ProtectionMode::Block,
                class: PathClass::Standard,
                via_ancestor: false,
            });
        }
        self.decide(&hits, &req.actor, windows, mode, op.token(stream), resource)
    }

    /// Decides a registry operation.
    #[must_use]
    pub fn evaluate_registry(
        &self,
        req: &RegistryWriteRequest,
        env: &Environment,
        windows: WindowState,
        mode: Mode,
    ) -> WriteDecision {
        let resource = normalise_key(&req.key, env).unwrap_or_else(|| fold(req.key.trim()));
        let mut hits = Vec::new();
        self.hits(
            &resource,
            req.value.as_deref(),
            req.operation.guards_ancestors(),
            &mut hits,
        );
        self.decide(
            &hits,
            &req.actor,
            windows,
            mode,
            req.operation.token(),
            resource,
        )
    }

    /// Whether file `path` is under any protection, for the console and
    /// the FIM packs.
    #[must_use]
    pub fn is_protected(&self, path: &str) -> bool {
        let resource = normalise_path(path);
        let mut hits = Vec::new();
        self.hits(&resource, None, false, &mut hits);
        !hits.is_empty()
    }

    fn outcome(
        &self,
        hit: &Hit,
        actor: &Actor,
        windows: WindowState,
    ) -> Result<ProtectVerdict, Override> {
        if hit.source == ProtectionSource::SelfProtection {
            if actor.is_palisade {
                return Err(Override::Palisade);
            }
            if windows.tamper_off {
                return Err(Override::TamperWindow);
            }
            return Ok(ProtectVerdict::Block);
        }
        let trusted = match hit.class {
            PathClass::Standard => {
                first_trusting(&self.trusted, actor).map(Override::TrustedWriter)
            }
            PathClass::WritableOnlyByUpdaters => {
                let listed = self
                    .trusted
                    .iter()
                    .position(|t| matches!(t.identity, Identity::Updater(_)) && t.trusts(actor));
                listed.map(Override::TrustedWriter).or_else(|| {
                    actor
                        .process
                        .updater
                        .is_some()
                        .then_some(Override::DesignatedUpdater)
                })
            }
        };
        if let Some(o) = trusted {
            return Err(o);
        }
        if windows.maintenance {
            return Err(Override::MaintenanceWindow);
        }
        Ok(ProtectVerdict::of(hit.mode))
    }

    fn decide(
        &self,
        hits: &[Hit],
        actor: &Actor,
        windows: WindowState,
        mode: Mode,
        operation: &'static str,
        resource: String,
    ) -> WriteDecision {
        let mut best: Option<(ProtectVerdict, &Hit)> = None;
        let mut first_override: Option<(Override, &Hit)> = None;
        for hit in hits {
            match self.outcome(hit, actor, windows) {
                Ok(v) => {
                    if best.is_none_or(|(b, _)| v > b) {
                        best = Some((v, hit));
                    }
                }
                Err(o) => {
                    first_override.get_or_insert((o, hit));
                }
            }
        }
        let (verdict, hit, overridden_by) = match (best, first_override) {
            (Some((v, h)), _) => (v, Some(h), None),
            (None, Some((o, h))) => (ProtectVerdict::Allow, Some(h), Some(o)),
            (None, None) => (ProtectVerdict::Allow, None, None),
        };
        WriteDecision {
            verdict,
            mode,
            operation,
            resource,
            source: hit.map(|h| h.source),
            via_ancestor: hit.is_some_and(|h| h.via_ancestor),
            overridden_by,
        }
    }
}
