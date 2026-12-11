//! Hardening of elevated processes (#154): the `hardening` section of an
//! elevation rule and the checks the agent runs against it.
//!
//! # Secure common dialogs
//!
//! An elevated application's File Open and Save dialogs run elevated too,
//! so a user can browse to `cmd.exe` and open it, or rename and replace
//! files in protected folders, from inside the dialog: the dialog becomes an
//! elevated file manager. Palisade ships fallback (c) of the design spike:
//!
//! - a process created from inside a dialog-hosted shell view is **not**
//!   created ([`Hardening::dialog_child`]); and
//! - a rename, delete or overwrite by the elevated process of anything in a
//!   protected path ([`PROTECTED_PATH_PREFIXES`]) is denied unless the path
//!   is in the rule's `content` allowance ([`Hardening::file_operation`]).
//!
//! **Mitigated:** launching programs elevated from the dialog (the
//! `notepad → File > Open → cmd.exe` escape), and using it to replace or
//! remove binaries, drivers or settings under the OS and program folders.
//!
//! **Not mitigated:** writes the application itself makes to protected
//! paths through its own logic (its `content` allowance governs those),
//! reads of files the elevated token can see (the dialog still runs with
//! that token), shell extensions loaded into the dialog that act without
//! starting a process, and drag-and-drop from the dialog into another
//! elevated window. Options (a) and (b) of the spike, a de-elevated broker
//! for the dialog, remain follow-up work.
//!
//! # DLL planting
//!
//! With `dll_planting_protection`, an elevated process may load images only
//! from locations a standard user cannot write to, or images the rule names
//! by hash or trusted signer ([`Hardening::image_load`], through E08 image
//! load control). An application whose own directory is user-writable is
//! refused, or staged to a protected copy when `launch_from_protected_copy`
//! is set ([`Hardening::launch_plan`]).
//!
//! # Persistence, debugger attach, mitigations and expiry
//!
//! `block_persistence_creation` stops an elevated process creating
//! scheduled tasks, services or WMI subscriptions that run as SYSTEM.
//! `block_debugger_attach` strips the rights a non-elevated process could
//! use to inject into or debug the elevated one. `mitigation_policies` are
//! applied at creation, and `kill_on_expiry` ends the elevated tree when a
//! time-boxed grant runs out, after the `expiry_warning_seconds` toasts.

use core::fmt;

use serde::{Deserialize, Serialize};

use super::ElevationAction;
use super::inheritance::CompiledInheritance;
use crate::child_process::matcher::ImageFacts;
use crate::model::ContainmentProfileRef;

/// The default `expiry_warning_seconds`: five minutes, then one minute.
pub const DEFAULT_EXPIRY_WARNINGS: [u64; 2] = [300, 60];

/// Path prefixes the secure-dialog guard protects, lower case with
/// backslashes.
pub const PROTECTED_PATH_PREFIXES: &[&str] = &[
    r"c:\windows\",
    r"c:\program files\",
    r"c:\program files (x86)\",
    r"c:\programdata\",
];

/// The SIDs that the protected copy's ACL grants access to: the local
/// Administrators group and SYSTEM. No other SID gets an entry.
pub const STAGING_ACL_SIDS: [&str; 2] = ["S-1-5-32-544", "S-1-5-18"];

/// The longest elevation ID accepted in a staging path.
pub const MAX_ELEVATION_ID_CHARS: usize = 64;

/// Process access rights a non-elevated process may not get to an elevated
/// one under `block_debugger_attach`: thread creation, memory operations,
/// handle duplication, information setting, suspend and resume, and the
/// DACL and owner rights.
pub const DEBUGGER_DENIED_ACCESS: u32 =
    0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0200 | 0x0800 | 0x0004_0000 | 0x0008_0000;

/// Optional process mitigations applied when the elevated process is
/// created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MitigationPolicies {
    /// `CHILD_PROCESS_RESTRICTED`: the process cannot create children.
    /// Also set when `deny_children` has no `child_group`.
    pub child_process_restricted: bool,
    /// Images may not load from remote (UNC) locations.
    pub image_load_no_remote: bool,
    /// Images with a low mandatory label may not load.
    pub image_load_no_low_label: bool,
    /// Only images signed by the OS vendor may load. Off by default: most
    /// applications break.
    pub os_vendor_signed_only: bool,
}

impl Default for MitigationPolicies {
    fn default() -> Self {
        Self {
            child_process_restricted: false,
            image_load_no_remote: true,
            image_load_no_low_label: true,
            os_vendor_signed_only: false,
        }
    }
}

/// A rule's `hardening` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HardeningFlags {
    /// The dialog guard (fallback (c)).
    pub secure_common_dialogs: bool,
    /// Images may load only from protected locations or by hash or signer.
    pub dll_planting_protection: bool,
    /// Launch from an Administrators/SYSTEM-only copy when the target is in
    /// a user-writable location.
    pub launch_from_protected_copy: bool,
    /// Block SYSTEM persistence. Unset: on, except for installers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_persistence_creation: Option<bool>,
    /// End the elevated tree when a time-boxed grant expires.
    pub kill_on_expiry: bool,
    /// Seconds before expiry to warn, in decreasing order.
    pub expiry_warning_seconds: Vec<u64>,
    /// Deny injection and debugging rights to non-elevated processes.
    pub block_debugger_attach: bool,
    /// Process mitigations.
    pub mitigation_policies: MitigationPolicies,
    /// A containment profile (E14) applied to the elevated tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub containment_profile: Option<ContainmentProfileRef>,
    /// Images an elevated process may load wherever they are, by SHA-256.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_image_sha256: Vec<String>,
    /// Images an elevated process may load wherever they are, by trusted
    /// signer (case-insensitive wildcard).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_image_publishers: Vec<String>,
    /// Paths (case-insensitive wildcards) the elevated process may rename,
    /// delete or overwrite inside protected paths: the rule's `content`
    /// allowance.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<String>,
}

impl Default for HardeningFlags {
    fn default() -> Self {
        Self {
            secure_common_dialogs: true,
            dll_planting_protection: true,
            launch_from_protected_copy: false,
            block_persistence_creation: None,
            kill_on_expiry: true,
            expiry_warning_seconds: DEFAULT_EXPIRY_WARNINGS.to_vec(),
            block_debugger_attach: true,
            mitigation_policies: MitigationPolicies::default(),
            containment_profile: None,
            allowed_image_sha256: Vec::new(),
            allowed_image_publishers: Vec::new(),
            content: Vec::new(),
        }
    }
}

/// Why a `hardening` section does not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HardeningError {
    /// A warning time of zero.
    ZeroExpiryWarning,
    /// Warning times not in strictly decreasing order.
    ExpiryWarningsUnordered,
    /// An `allowed_image_sha256` value that is not a SHA-256 digest.
    InvalidSha256(String),
    /// An empty `allowed_image_publishers` or `content` value.
    EmptyPattern,
}

impl fmt::Display for HardeningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroExpiryWarning => f.write_str("an expiry warning of 0 seconds"),
            Self::ExpiryWarningsUnordered => {
                f.write_str("`expiry_warning_seconds` must be strictly decreasing")
            }
            Self::InvalidSha256(h) => write!(f, "`{h}` is not a SHA-256 digest"),
            Self::EmptyPattern => f.write_str("an empty publisher or content pattern"),
        }
    }
}

impl std::error::Error for HardeningError {}

/// Folds a path: lower case, backslashes.
fn fold_path(path: &str) -> String {
    path.trim().replace('/', "\\").to_lowercase()
}

/// Whether `path` is under a protected prefix.
#[must_use]
pub fn is_protected_path(path: &str) -> bool {
    let path = fold_path(path);
    PROTECTED_PATH_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// A file operation by the elevated process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileOperationKind {
    /// Renaming or moving.
    Rename,
    /// Deleting.
    Delete,
    /// Overwriting an existing file.
    Overwrite,
    /// Reading or creating a new file.
    Other,
}

/// What the guard says about a file operation or dialog launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuardVerdict {
    /// Allowed.
    Allow,
    /// Allowed because the rule's `content` allowance covers it.
    AllowContent,
    /// Denied.
    Deny,
}

/// Where an elevated process's own image and directory live.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LaunchTarget {
    /// The image is in a user-writable location.
    pub image_user_writable: bool,
    /// The image's directory is user-writable (E05/E17 scanner).
    pub app_dir_user_writable: bool,
}

/// How the elevated process is launched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaunchPlan {
    /// From where it is.
    InPlace,
    /// From a protected copy.
    Staged,
    /// Refused: its directory is user-writable and staging is off.
    Refuse,
}

/// An image load into the elevated process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageLoad {
    /// The image.
    pub image: ImageFacts,
    /// It was loaded from the protected staging copy.
    pub from_staging: bool,
}

/// What image load control does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImageLoadVerdict {
    /// Not user-writable, or protection is off.
    Allow,
    /// Allowed by hash or signer.
    AllowListed,
    /// Allowed: loaded from the staging copy.
    AllowStaged,
    /// Blocked: a user-writable image.
    Block,
    /// Blocked: whether the location is user-writable is unknown.
    BlockUnknown,
}

impl ImageLoadVerdict {
    /// Whether the load is blocked.
    #[must_use]
    pub const fn blocks(self) -> bool {
        matches!(self, Self::Block | Self::BlockUnknown)
    }
}

/// Persistence the elevated process tries to create.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PersistenceKind {
    /// A scheduled task.
    ScheduledTask,
    /// A service.
    Service,
    /// A WMI event subscription.
    WmiSubscription,
}

/// A persistence attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PersistenceAttempt {
    /// What.
    pub kind: PersistenceKind,
    /// It would run as SYSTEM (or another service account).
    pub runs_as_system: bool,
}

/// A handle request against the elevated process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandleRequest {
    /// The requester runs elevated.
    pub requester_elevated: bool,
    /// The access mask asked for.
    pub access: u32,
    /// It attaches a debug object.
    pub debug_attach: bool,
}

/// The access a handle request gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandleDecision {
    /// Rights granted.
    pub granted: u32,
    /// Rights removed.
    pub stripped: u32,
    /// The debug attach is denied.
    pub debug_denied: bool,
}

/// The mitigations to apply at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MitigationPlan {
    /// `CHILD_PROCESS_RESTRICTED`.
    pub child_process_restricted: bool,
    /// Image load no-remote.
    pub image_load_no_remote: bool,
    /// Image load no-low-label.
    pub image_load_no_low_label: bool,
    /// OS-vendor-signed images only.
    pub os_vendor_signed_only: bool,
}

/// A compiled `hardening` section, resolved for one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hardening {
    flags: HardeningFlags,
    block_persistence: bool,
    sha256: Vec<String>,
    content: Vec<String>,
}

impl Hardening {
    /// Checks `flags` and resolves the defaults that depend on `action`.
    ///
    /// # Errors
    ///
    /// [`HardeningError`] when the section is invalid.
    pub fn compile(
        flags: &HardeningFlags,
        action: ElevationAction,
    ) -> Result<Self, HardeningError> {
        let warnings = &flags.expiry_warning_seconds;
        if warnings.contains(&0) {
            return Err(HardeningError::ZeroExpiryWarning);
        }
        if warnings.windows(2).any(|w| w[0] <= w[1]) {
            return Err(HardeningError::ExpiryWarningsUnordered);
        }
        let mut sha256 = Vec::with_capacity(flags.allowed_image_sha256.len());
        for h in &flags.allowed_image_sha256 {
            let folded = h.trim().to_ascii_lowercase();
            if folded.len() != 64 || !folded.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(HardeningError::InvalidSha256(h.clone()));
            }
            sha256.push(folded);
        }
        if flags
            .allowed_image_publishers
            .iter()
            .chain(&flags.content)
            .any(|p| p.trim().is_empty())
        {
            return Err(HardeningError::EmptyPattern);
        }
        Ok(Self {
            flags: flags.clone(),
            block_persistence: flags
                .block_persistence_creation
                .unwrap_or(!action.is_installer()),
            sha256,
            content: flags.content.iter().map(|c| fold_path(c)).collect(),
        })
    }

    /// The section as written.
    #[must_use]
    pub const fn flags(&self) -> &HardeningFlags {
        &self.flags
    }

    /// Whether SYSTEM persistence is blocked.
    #[must_use]
    pub const fn blocks_persistence(&self) -> bool {
        self.block_persistence
    }

    /// The warning times before expiry, in seconds, decreasing.
    #[must_use]
    pub fn expiry_warnings(&self) -> &[u64] {
        &self.flags.expiry_warning_seconds
    }

    /// Whether the elevated tree is ended at expiry.
    #[must_use]
    pub const fn kill_on_expiry(&self) -> bool {
        self.flags.kill_on_expiry
    }

    /// The containment profile for the elevated tree, if any.
    #[must_use]
    pub const fn containment_profile(&self) -> Option<ContainmentProfileRef> {
        self.flags.containment_profile
    }

    /// Whether a process that a dialog-hosted shell view starts is created.
    #[must_use]
    pub const fn dialog_child(&self, hosted_in_dialog: bool) -> GuardVerdict {
        if hosted_in_dialog && self.flags.secure_common_dialogs {
            GuardVerdict::Deny
        } else {
            GuardVerdict::Allow
        }
    }

    /// Whether the elevated process may perform `kind` on `path`.
    #[must_use]
    pub fn file_operation(&self, kind: FileOperationKind, path: &str) -> GuardVerdict {
        if !self.flags.secure_common_dialogs
            || kind == FileOperationKind::Other
            || !is_protected_path(path)
        {
            return GuardVerdict::Allow;
        }
        let path = fold_path(path);
        if self
            .content
            .iter()
            .any(|c| crate::native::simulate::wildcard_match_ci(c, &path))
        {
            GuardVerdict::AllowContent
        } else {
            GuardVerdict::Deny
        }
    }

    /// How to launch `target`.
    #[must_use]
    pub const fn launch_plan(&self, target: LaunchTarget) -> LaunchPlan {
        let stage = self.flags.launch_from_protected_copy;
        if stage && (target.image_user_writable || target.app_dir_user_writable) {
            return LaunchPlan::Staged;
        }
        if self.flags.dll_planting_protection && target.app_dir_user_writable {
            return LaunchPlan::Refuse;
        }
        LaunchPlan::InPlace
    }

    /// Whether image load control lets `load` into the elevated process.
    #[must_use]
    pub fn image_load(&self, load: &ImageLoad) -> ImageLoadVerdict {
        if !self.flags.dll_planting_protection {
            return ImageLoadVerdict::Allow;
        }
        if load.from_staging {
            return ImageLoadVerdict::AllowStaged;
        }
        let image = &load.image;
        let hash_listed = image
            .sha256
            .as_deref()
            .is_some_and(|h| self.sha256.iter().any(|s| s.eq_ignore_ascii_case(h)));
        let signer_listed = image.publisher.as_deref().is_some_and(|p| {
            self.flags
                .allowed_image_publishers
                .iter()
                .any(|a| crate::native::simulate::wildcard_match_ci(a, p))
        });
        if hash_listed || signer_listed {
            return ImageLoadVerdict::AllowListed;
        }
        match image.user_writable {
            Some(false) => ImageLoadVerdict::Allow,
            Some(true) => ImageLoadVerdict::Block,
            None => ImageLoadVerdict::BlockUnknown,
        }
    }

    /// Whether `attempt` is blocked.
    #[must_use]
    pub const fn blocks_persistence_attempt(&self, attempt: PersistenceAttempt) -> bool {
        self.block_persistence && attempt.runs_as_system
    }

    /// The access `request` gets to the elevated process.
    #[must_use]
    pub const fn handle_request(&self, request: HandleRequest) -> HandleDecision {
        if !self.flags.block_debugger_attach || request.requester_elevated {
            return HandleDecision {
                granted: request.access,
                stripped: 0,
                debug_denied: false,
            };
        }
        HandleDecision {
            granted: request.access & !DEBUGGER_DENIED_ACCESS,
            stripped: request.access & DEBUGGER_DENIED_ACCESS,
            debug_denied: request.debug_attach,
        }
    }

    /// The mitigations to apply, given the rule's compiled `children`.
    #[must_use]
    pub const fn mitigation_plan(&self, children: &CompiledInheritance) -> MitigationPlan {
        let m = self.flags.mitigation_policies;
        MitigationPlan {
            child_process_restricted: m.child_process_restricted
                || children.native_child_restriction(),
            image_load_no_remote: m.image_load_no_remote,
            image_load_no_low_label: m.image_load_no_low_label,
            os_vendor_signed_only: m.os_vendor_signed_only,
        }
    }
}

/// Why a staging directory cannot be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagingPathError {
    /// The elevation ID is empty, too long, or has characters other than
    /// ASCII letters, digits, `-` and `_`.
    InvalidElevationId(String),
    /// The `%ProgramData%` root is empty or relative.
    InvalidRoot(String),
}

impl fmt::Display for StagingPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidElevationId(id) => write!(f, "invalid elevation ID `{id}`"),
            Self::InvalidRoot(r) => write!(f, "invalid ProgramData root `{r}`"),
        }
    }
}

impl std::error::Error for StagingPathError {}

/// The protected-copy directory for `elevation_id`:
/// `<program_data>\Palisade\staging\<elevation_id>`.
///
/// # Errors
///
/// [`StagingPathError`] when the ID could escape the directory or the root
/// is not absolute.
pub fn staging_dir(program_data: &str, elevation_id: &str) -> Result<String, StagingPathError> {
    let valid_id = !elevation_id.is_empty()
        && elevation_id.len() <= MAX_ELEVATION_ID_CHARS
        && elevation_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid_id {
        return Err(StagingPathError::InvalidElevationId(
            elevation_id.to_owned(),
        ));
    }
    let root = program_data.trim().trim_end_matches(['\\', '/']);
    let bytes = root.as_bytes();
    let absolute = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if !absolute {
        return Err(StagingPathError::InvalidRoot(program_data.to_owned()));
    }
    Ok(format!(r"{root}\Palisade\staging\{elevation_id}"))
}
