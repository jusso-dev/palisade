//! Trusted-application protection configuration model (#182).

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::ControlLevel;
use crate::native::simulate::wildcard_match_ci;
use crate::trust::{TrustValidationIssue, basename, is_valid_sha256_hex};

use super::pack;

/// Maximum number of ancestors a lineage walk inspects (matches `context::MAX_ANCESTOR_DEPTH`).
pub const MAX_TAP_LINEAGE_DEPTH: usize = 16;

/// How deep child-process validation reaches below a protected application (#182).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TapStrength {
    /// Validate immediate children only. A child must be allowed by the main
    /// execution policy and must not be an exploitable.
    #[default]
    Flexibility,
    /// Validate every descendant. Each must also have a trusted publisher,
    /// owner-based trust, a trusted source origin or a trusted zone tag.
    Security,
}

impl TapStrength {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flexibility => "flexibility",
            Self::Security => "security",
        }
    }
}

/// Category of a protected content handler (#182).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AppCategory {
    /// Office suite: word processor, spreadsheet, presentation, publisher,
    /// notebook, database and diagram applications.
    OfficeSuite,
    /// Mail client.
    MailClient,
    /// Web browser.
    Browser,
    /// PDF reader.
    PdfReader,
    /// Other content handler (archive tool, media player, chat client with file preview).
    ContentHandler,
}

impl AppCategory {
    /// Whether executable downloads written by this category are allowed
    /// (and receive a zone tag) rather than blocked. Only browsers download.
    #[must_use]
    pub const fn downloads_executables(self) -> bool {
        matches!(self, Self::Browser)
    }

    /// Essential Eight / ISM control for child-process creation by this category.
    #[must_use]
    pub const fn child_process_ism(self) -> Option<&'static str> {
        match self {
            Self::OfficeSuite | Self::MailClient => Some("ISM-1667"),
            Self::PdfReader => Some("ISM-1670"),
            Self::Browser | Self::ContentHandler => None,
        }
    }
}

/// Identity of an executable image or library as observed by the agent.
///
/// `publisher` is set only when the signature verified, so `Some` always means
/// "validly signed by this publisher".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImageIdentity {
    /// Normalised full image path.
    pub path: String,
    /// PE `OriginalFileName`, if the version resource has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Verified signer publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE `ProductName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the image carries a valid operating-system signature.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub os_signed: bool,
    /// Lowercase SHA-256 of the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl ImageIdentity {
    /// An identity known only by its path.
    #[must_use]
    pub fn from_path(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
        }
    }

    /// On-disk file name.
    #[must_use]
    pub fn file_name(&self) -> &str {
        basename(&self.path)
    }

    /// Every name the image is known by: its `OriginalFileName` and its on-disk name.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.original_filename
            .as_deref()
            .into_iter()
            .chain(core::iter::once(self.file_name()))
    }

    /// Display label: the `OriginalFileName` if present, else the on-disk name.
    #[must_use]
    pub fn label(&self) -> &str {
        self.original_filename
            .as_deref()
            .unwrap_or_else(|| self.file_name())
    }

    /// Whether the image has a verified signature (OS or publisher).
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.os_signed || self.publisher.is_some()
    }
}

/// A publisher (and optional product) trusted by the protection.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublisherProduct {
    /// Verified signer publisher.
    pub publisher: String,
    /// Optional PE `ProductName`; when absent any product of the publisher matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

impl PublisherProduct {
    /// Whether `image` is validly signed by this publisher (and product).
    #[must_use]
    pub fn matches(&self, image: &ImageIdentity) -> bool {
        eq_ci_opt(image.publisher.as_deref(), Some(&self.publisher))
            && self
                .product
                .as_deref()
                .is_none_or(|p| eq_ci_opt(image.product.as_deref(), Some(p)))
    }
}

/// One protected application definition (#182).
///
/// An application is identified by its PE `OriginalFileName` (the on-disk name
/// only when the image has none), plus its publisher and product when the
/// definition pins them. Identification never uses the folder path.
/// Over-identifying is the safe direction: it only adds restrictions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectedApp {
    /// Stable slug (e.g. `office_suite.word_processor`).
    pub id: String,
    /// Category.
    pub category: AppCategory,
    /// Role within the category (e.g. `word_processor`, `legacy_os_browser`).
    pub role: String,
    /// PE `OriginalFileName` values, case-insensitive.
    #[schemars(length(min = 1, max = 32))]
    pub original_filenames: Vec<String>,
    /// Pinned verified publisher. Deployments should pin it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Pinned PE `ProductName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the definition is active.
    #[serde(default = "yes")]
    pub enabled: bool,
}

const fn yes() -> bool {
    true
}

impl ProtectedApp {
    /// Whether `image` is this protected application.
    #[must_use]
    pub fn identifies(&self, image: &ImageIdentity) -> bool {
        if !self.enabled {
            return false;
        }
        let name = image.label();
        if !self
            .original_filenames
            .iter()
            .any(|f| f.eq_ignore_ascii_case(name))
        {
            return false;
        }
        let publisher_ok = self
            .publisher
            .as_deref()
            .is_none_or(|p| eq_ci_opt(image.publisher.as_deref(), Some(p)));
        let product_ok = self
            .product
            .as_deref()
            .is_none_or(|p| eq_ci_opt(image.product.as_deref(), Some(p)));
        publisher_ok && product_ok
    }
}

/// One exploitable tool blocked when launched from a protected application (#182).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Exploitable {
    /// Stable slug (e.g. `cmd`).
    pub id: String,
    /// PE `OriginalFileName` / on-disk names, case-insensitive.
    #[schemars(length(min = 1, max = 16))]
    pub file_names: Vec<String>,
    /// Why it is on the list.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl Exploitable {
    /// Whether `image` is this tool, by `OriginalFileName` or on-disk name, so
    /// neither a renamed copy nor a copy with a stripped version resource escapes.
    #[must_use]
    pub fn matches(&self, image: &ImageIdentity) -> bool {
        image
            .names()
            .any(|n| self.file_names.iter().any(|f| f.eq_ignore_ascii_case(n)))
    }
}

/// Which trusted-application protection control an exception relaxes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TapControl {
    /// Child-process validation.
    ChildProcess,
    /// Executable-content creation.
    ExecutableContent,
    /// Process injection.
    Injection,
    /// DLL trust.
    DllLoad,
}

impl TapControl {
    /// Event-name segment.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChildProcess => "child",
            Self::ExecutableContent => "exe_content",
            Self::Injection => "injection",
            Self::DllLoad => "dll",
        }
    }
}

/// What an exception matches on the subject: the child process, the written
/// file, the target process or the loaded DLL. Every field set must match.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SubjectMatch {
    /// `OriginalFileName` / on-disk name globs (`*`, `?`), any of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub file_names: Vec<String>,
    /// Required verified publisher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Required PE `ProductName`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Subject must be signed by the same verified publisher as the observed protected process.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub same_publisher_as_app: bool,
    /// Subject must carry the same product name as the observed protected process.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub same_product_as_app: bool,
    /// Subject must carry a valid operating-system signature.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub require_os_signed: bool,
    /// Lowercase SHA-256 values, any of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sha256: Vec<String>,
    /// Command-line globs (case-insensitive), any of. Child processes only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub command_line: Vec<String>,
    /// Path globs (case-insensitive), any of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path_patterns: Vec<String>,
}

impl SubjectMatch {
    /// Whether the match pins a cryptographic identity (signer or hash).
    #[must_use]
    pub fn has_crypto_anchor(&self) -> bool {
        self.publisher
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            || self.same_publisher_as_app
            || self.require_os_signed
            || self.sha256.iter().any(|h| is_valid_sha256_hex(h))
    }

    /// Whether a literal (wildcard-free) file name in [`Self::file_names`] names `image`.
    #[must_use]
    pub fn names_literally(&self, image: &ImageIdentity) -> bool {
        self.file_names
            .iter()
            .filter(|f| !f.contains(['*', '?']))
            .any(|f| image.names().any(|n| n.eq_ignore_ascii_case(f)))
    }

    /// Whether the subject matches. `app` is the observed protected process.
    #[must_use]
    pub fn matches(
        &self,
        subject: &ImageIdentity,
        app: &ImageIdentity,
        command_line: Option<&str>,
    ) -> bool {
        if !self.file_names.is_empty()
            && !subject
                .names()
                .any(|n| self.file_names.iter().any(|g| wildcard_match_ci(g, n)))
        {
            return false;
        }
        if let Some(p) = &self.publisher
            && !eq_ci_opt(subject.publisher.as_deref(), Some(p))
        {
            return false;
        }
        if let Some(p) = &self.product
            && !eq_ci_opt(subject.product.as_deref(), Some(p))
        {
            return false;
        }
        if self.same_publisher_as_app
            && !(subject.publisher.is_some()
                && eq_ci_opt(subject.publisher.as_deref(), app.publisher.as_deref()))
        {
            return false;
        }
        if self.same_product_as_app
            && !(subject.product.is_some()
                && eq_ci_opt(subject.product.as_deref(), app.product.as_deref()))
        {
            return false;
        }
        if self.require_os_signed && !subject.os_signed {
            return false;
        }
        if !self.sha256.is_empty()
            && !subject
                .sha256
                .as_deref()
                .is_some_and(|h| self.sha256.iter().any(|s| s.eq_ignore_ascii_case(h)))
        {
            return false;
        }
        if !self.command_line.is_empty()
            && !command_line
                .is_some_and(|c| self.command_line.iter().any(|g| wildcard_match_ci(g, c)))
        {
            return false;
        }
        if !self.path_patterns.is_empty()
            && !self
                .path_patterns
                .iter()
                .any(|g| wildcard_match_ci(g, &subject.path))
        {
            return false;
        }
        true
    }
}

/// A scoped exception to one trusted-application protection control (#182).
///
/// Exceptions are the only way to relax the protection when `evaluate_first`
/// is set: a general allow rule cannot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TapException {
    /// Stable slug.
    pub id: String,
    /// Control relaxed.
    pub control: TapControl,
    /// Protected-app categories it applies to; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<AppCategory>,
    /// Protected-app IDs it applies to; empty means every app in `categories`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_ids: Vec<String>,
    /// What the subject must match.
    pub subject: SubjectMatch,
    /// Shipped with the built-in content pack.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub builtin: bool,
    /// Why the exception exists.
    pub comment: String,
}

impl TapException {
    /// Whether the exception is scoped to `app`.
    #[must_use]
    pub fn applies_to(&self, control: TapControl, app: &ProtectedApp) -> bool {
        control == self.control
            && (self.categories.is_empty() || self.categories.contains(&app.category))
            && (self.app_ids.is_empty() || self.app_ids.iter().any(|a| a == &app.id))
    }
}

/// What happens to executable content a protected application writes (#182).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExeContentAction {
    /// Keep the file but tag it deny-execute (no data loss; default).
    #[default]
    DenyExecuteTag,
    /// Delete the file at cleanup.
    Delete,
}

/// A DLL allowlist entry (#182, E08). Needs a hash or a publisher; a path
/// pattern alone is never enough.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DllAllowEntry {
    /// Stable slug.
    pub id: String,
    /// Lowercase SHA-256 of the DLL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Optional path glob narrowing the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
}

impl DllAllowEntry {
    /// Whether `dll` matches the entry.
    #[must_use]
    pub fn matches(&self, dll: &ImageIdentity) -> bool {
        let anchored = self.sha256.is_some() || self.publisher.is_some();
        anchored
            && self.sha256.as_deref().is_none_or(|h| {
                dll.sha256
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(h))
            })
            && self
                .publisher
                .as_deref()
                .is_none_or(|p| eq_ci_opt(dll.publisher.as_deref(), Some(p)))
            && self
                .path_pattern
                .as_deref()
                .is_none_or(|g| wildcard_match_ci(g, &dll.path))
    }
}

/// A known add-in folder whose DLLs are trusted when signed by a named publisher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedAddinFolder {
    /// Folder path glob (e.g. `%PROGRAMFILES%\Suite\AddIns\*`).
    pub path_pattern: String,
    /// Publisher required of DLLs in the folder.
    pub publisher: String,
    /// Protected-app categories it applies to; empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<AppCategory>,
}

/// Trusted-application protection configuration (#182).
///
/// A built-in, non-deletable but disableable containment profile family.
/// [`Default`] gives the built-in content pack in audit mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TrustedAppProtection {
    /// Child-process and injection mode.
    pub mode: ControlLevel,
    /// Child-process validation depth.
    pub strength: TapStrength,
    /// Protected application definitions (versioned content pack, editable).
    pub protected_apps: Vec<ProtectedApp>,
    /// Exploitable tools blocked when launched from a protected application.
    pub exploitables: Vec<Exploitable>,
    /// Exploitable IDs removed by tuning; kept apart so pack updates keep the removal.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub removed_exploitables: BTreeSet<String>,
    /// Scoped exceptions (shipped and administrator-defined).
    pub exceptions: Vec<TapException>,
    /// Publishers trusted for descendants in `security` strength.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_publishers: Vec<PublisherProduct>,
    /// Count an operating-system signature as a trusted publisher in `security` strength.
    /// Exploitables are blocked regardless.
    pub trust_os_signed: bool,
    /// DLL trust mode.
    pub dll_trust: ControlLevel,
    /// DLL allowlist (E08).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dll_allowlist: Vec<DllAllowEntry>,
    /// Add-in folders trusted by publisher.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_addin_folders: Vec<TrustedAddinFolder>,
    /// Block executable content creation.
    pub block_exe_content: bool,
    /// What happens to blocked executable content.
    pub exe_content_action: ExeContentAction,
    /// Script extensions blocked in addition to the script registry's (no leading dot).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_script_extensions: Vec<String>,
    /// Block process injection by stripping injection access rights.
    pub block_injection: bool,
    /// Evaluate before general allow rules, so only TAP exceptions can relax it.
    pub evaluate_first: bool,
}

impl Default for TrustedAppProtection {
    fn default() -> Self {
        Self {
            mode: ControlLevel::Audit,
            strength: TapStrength::Flexibility,
            protected_apps: pack::builtin_protected_apps(),
            exploitables: pack::builtin_exploitables(),
            removed_exploitables: BTreeSet::new(),
            exceptions: pack::builtin_exceptions(),
            trusted_publishers: Vec::new(),
            trust_os_signed: true,
            dll_trust: ControlLevel::Audit,
            dll_allowlist: Vec::new(),
            trusted_addin_folders: Vec::new(),
            block_exe_content: true,
            exe_content_action: ExeContentAction::DenyExecuteTag,
            extra_script_extensions: Vec::new(),
            block_injection: true,
            evaluate_first: true,
        }
    }
}

impl TrustedAppProtection {
    /// The protected application `image` is, if any.
    #[must_use]
    pub fn identify(&self, image: &ImageIdentity) -> Option<&ProtectedApp> {
        self.protected_apps.iter().find(|a| a.identifies(image))
    }

    /// The active exploitable `image` is, if any (removed entries excluded).
    #[must_use]
    pub fn exploitable(&self, image: &ImageIdentity) -> Option<&Exploitable> {
        self.exploitables
            .iter()
            .filter(|e| !self.removed_exploitables.contains(&e.id))
            .find(|e| e.matches(image))
    }

    /// Removes an exploitable by ID (tuning). Returns whether it was on the list.
    pub fn remove_exploitable(&mut self, id: &str) -> bool {
        let known = self.exploitables.iter().any(|e| e.id == id);
        if known {
            self.removed_exploitables.insert(id.to_owned());
        }
        known
    }

    /// Validates the configuration. Any error rejects it.
    #[must_use]
    pub fn validate(&self) -> Vec<TrustValidationIssue> {
        let mut issues = Vec::new();
        let mut ids = BTreeSet::new();
        for (i, app) in self.protected_apps.iter().enumerate() {
            let at = format!("protected_apps[{i}]");
            if !ids.insert(app.id.as_str()) {
                issues.push(TrustValidationIssue::error(
                    "tap_duplicate_app",
                    format!("{at}.id"),
                    format!("protected app `{}` is defined twice", app.id),
                ));
            }
            if app.original_filenames.iter().all(|f| f.trim().is_empty()) {
                issues.push(TrustValidationIssue::error(
                    "tap_app_no_identity",
                    format!("{at}.original_filenames"),
                    "a protected app needs at least one original file name",
                ));
            }
            if app
                .original_filenames
                .iter()
                .any(|f| f.contains(['\\', '/', '*', '?']))
            {
                issues.push(TrustValidationIssue::error(
                    "tap_app_path_identity",
                    format!("{at}.original_filenames"),
                    "protected apps are identified by file name, never by path or wildcard",
                ));
            }
            if app.enabled && app.publisher.is_none() {
                issues.push(TrustValidationIssue::warning(
                    "tap_app_publisher_unpinned",
                    format!("{at}.publisher"),
                    "pin the publisher and product so the definition is publisher+product+file name",
                ));
            }
        }

        let mut ex_ids = BTreeSet::new();
        for (i, e) in self.exploitables.iter().enumerate() {
            if !ex_ids.insert(e.id.as_str()) {
                issues.push(TrustValidationIssue::error(
                    "tap_duplicate_exploitable",
                    format!("exploitables[{i}].id"),
                    format!("exploitable `{}` is defined twice", e.id),
                ));
            }
            if e.file_names.iter().all(|f| f.trim().is_empty()) {
                issues.push(TrustValidationIssue::error(
                    "tap_exploitable_no_identity",
                    format!("exploitables[{i}].file_names"),
                    "an exploitable needs at least one file name",
                ));
            }
        }
        for id in &self.removed_exploitables {
            if !ex_ids.contains(id.as_str()) {
                issues.push(TrustValidationIssue::warning(
                    "tap_removed_unknown_exploitable",
                    "removed_exploitables",
                    format!("`{id}` is not on the exploitables list"),
                ));
            }
        }

        let mut exc_ids = BTreeSet::new();
        for (i, x) in self.exceptions.iter().enumerate() {
            let at = format!("exceptions[{i}]");
            if !exc_ids.insert(x.id.as_str()) {
                issues.push(TrustValidationIssue::error(
                    "tap_duplicate_exception",
                    format!("{at}.id"),
                    format!("exception `{}` is defined twice", x.id),
                ));
            }
            for app_id in &x.app_ids {
                if !ids.contains(app_id.as_str()) {
                    issues.push(TrustValidationIssue::error(
                        "tap_exception_unknown_app",
                        format!("{at}.app_ids"),
                        format!("exception names unknown protected app `{app_id}`"),
                    ));
                }
            }
            if x.comment.trim().is_empty() {
                issues.push(TrustValidationIssue::error(
                    "tap_exception_no_comment",
                    format!("{at}.comment"),
                    "an exception must say why it exists",
                ));
            }
            for h in &x.subject.sha256 {
                if !is_valid_sha256_hex(h) {
                    issues.push(TrustValidationIssue::error(
                        "tap_exception_bad_hash",
                        format!("{at}.subject.sha256"),
                        "SHA-256 values must be 64 hex digits",
                    ));
                }
            }
            match x.control {
                TapControl::ExecutableContent => {
                    if x.subject.path_patterns.is_empty() {
                        issues.push(TrustValidationIssue::error(
                            "tap_exception_unanchored",
                            format!("{at}.subject.path_patterns"),
                            "an executable-content exception must name the paths it allows",
                        ));
                    }
                }
                TapControl::ChildProcess | TapControl::Injection | TapControl::DllLoad => {
                    if !x.subject.has_crypto_anchor() {
                        issues.push(TrustValidationIssue::error(
                            "tap_exception_unanchored",
                            format!("{at}.subject"),
                            "an exception must pin a signer, the OS signature or a SHA-256",
                        ));
                    }
                }
            }
            if !x.subject.command_line.is_empty() && x.control != TapControl::ChildProcess {
                issues.push(TrustValidationIssue::error(
                    "tap_exception_cmdline_scope",
                    format!("{at}.subject.command_line"),
                    "command-line conditions apply to child-process exceptions only",
                ));
            }
        }

        for (i, d) in self.dll_allowlist.iter().enumerate() {
            let hash_ok = d.sha256.as_deref().is_some_and(is_valid_sha256_hex);
            let pub_ok = d.publisher.as_deref().is_some_and(|p| !p.trim().is_empty());
            if !hash_ok && !pub_ok {
                issues.push(TrustValidationIssue::error(
                    "tap_dll_allow_unanchored",
                    format!("dll_allowlist[{i}]"),
                    "a DLL allowlist entry needs a SHA-256 or a publisher, not a path alone",
                ));
            }
        }
        for (i, f) in self.trusted_addin_folders.iter().enumerate() {
            if f.publisher.trim().is_empty() || f.path_pattern.trim().is_empty() {
                issues.push(TrustValidationIssue::error(
                    "tap_addin_folder_unanchored",
                    format!("trusted_addin_folders[{i}]"),
                    "a trusted add-in folder needs a path and a publisher",
                ));
            }
        }
        if !self.evaluate_first && self.mode != ControlLevel::Off {
            issues.push(TrustValidationIssue::warning(
                "tap_not_evaluated_first",
                "evaluate_first",
                "a broad allow rule can override the protection when it is not evaluated first",
            ));
        }
        issues
    }
}

pub(crate) fn eq_ci_opt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.trim().eq_ignore_ascii_case(b.trim()),
        _ => false,
    }
}
