//! The self-service catalogue item model and its validation (#145).
//!
//! An item is what a tenant publishes for its users to install. Every
//! field an end user sees is bounded and sanitised here, and every install
//! source is pinned to a SHA-256 digest: an item without a pin cannot be
//! published.

#![forbid(unsafe_code)]

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};

use super::sanitise::{SanitiseError, sanitise_markdown, sanitise_svg};

/// Largest icon accepted, after base64 decoding for PNG (256 KiB).
pub const MAX_ICON_BYTES: usize = 256 * 1024;
/// Longest short description, in characters.
pub const MAX_SHORT_DESCRIPTION: usize = 200;
/// Longest description or instructions, in bytes.
pub const MAX_MARKDOWN_BYTES: usize = 64 * 1024;
/// Most screenshots per item.
pub const MAX_SCREENSHOTS: usize = 5;
/// Most tags per item.
pub const MAX_TAGS: usize = 20;
/// Most installer arguments per item.
pub const MAX_INSTALL_ARGS: usize = 32;
/// Default install window, in seconds (30 minutes, #9).
pub const DEFAULT_INSTALL_WINDOW_SECS: u32 = 30 * 60;
/// Longest install window, in seconds (4 hours).
pub const MAX_INSTALL_WINDOW_SECS: u32 = 4 * 60 * 60;
/// Longest elevation duration for `app_for_duration`, in seconds (8 hours).
pub const MAX_ELEVATION_SECS: u32 = 8 * 60 * 60;
/// The default category taxonomy for a new tenant.
pub const DEFAULT_CATEGORIES: &[&str] = &[
    "Productivity",
    "Development",
    "Design",
    "Communication",
    "Utilities",
];

/// The PNG file signature.
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Why an item was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemError {
    /// The offending field, as a JSON path.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
}

impl ItemError {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ItemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ItemError {}

fn sanitise_err(field: &str, e: &SanitiseError) -> ItemError {
    ItemError::new(field, e.to_string())
}

/// The item icon. PNG is carried as base64; SVG as sanitised markup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case", deny_unknown_fields)]
pub enum Icon {
    /// A PNG image.
    Png {
        /// Standard base64 of the PNG bytes.
        data_base64: String,
    },
    /// An SVG image. Sanitised on publish (no scripts, event handlers,
    /// `foreignObject` or external references).
    Svg {
        /// The SVG markup.
        markup: String,
    },
}

impl Icon {
    /// Checks the size and format, and sanitises SVG markup in place.
    ///
    /// # Errors
    ///
    /// When the icon is too large, is not a PNG, or the SVG cannot be
    /// sanitised.
    pub fn validate_and_sanitise(&mut self) -> Result<(), ItemError> {
        match self {
            Self::Png { data_base64 } => {
                // Base64 is 4/3 of the raw size: refuse before decoding.
                if data_base64.len() > MAX_ICON_BYTES / 3 * 4 + 4 {
                    return Err(ItemError::new("icon", "icon exceeds 256 KiB"));
                }
                let raw = BASE64_STANDARD
                    .decode(data_base64.trim())
                    .map_err(|_| ItemError::new("icon", "icon is not valid base64"))?;
                if raw.len() > MAX_ICON_BYTES {
                    return Err(ItemError::new("icon", "icon exceeds 256 KiB"));
                }
                if !raw.starts_with(PNG_MAGIC) {
                    return Err(ItemError::new("icon", "icon is not a PNG image"));
                }
                Ok(())
            }
            Self::Svg { markup } => {
                if markup.len() > MAX_ICON_BYTES {
                    return Err(ItemError::new("icon", "icon exceeds 256 KiB"));
                }
                *markup = sanitise_svg(markup.as_bytes()).map_err(|e| sanitise_err("icon", &e))?;
                Ok(())
            }
        }
    }
}

/// A screenshot shown on the item's details page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Screenshot {
    /// HTTPS URL of the image.
    pub url: String,
    /// Caption, plain text.
    #[serde(default)]
    pub caption: String,
}

/// Where the installer comes from. Every variant that installs anything is
/// pinned to a SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InstallSource {
    /// A blob uploaded to the server.
    Uploaded {
        /// Server-side blob identifier.
        blob_id: String,
        /// File name of the installer (for its extension).
        file_name: String,
        /// SHA-256 of the blob, lowercase hex.
        sha256: String,
    },
    /// An HTTPS download.
    Url {
        /// The HTTPS URL.
        url: String,
        /// File name of the installer (for its extension).
        file_name: String,
        /// SHA-256 of the file, lowercase hex. Mandatory.
        sha256: String,
    },
    /// A package-manager manifest.
    PackageManager {
        /// Manifest identifier.
        manifest_id: String,
        /// Manifest version.
        version: String,
        /// SHA-256 of the installer the manifest resolves to.
        sha256: String,
    },
    /// No install: grant run rights to an already-defined application.
    ExistingApplication {
        /// The application definition identifier.
        application_id: String,
    },
}

impl InstallSource {
    /// The pinned installer digest, if this source installs anything.
    #[must_use]
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Self::Uploaded { sha256, .. }
            | Self::Url { sha256, .. }
            | Self::PackageManager { sha256, .. } => Some(sha256),
            Self::ExistingApplication { .. } => None,
        }
    }

    /// The installer's file name, if known.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        match self {
            Self::Uploaded { file_name, .. } | Self::Url { file_name, .. } => Some(file_name),
            Self::PackageManager { .. } | Self::ExistingApplication { .. } => None,
        }
    }

    fn validate(&self) -> Result<(), ItemError> {
        if let Some(sha) = self.sha256()
            && !is_sha256_hex(sha)
        {
            return Err(ItemError::new(
                "install_source.sha256",
                "a SHA-256 pin (64 lowercase hex characters) is mandatory",
            ));
        }
        match self {
            Self::Uploaded {
                blob_id, file_name, ..
            } => {
                check_id("install_source.blob_id", blob_id)?;
                check_file_name(file_name)
            }
            Self::Url { url, file_name, .. } => {
                check_https_url("install_source.url", url)?;
                check_file_name(file_name)
            }
            Self::PackageManager {
                manifest_id,
                version,
                ..
            } => {
                check_text("install_source.manifest_id", manifest_id, 1, 256)?;
                check_text("install_source.version", version, 1, 64)
            }
            Self::ExistingApplication { application_id } => {
                check_id("install_source.application_id", application_id)
            }
        }
    }
}

/// How the device is told to trust the item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustMethod {
    /// Grant the item's application rules (publisher/hash) to the device.
    ApplicationRules,
    /// A time-boxed install window over the installer's process tree (#9).
    InstallWindow,
    /// Both of the above.
    Both,
}

impl TrustMethod {
    /// Whether the item's application rules are granted.
    #[must_use]
    pub const fn uses_rules(self) -> bool {
        matches!(self, Self::ApplicationRules | Self::Both)
    }

    /// Whether an install window is opened.
    #[must_use]
    pub const fn uses_window(self) -> bool {
        matches!(self, Self::InstallWindow | Self::Both)
    }
}

/// Operating system family filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    /// Windows client editions.
    WindowsClient,
    /// Windows Server editions.
    WindowsServer,
}

/// CPU architecture filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit x86.
    X64,
    /// 64-bit ARM.
    Arm64,
    /// 32-bit x86.
    X86,
}

/// Who can see the item. Users outside it never see the item at all.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Visibility {
    /// Visible to every device and user (subject to the OS/arch filters).
    #[serde(default)]
    pub everyone: bool,
    /// Computer group identifiers.
    #[serde(default)]
    pub computer_groups: Vec<String>,
    /// User group identifiers (directory or IdP groups).
    #[serde(default)]
    pub user_groups: Vec<String>,
    /// OS families; empty means any.
    #[serde(default)]
    pub os: Vec<OsFamily>,
    /// Architectures; empty means any.
    #[serde(default)]
    pub arch: Vec<Arch>,
}

/// The device and user asking to see or install an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Viewer {
    /// Device identifier.
    pub device_id: String,
    /// User identifier.
    pub user_id: String,
    /// The device's computer groups.
    #[serde(default)]
    pub computer_groups: Vec<String>,
    /// The user's groups.
    #[serde(default)]
    pub user_groups: Vec<String>,
    /// The device's OS family.
    pub os: OsFamily,
    /// The device's architecture.
    pub arch: Arch,
}

impl Visibility {
    /// Whether `viewer` may see the item.
    #[must_use]
    pub fn admits(&self, viewer: &Viewer) -> bool {
        let in_group = self.everyone
            || self
                .computer_groups
                .iter()
                .any(|g| viewer.computer_groups.contains(g))
            || self
                .user_groups
                .iter()
                .any(|g| viewer.user_groups.contains(g));
        in_group
            && (self.os.is_empty() || self.os.contains(&viewer.os))
            && (self.arch.is_empty() || self.arch.contains(&viewer.arch))
    }

    fn validate(&self) -> Result<(), ItemError> {
        if !self.everyone && self.computer_groups.is_empty() && self.user_groups.is_empty() {
            return Err(ItemError::new(
                "visibility",
                "name at least one computer or user group, or set everyone",
            ));
        }
        for g in self.computer_groups.iter().chain(&self.user_groups) {
            check_text("visibility.groups", g, 1, 256)?;
        }
        Ok(())
    }
}

/// How seats are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatAssignment {
    /// One seat per device.
    #[default]
    PerDevice,
    /// One seat per user, whichever device they use.
    PerUser,
}

/// A licence key as submitted by an admin. It is sealed on publish and is
/// never serialised back out: exports and reads carry only whether a key
/// is set.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct LicenceKeyInput(pub String);

impl fmt::Debug for LicenceKeyInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LicenceKeyInput([REDACTED])")
    }
}

impl Drop for LicenceKeyInput {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Licence counting for an item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    /// Number of seats; `None` is unlimited.
    #[serde(default)]
    pub count: Option<u32>,
    /// Per-device or per-user seats.
    #[serde(default)]
    pub assignment: SeatAssignment,
    /// Reclaim seats unused (no execution telemetry) for this many days.
    #[serde(default)]
    pub reclaim_after_days_unused: Option<u32>,
    /// Show the key to the user after a successful install.
    #[serde(default)]
    pub show_key_after_install: bool,
    /// The plaintext key, on input only.
    #[serde(default, skip_serializing)]
    pub key: Option<LicenceKeyInput>,
    /// Whether a sealed key is stored (set by the store).
    #[serde(default)]
    pub has_key: bool,
}

/// Temporary elevation, delegated to the elevation subsystem (#12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Elevation {
    /// No elevation.
    #[default]
    None,
    /// Elevate the installer only.
    InstallerOnly,
    /// Elevate the installed application for a duration.
    AppForDuration {
        /// Duration in seconds.
        duration_secs: u32,
    },
}

/// How a device decides the item is installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DetectionRule {
    /// A file exists, optionally at or above a version.
    File {
        /// Absolute path (environment variables allowed).
        path: String,
        /// Minimum dotted version.
        #[serde(default)]
        min_version: Option<String>,
    },
    /// A registry key exists, optionally with a value equal to `expected`.
    Registry {
        /// Full key path including the hive.
        key: String,
        /// Value name; `None` checks only the key.
        #[serde(default)]
        value_name: Option<String>,
        /// Expected data, compared exactly.
        #[serde(default)]
        expected: Option<String>,
    },
    /// A Windows Installer product code is installed.
    MsiProductCode {
        /// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
        product_code: String,
    },
}

impl DetectionRule {
    fn validate(&self) -> Result<(), ItemError> {
        match self {
            Self::File { path, min_version } => {
                check_text("detection_rule.path", path, 1, 1024)?;
                if let Some(v) = min_version
                    && !is_dotted_version(v)
                {
                    return Err(ItemError::new(
                        "detection_rule.min_version",
                        "use a dotted numeric version",
                    ));
                }
                Ok(())
            }
            Self::Registry { key, .. } => {
                let upper = key.to_ascii_uppercase();
                if !(upper.starts_with("HKLM\\") || upper.starts_with("HKEY_LOCAL_MACHINE\\")) {
                    return Err(ItemError::new(
                        "detection_rule.key",
                        "detection keys must be under HKLM",
                    ));
                }
                check_text("detection_rule.key", key, 6, 1024)
            }
            Self::MsiProductCode { product_code } => {
                if is_product_code(product_code) {
                    Ok(())
                } else {
                    Err(ItemError::new(
                        "detection_rule.product_code",
                        "product code must be a braced GUID",
                    ))
                }
            }
        }
    }
}

/// A file the item installs, for the blocklist guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    /// File name.
    pub name: String,
    /// SHA-256, lowercase hex.
    pub sha256: String,
    /// Signing publisher, when signed.
    #[serde(default)]
    pub publisher: Option<String>,
}

/// A catalogue item, one version of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogueItem {
    /// Stable item identifier, shared across versions.
    pub id: String,
    /// Owning tenant (set by the store).
    #[serde(default)]
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Publisher name as shown to users.
    pub publisher_display: String,
    /// Version label.
    pub version: String,
    /// The icon.
    #[serde(default)]
    pub icon: Option<Icon>,
    /// One-line description, at most 200 characters.
    pub short_description: String,
    /// Markdown subset, sanitised.
    #[serde(default)]
    pub description: String,
    /// Markdown subset, sanitised.
    #[serde(default)]
    pub instructions: String,
    /// Category from the tenant taxonomy.
    pub category: String,
    /// Free-form tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Up to five screenshots.
    #[serde(default)]
    pub screenshots: Vec<Screenshot>,
    /// Installer source.
    pub install_source: InstallSource,
    /// Installer arguments.
    #[serde(default)]
    pub install_args: Vec<String>,
    /// Uninstall command line, if the item can be uninstalled.
    #[serde(default)]
    pub uninstall_command: Option<String>,
    /// How the device detects that the item is installed.
    #[serde(default)]
    pub detection_rule: Option<DetectionRule>,
    /// Files the item installs, checked against the tenant blocklist.
    #[serde(default)]
    pub files: Vec<PinnedFile>,
    /// How trust is granted.
    pub trust_method: TrustMethod,
    /// Application rule identifiers granted by `application_rules`.
    #[serde(default)]
    pub application_rule_ids: Vec<String>,
    /// Install window length in seconds.
    #[serde(default = "default_window")]
    pub install_window_secs: u32,
    /// Who can see the item.
    pub visibility: Visibility,
    /// Licence counting, if any.
    #[serde(default)]
    pub licence: Option<Licence>,
    /// Elevation.
    #[serde(default)]
    pub elevation: Elevation,
    /// Containment profile applied to the installed application.
    #[serde(default)]
    pub containment_profile_id: Option<String>,
    /// Whether installing needs an approval request (#139).
    #[serde(default)]
    pub requires_approval: bool,
    /// Whether offline installs from the cached entitlement are allowed.
    #[serde(default)]
    pub offline_allowed: bool,
    /// Whether the item is offered at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Notify devices with an older version when this version is published.
    #[serde(default)]
    pub notify_installed_on_update: bool,
    /// Accountable owner.
    pub owner: String,
    /// Review date, `YYYY-MM-DD`.
    #[serde(default)]
    pub review_by_date: Option<String>,
}

const fn default_window() -> u32 {
    DEFAULT_INSTALL_WINDOW_SECS
}

const fn default_true() -> bool {
    true
}

impl CatalogueItem {
    /// Validates every field against `categories`, and sanitises the icon,
    /// description and instructions in place.
    ///
    /// # Errors
    ///
    /// The first field that is invalid.
    pub fn validate_and_sanitise(&mut self, categories: &[String]) -> Result<(), ItemError> {
        check_id("id", &self.id)?;
        check_text("name", &self.name, 1, 128)?;
        check_text("publisher_display", &self.publisher_display, 1, 128)?;
        check_text("version", &self.version, 1, 64)?;
        if self.short_description.chars().count() > MAX_SHORT_DESCRIPTION {
            return Err(ItemError::new(
                "short_description",
                "at most 200 characters",
            ));
        }
        check_text("short_description", &self.short_description, 1, 1024)?;
        for (field, text) in [
            ("description", &mut self.description),
            ("instructions", &mut self.instructions),
        ] {
            if text.len() > MAX_MARKDOWN_BYTES {
                return Err(ItemError::new(field, "at most 64 KiB"));
            }
            *text = sanitise_markdown(text);
        }
        if !categories.iter().any(|c| c == &self.category) {
            return Err(ItemError::new(
                "category",
                format!("'{}' is not in the tenant taxonomy", self.category),
            ));
        }
        if self.tags.len() > MAX_TAGS {
            return Err(ItemError::new("tags", "at most 20 tags"));
        }
        for t in &self.tags {
            check_text("tags", t, 1, 64)?;
        }
        if self.screenshots.len() > MAX_SCREENSHOTS {
            return Err(ItemError::new("screenshots", "at most 5 screenshots"));
        }
        for s in &self.screenshots {
            check_https_url("screenshots.url", &s.url)?;
            check_text("screenshots.caption", &s.caption, 0, 256)?;
        }
        if let Some(icon) = &mut self.icon {
            icon.validate_and_sanitise()?;
        }
        self.install_source.validate()?;
        if self.install_args.len() > MAX_INSTALL_ARGS {
            return Err(ItemError::new("install_args", "at most 32 arguments"));
        }
        for a in &self.install_args {
            check_text("install_args", a, 1, 1024)?;
        }
        if let Some(cmd) = &self.uninstall_command {
            check_text("uninstall_command", cmd, 1, 2048)?;
        }
        self.validate_trust()?;
        for f in &self.files {
            check_text("files.name", &f.name, 1, 260)?;
            if !is_sha256_hex(&f.sha256) {
                return Err(ItemError::new("files.sha256", "must be a SHA-256 pin"));
            }
        }
        self.visibility.validate()?;
        self.validate_governance()
    }

    fn validate_trust(&self) -> Result<(), ItemError> {
        let existing = matches!(
            self.install_source,
            InstallSource::ExistingApplication { .. }
        );
        if existing {
            if self.trust_method != TrustMethod::ApplicationRules {
                return Err(ItemError::new(
                    "trust_method",
                    "existing_application items grant application rules only",
                ));
            }
        } else {
            match &self.detection_rule {
                Some(rule) => rule.validate()?,
                None => {
                    return Err(ItemError::new(
                        "detection_rule",
                        "items that install need a detection rule",
                    ));
                }
            }
        }
        if self.trust_method.uses_rules() {
            // Never a blanket allow: the overlay is exactly these rules.
            if self.application_rule_ids.is_empty() {
                return Err(ItemError::new(
                    "application_rule_ids",
                    "application_rules trust needs at least one application rule",
                ));
            }
            for r in &self.application_rule_ids {
                check_id("application_rule_ids", r)?;
            }
        }
        if self.trust_method.uses_window()
            && !(60..=MAX_INSTALL_WINDOW_SECS).contains(&self.install_window_secs)
        {
            return Err(ItemError::new(
                "install_window_secs",
                "between 60 seconds and 4 hours",
            ));
        }
        Ok(())
    }

    fn validate_governance(&self) -> Result<(), ItemError> {
        if let Elevation::AppForDuration { duration_secs } = self.elevation
            && !(60..=MAX_ELEVATION_SECS).contains(&duration_secs)
        {
            return Err(ItemError::new(
                "elevation.duration_secs",
                "between 60 seconds and 8 hours",
            ));
        }
        if let Some(id) = &self.containment_profile_id {
            check_id("containment_profile_id", id)?;
        }
        if let Some(l) = &self.licence {
            if l.count == Some(0) {
                return Err(ItemError::new(
                    "licence.count",
                    "use null for unlimited, or at least 1",
                ));
            }
            if l.reclaim_after_days_unused == Some(0) {
                return Err(ItemError::new(
                    "licence.reclaim_after_days_unused",
                    "at least 1 day",
                ));
            }
            if let Some(k) = &l.key {
                check_text("licence.key", &k.0, 1, 4096)?;
            }
        }
        check_text("owner", &self.owner, 1, 256)?;
        if let Some(d) = &self.review_by_date
            && d.parse::<jiff::civil::Date>().is_err()
        {
            return Err(ItemError::new("review_by_date", "use YYYY-MM-DD"));
        }
        Ok(())
    }

    /// Every pinned digest this item would put on a device: the installer
    /// and the files it installs.
    pub fn pinned_hashes(&self) -> impl Iterator<Item = (&str, &str)> {
        let installer = self
            .install_source
            .sha256()
            .map(|h| (self.install_source.file_name().unwrap_or("installer"), h));
        installer.into_iter().chain(
            self.files
                .iter()
                .map(|f| (f.name.as_str(), f.sha256.as_str())),
        )
    }
}

/// Whether `s` is 64 lowercase hex characters.
#[must_use]
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `s` is a dotted numeric version (`1`, `1.2`, `1.2.3.4`).
#[must_use]
pub fn is_dotted_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (1..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `s` is a braced GUID.
#[must_use]
pub fn is_product_code(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Checks that `url` is an absolute HTTPS URL with a host, no user
/// information, and no whitespace or control characters.
///
/// # Errors
///
/// When it is not.
pub fn check_https_url(field: &str, url: &str) -> Result<(), ItemError> {
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ItemError::new(field, "malformed URL"));
    }
    let Some(rest) = url
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("https://"))
        .and_then(|_| url.get(8..))
    else {
        return Err(ItemError::new(field, "only HTTPS URLs are allowed"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(ItemError::new(
            field,
            "URL needs a host and no user information",
        ));
    }
    Ok(())
}

fn check_text(field: &str, s: &str, min: usize, max: usize) -> Result<(), ItemError> {
    if s.len() < min || s.len() > max {
        return Err(ItemError::new(
            field,
            format!("length must be between {min} and {max} bytes"),
        ));
    }
    if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(ItemError::new(field, "control characters are not allowed"));
    }
    Ok(())
}

/// Checks an identifier: 1-64 of `[A-Za-z0-9._-]`.
///
/// # Errors
///
/// When it is not one.
pub fn check_id(field: &str, s: &str) -> Result<(), ItemError> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ItemError::new(
            field,
            "identifiers are 1-64 of A-Z, a-z, 0-9, '.', '-', '_'",
        ));
    }
    Ok(())
}

fn check_file_name(name: &str) -> Result<(), ItemError> {
    check_text("install_source.file_name", name, 1, 260)?;
    if name.contains(['/', '\\', ':']) || name.starts_with('.') {
        return Err(ItemError::new(
            "install_source.file_name",
            "a bare file name, without a path",
        ));
    }
    Ok(())
}
