//! Installer and uninstaller elevation targets (#152).
//!
//! Installers (MSI, MSP, MSU and EXE setups) match on the package's own
//! identity: product code, upgrade code, product name, manufacturer,
//! product version range, the verified Authenticode publisher, and for
//! MSU the KB number. Each operation (`install`, `repair`, `uninstall`,
//! `modify`, `patch`) is allowed separately.
//!
//! The elevated token runs `msiexec.exe` and its process tree only. Custom
//! actions that the Windows Installer service runs as `SYSTEM` are outside
//! the token's scope: their control comes from application control of the
//! package contents, not from this rule.
//!
//! Uninstallers run the **registered** `UninstallString` (or
//! `QuietUninstallString`, or the MSI product's `msiexec /x`), resolved by
//! the agent at request time, never a user-supplied command line. Entries
//! from a user's own hive are never elevated, since the user can write them.

use serde::{Deserialize, Serialize};

use super::{TargetAction, TargetError, VersionRange, glob, is_mutable_location, opt_glob};
use crate::context::cmdline::split_args;

/// The default grace period that temp-file protection lasts after the
/// installer tree exits: 10 minutes.
pub const DEFAULT_TEMP_GRACE_SECS: u64 = 600;

/// The longest grace period a rule may set: 24 hours.
pub const MAX_TEMP_GRACE_SECS: u64 = 24 * 60 * 60;

/// An installer package type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerKind {
    /// A Windows Installer package (`.msi`).
    Msi,
    /// A Windows Installer patch (`.msp`).
    Msp,
    /// A stand-alone OS update package (`.msu`).
    Msu,
    /// An executable setup program.
    Exe,
}

impl InstallerKind {
    /// The kind a package file name's extension implies.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let name = super::file_name(path).to_ascii_lowercase();
        let (_, ext) = name.rsplit_once('.')?;
        match ext {
            "msi" => Some(Self::Msi),
            "msp" => Some(Self::Msp),
            "msu" => Some(Self::Msu),
            "exe" => Some(Self::Exe),
            _ => None,
        }
    }
}

/// An installer operation, allowed or denied separately in a rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerOp {
    /// First install of a product.
    Install,
    /// Repair (reinstall) of an installed product.
    Repair,
    /// Removal.
    Uninstall,
    /// Feature changes to an installed product.
    Modify,
    /// Applying a patch or update package.
    Patch,
}

/// Who owns files the elevated installer tree creates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallerOwner {
    /// `BUILTIN\Administrators`, through the token's owner and default
    /// DACL, so the files pass owner-based trust.
    #[default]
    Administrators,
    /// The requesting user.
    User,
    /// Whatever the elevated token's default owner is.
    Keep,
}

/// Which descendants of the elevated process share its token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildScope {
    /// Children inherit the elevated token while they stay in the tree, as
    /// installers need for their custom actions (#154).
    #[default]
    InheritWithinTree,
    /// Children start with the user's normal token.
    None,
}

fn default_ops() -> Vec<InstallerOp> {
    vec![
        InstallerOp::Install,
        InstallerOp::Repair,
        InstallerOp::Uninstall,
    ]
}

const fn default_true() -> bool {
    true
}

const fn default_grace() -> u64 {
    DEFAULT_TEMP_GRACE_SECS
}

/// An installer elevation (or block) rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallerRule {
    /// Stable rule ID.
    pub id: String,
    /// Elevate or block.
    #[serde(default)]
    pub action: TargetAction,
    /// The package kinds it covers. Empty covers every kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<InstallerKind>,
    /// `msi.product_code`: a GUID, compared exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_code: Option<String>,
    /// `msi.upgrade_code`: a GUID, compared exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_code: Option<String>,
    /// `msi.product_name`, with `*` and `?` wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// `msi.manufacturer`, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    /// `msi.product_version` range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_version: Option<VersionRange>,
    /// The verified Authenticode publisher of the package, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// For MSU: the KB number, such as `KB5034441`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb: Option<String>,
    /// The operations the rule allows (or, for a block, blocks).
    #[serde(default = "default_ops")]
    pub installer_ops: Vec<InstallerOp>,
    /// Owner of files the elevated tree writes.
    #[serde(default)]
    pub installer_owner: InstallerOwner,
    /// Protect extracted temp files from non-elevated writers while the
    /// tree runs, and for [`Self::temp_grace_secs`] after.
    #[serde(default = "default_true")]
    pub protect_installer_temp: bool,
    /// The grace period after the tree exits, in seconds.
    #[serde(default = "default_grace")]
    pub temp_grace_secs: u64,
    /// Which children share the elevated token.
    #[serde(default)]
    pub children: ChildScope,
}

impl InstallerRule {
    /// An elevate rule with the defaults and no matchers: set at least one
    /// identity key before use.
    #[must_use]
    pub fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            action: TargetAction::Elevate,
            kinds: Vec::new(),
            product_code: None,
            upgrade_code: None,
            product_name: None,
            manufacturer: None,
            product_version: None,
            publisher: None,
            kb: None,
            installer_ops: default_ops(),
            installer_owner: InstallerOwner::default(),
            protect_installer_temp: true,
            temp_grace_secs: DEFAULT_TEMP_GRACE_SECS,
            children: ChildScope::default(),
        }
    }

    /// Checks the rule. A rule needs a strong identity key (product code,
    /// upgrade code, publisher or KB number): a name alone is spoofable.
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        for (field, value) in [
            ("product_code", &self.product_code),
            ("upgrade_code", &self.upgrade_code),
        ] {
            if value
                .as_deref()
                .is_some_and(|v| canonical_guid(v).is_none())
            {
                return Err(TargetError::new(field, "not a GUID"));
            }
        }
        if self
            .kb
            .as_deref()
            .is_some_and(|k| normalize_kb(k).is_none())
        {
            return Err(TargetError::new("kb", "not a KB number"));
        }
        if let Some(range) = &self.product_version {
            range.validate("product_version")?;
        }
        if self.product_code.is_none()
            && self.upgrade_code.is_none()
            && self.publisher.is_none()
            && self.kb.is_none()
        {
            return Err(TargetError::new(
                "product_code",
                "needs a product code, upgrade code, publisher or KB number",
            ));
        }
        if self.installer_ops.is_empty() {
            return Err(TargetError::new("installer_ops", "must list an operation"));
        }
        if self.temp_grace_secs > MAX_TEMP_GRACE_SECS {
            return Err(TargetError::new("temp_grace_secs", "longer than 24 hours"));
        }
        Ok(())
    }

    fn matches_identity(&self, facts: &InstallerFacts) -> bool {
        let guid_eq = |rule: Option<&String>, fact: Option<&str>| {
            rule.is_none_or(|r| fact.and_then(canonical_guid) == canonical_guid(r))
        };
        let kb_eq = self
            .kb
            .as_deref()
            .is_none_or(|k| facts.kb.as_deref().and_then(normalize_kb) == normalize_kb(k));
        (self.kinds.is_empty() || self.kinds.contains(&facts.kind))
            && guid_eq(self.product_code.as_ref(), facts.product_code.as_deref())
            && guid_eq(self.upgrade_code.as_ref(), facts.upgrade_code.as_deref())
            && opt_glob(self.product_name.as_ref(), facts.product_name.as_deref())
            && opt_glob(self.manufacturer.as_ref(), facts.manufacturer.as_deref())
            && opt_glob(self.publisher.as_ref(), facts.publisher.as_deref())
            && kb_eq
            && self.product_version.as_ref().is_none_or(|r| {
                facts
                    .product_version
                    .as_deref()
                    .is_some_and(|v| r.contains(v))
            })
    }
}

/// What the agent read from an installer package and its launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallerFacts {
    /// The package kind.
    pub kind: InstallerKind,
    /// The requested operation.
    pub op: InstallerOp,
    /// `ProductCode`, if any.
    pub product_code: Option<String>,
    /// `UpgradeCode`, if any.
    pub upgrade_code: Option<String>,
    /// `ProductName`, if any.
    pub product_name: Option<String>,
    /// `Manufacturer`, if any.
    pub manufacturer: Option<String>,
    /// `ProductVersion`, if any.
    pub product_version: Option<String>,
    /// The publisher of a **valid** Authenticode signature, `None` when
    /// unsigned or invalid.
    pub publisher: Option<String>,
    /// For MSU: the KB number.
    pub kb: Option<String>,
}

impl InstallerFacts {
    /// Facts for a package of `kind` with no properties read yet.
    #[must_use]
    pub const fn new(kind: InstallerKind, op: InstallerOp) -> Self {
        Self {
            kind,
            op,
            product_code: None,
            upgrade_code: None,
            product_name: None,
            manufacturer: None,
            product_version: None,
            publisher: None,
            kb: None,
        }
    }
}

/// The outcome of [`evaluate_installer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallerDecision {
    /// No rule matches the package.
    NoMatch,
    /// Elevate the installer tree with these settings.
    Elevate {
        /// The matching rule.
        rule_id: String,
        /// File owner for the elevated tree.
        owner: InstallerOwner,
        /// Whether to protect extracted temp files.
        protect_temp: bool,
        /// Temp protection grace period, in seconds.
        temp_grace_secs: u64,
        /// Child token inheritance.
        children: ChildScope,
    },
    /// A block rule matches.
    Blocked {
        /// The matching rule.
        rule_id: String,
    },
    /// An elevate rule matches the package but not this operation.
    OpNotAllowed {
        /// The matching rule.
        rule_id: String,
        /// The refused operation.
        op: InstallerOp,
    },
}

/// Evaluates installer rules: a matching block for the operation wins,
/// then the first valid elevate rule that matches. Invalid rules never
/// match.
#[must_use]
pub fn evaluate_installer(rules: &[InstallerRule], facts: &InstallerFacts) -> InstallerDecision {
    let usable = || {
        rules
            .iter()
            .filter(|r| r.validate().is_ok() && r.matches_identity(facts))
    };
    if let Some(block) =
        usable().find(|r| r.action == TargetAction::Block && r.installer_ops.contains(&facts.op))
    {
        return InstallerDecision::Blocked {
            rule_id: block.id.clone(),
        };
    }
    let mut refused = None;
    for rule in usable().filter(|r| r.action == TargetAction::Elevate) {
        if rule.installer_ops.contains(&facts.op) {
            return InstallerDecision::Elevate {
                rule_id: rule.id.clone(),
                owner: rule.installer_owner,
                protect_temp: rule.protect_installer_temp,
                temp_grace_secs: rule.temp_grace_secs,
                children: rule.children,
            };
        }
        refused.get_or_insert_with(|| rule.id.clone());
    }
    refused.map_or(InstallerDecision::NoMatch, |rule_id| {
        InstallerDecision::OpNotAllowed {
            rule_id,
            op: facts.op,
        }
    })
}

/// A GUID in canonical braced uppercase form, or `None` if `text` is not
/// one (with or without braces).
#[must_use]
pub fn canonical_guid(text: &str) -> Option<String> {
    palisade_core::Guid::parse_lenient(text.trim())
        .ok()
        .map(|g| g.to_braced_upper())
}

/// `KB` followed by digits, uppercased; a bare number gets the prefix.
#[must_use]
pub fn normalize_kb(text: &str) -> Option<String> {
    let t = text.trim();
    let digits = t
        .get(..2)
        .filter(|p| p.eq_ignore_ascii_case("kb"))
        .map_or(t, |_| &t[2..]);
    (!digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("KB{digits}"))
}

// ---------------------------------------------------------------------------
// msiexec command lines
// ---------------------------------------------------------------------------

/// What an `msiexec.exe` command line targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MsiTarget {
    /// A package file path.
    Package(String),
    /// An installed product, by product code (canonical form).
    Product(String),
}

/// The operation and target of an `msiexec.exe` command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsiexecCommand {
    /// The operation.
    pub op: InstallerOp,
    /// What it acts on.
    pub target: MsiTarget,
}

/// Reads the operation and target from an `msiexec.exe` command line.
/// `/i` on a product code is a modify, `/i` with `REINSTALL=` is a
/// repair. Returns `None` for anything else, including two operations.
#[must_use]
pub fn parse_msiexec(command_line: &str) -> Option<MsiexecCommand> {
    let args = split_args(command_line);
    let mut found: Option<(InstallerOp, &str)> = None;
    let mut reinstall = false;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with("reinstall=") {
            reinstall = true;
            continue;
        }
        let Some(switch) = lower.strip_prefix('/').or_else(|| lower.strip_prefix('-')) else {
            continue;
        };
        let op = match switch {
            "i" | "package" => InstallerOp::Install,
            "x" | "uninstall" => InstallerOp::Uninstall,
            "p" | "update" => InstallerOp::Patch,
            s if s.starts_with('f') && s[1..].bytes().all(|b| b"pecdaomusv".contains(&b)) => {
                InstallerOp::Repair
            }
            _ => continue,
        };
        if found.is_some() {
            return None;
        }
        found = Some((op, iter.next()?.as_str()));
    }
    let (mut op, target) = found?;
    let target = match canonical_guid(target) {
        Some(code) => {
            if op == InstallerOp::Install {
                op = InstallerOp::Modify;
            }
            MsiTarget::Product(code)
        }
        None => MsiTarget::Package(target.to_owned()),
    };
    if reinstall && matches!(op, InstallerOp::Install | InstallerOp::Modify) {
        op = InstallerOp::Repair;
    }
    Some(MsiexecCommand { op, target })
}

// ---------------------------------------------------------------------------
// EXE setup wrappers
// ---------------------------------------------------------------------------

/// A recognised EXE setup framework.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupFramework {
    /// The open-source scriptable install system.
    ScriptableInstallSystem,
    /// The open-source Pascal-scripted setup builder.
    PascalScriptSetup,
    /// The open-source XML toolset's bundle bootstrapper.
    XmlToolsetBundle,
    /// An MSI wrapped in a self-extracting bootstrapper.
    MsiBootstrapper,
    /// A generic setup program, recognised by its manifest or name.
    GenericSetup,
}

/// Facts from an EXE's version resource and manifest, for setup detection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SetupWrapperFacts {
    /// The file name.
    pub file_name: String,
    /// Version resource strings (`FileDescription`, `Comments`,
    /// `ProductName`, `OriginalFilename` ...), in any order.
    pub version_strings: Vec<String>,
    /// The manifest's assembly identity name, if any.
    pub manifest_identity: Option<String>,
    /// The manifest's `requestedExecutionLevel`, if any.
    pub requested_execution_level: Option<String>,
    /// Whether an embedded MSI database was found in the overlay.
    pub embeds_msi: bool,
}

impl SetupWrapperFacts {
    /// Whether the program asks for elevation itself (`requireAdministrator`
    /// or `highestAvailable`), or is a recognised setup wrapper, which the
    /// OS's installer detection elevates.
    #[must_use]
    pub fn requires_elevation(&self) -> bool {
        self.requested_execution_level.as_deref().is_some_and(|l| {
            l.eq_ignore_ascii_case("requireAdministrator")
                || l.eq_ignore_ascii_case("highestAvailable")
        }) || detect_setup_framework(self).is_some()
    }
}

/// Recognises the major EXE setup frameworks from their version resource
/// and manifest markers.
#[must_use]
pub fn detect_setup_framework(facts: &SetupWrapperFacts) -> Option<SetupFramework> {
    let has = |needle: &str| {
        facts
            .version_strings
            .iter()
            .chain(facts.manifest_identity.iter())
            .any(|s| s.to_ascii_lowercase().contains(needle))
    };
    if has("nullsoft") || has("nsis") {
        Some(SetupFramework::ScriptableInstallSystem)
    } else if has("inno setup") || has("jrsoftware") {
        Some(SetupFramework::PascalScriptSetup)
    } else if has("wix toolset") || has("burn") {
        Some(SetupFramework::XmlToolsetBundle)
    } else if facts.embeds_msi {
        Some(SetupFramework::MsiBootstrapper)
    } else {
        let name = facts.file_name.to_ascii_lowercase();
        ["setup", "install", "update", "patch"]
            .iter()
            .any(|w| name.contains(w) || has(w))
            .then_some(SetupFramework::GenericSetup)
    }
}

// ---------------------------------------------------------------------------
// Distribution-system installs
// ---------------------------------------------------------------------------

/// The optional template that elevates per-user installs whose parent is
/// the configured software-distribution agent. Off by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionInstallRule {
    /// Whether the template is on.
    #[serde(default)]
    pub enabled: bool,
    /// Normalised full paths of the distribution agent executables.
    #[serde(default)]
    pub agent_paths: Vec<String>,
    /// The verified publisher the agent must be signed by, with wildcards.
    #[serde(default)]
    pub agent_publisher: Option<String>,
}

impl DistributionInstallRule {
    /// Whether a per-user install whose parent is `parent_path` (signed by
    /// `parent_publisher`, if validly signed) is elevated by the template.
    #[must_use]
    pub fn applies(&self, parent_path: &str, parent_publisher: Option<&str>) -> bool {
        let parent = super::normalize_path(parent_path);
        self.enabled
            && !is_mutable_location(&parent)
            && self
                .agent_paths
                .iter()
                .any(|p| super::normalize_path(p) == parent)
            && opt_glob(self.agent_publisher.as_ref(), parent_publisher)
    }
}

// ---------------------------------------------------------------------------
// Uninstallers
// ---------------------------------------------------------------------------

/// Where an uninstall entry is registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallSource {
    /// The 64-bit machine Uninstall key.
    Machine64,
    /// The 32-bit machine Uninstall key.
    Machine32,
    /// A user's own Uninstall key (user-writable: never elevated).
    User,
}

/// One registered uninstall entry, as the agent read it at request time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstallEntry {
    /// Where it is registered.
    pub source: UninstallSource,
    /// The subkey name (the product code for MSI products).
    pub key_name: String,
    /// `DisplayName`.
    pub display_name: String,
    /// `Publisher`.
    pub publisher: Option<String>,
    /// `DisplayVersion`.
    pub display_version: Option<String>,
    /// `UninstallString`.
    pub uninstall_string: Option<String>,
    /// `QuietUninstallString`.
    pub quiet_uninstall_string: Option<String>,
    /// `ModifyPath`.
    pub modify_path: Option<String>,
    /// `WindowsInstaller = 1`: an MSI product.
    pub windows_installer: bool,
}

impl UninstallEntry {
    /// The product code, for an MSI product whose key name is a GUID.
    #[must_use]
    pub fn product_code(&self) -> Option<String> {
        if self.windows_installer {
            canonical_guid(&self.key_name)
        } else {
            None
        }
    }
}

/// A registered command, split into the image and its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredCommand {
    /// The program to run.
    pub image: String,
    /// The arguments, not including the program name.
    pub args: Vec<String>,
}

impl RegisteredCommand {
    /// Splits a registered command line. An unquoted program path with
    /// spaces ends at the first `.exe` that is followed by a space or the
    /// end, never at an earlier space (the unquoted-path hazard).
    #[must_use]
    pub fn parse(command_line: &str) -> Option<Self> {
        let line = command_line.trim();
        if line.is_empty() {
            return None;
        }
        if line.starts_with('"') {
            let mut args = split_args(line);
            let image = args.remove(0);
            return (!image.is_empty()).then_some(Self { image, args });
        }
        let lower = line.to_ascii_lowercase();
        let end = lower
            .match_indices(".exe")
            .map(|(i, _)| i + 4)
            .find(|&e| lower[e..].is_empty() || lower[e..].starts_with([' ', '\t']))
            .unwrap_or_else(|| line.find([' ', '\t']).unwrap_or(line.len()));
        let image = line[..end].to_owned();
        let rest = format!("x {}", &line[end..]);
        let args = split_args(&rest).split_off(1);
        Some(Self { image, args })
    }
}

/// The command to run for `op` on `entry`: `msiexec.exe` on the product
/// code for MSI products, otherwise the registered string (the quiet one
/// when `quiet` and present). `None` when nothing is registered for `op`.
#[must_use]
pub fn registered_command(
    entry: &UninstallEntry,
    op: InstallerOp,
    quiet: bool,
) -> Option<RegisteredCommand> {
    if let Some(code) = entry.product_code() {
        let switch = match op {
            InstallerOp::Uninstall => "/x",
            InstallerOp::Repair => "/f",
            InstallerOp::Modify => "/i",
            InstallerOp::Install | InstallerOp::Patch => return None,
        };
        let mut args = vec![switch.to_owned(), code];
        if quiet {
            args.push("/qn".to_owned());
        }
        return Some(RegisteredCommand {
            image: "msiexec.exe".to_owned(),
            args,
        });
    }
    let line = match op {
        InstallerOp::Uninstall if quiet => entry
            .quiet_uninstall_string
            .as_ref()
            .or(entry.uninstall_string.as_ref()),
        InstallerOp::Uninstall => entry.uninstall_string.as_ref(),
        InstallerOp::Modify => entry.modify_path.as_ref(),
        _ => None,
    }?;
    RegisteredCommand::parse(line)
}

/// An uninstaller elevation or restriction rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UninstallerRule {
    /// Stable rule ID.
    pub id: String,
    /// Elevate, or block (the uninstall restriction, also for admins).
    #[serde(default)]
    pub action: TargetAction,
    /// `DisplayName`, with wildcards.
    pub display_name: String,
    /// `Publisher`, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// `DisplayVersion`, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>,
    /// `DisplayVersion` range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_range: Option<VersionRange>,
    /// The operations covered: `uninstall`, `modify`, `repair`.
    #[serde(default = "default_uninstall_ops")]
    pub ops: Vec<InstallerOp>,
}

fn default_uninstall_ops() -> Vec<InstallerOp> {
    vec![InstallerOp::Uninstall]
}

impl UninstallerRule {
    /// A rule for `display_name` covering uninstall.
    #[must_use]
    pub fn new(id: &str, action: TargetAction, display_name: &str) -> Self {
        Self {
            id: id.to_owned(),
            action,
            display_name: display_name.to_owned(),
            publisher: None,
            display_version: None,
            version_range: None,
            ops: default_uninstall_ops(),
        }
    }

    /// Checks the rule. An elevate rule must name a publisher, since a
    /// display name alone is easy to copy.
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        if self.display_name.trim().is_empty() {
            return Err(TargetError::new("display_name", "must not be empty"));
        }
        if self.action == TargetAction::Elevate && self.publisher.is_none() {
            return Err(TargetError::new(
                "publisher",
                "an elevate rule must name the publisher",
            ));
        }
        if let Some(range) = &self.version_range {
            range.validate("version_range")?;
        }
        if self.ops.is_empty()
            || self.ops.iter().any(|op| {
                !matches!(
                    op,
                    InstallerOp::Uninstall | InstallerOp::Modify | InstallerOp::Repair
                )
            })
        {
            return Err(TargetError::new(
                "ops",
                "must list uninstall, modify or repair only",
            ));
        }
        Ok(())
    }

    fn matches(&self, entry: &UninstallEntry, op: InstallerOp) -> bool {
        self.ops.contains(&op)
            && glob(&self.display_name, &entry.display_name)
            && opt_glob(self.publisher.as_ref(), entry.publisher.as_deref())
            && opt_glob(
                self.display_version.as_ref(),
                entry.display_version.as_deref(),
            )
            && self.version_range.as_ref().is_none_or(|r| {
                entry
                    .display_version
                    .as_deref()
                    .is_some_and(|v| r.contains(v))
            })
    }
}

/// The outcome of [`evaluate_uninstall`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UninstallDecision {
    /// No rule matches.
    NoMatch,
    /// Run this registered command elevated.
    Elevate {
        /// The matching rule.
        rule_id: String,
        /// The registered command.
        command: RegisteredCommand,
    },
    /// An uninstall restriction matches: refused, also for administrators.
    Blocked {
        /// The matching rule.
        rule_id: String,
    },
    /// The entry is in the user's own hive, which the user can write; it
    /// is never elevated.
    UserScopeNotElevated,
    /// Nothing is registered for the operation.
    NoRegisteredCommand,
    /// The registered program is in a user-writable location.
    MutableImage {
        /// The program path.
        image: String,
    },
}

/// Evaluates uninstaller rules for `op` on `entry`. Restrictions apply to
/// every requester, administrators included, and to every source.
#[must_use]
pub fn evaluate_uninstall(
    rules: &[UninstallerRule],
    entry: &UninstallEntry,
    op: InstallerOp,
    quiet: bool,
) -> UninstallDecision {
    let usable = || {
        rules
            .iter()
            .filter(|r| r.validate().is_ok() && r.matches(entry, op))
    };
    if let Some(block) = usable().find(|r| r.action == TargetAction::Block) {
        return UninstallDecision::Blocked {
            rule_id: block.id.clone(),
        };
    }
    let Some(rule) = usable().next() else {
        return UninstallDecision::NoMatch;
    };
    if entry.source == UninstallSource::User {
        return UninstallDecision::UserScopeNotElevated;
    }
    let Some(command) = registered_command(entry, op, quiet) else {
        return UninstallDecision::NoRegisteredCommand;
    };
    if command.image.contains(['\\', '/']) && is_mutable_location(&command.image) {
        return UninstallDecision::MutableImage {
            image: command.image,
        };
    }
    UninstallDecision::Elevate {
        rule_id: rule.id.clone(),
        command,
    }
}
