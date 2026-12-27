//! The credential-protection evaluator (#181).
//!
//! [`CredentialGuard`] decides one observed action at a time: a file access,
//! a registry access, a handle request on another process, or a process
//! start (its command line). It is pure: no I/O, no clock. The built-in OS
//! store profile is applied to *every* process and cannot be overridden by a
//! policy; only identity-based exemptions (signed OS components, configured
//! security tools and file-match exclusions) let a caller through.

#![forbid(unsafe_code)]

use super::config::{CredentialExclusion, CredentialGroup, CredentialProtection, ProtectionMode};
use super::os_ids;
use super::pattern::{Captures, NormalisedPath, PathEnv, PathPattern, normalise};
use super::targets::{CredentialTargets, Owner};
use crate::context::cmdline::split_args;

/// `PROCESS_CREATE_THREAD`.
pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
/// `PROCESS_VM_READ`.
pub const PROCESS_VM_READ: u32 = 0x0010;
/// `PROCESS_DUP_HANDLE`.
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
/// `MAXIMUM_ALLOWED`.
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// The rights stripped from handles to the local security authority process.
pub const LSASS_PROTECTED_RIGHTS: u32 =
    PROCESS_CREATE_THREAD | PROCESS_VM_READ | PROCESS_DUP_HANDLE;
const LSASS_GENERIC_RIGHTS: u32 = MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_WRITE | GENERIC_READ;

/// Who is acting, as the agent established it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessIdentity {
    /// The image path as the OS reported it.
    pub image_path: String,
    /// The image's SHA-256, lowercase hex.
    pub sha256: Option<String>,
    /// The publisher of a *valid* signature on the image.
    pub publisher: Option<String>,
    /// The product name from the version resource.
    pub product: Option<String>,
    /// Whether the image is a signed OS component (OS signer, OS path).
    pub os_component: bool,
    /// Whether the image is a configured security tool (the agent itself,
    /// or one registered in the coexistence table).
    pub security_tool: bool,
    /// The user the process runs as (name or SID).
    pub user: Option<String>,
    /// The parent's image path, for command-line rules.
    pub parent_image: Option<String>,
    /// The command line, for command-line rules.
    pub command_line: Option<String>,
}

impl ProcessIdentity {
    fn signed(&self) -> bool {
        self.publisher.is_some() || self.os_component
    }
}

/// What a process did to a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOp {
    /// Opened for reading.
    Read,
    /// Opened for writing, or created.
    Write,
    /// Deleted.
    Delete,
    /// Renamed to `to`.
    Rename {
        /// The new path.
        to: String,
    },
}

/// What a process did to the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryOp {
    /// Read a key or value.
    Read,
    /// Set a value to `data` (rendered as text).
    SetValue {
        /// The data written.
        data: String,
    },
    /// Saved a key to a file (`RegSaveKey`).
    SaveKey,
    /// Renamed the key.
    Rename,
}

/// The kind of rule that fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FindingKind {
    /// Access to a credential store.
    StoreAccess,
    /// A handle request on the local security authority process.
    LsassAccess,
    /// A credential-harvesting command or settings change.
    SuspiciousAction,
    /// A boot-configuration change.
    BootTamper,
}

/// What a finding's `object` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// A file path.
    File,
    /// A registry key.
    Registry,
    /// Another process's image path.
    Process,
    /// The acting process's own command line.
    Command,
}

/// What the guard decided for one action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The group the rule belongs to.
    pub group: CredentialGroup,
    /// The kind of rule.
    pub kind: FindingKind,
    /// A stable rule ID, for example `os_stores.sam_hive`.
    pub rule_id: String,
    /// The file, key or process acted on, or the command line.
    pub object: String,
    /// What `object` is.
    pub object_kind: ObjectKind,
    /// The effective mode: [`ProtectionMode::Detect`] or [`ProtectionMode::Block`].
    pub mode: ProtectionMode,
    /// For a handle request: the rights the caller keeps.
    pub granted_access: Option<u32>,
    /// The path named a volume shadow copy.
    pub via_shadow_copy: bool,
}

impl Finding {
    /// Whether the action is denied (or its rights stripped).
    #[must_use]
    pub fn blocks(&self) -> bool {
        self.mode == ProtectionMode::Block
    }
}

/// Where the guard runs: the host's computer groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostScope {
    /// The host's computer groups.
    pub groups: Vec<String>,
}

struct OsFileRule {
    id: &'static str,
    pattern: PathPattern,
}

/// The evaluator. Build it once per policy and reuse it.
pub struct CredentialGuard {
    config: CredentialProtection,
    targets: CredentialTargets,
    env: PathEnv,
    os_files: Vec<OsFileRule>,
    exclusion_paths: Vec<Option<PathPattern>>,
    lsass: NormalisedPath,
}

const OS_FILES: &[(&str, &str)] = &[
    ("os_stores.ntds", os_ids::NTDS_DIT),
    ("os_stores.sam_hive", os_ids::SAM_HIVE_FILE),
    ("os_stores.security_hive", os_ids::SECURITY_HIVE_FILE),
    ("os_stores.system_hive", os_ids::SYSTEM_HIVE_FILE),
    ("os_stores.regback", os_ids::REGBACK_DIR),
    (
        "os_stores.credential_manager",
        os_ids::USER_CREDENTIALS_ROAMING,
    ),
    (
        "os_stores.credential_manager",
        os_ids::USER_CREDENTIALS_LOCAL,
    ),
    ("os_stores.vault", os_ids::USER_VAULT_LOCAL),
    ("os_stores.vault", os_ids::USER_VAULT_ROAMING),
    ("os_stores.dpapi_keys", os_ids::USER_DPAPI_PROTECT),
    ("os_stores.dpapi_keys", os_ids::SYSTEM_DPAPI_PROTECT),
];

/// Signed OS components that copy, dump or script, and so never get the OS
/// component exemption.
pub const DUAL_USE_OS_TOOLS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "reg.exe",
    "regedit.exe",
    "esentutl.exe",
    "ntdsutil.exe",
    "robocopy.exe",
    "xcopy.exe",
    "certutil.exe",
    "diskshadow.exe",
    "wmic.exe",
    "findstr.exe",
    "makecab.exe",
    "expand.exe",
    "tar.exe",
    "taskmgr.exe",
];

/// Script hosts that make `cmdkey /list` worth reporting.
const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

fn basename(path: &str) -> String {
    let folded = palisade_core::upcase::fold(&path.replace('/', "\\"));
    let leaf = match folded.rsplit_once('\\') {
        Some((_, name)) => name,
        None => {
            let b = folded.as_bytes();
            if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
                &folded[2..]
            } else {
                folded.as_str()
            }
        }
    };
    let without_ads = leaf.split_once(':').map_or(leaf, |(name, _)| name);
    without_ads
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase()
}

fn strip_flag_prefix(arg: &str) -> Option<&str> {
    arg.strip_prefix('/').or_else(|| arg.strip_prefix('-'))
}

fn parse_canonical_u64(raw: &str) -> Option<u64> {
    let mut s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
        s = inner.trim();
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        let s = s.strip_prefix('+').unwrap_or(s);
        if s.is_empty() {
            return None;
        }
        s.parse::<u64>().ok()
    }
}

fn contains_ordinal_24(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'#' {
            continue;
        }
        let mut rest = &text[idx + 1..];
        if let Some(after_plus) = rest.strip_prefix('+') {
            rest = after_plus;
        }
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits_end > 0 && rest[..digits_end].parse::<u32>() == Ok(24) {
            return true;
        }
    }
    false
}

fn eq_ci(a: &str, b: &str) -> bool {
    palisade_core::upcase::fold(a) == palisade_core::upcase::fold(b)
}

impl CredentialGuard {
    /// A guard for `config` with the definition file `targets`.
    ///
    /// Exclusion paths that fail to compile make the exclusion match
    /// nothing; [`super::config::lint_protection`] reports them.
    #[must_use]
    pub fn new(config: CredentialProtection, targets: CredentialTargets, env: PathEnv) -> Self {
        let os_files = OS_FILES
            .iter()
            .filter_map(|(id, p)| {
                PathPattern::compile(p, &env)
                    .ok()
                    .map(|pattern| OsFileRule { id, pattern })
            })
            .collect();
        let exclusion_paths = config
            .exclusions
            .iter()
            .map(|e| {
                e.path
                    .as_deref()
                    .map(|p| PathPattern::compile(p, &env).ok())
                    .unwrap_or(None)
            })
            .collect();
        let lsass_text = os_ids::LSASS_IMAGE.replacen("%SYSTEMROOT%", &env.system_root, 1);
        let lsass = normalise(&lsass_text, &env);
        Self {
            config,
            targets,
            env,
            os_files,
            exclusion_paths,
            lsass,
        }
    }

    /// The policy settings.
    #[must_use]
    pub fn config(&self) -> &CredentialProtection {
        &self.config
    }

    /// The definition file in use.
    #[must_use]
    pub fn targets(&self) -> &CredentialTargets {
        &self.targets
    }

    fn mode_for(
        &self,
        group: CredentialGroup,
        who: &ProcessIdentity,
        host: &HostScope,
    ) -> ProtectionMode {
        if !self
            .config
            .targets
            .applies(&host.groups, who.user.as_deref())
        {
            return ProtectionMode::Off;
        }
        self.config.group_mode(group)
    }

    fn excluded(&self, group: CredentialGroup, who: &ProcessIdentity) -> bool {
        self.config
            .exclusions
            .iter()
            .zip(&self.exclusion_paths)
            .any(|(e, path)| exclusion_matches(e, path.as_ref(), group, who, &self.env))
    }

    /// Whether `who` is exempt from the built-in OS store profile: a
    /// configured security tool, or a signed OS component that is not a
    /// dual-use tool ([`DUAL_USE_OS_TOOLS`]).
    fn os_exempt(&self, who: &ProcessIdentity) -> bool {
        who.security_tool
            || (who.os_component
                && !DUAL_USE_OS_TOOLS.contains(&basename(&who.image_path).as_str()))
    }

    fn finding(
        &self,
        group: CredentialGroup,
        kind: FindingKind,
        rule_id: &str,
        object: &str,
        who: &ProcessIdentity,
        host: &HostScope,
    ) -> Option<Finding> {
        let mode = self.mode_for(group, who, host);
        if mode == ProtectionMode::Off || self.excluded(group, who) {
            return None;
        }
        Some(Finding {
            group,
            kind,
            rule_id: rule_id.to_owned(),
            object: object.to_owned(),
            object_kind: ObjectKind::File,
            mode,
            granted_access: None,
            via_shadow_copy: false,
        })
    }

    /// Decides a file access.
    #[must_use]
    pub fn check_file(
        &self,
        who: &ProcessIdentity,
        path: &str,
        op: &FileOp,
        host: &HostScope,
    ) -> Option<Finding> {
        let norm = normalise(path, &self.env);
        let mut finding = self.check_store_path(who, &norm, path, op, host);
        if finding.is_none()
            && let FileOp::Rename { to } = op
        {
            // Renaming something *onto* a store replaces it.
            let dest = normalise(to, &self.env);
            finding = self.check_store_path(who, &dest, to, &FileOp::Write, host);
        }
        finding.map(|mut f| {
            f.via_shadow_copy = norm.via_shadow_copy;
            f.object_kind = ObjectKind::File;
            f
        })
    }

    fn check_store_path(
        &self,
        who: &ProcessIdentity,
        norm: &NormalisedPath,
        shown: &str,
        op: &FileOp,
        host: &HostScope,
    ) -> Option<Finding> {
        let renaming = matches!(op, FileOp::Rename { .. });
        for rule in &self.os_files {
            if rule.pattern.matches(norm, &Vec::new()).is_some() {
                // A shadow copy is not the OS's own working copy, so only a
                // configured security tool (a backup agent) may read it.
                if who.security_tool || (self.os_exempt(who) && !norm.via_shadow_copy) {
                    return None;
                }
                let (group, kind, id) = if renaming {
                    (
                        CredentialGroup::SuspiciousActions,
                        FindingKind::SuspiciousAction,
                        "suspicious_actions.rename_store",
                    )
                } else {
                    (CredentialGroup::OsStores, FindingKind::StoreAccess, rule.id)
                };
                return self.finding(group, kind, id, shown, who, host);
            }
        }
        for target in &self.targets.targets {
            for pattern in &target.paths {
                let Some(caps) = pattern.matches(norm, &Vec::new()) else {
                    continue;
                };
                if owner_allows(&target.owners, &caps, who, &self.env) {
                    return None;
                }
                let (group, kind, id) = if renaming {
                    (
                        CredentialGroup::SuspiciousActions,
                        FindingKind::SuspiciousAction,
                        "suspicious_actions.rename_store",
                    )
                } else {
                    (target.group, FindingKind::StoreAccess, target.id.as_str())
                };
                return self.finding(group, kind, id, shown, who, host);
            }
        }
        None
    }

    /// Decides a registry access. `key` may use any root spelling.
    #[must_use]
    pub fn check_registry(
        &self,
        who: &ProcessIdentity,
        key: &str,
        value: Option<&str>,
        op: &RegistryOp,
        host: &HostScope,
    ) -> Option<Finding> {
        self.registry_finding(who, key, value, op, host)
            .map(|mut f| {
                f.object_kind = ObjectKind::Registry;
                f
            })
    }

    fn registry_finding(
        &self,
        who: &ProcessIdentity,
        key: &str,
        value: Option<&str>,
        op: &RegistryOp,
        host: &HostScope,
    ) -> Option<Finding> {
        let key_n = normalise_key(key);
        let under = |root: &str| {
            let r = normalise_key(root);
            key_n == r || key_n.starts_with(&format!("{r}\\"))
        };
        let value_is = |name: &str| value.is_some_and(|v| eq_ci(v, name));
        let suspicious = |id: &str| {
            self.finding(
                CredentialGroup::SuspiciousActions,
                FindingKind::SuspiciousAction,
                id,
                key,
                who,
                host,
            )
        };
        match op {
            RegistryOp::SaveKey => {
                let hive = [os_ids::SAM_KEY, os_ids::SECURITY_KEY, r"HKLM\SYSTEM"]
                    .iter()
                    .any(|h| under(h));
                if hive && !who.security_tool {
                    return suspicious("suspicious_actions.hive_save");
                }
                None
            }
            RegistryOp::SetValue { data } => {
                let on = parse_canonical_u64(data) == Some(1);
                if on
                    && value_is(os_ids::WDIGEST_USE_LOGON_CREDENTIAL)
                    && under(os_ids::WDIGEST_KEY)
                {
                    return suspicious("suspicious_actions.wdigest_cleartext");
                }
                let installer_key = under(os_ids::INSTALLER_POLICY_MACHINE)
                    || key_n.ends_with(&format!(
                        "\\{}",
                        normalise_key(os_ids::INSTALLER_POLICY_USER_SUFFIX)
                    ));
                if on && value_is(os_ids::ALWAYS_INSTALL_ELEVATED) && installer_key {
                    return suspicious("suspicious_actions.always_install_elevated");
                }
                None
            }
            RegistryOp::Rename => {
                if under(os_ids::SAM_KEY) || under(os_ids::SECURITY_KEY) {
                    return suspicious("suspicious_actions.rename_store");
                }
                None
            }
            RegistryOp::Read => {
                if self.os_exempt(who) {
                    return None;
                }
                let id = if under(os_ids::SAM_KEY) {
                    "os_stores.sam_key"
                } else if under(os_ids::SECURITY_KEY) {
                    "os_stores.lsa_secrets"
                } else if under(os_ids::WINLOGON_KEY) && value_is(os_ids::WINLOGON_DEFAULT_PASSWORD)
                {
                    "os_stores.autologon_secret"
                } else {
                    return None;
                };
                self.finding(
                    CredentialGroup::OsStores,
                    FindingKind::StoreAccess,
                    id,
                    key,
                    who,
                    host,
                )
            }
        }
    }

    /// Decides a request for a handle to another process. In block mode the
    /// finding's `granted_access` is the request without the protected
    /// rights; the handle is still granted, so the caller keeps working.
    #[must_use]
    pub fn check_process_access(
        &self,
        who: &ProcessIdentity,
        target_image: &str,
        desired_access: u32,
        host: &HostScope,
    ) -> Option<Finding> {
        if normalise(target_image, &self.env).folded != self.lsass.folded {
            return None;
        }
        if desired_access & (LSASS_PROTECTED_RIGHTS | LSASS_GENERIC_RIGHTS) == 0 {
            return None;
        }
        if self.os_exempt(who) {
            return None;
        }
        let mut f = self.finding(
            CredentialGroup::OsStores,
            FindingKind::LsassAccess,
            "os_stores.lsass_access",
            target_image,
            who,
            host,
        )?;
        f.object_kind = ObjectKind::Process;
        f.granted_access = Some(if f.blocks() {
            desired_access & !(LSASS_PROTECTED_RIGHTS | LSASS_GENERIC_RIGHTS)
        } else {
            desired_access
        });
        Some(f)
    }

    /// Decides a process start from its command line.
    #[must_use]
    pub fn check_command(&self, who: &ProcessIdentity, host: &HostScope) -> Option<Finding> {
        self.command_finding(who, host).map(|mut f| {
            f.object_kind = ObjectKind::Command;
            f
        })
    }

    fn command_finding(&self, who: &ProcessIdentity, host: &HostScope) -> Option<Finding> {
        let line = who.command_line.as_deref()?;
        let args: Vec<String> = split_args(line)
            .into_iter()
            .map(|a| a.to_ascii_lowercase())
            .collect();
        let image = basename(&who.image_path);
        let rest: &[String] = args.get(1..).unwrap_or_default();
        let has = |w: &str| rest.iter().any(|a| a == w);
        let suspicious = |id: &str| {
            self.finding(
                CredentialGroup::SuspiciousActions,
                FindingKind::SuspiciousAction,
                id,
                line,
                who,
                host,
            )
        };
        match image.as_str() {
            "reg.exe" => self.check_reg_command(rest, line, who, host),
            "ntdsutil.exe" => {
                let joined = rest.join(" ");
                let ifm = has("ifm") || joined.contains(" ifm") || joined.starts_with("ifm");
                let ntds = joined.contains("ntds");
                (ifm && ntds).then(|| suspicious("suspicious_actions.ntds_ifm"))?
            }
            "vssadmin.exe" => (has("create") && has("shadow"))
                .then(|| suspicious("suspicious_actions.shadow_copy_create"))?,
            "wmic.exe" => {
                let joined = rest.join(" ");
                (joined.contains("shadowcopy") && joined.contains("create"))
                    .then(|| suspicious("suspicious_actions.shadow_copy_create"))?
            }
            "cmdkey.exe" => {
                let listing = rest.iter().any(|a| {
                    strip_flag_prefix(a).is_some_and(|f| f == "list" || f.starts_with("list:"))
                });
                let from_script = who
                    .parent_image
                    .as_deref()
                    .is_some_and(|p| SCRIPT_HOSTS.contains(&basename(p).as_str()));
                if !(listing && from_script) {
                    return None;
                }
                let mut f = suspicious("suspicious_actions.cmdkey_list")?;
                // Detect only, whatever the group mode.
                f.mode = f.mode.cap(ProtectionMode::Detect);
                Some(f)
            }
            "bcdedit.exe" => self.check_bcdedit(rest, line, who, host),
            "rundll32.exe" => {
                let joined = rest.join(" ");
                let comsvcs = joined.contains("comsvcs");
                let dump = joined.contains("minidump") || contains_ordinal_24(&joined);
                if !(comsvcs && dump) || self.os_exempt_for_dump(who) {
                    return None;
                }
                self.finding(
                    CredentialGroup::OsStores,
                    FindingKind::LsassAccess,
                    "os_stores.lsass_dump_command",
                    line,
                    who,
                    host,
                )
            }
            _ => {
                // A memory-dump tool pointed at the security authority.
                let names_lsass = rest
                    .iter()
                    .any(|a| a == "lsass" || a == "lsass.exe" || a.ends_with("\\lsass.exe"));
                let dump_flag = rest.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "-ma" | "/ma" | "-mm" | "/mm" | "-mp" | "/mp" | "-full" | "--full"
                    )
                });
                if !(names_lsass && dump_flag) || self.os_exempt_for_dump(who) {
                    return None;
                }
                self.finding(
                    CredentialGroup::OsStores,
                    FindingKind::LsassAccess,
                    "os_stores.lsass_dump_command",
                    line,
                    who,
                    host,
                )
            }
        }
    }

    /// The comsvcs loader is a signed OS component, so the OS exemption must
    /// not cover a dump *command*: only configured security tools are exempt.
    fn os_exempt_for_dump(&self, who: &ProcessIdentity) -> bool {
        who.security_tool
    }

    fn check_reg_command(
        &self,
        rest: &[String],
        line: &str,
        who: &ProcessIdentity,
        host: &HostScope,
    ) -> Option<Finding> {
        let verb = rest.first()?.as_str();
        let suspicious = |id: &str| {
            self.finding(
                CredentialGroup::SuspiciousActions,
                FindingKind::SuspiciousAction,
                id,
                line,
                who,
                host,
            )
        };
        match verb {
            "save" | "export" => {
                let key = normalise_key(rest.get(1)?);
                let hive = [
                    "HKEY_LOCAL_MACHINE\\SAM",
                    "HKEY_LOCAL_MACHINE\\SECURITY",
                    "HKEY_LOCAL_MACHINE\\SYSTEM",
                ]
                .iter()
                .any(|h| key == *h || key.starts_with(&format!("{h}\\")));
                hive.then(|| suspicious("suspicious_actions.hive_save"))?
            }
            "add" => {
                let key = rest.get(1)?;
                let args_after_key = rest.get(2..).unwrap_or_default();
                let flag = |name: &str| -> Option<&str> {
                    for (i, arg) in args_after_key.iter().enumerate() {
                        let Some(stripped) = strip_flag_prefix(arg) else {
                            continue;
                        };
                        if stripped == name {
                            return args_after_key.get(i + 1).map(String::as_str);
                        }
                        if let Some(val) = stripped
                            .strip_prefix(name)
                            .and_then(|s| s.strip_prefix(':'))
                        {
                            return Some(val);
                        }
                    }
                    None
                };
                let value = flag("v")?;
                let data = flag("d").unwrap_or_default();
                self.check_registry(
                    who,
                    key,
                    Some(value),
                    &RegistryOp::SetValue {
                        data: data.to_owned(),
                    },
                    host,
                )
                .map(|mut f| {
                    f.object = line.to_owned();
                    f
                })
            }
            _ => None,
        }
    }

    fn check_bcdedit(
        &self,
        rest: &[String],
        line: &str,
        who: &ProcessIdentity,
        host: &HostScope,
    ) -> Option<Finding> {
        let on = |a: Option<&String>| {
            a.is_some_and(|v| {
                matches!(v.as_str(), "on" | "yes" | "true") || parse_canonical_u64(v) == Some(1)
            })
        };
        let has_flag = |name: &str| rest.iter().any(|a| strip_flag_prefix(a) == Some(name));
        let has_set = has_flag("set");
        let has_delete = has_flag("deletevalue");
        let debug_val = |idx: usize| {
            let next = rest.get(idx + 1);
            if next.is_some_and(|v| v.starts_with('{') && v.ends_with('}')) {
                rest.get(idx + 2)
            } else {
                next
            }
        };
        let mut hit = None;
        for (i, a) in rest.iter().enumerate() {
            let next = rest.get(i + 1);
            let (setting, is_direct_flag) = match a.as_str() {
                "/debug" | "-debug" | "/bootdebug" | "-bootdebug" if on(debug_val(i)) => {
                    ("boot_tamper.debug", true)
                }
                "debug" | "bootdebug" if on(next) => ("boot_tamper.debug", false),
                "testsigning" if on(next) => ("boot_tamper.testsigning", false),
                "nointegritychecks" if on(next) => ("boot_tamper.nointegritychecks", false),
                "safeboot" => ("boot_tamper.safeboot", false),
                _ => continue,
            };
            // Only `/set`/`-set` (and `/debug`/`-debug` or `/bootdebug`/`-bootdebug` on)
            // change the boot; `/deletevalue` or `-deletevalue` restores it.
            let is_set = has_set || is_direct_flag;
            if is_set && !has_delete {
                hit = Some(setting);
                break;
            }
        }
        self.finding(
            CredentialGroup::BootTamper,
            FindingKind::BootTamper,
            hit?,
            line,
            who,
            host,
        )
    }
}

fn normalise_key(key: &str) -> String {
    let folded = palisade_core::upcase::fold(key.trim().trim_end_matches('\\'));
    for (short, long) in [
        ("HKLM", "HKEY_LOCAL_MACHINE"),
        ("HKCU", "HKEY_CURRENT_USER"),
        ("HKU", "HKEY_USERS"),
        (r"\REGISTRY\MACHINE", "HKEY_LOCAL_MACHINE"),
        (r"\REGISTRY\USER", "HKEY_USERS"),
    ] {
        if folded == short {
            return long.to_owned();
        }
        if let Some(rest) = folded.strip_prefix(&format!("{short}\\")) {
            return format!("{long}\\{rest}");
        }
    }
    folded
}

fn owner_allows(owners: &[Owner], caps: &Captures, who: &ProcessIdentity, env: &PathEnv) -> bool {
    if !who.signed() {
        return false;
    }
    let image = normalise(&who.image_path, env);
    owners.iter().any(|o| {
        o.path.matches(&image, caps).is_some()
            && o.publisher
                .as_deref()
                .is_none_or(|p| who.publisher.as_deref().is_some_and(|w| eq_ci(w, p)))
            && o.product
                .as_deref()
                .is_none_or(|p| who.product.as_deref().is_some_and(|w| eq_ci(w, p)))
    })
}

fn exclusion_matches(
    e: &CredentialExclusion,
    path: Option<&PathPattern>,
    group: CredentialGroup,
    who: &ProcessIdentity,
    env: &PathEnv,
) -> bool {
    if !e.groups.is_empty() && !e.groups.contains(&group) {
        return false;
    }
    // A path-only exclusion is not an identity: it never matches.
    if e.sha256.is_none() && e.publisher.is_none() {
        return false;
    }
    if e.path.is_some() && path.is_none() {
        return false;
    }
    let hash_ok = e.sha256.as_deref().is_none_or(|h| {
        who.sha256
            .as_deref()
            .is_some_and(|w| w.eq_ignore_ascii_case(h))
    });
    let publisher_ok = e
        .publisher
        .as_deref()
        .is_none_or(|p| who.publisher.as_deref().is_some_and(|w| eq_ci(w, p)));
    let product_ok = e
        .product
        .as_deref()
        .is_none_or(|p| who.product.as_deref().is_some_and(|w| eq_ci(w, p)));
    let path_ok = path.is_none_or(|p| {
        p.matches(&normalise(&who.image_path, env), &Vec::new())
            .is_some()
    });
    hash_ok && publisher_ok && product_ok && path_ok
}
