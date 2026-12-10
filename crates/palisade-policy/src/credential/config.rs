//! Credential-protection and credential-lure policy settings, and their
//! linter (#181).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::pattern::{PathEnv, PathPattern};

/// What a rule group does.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// The group does nothing.
    #[default]
    Off,
    /// Access is allowed and reported.
    Detect,
    /// Access is denied and reported.
    Block,
}

impl ProtectionMode {
    /// The weaker of two modes.
    #[must_use]
    pub fn cap(self, ceiling: Self) -> Self {
        self.min(ceiling)
    }
}

/// A credential-protection rule group.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CredentialGroup {
    /// Browser saved logins, cookies and key material.
    Browser,
    /// Developer and administration tool secrets.
    ItTools,
    /// VPN, remote-desktop and remote-support client secrets.
    RemoteAccess,
    /// OS credential stores and the local security authority process.
    OsStores,
    /// Credential-harvesting commands and settings changes.
    SuspiciousActions,
    /// Boot-configuration changes that weaken protection.
    BootTamper,
}

impl CredentialGroup {
    /// Every group.
    pub const ALL: [Self; 6] = [
        Self::Browser,
        Self::ItTools,
        Self::RemoteAccess,
        Self::OsStores,
        Self::SuspiciousActions,
        Self::BootTamper,
    ];

    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::ItTools => "it_tools",
            Self::RemoteAccess => "remote_access",
            Self::OsStores => "os_stores",
            Self::SuspiciousActions => "suspicious_actions",
            Self::BootTamper => "boot_tamper",
        }
    }

    /// The mode a group takes when the policy does not set one, capped by
    /// the policy's top-level mode.
    #[must_use]
    pub const fn default_mode(self) -> ProtectionMode {
        match self {
            // Third-party store readers vary widely: start by watching.
            Self::Browser | Self::ItTools | Self::RemoteAccess => ProtectionMode::Detect,
            Self::OsStores | Self::SuspiciousActions | Self::BootTamper => ProtectionMode::Block,
        }
    }

    /// Whether enforcing the group needs the kernel driver's file, registry
    /// or handle callbacks. Groups that do are unavailable where the driver
    /// does not run (ARM64 today).
    #[must_use]
    pub const fn needs_driver(self) -> bool {
        match self {
            Self::Browser | Self::ItTools | Self::RemoteAccess | Self::OsStores => true,
            Self::SuspiciousActions | Self::BootTamper => false,
        }
    }
}

impl fmt::Display for CredentialGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which devices and users a policy applies to. Empty lists mean "all".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProtectionTargets {
    /// Computer group names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub computer_groups: Vec<String>,
    /// User names or SIDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
}

impl ProtectionTargets {
    /// Whether the policy applies to a host in `host_groups`, for `user`
    /// (a name or SID; `None` for a system process).
    #[must_use]
    pub fn applies(&self, host_groups: &[String], user: Option<&str>) -> bool {
        let group_ok = self.computer_groups.is_empty()
            || self
                .computer_groups
                .iter()
                .any(|g| host_groups.iter().any(|h| h.eq_ignore_ascii_case(g)));
        let user_ok = self.users.is_empty()
            || user.is_some_and(|u| self.users.iter().any(|w| w.eq_ignore_ascii_case(u)));
        group_ok && user_ok
    }
}

/// A process identity that is exempt from the protection rules. It is a
/// file match (hash, or signer plus product), optionally narrowed by path.
/// A path alone is not an identity, and the linter rejects it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialExclusion {
    /// What the exclusion is for, shown in the console.
    pub name: String,
    /// Exact SHA-256 of the image, lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The signer's publisher. Requires a valid signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name in the image's version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// A path pattern the image must also match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The groups the exclusion applies to. Empty means every group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<CredentialGroup>,
}

/// `CredentialProtection`: the credential-theft protection settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialProtection {
    /// The ceiling for every group.
    #[serde(default)]
    pub mode: ProtectionMode,
    /// Per-group modes. A group that is not listed takes
    /// [`CredentialGroup::default_mode`]; no group exceeds [`Self::mode`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<CredentialGroup, ProtectionMode>,
    /// Where the policy applies.
    #[serde(default)]
    pub targets: ProtectionTargets,
    /// Exempt process identities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<CredentialExclusion>,
}

impl CredentialProtection {
    /// The effective mode of `group`.
    #[must_use]
    pub fn group_mode(&self, group: CredentialGroup) -> ProtectionMode {
        self.groups
            .get(&group)
            .copied()
            .unwrap_or_else(|| group.default_mode())
            .cap(self.mode)
    }
}

/// How lure account names are chosen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LureNames {
    /// From the built-in pool of plausible administrator names.
    #[default]
    Auto,
    /// From this pool.
    List(Vec<String>),
}

/// What happens when a lure is used, besides the alert.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LureResponse {
    /// End the local process that used the lure.
    #[serde(default)]
    pub kill_process: bool,
    /// Isolate the host from the network (#177).
    #[serde(default)]
    pub isolate: bool,
}

/// The most decoy local administrator accounts per host.
pub const MAX_LOCAL_ADMIN_LURES: u8 = 5;
/// The default rotation interval of lure passwords, in days.
pub const DEFAULT_LURE_ROTATION_DAYS: u16 = 30;

/// `CredentialLures`: decoy credentials whose use exposes an attacker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CredentialLures {
    /// Whether lures are deployed. Turning it off removes them.
    #[serde(default)]
    pub enabled: bool,
    /// Decoy local administrator accounts per host.
    #[serde(default = "one")]
    pub local_admin_lures: u8,
    /// Whether decoy browser credentials are planted.
    #[serde(default)]
    pub browser_lures: bool,
    /// How lure names are chosen.
    #[serde(default)]
    pub lure_names: LureNames,
    /// Computer groups that only watch for lure use (for example domain
    /// controllers) and deploy none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub monitor_hosts: Vec<String>,
    /// The response to lure use.
    #[serde(default)]
    pub response: LureResponse,
    /// Days between password rotations.
    #[serde(default = "rotation_days")]
    pub rotation_days: u16,
}

const fn one() -> u8 {
    1
}

const fn rotation_days() -> u16 {
    DEFAULT_LURE_ROTATION_DAYS
}

impl Default for CredentialLures {
    fn default() -> Self {
        Self {
            enabled: false,
            local_admin_lures: one(),
            browser_lures: false,
            lure_names: LureNames::Auto,
            monitor_hosts: Vec::new(),
            response: LureResponse::default(),
            rotation_days: rotation_days(),
        }
    }
}

impl CredentialLures {
    /// Whether a host in `host_groups` only monitors.
    #[must_use]
    pub fn monitor_only(&self, host_groups: &[String]) -> bool {
        self.monitor_hosts
            .iter()
            .any(|m| host_groups.iter().any(|h| h.eq_ignore_ascii_case(m)))
    }
}

/// Built-in pool of plausible administrator account names.
pub const BUILTIN_LURE_NAMES: &[&str] = &[
    "adm_backup",
    "svc_backup",
    "it_support",
    "helpdesk_admin",
    "svc_deploy",
    "localadmin2",
    "admin_legacy",
    "svc_sqlmaint",
    "patch_admin",
    "svc_monitor",
];

/// Whether `name` is a valid local account name (1 to 20 characters, none
/// of `"/\[]:;|=,+*?<>@`, not only dots and spaces).
#[must_use]
pub fn valid_account_name(name: &str) -> bool {
    const BAD: &[char] = &[
        '"', '/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '@',
    ];
    let len = name.chars().count();
    (1..=20).contains(&len)
        && !name.chars().any(|c| BAD.contains(&c) || c.is_control())
        && !name.chars().all(|c| c == '.' || c == ' ')
}

/// A problem the linter found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintIssue {
    /// JSON pointer to the offending setting.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for LintIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Lints credential-protection settings.
#[must_use]
pub fn lint_protection(p: &CredentialProtection, env: &PathEnv) -> Vec<LintIssue> {
    let mut out = Vec::new();
    for (i, e) in p.exclusions.iter().enumerate() {
        let at = |field: &str| format!("/exclusions/{i}{field}");
        if e.name.trim().is_empty() {
            out.push(LintIssue {
                path: at("/name"),
                message: "an exclusion needs a name".to_owned(),
            });
        }
        if e.sha256.is_none() && e.publisher.is_none() {
            out.push(LintIssue {
                path: at(""),
                message: "an exclusion must name a file identity (`sha256`, or `publisher` with \
                          an optional `product`); a path alone is not an identity"
                    .to_owned(),
            });
        }
        if e.product.is_some() && e.publisher.is_none() {
            out.push(LintIssue {
                path: at("/product"),
                message: "`product` needs `publisher`: anyone can write a version resource"
                    .to_owned(),
            });
        }
        if let Some(h) = &e.sha256
            && !is_sha256_hex(h)
        {
            out.push(LintIssue {
                path: at("/sha256"),
                message: "expected 64 lowercase hex digits".to_owned(),
            });
        }
        if let Some(path) = &e.path
            && let Err(err) = PathPattern::compile(path, env)
        {
            out.push(LintIssue {
                path: at("/path"),
                message: err.to_string(),
            });
        }
    }
    out
}

/// Lints credential-lure settings.
#[must_use]
pub fn lint_lures(l: &CredentialLures) -> Vec<LintIssue> {
    let mut out = Vec::new();
    if l.local_admin_lures > MAX_LOCAL_ADMIN_LURES {
        out.push(LintIssue {
            path: "/local_admin_lures".to_owned(),
            message: format!("at most {MAX_LOCAL_ADMIN_LURES} lure accounts per host"),
        });
    }
    if l.rotation_days == 0 || l.rotation_days > 366 {
        out.push(LintIssue {
            path: "/rotation_days".to_owned(),
            message: "rotate lure passwords every 1 to 366 days".to_owned(),
        });
    }
    if let LureNames::List(names) = &l.lure_names {
        if names.len() < usize::from(l.local_admin_lures) {
            out.push(LintIssue {
                path: "/lure_names".to_owned(),
                message: "the name pool is smaller than `local_admin_lures`".to_owned(),
            });
        }
        for (i, n) in names.iter().enumerate() {
            if !valid_account_name(n) {
                out.push(LintIssue {
                    path: format!("/lure_names/{i}"),
                    message: format!("`{n}` is not a valid local account name"),
                });
            }
        }
    }
    out
}
