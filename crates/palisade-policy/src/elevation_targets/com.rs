//! COM elevation moniker targets (#152).
//!
//! The shell and the settings app elevate through the COM elevation
//! moniker, `Elevation:Administrator!new:{CLSID}` (or `!clsid:{CLSID}` for
//! a class object). The consent path supplies the CLSID and AppID. A rule
//! matches by CLSID, AppID and display name, and elevation also needs the
//! **hosting server binary** (`LocalServer32`, or `dllhost.exe` with the
//! `InprocServer32` DLL as a surrogate) to be validly signed (or pinned by
//! hash) and not user-writable. Only that COM server is elevated, never
//! the calling shell or settings process.

use core::fmt;

use serde::{Deserialize, Serialize};

use super::installers::canonical_guid;
use super::{TargetAction, TargetError, glob, is_mutable_location, is_sha256_hex, opt_glob};

/// The moniker's privilege level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MonikerLevel {
    /// `Administrator`.
    Administrator,
    /// `Highest`.
    Highest,
}

/// How the moniker binds the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MonikerBinding {
    /// `new:` - a new instance.
    New,
    /// `clsid:` - the class object.
    ClassObject,
}

/// A parsed elevation moniker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevationMoniker {
    /// The requested level.
    pub level: MonikerLevel,
    /// How the class is bound.
    pub binding: MonikerBinding,
    /// The CLSID, braced uppercase.
    pub clsid: String,
}

/// Why a moniker string is not an elevation moniker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonikerError {
    /// It does not start with `Elevation:`.
    NotElevation,
    /// The level is not `Administrator` or `Highest`.
    BadLevel,
    /// The binding is not `new:` or `clsid:`.
    BadBinding,
    /// The CLSID is not a GUID.
    BadClsid,
}

impl fmt::Display for MonikerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotElevation => "not an elevation moniker",
            Self::BadLevel => "unknown elevation level",
            Self::BadBinding => "unknown moniker binding",
            Self::BadClsid => "not a CLSID",
        })
    }
}

impl std::error::Error for MonikerError {}

/// Parses `Elevation:<Administrator|Highest>!<new|clsid>:{CLSID}`,
/// case-insensitively, with no surrounding text.
pub fn parse_elevation_moniker(text: &str) -> Result<ElevationMoniker, MonikerError> {
    let text = text.trim();
    let (head, rest) = text.split_once(':').ok_or(MonikerError::NotElevation)?;
    if !head.eq_ignore_ascii_case("elevation") {
        return Err(MonikerError::NotElevation);
    }
    let (level, rest) = rest.split_once('!').ok_or(MonikerError::BadLevel)?;
    let level = if level.eq_ignore_ascii_case("administrator") {
        MonikerLevel::Administrator
    } else if level.eq_ignore_ascii_case("highest") {
        MonikerLevel::Highest
    } else {
        return Err(MonikerError::BadLevel);
    };
    let (binding, clsid) = rest.split_once(':').ok_or(MonikerError::BadBinding)?;
    let binding = if binding.eq_ignore_ascii_case("new") {
        MonikerBinding::New
    } else if binding.eq_ignore_ascii_case("clsid") {
        MonikerBinding::ClassObject
    } else {
        return Err(MonikerError::BadBinding);
    };
    if !(clsid.starts_with('{') && clsid.ends_with('}')) {
        return Err(MonikerError::BadClsid);
    }
    let clsid = canonical_guid(clsid).ok_or(MonikerError::BadClsid)?;
    Ok(ElevationMoniker {
        level,
        binding,
        clsid,
    })
}

/// How the COM class is served.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComServerKind {
    /// An out-of-process server (`LocalServer32`).
    LocalServer,
    /// An in-process DLL in the system surrogate (`dllhost.exe`).
    Surrogate,
}

/// What the agent resolved about the class and its server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComServerFacts {
    /// The CLSID, braced uppercase.
    pub clsid: String,
    /// The class's AppID, if any.
    pub appid: Option<String>,
    /// The localized display name, or the class's default value.
    pub display_name: Option<String>,
    /// How it is served.
    pub kind: ComServerKind,
    /// The server binary: the `LocalServer32` program, or the
    /// `InprocServer32` DLL for a surrogate.
    pub server_path: String,
    /// The binary's SHA-256, in hex.
    pub server_sha256: String,
    /// The signer of a **valid** signature on the binary, if any.
    pub server_publisher: Option<String>,
    /// Whether a non-administrator can write the binary or a parent folder.
    pub server_user_writable: bool,
    /// Whether the class is registered for elevation (`Elevation\Enabled`).
    pub elevation_enabled: bool,
    /// Whether the class registration came from a user hive.
    pub registered_per_user: bool,
}

/// A COM elevation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComElevationRule {
    /// Stable rule ID.
    pub id: String,
    /// Elevate or block.
    #[serde(default)]
    pub action: TargetAction,
    /// `com.clsid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clsid: Option<String>,
    /// `com.appid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appid: Option<String>,
    /// `com.display_name`, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The server binary's verified signer, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_publisher: Option<String>,
    /// The server binary's SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_sha256: Option<String>,
}

impl ComElevationRule {
    /// An elevate rule for `clsid`, with the server signed by `publisher`.
    #[must_use]
    pub fn for_clsid(id: &str, clsid: &str, publisher: &str) -> Self {
        Self {
            id: id.to_owned(),
            action: TargetAction::Elevate,
            clsid: Some(clsid.to_owned()),
            appid: None,
            display_name: None,
            server_publisher: Some(publisher.to_owned()),
            server_sha256: None,
        }
    }

    /// Checks the rule. It needs a CLSID or AppID, and an elevate rule
    /// needs the server pinned by publisher or hash.
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        for (field, value) in [("clsid", &self.clsid), ("appid", &self.appid)] {
            if value
                .as_deref()
                .is_some_and(|v| canonical_guid(v).is_none())
            {
                return Err(TargetError::new(field, "not a GUID"));
            }
        }
        if self.clsid.is_none() && self.appid.is_none() {
            return Err(TargetError::new("clsid", "needs a CLSID or an AppID"));
        }
        if self
            .server_sha256
            .as_deref()
            .is_some_and(|h| !is_sha256_hex(h))
        {
            return Err(TargetError::new("server_sha256", "not a SHA-256 digest"));
        }
        if self.action == TargetAction::Elevate
            && self.server_publisher.is_none()
            && self.server_sha256.is_none()
        {
            return Err(TargetError::new(
                "server_publisher",
                "an elevate rule must pin the server by publisher or hash",
            ));
        }
        Ok(())
    }

    fn matches(&self, facts: &ComServerFacts) -> bool {
        let guid_eq = |rule: Option<&String>, fact: Option<&str>| {
            rule.is_none_or(|r| fact.and_then(canonical_guid) == canonical_guid(r))
        };
        guid_eq(self.clsid.as_ref(), Some(&facts.clsid))
            && guid_eq(self.appid.as_ref(), facts.appid.as_deref())
            && opt_glob(self.display_name.as_ref(), facts.display_name.as_deref())
    }

    fn server_pinned(&self, facts: &ComServerFacts) -> bool {
        let by_hash = self
            .server_sha256
            .as_deref()
            .is_none_or(|h| h.eq_ignore_ascii_case(&facts.server_sha256));
        let by_publisher = self.server_publisher.as_deref().is_none_or(|p| {
            facts
                .server_publisher
                .as_deref()
                .is_some_and(|f| glob(p, f))
        });
        by_hash && by_publisher
    }
}

/// Why a matching elevate rule could not elevate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComRefusal {
    /// The class is not registered for elevation.
    NotElevationEnabled,
    /// The class registration is from a user hive.
    PerUserRegistration,
    /// The server binary, or a folder above it, is user-writable.
    ServerUserWritable,
    /// The server is unsigned, invalidly signed, or not the pinned one.
    ServerNotVerified,
}

/// What to start elevated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevatedComHost {
    /// The program to elevate: the `LocalServer32` program, or `dllhost.exe`.
    pub image: String,
    /// Its arguments: `/Processid:{AppID-or-CLSID}` for the surrogate.
    pub args: Vec<String>,
}

/// The outcome of [`evaluate_com`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComDecision {
    /// No rule matches.
    NoMatch,
    /// Elevate only this server.
    Elevate {
        /// The matching rule.
        rule_id: String,
        /// The server to start elevated.
        host: ElevatedComHost,
    },
    /// A block rule matches.
    Blocked {
        /// The matching rule.
        rule_id: String,
    },
    /// An elevate rule matches the class but the server fails validation.
    Refused {
        /// The matching rule.
        rule_id: String,
        /// Why.
        reason: ComRefusal,
    },
}

/// Evaluates COM elevation rules for a resolved class. `system32` is the
/// system folder, for the surrogate's path.
#[must_use]
pub fn evaluate_com(
    rules: &[ComElevationRule],
    facts: &ComServerFacts,
    system32: &str,
) -> ComDecision {
    let usable = || {
        rules
            .iter()
            .filter(|r| r.validate().is_ok() && r.matches(facts))
    };
    if let Some(block) = usable().find(|r| r.action == TargetAction::Block) {
        return ComDecision::Blocked {
            rule_id: block.id.clone(),
        };
    }
    let Some(rule) = usable().next() else {
        return ComDecision::NoMatch;
    };
    let refuse = |reason| ComDecision::Refused {
        rule_id: rule.id.clone(),
        reason,
    };
    if !facts.elevation_enabled {
        return refuse(ComRefusal::NotElevationEnabled);
    }
    if facts.registered_per_user {
        return refuse(ComRefusal::PerUserRegistration);
    }
    if facts.server_user_writable || is_mutable_location(&facts.server_path) {
        return refuse(ComRefusal::ServerUserWritable);
    }
    if !rule.server_pinned(facts) {
        return refuse(ComRefusal::ServerNotVerified);
    }
    let host = match facts.kind {
        ComServerKind::LocalServer => ElevatedComHost {
            image: facts.server_path.clone(),
            args: Vec::new(),
        },
        ComServerKind::Surrogate => ElevatedComHost {
            image: format!(r"{}\dllhost.exe", system32.trim_end_matches('\\')),
            args: vec![format!(
                "/Processid:{}",
                facts
                    .appid
                    .as_deref()
                    .and_then(canonical_guid)
                    .unwrap_or_else(|| facts.clsid.clone())
            )],
        },
    };
    ComDecision::Elevate {
        rule_id: rule.id.clone(),
        host,
    }
}

/// A catalogued COM elevation for a common shell action. The catalogue
/// names the action and the class's display name. CLSIDs differ by build,
/// so the agent's discovery run (#160) fills them in before a rule is
/// generated from an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComCatalogueEntry {
    /// Stable slug.
    pub slug: &'static str,
    /// What the elevation does.
    pub description: &'static str,
    /// The display name pattern of the class.
    pub display_name: &'static str,
}

impl ComCatalogueEntry {
    /// An elevate rule for this action once discovery has found its CLSID,
    /// with the server pinned to `publisher`.
    #[must_use]
    pub fn rule(&self, clsid: &str, publisher: &str) -> ComElevationRule {
        ComElevationRule {
            id: format!("com_{}", self.slug),
            display_name: Some(self.display_name.to_owned()),
            ..ComElevationRule::for_clsid(&format!("com_{}", self.slug), clsid, publisher)
        }
    }
}

static COM_CATALOGUE: &[ComCatalogueEntry] = &[
    ComCatalogueEntry {
        slug: "file_operation",
        description: "Copy, move, rename and delete into protected folders",
        display_name: "*File Operation*",
    },
    ComCatalogueEntry {
        slug: "date_time",
        description: "Change the system date, time and time zone",
        display_name: "*Date*Time*",
    },
    ComCatalogueEntry {
        slug: "network_adapter",
        description: "Change network adapter settings",
        display_name: "*Network Connection*",
    },
    ComCatalogueEntry {
        slug: "firewall_exception",
        description: "Add a firewall exception for an app",
        display_name: "*Firewall*",
    },
    ComCatalogueEntry {
        slug: "system_properties",
        description: "Change system properties",
        display_name: "*System Properties*",
    },
    ComCatalogueEntry {
        slug: "device_install",
        description: "Install a device driver from the device setup flow",
        display_name: "*Device*Install*",
    },
    ComCatalogueEntry {
        slug: "user_accounts",
        description: "Manage other user accounts",
        display_name: "*User Account*",
    },
    ComCatalogueEntry {
        slug: "disk_cleanup",
        description: "Clean up system files",
        display_name: "*Disk Clean*",
    },
];

/// The built-in COM elevation catalogue.
#[must_use]
pub fn com_catalogue() -> &'static [ComCatalogueEntry] {
    COM_CATALOGUE
}
