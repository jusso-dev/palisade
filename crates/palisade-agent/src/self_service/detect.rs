//! Detection rules for self-service catalogue items (#145).
//!
//! After an installer exits, the agent decides whether the item is really
//! installed by evaluating the item's detection rule:
//!
//! - a file exists, optionally at or above a dotted version;
//! - a registry key exists under HKLM, optionally with a value equal to
//!   an expected string or number;
//! - a Windows Installer product code is installed.
//!
//! The OS is reached only through [`DetectionHost`], so the evaluator is
//! tested with a fake host on every platform. [`RegistryDetection`] adapts
//! the platform [`Registry`] for the registry rule. Any probe error is
//! reported as "not detected": an install is only reported as successful
//! when its rule positively matches.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use palisade_core::platform::{Hive, Registry, RegistryValue, expand_env_vars};
use serde::{Deserialize, Serialize};

/// How a device decides that an item is installed. The wire format
/// matches the server's `detection_rule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DetectionRule {
    /// A file exists, optionally at or above a version.
    File {
        /// Absolute path; environment variables are expanded.
        path: String,
        /// Minimum dotted version.
        #[serde(default)]
        min_version: Option<String>,
    },
    /// A registry key exists, optionally with a value equal to `expected`.
    Registry {
        /// Full key path including the hive (`HKLM\...`).
        key: String,
        /// Value name; `None` checks only the key.
        #[serde(default)]
        value_name: Option<String>,
        /// Expected data, compared exactly (numbers in decimal).
        #[serde(default)]
        expected: Option<String>,
    },
    /// A Windows Installer product code is installed.
    MsiProductCode {
        /// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`.
        product_code: String,
    },
}

/// What the host knows about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileState {
    /// No such file.
    Missing,
    /// The file exists; its version resource, if any.
    Present {
        /// The file version (`1.2.3.4`), if it has one.
        version: Option<String>,
    },
}

/// What the host knows about a registry key or value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryState {
    /// The key (or value) does not exist.
    Missing,
    /// The key exists (no value was asked for).
    KeyPresent,
    /// The value exists, rendered as text (numbers in decimal).
    Value(String),
}

/// The OS seams detection needs.
pub trait DetectionHost {
    /// The state of the file at `path` (already expanded).
    ///
    /// # Errors
    ///
    /// When the file cannot be examined.
    fn file(&self, path: &str) -> Result<FileState, String>;

    /// The state of the HKLM key `path` (without the hive), or of its
    /// value `name`.
    ///
    /// # Errors
    ///
    /// When the registry cannot be read.
    fn registry(&self, path: &str, name: Option<&str>) -> Result<RegistryState, String>;

    /// Whether the Windows Installer product `code` is installed.
    ///
    /// # Errors
    ///
    /// When the installer database cannot be queried.
    fn msi_product_installed(&self, code: &str) -> Result<bool, String>;

    /// A machine environment variable, for path expansion.
    fn env_var(&self, name: &str) -> Option<String>;
}

/// The outcome of evaluating a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    /// The rule matched.
    Installed,
    /// The rule did not match, and why.
    NotInstalled(String),
}

impl Detection {
    /// Whether the item is installed.
    #[must_use]
    pub const fn is_installed(&self) -> bool {
        matches!(self, Self::Installed)
    }
}

/// Compares two dotted numeric versions; missing parts count as zero.
/// `None` when either is not a dotted numeric version.
#[must_use]
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    fn parts(v: &str) -> Option<Vec<u64>> {
        let ps: Option<Vec<u64>> = v.trim().split('.').map(|p| p.parse().ok()).collect();
        ps.filter(|p| !p.is_empty() && p.len() <= 4)
    }
    let (a, b) = (parts(a)?, parts(b)?);
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            o => return Some(o),
        }
    }
    Some(Ordering::Equal)
}

/// Splits `HKLM\path` (or `HKEY_LOCAL_MACHINE\path`) into its path. Other
/// hives are refused: detection runs as the service, and a per-user hive
/// would answer for the wrong user.
#[must_use]
pub fn hklm_path(key: &str) -> Option<&str> {
    let (hive, rest) = key.split_once('\\')?;
    (hive.eq_ignore_ascii_case("HKLM") || hive.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE"))
        .then_some(rest)
        .filter(|r| !r.is_empty())
}

/// Evaluates `rule` against `host`.
pub fn evaluate(rule: &DetectionRule, host: &dyn DetectionHost) -> Detection {
    match rule {
        DetectionRule::File { path, min_version } => {
            let expanded = match expand_env_vars(path, |n| host.env_var(n)) {
                Ok(p) => p,
                Err(e) => return Detection::NotInstalled(format!("cannot expand path: {e}")),
            };
            if expanded.contains('%') {
                return Detection::NotInstalled(format!("unresolved variable in {expanded}"));
            }
            match host.file(&expanded) {
                Ok(FileState::Missing) => Detection::NotInstalled(format!("{expanded} not found")),
                Ok(FileState::Present { version }) => match min_version {
                    None => Detection::Installed,
                    Some(min) => match version.as_deref().and_then(|v| compare_versions(v, min)) {
                        Some(Ordering::Greater | Ordering::Equal) => Detection::Installed,
                        Some(Ordering::Less) => Detection::NotInstalled(format!(
                            "{expanded} is version {}, below {min}",
                            version.as_deref().unwrap_or_default()
                        )),
                        None => {
                            Detection::NotInstalled(format!("{expanded} has no comparable version"))
                        }
                    },
                },
                Err(e) => Detection::NotInstalled(format!("cannot examine {expanded}: {e}")),
            }
        }
        DetectionRule::Registry {
            key,
            value_name,
            expected,
        } => {
            let Some(path) = hklm_path(key) else {
                return Detection::NotInstalled("detection keys must be under HKLM".to_owned());
            };
            match host.registry(path, value_name.as_deref()) {
                Ok(RegistryState::Missing) => Detection::NotInstalled(format!("{key} not found")),
                Ok(RegistryState::KeyPresent) => Detection::Installed,
                Ok(RegistryState::Value(v)) => match expected {
                    Some(want) if *want != v => {
                        Detection::NotInstalled(format!("{key} value is '{v}', expected '{want}'"))
                    }
                    _ => Detection::Installed,
                },
                Err(e) => Detection::NotInstalled(format!("cannot read {key}: {e}")),
            }
        }
        DetectionRule::MsiProductCode { product_code } => {
            if !is_product_code(product_code) {
                return Detection::NotInstalled("malformed product code".to_owned());
            }
            match host.msi_product_installed(product_code) {
                Ok(true) => Detection::Installed,
                Ok(false) => Detection::NotInstalled(format!("{product_code} is not installed")),
                Err(e) => Detection::NotInstalled(format!("cannot query {product_code}: {e}")),
            }
        }
    }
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

/// Renders a registry value as detection text, or `None` for binary data.
#[must_use]
pub fn render_value(v: &RegistryValue) -> Option<String> {
    match v {
        RegistryValue::String(s) | RegistryValue::ExpandString(s) => Some(s.clone()),
        RegistryValue::MultiString(items) => Some(items.join("\n")),
        RegistryValue::Dword(n) => Some(n.to_string()),
        RegistryValue::Qword(n) => Some(n.to_string()),
        RegistryValue::Binary(_) => None,
    }
}

/// Reads a registry rule through the platform [`Registry`].
#[derive(Debug)]
pub struct RegistryDetection<'a, R: Registry + ?Sized> {
    /// The platform registry.
    pub registry: &'a R,
}

impl<R: Registry + ?Sized> RegistryDetection<'_, R> {
    /// The state of the HKLM key `path`, or of its value `name`.
    ///
    /// # Errors
    ///
    /// When the registry cannot be read.
    pub fn state(&self, path: &str, name: Option<&str>) -> Result<RegistryState, String> {
        match name {
            None => self
                .registry
                .key_exists(Hive::LocalMachine, path)
                .map(|e| {
                    if e {
                        RegistryState::KeyPresent
                    } else {
                        RegistryState::Missing
                    }
                })
                .map_err(|e| e.to_string()),
            Some(n) => match self
                .registry
                .value(Hive::LocalMachine, path, n)
                .map_err(|e| e.to_string())?
            {
                None => Ok(RegistryState::Missing),
                Some(v) => render_value(&v)
                    .map(RegistryState::Value)
                    .ok_or_else(|| "binary values cannot be compared".to_owned()),
            },
        }
    }
}
