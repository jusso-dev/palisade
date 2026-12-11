//! Browser policy keys (#184): turning the web and browser policies into
//! the registry values each managed browser reads.
//!
//! The value names per family live in the data file
//! `browser-policy-keys.toml`, so adding or correcting a key is a data
//! change. The root key of each browser (which names its publisher and
//! product) comes from the agent's settings, never from this crate.
//! [`PolicyKeyMap::plan`] is pure: it returns the writes, and the Windows
//! registry back end applies them under `HKLM`.

use std::collections::BTreeMap;

use palisade_policy::web_control::browser::{BrowserFamily, ExtensionDefault, ExtensionPolicy};
use palisade_policy::web_control::model::{Management, QuicHandling, WebMode, WebPolicy};
use serde::Deserialize;

/// The shipped data file.
pub const DATA: &str = include_str!("browser-policy-keys.toml");

/// The kind of registry value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// `REG_DWORD`.
    Dword,
    /// `REG_SZ`.
    String,
    /// One `REG_SZ` per entry, named `1`, `2`, ...
    List,
}

/// One row of the data file.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySetting {
    /// The Palisade setting.
    pub setting: String,
    /// The value of the setting that writes it.
    pub when: String,
    /// Subkey under the browser's policy root.
    pub subkey: String,
    /// The value name.
    pub name: String,
    /// The value kind.
    pub kind: ValueKind,
    /// The data for `dword` and `string` kinds.
    pub data: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FamilyTable {
    setting: Vec<KeySetting>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DataFile {
    chromium: FamilyTable,
    gecko: FamilyTable,
    legacy: FamilyTable,
}

/// The parsed data file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyKeyMap {
    families: BTreeMap<BrowserFamily, Vec<KeySetting>>,
}

/// The data for one registry value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryData {
    /// `REG_DWORD`.
    Dword(u32),
    /// `REG_SZ`.
    String(String),
}

/// One registry write, relative to `HKLM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryWrite {
    /// The full key path under `HKLM`.
    pub key: String,
    /// The value name.
    pub name: String,
    /// The data.
    pub data: RegistryData,
}

/// A managed browser: its family and policy root under `HKLM`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedBrowser {
    /// The family.
    pub family: BrowserFamily,
    /// The policy root, such as `SOFTWARE\Policies\<Publisher>\<Product>`.
    pub policy_root: String,
}

/// Why the data file or a plan failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyKeyError {
    /// The data file is malformed.
    Data(String),
    /// A policy root is not under `SOFTWARE\Policies\`.
    BadRoot(String),
}

impl std::fmt::Display for PolicyKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Data(e) => write!(f, "browser policy key data: {e}"),
            Self::BadRoot(r) => write!(f, "`{r}` is not under SOFTWARE\\Policies\\"),
        }
    }
}

impl std::error::Error for PolicyKeyError {}

impl PolicyKeyMap {
    /// Parses a data file.
    ///
    /// # Errors
    ///
    /// [`PolicyKeyError::Data`] if it is malformed.
    pub fn parse(text: &str) -> Result<Self, PolicyKeyError> {
        let file: DataFile =
            toml::from_str(text).map_err(|e| PolicyKeyError::Data(e.to_string()))?;
        let mut families = BTreeMap::new();
        for (family, table) in [
            (BrowserFamily::Chromium, file.chromium),
            (BrowserFamily::Gecko, file.gecko),
            (BrowserFamily::Legacy, file.legacy),
        ] {
            for s in &table.setting {
                if s.kind == ValueKind::Dword && s.data.parse::<u32>().is_err() {
                    return Err(PolicyKeyError::Data(format!(
                        "{}: `{}` is not a dword",
                        s.name, s.data
                    )));
                }
                if s.subkey.contains("..") || s.name.contains('\\') {
                    return Err(PolicyKeyError::Data(format!("{}: bad key or name", s.name)));
                }
            }
            families.insert(family, table.setting);
        }
        Ok(Self { families })
    }

    /// The shipped map.
    ///
    /// # Errors
    ///
    /// Only if the shipped file is broken, which a test rules out.
    pub fn shipped() -> Result<Self, PolicyKeyError> {
        Self::parse(DATA)
    }

    /// The settings of one family.
    #[must_use]
    pub fn settings(&self, family: BrowserFamily) -> &[KeySetting] {
        self.families.get(&family).map_or(&[], Vec::as_slice)
    }

    /// Plans every registry write for one browser.
    ///
    /// # Errors
    ///
    /// [`PolicyKeyError::BadRoot`] if the root is not a policy key.
    pub fn plan(
        &self,
        browser: &ManagedBrowser,
        web: &WebPolicy,
        extensions: &ExtensionPolicy,
        native_host: Option<&str>,
    ) -> Result<Vec<RegistryWrite>, PolicyKeyError> {
        let root = browser.policy_root.trim_end_matches('\\');
        let lower = root.to_ascii_lowercase();
        if !lower.starts_with("software\\policies\\") || root.contains("..") {
            return Err(PolicyKeyError::BadRoot(root.to_owned()));
        }
        let mut writes = Vec::new();
        let web_on = web.mode != WebMode::Off;
        let ext_on = extensions.mode == WebMode::Enforce;
        let family_ids = |f: BrowserFamily| -> Vec<String> {
            extensions
                .allow
                .iter()
                .filter(|a| a.family == f)
                .map(|a| a.id.clone())
                .collect()
        };
        let forced: Vec<String> = extensions
            .allow
            .iter()
            .filter(|a| a.family == browser.family && a.force_install)
            .map(|a| a.id.clone())
            .collect();
        for s in self.settings(browser.family) {
            let key = if s.subkey.is_empty() {
                root.to_owned()
            } else {
                format!("{root}\\{}", s.subkey)
            };
            let active = match (s.setting.as_str(), s.when.as_str()) {
                ("private_browsing", "manage") => {
                    web_on && web.private_browsing == Management::Manage
                }
                ("doh", "manage") => web_on && web.doh == Management::Manage,
                ("quic", "disable") => web_on && web.quic != QuicHandling::Leave,
                ("extension_default", "deny") => {
                    ext_on && extensions.default == ExtensionDefault::Deny
                }
                (
                    "extension_allow" | "extension_block" | "extension_force"
                    | "extension_settings",
                    "always",
                ) => ext_on,
                ("native_host", "always") => native_host.is_some(),
                _ => false,
            };
            if !active {
                continue;
            }
            match s.kind {
                ValueKind::Dword => writes.push(RegistryWrite {
                    key,
                    name: s.name.clone(),
                    data: RegistryData::Dword(s.data.parse().unwrap_or(0)),
                }),
                ValueKind::String => {
                    let data = if s.setting == "extension_settings" {
                        gecko_extension_settings(extensions)
                    } else {
                        s.data.clone()
                    };
                    writes.push(RegistryWrite {
                        key,
                        name: s.name.clone(),
                        data: RegistryData::String(data),
                    });
                }
                ValueKind::List => {
                    let entries: Vec<String> = match s.setting.as_str() {
                        "extension_allow" => family_ids(browser.family),
                        "extension_block" => extensions.block.clone(),
                        "extension_force" => forced.clone(),
                        "native_host" => native_host.map(str::to_owned).into_iter().collect(),
                        _ => vec![s.data.clone()],
                    };
                    push_list(&mut writes, &key, &entries);
                }
            }
        }
        Ok(writes)
    }
}

/// Appends list entries, continuing the numbering of earlier writes to the
/// same key (so `*` and explicit block entries share one list).
fn push_list(writes: &mut Vec<RegistryWrite>, key: &str, entries: &[String]) {
    let mut next = writes.iter().filter(|w| w.key == key).count();
    for entry in entries.iter().filter(|e| !e.is_empty()) {
        next = next.saturating_add(1);
        writes.push(RegistryWrite {
            key: key.to_owned(),
            name: next.to_string(),
            data: RegistryData::String(entry.clone()),
        });
    }
}

/// The Gecko family's single JSON extension-settings policy.
fn gecko_extension_settings(policy: &ExtensionPolicy) -> String {
    let mut map = serde_json::Map::new();
    if policy.default == ExtensionDefault::Deny {
        map.insert(
            "*".to_owned(),
            serde_json::json!({ "installation_mode": "blocked" }),
        );
    }
    for a in policy
        .allow
        .iter()
        .filter(|a| a.family == BrowserFamily::Gecko)
    {
        let mode = if a.force_install {
            "force_installed"
        } else {
            "allowed"
        };
        map.insert(
            a.id.clone(),
            serde_json::json!({ "installation_mode": mode }),
        );
    }
    for id in &policy.block {
        map.insert(
            id.clone(),
            serde_json::json!({ "installation_mode": "blocked" }),
        );
    }
    serde_json::Value::Object(map).to_string()
}

#[cfg(test)]
mod tests {
    use palisade_policy::web_control::browser::AllowedExtension;

    use super::*;

    fn chromium() -> ManagedBrowser {
        ManagedBrowser {
            family: BrowserFamily::Chromium,
            policy_root: r"SOFTWARE\Policies\ExamplePublisher\ExampleBrowser".into(),
        }
    }

    fn find<'a>(writes: &'a [RegistryWrite], name: &str) -> Vec<&'a RegistryWrite> {
        writes.iter().filter(|w| w.name == name).collect()
    }

    fn ext(family: BrowserFamily, id: &str, force: bool) -> AllowedExtension {
        AllowedExtension {
            family,
            id: id.into(),
            min_version: None,
            publisher: None,
            manifest_sha256: None,
            content_sha256: None,
            force_install: force,
        }
    }

    #[test]
    fn shipped_data_parses() {
        let map = PolicyKeyMap::shipped().unwrap();
        assert!(!map.settings(BrowserFamily::Chromium).is_empty());
        assert!(!map.settings(BrowserFamily::Gecko).is_empty());
        assert!(map.settings(BrowserFamily::Legacy).is_empty());
    }

    /// Acceptance: private windows are unavailable when
    /// `private_browsing = manage`, and untouched with `leave`.
    #[test]
    fn private_browsing_manage_vs_leave() {
        let map = PolicyKeyMap::shipped().unwrap();
        let mut web = WebPolicy {
            mode: WebMode::Enforce,
            private_browsing: Management::Manage,
            ..WebPolicy::default()
        };
        let writes = map
            .plan(&chromium(), &web, &ExtensionPolicy::default(), None)
            .unwrap();
        let w = find(&writes, "IncognitoModeAvailability");
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].data, RegistryData::Dword(1));
        assert_eq!(
            w[0].key,
            r"SOFTWARE\Policies\ExamplePublisher\ExampleBrowser"
        );

        let gecko = ManagedBrowser {
            family: BrowserFamily::Gecko,
            policy_root: r"SOFTWARE\Policies\ExampleGecko".into(),
        };
        let writes = map
            .plan(&gecko, &web, &ExtensionPolicy::default(), None)
            .unwrap();
        assert_eq!(
            find(&writes, "DisablePrivateBrowsing")[0].data,
            RegistryData::Dword(1)
        );

        web.private_browsing = Management::Leave;
        for b in [chromium(), gecko] {
            let writes = map
                .plan(&b, &web, &ExtensionPolicy::default(), None)
                .unwrap();
            assert!(find(&writes, "IncognitoModeAvailability").is_empty());
            assert!(find(&writes, "DisablePrivateBrowsing").is_empty());
        }
    }

    #[test]
    fn quic_doh_and_off_mode() {
        let map = PolicyKeyMap::shipped().unwrap();
        let web = WebPolicy {
            mode: WebMode::Audit,
            quic: QuicHandling::DisableAndBlockUdp,
            doh: Management::Manage,
            ..WebPolicy::default()
        };
        let writes = map
            .plan(&chromium(), &web, &ExtensionPolicy::default(), None)
            .unwrap();
        assert_eq!(find(&writes, "QuicAllowed")[0].data, RegistryData::Dword(0));
        assert_eq!(
            find(&writes, "DnsOverHttpsMode")[0].data,
            RegistryData::String("off".into())
        );
        let off = WebPolicy {
            mode: WebMode::Off,
            ..web
        };
        assert!(
            map.plan(&chromium(), &off, &ExtensionPolicy::default(), None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn extension_lists_deny_by_default() {
        let map = PolicyKeyMap::shipped().unwrap();
        let ext_policy = ExtensionPolicy {
            mode: WebMode::Enforce,
            default: ExtensionDefault::Deny,
            allow: vec![
                ext(BrowserFamily::Chromium, "aaaa", true),
                ext(BrowserFamily::Gecko, "g@example.org", false),
            ],
            block: vec!["bbbb".into()],
            block_tampered: true,
        };
        let writes = map
            .plan(
                &chromium(),
                &WebPolicy::default(),
                &ext_policy,
                Some("org.palisade.agent"),
            )
            .unwrap();
        let block: Vec<_> = writes
            .iter()
            .filter(|w| w.key.ends_with("ExtensionInstallBlocklist"))
            .map(|w| (w.name.as_str(), w.data.clone()))
            .collect();
        assert_eq!(
            block,
            vec![
                ("1", RegistryData::String("*".into())),
                ("2", RegistryData::String("bbbb".into()))
            ]
        );
        let allow: Vec<_> = writes
            .iter()
            .filter(|w| w.key.ends_with("ExtensionInstallAllowlist"))
            .collect();
        assert_eq!(allow.len(), 1);
        assert_eq!(allow[0].data, RegistryData::String("aaaa".into()));
        assert!(
            writes
                .iter()
                .any(|w| w.key.ends_with("ExtensionInstallForcelist"))
        );
        assert!(
            writes
                .iter()
                .any(|w| w.key.ends_with("NativeMessagingAllowlist")
                    && w.data == RegistryData::String("org.palisade.agent".into()))
        );

        let gecko = ManagedBrowser {
            family: BrowserFamily::Gecko,
            policy_root: r"SOFTWARE\Policies\ExampleGecko".into(),
        };
        let writes = map
            .plan(&gecko, &WebPolicy::default(), &ext_policy, None)
            .unwrap();
        let RegistryData::String(json) = &find(&writes, "ExtensionSettings")[0].data else {
            panic!("not a string");
        };
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        assert_eq!(v["*"]["installation_mode"], "blocked");
        assert_eq!(v["g@example.org"]["installation_mode"], "allowed");
        assert_eq!(v["bbbb"]["installation_mode"], "blocked");
    }

    #[test]
    fn roots_must_be_policy_keys() {
        let map = PolicyKeyMap::shipped().unwrap();
        let bad = ManagedBrowser {
            family: BrowserFamily::Chromium,
            policy_root: r"SOFTWARE\Classes\x".into(),
        };
        assert!(matches!(
            map.plan(
                &bad,
                &WebPolicy::default(),
                &ExtensionPolicy::default(),
                None
            ),
            Err(PolicyKeyError::BadRoot(_))
        ));
        assert!(PolicyKeyMap::parse("[chromium]\nsetting=[]\n").is_err());
    }
}
