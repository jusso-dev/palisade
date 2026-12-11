//! The built-in monitoring rule packs (#183).
//!
//! | Pack | Covers |
//! |---|---|
//! | [`MinimalSystem`](BuiltinPack::MinimalSystem) | OS boot files, the hosts file, `drivers\etc`, the scheduled tasks folder, the startup folders and the services key |
//! | [`Autostart`](BuiltinPack::Autostart) | The autostart and persistence registry locations containment monitors (#174) |
//! | [`BrowserProtection`](BuiltinPack::BrowserProtection) | The hosts file, the browser policy keys and the extension install folders |
//! | [`PalisadeSelf`](BuiltinPack::PalisadeSelf) | Palisade's install and data folders, its configuration and service keys |
//!
//! Every pack rule reports the monitor's enabled kinds.

use super::fim::{BuiltinPack, MonitorRule};
use super::os_ids;
use super::write_protect::{CONFIG_KEY, DATA_DIR, INSTALL_DIR, SERVICE_KEYS};
use crate::containment_access::os_ids::DEFAULT_MONITORED_KEYS;

fn file(path: &str) -> MonitorRule {
    MonitorRule::PathInclude {
        path: path.to_owned(),
        recursive: false,
        events: Vec::new(),
    }
}

/// The rules of `pack`.
#[must_use]
pub fn pack_rules(pack: BuiltinPack) -> Vec<MonitorRule> {
    match pack {
        BuiltinPack::MinimalSystem => {
            let mut rules: Vec<MonitorRule> = os_ids::BOOT_FILES.iter().map(|p| file(p)).collect();
            rules.push(file(os_ids::HOSTS_FILE));
            for folder in [
                os_ids::DRIVERS_ETC,
                os_ids::TASKS_FOLDER,
                os_ids::USER_STARTUP,
                os_ids::COMMON_STARTUP,
                os_ids::SERVICES_KEY,
            ] {
                rules.push(MonitorRule::include(folder));
            }
            rules
        }
        BuiltinPack::Autostart => DEFAULT_MONITORED_KEYS
            .iter()
            .map(|(key, _value, subkeys)| MonitorRule::PathInclude {
                path: (*key).to_owned(),
                recursive: *subkeys,
                events: Vec::new(),
            })
            .collect(),
        BuiltinPack::BrowserProtection => {
            let mut rules = vec![
                file(os_ids::HOSTS_FILE),
                MonitorRule::include(os_ids::POLICIES_KEY),
                MonitorRule::include(os_ids::USER_POLICIES_KEY),
            ];
            rules.extend(
                os_ids::BROWSER_EXTENSION_FOLDERS
                    .iter()
                    .map(|p| MonitorRule::include(p)),
            );
            rules
        }
        BuiltinPack::PalisadeSelf => {
            let mut rules = vec![
                MonitorRule::include(INSTALL_DIR),
                MonitorRule::include(DATA_DIR),
                MonitorRule::include(CONFIG_KEY),
            ];
            rules.extend(SERVICE_KEYS.iter().map(|k| MonitorRule::include(k)));
            rules
        }
    }
}
