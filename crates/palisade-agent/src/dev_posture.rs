//! Developer-feature posture detection (#169): OS developer mode,
//! test-signing boot mode, kernel and boot debugging, and settings that
//! weaken code integrity, read from the registry through
//! [`palisade_core::platform::Registry`] and reported as
//! [`DevFeaturePosture`] for E17 evidence
//! ([`palisade_policy::elevation::assess_posture`]).
//!
//! | Setting | Source under `HKLM` |
//! |---|---|
//! | Developer mode | `…\CurrentVersion\AppModelUnlock\AllowDevelopmentWithoutDevLicense` = 1 |
//! | Test signing, kernel debug, boot debug, integrity checks off | `SYSTEM\CurrentControlSet\Control\SystemStartOptions` (the **running** boot's loader options: `TESTSIGNING`, `DEBUG`, `BOOTDEBUG`, `DISABLE_INTEGRITY_CHECKS`) |
//! | Hypervisor-enforced code integrity off | `…\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled` ≠ 1 |
//! | Vulnerable-driver blocklist off | `…\Control\CI\Config\VulnerableDriverBlocklistEnable` = 0, or absent where the blocklist is not on by default (below) |
//!
//! With no `VulnerableDriverBlocklistEnable` value the OS default applies.
//! The blocklist is on by default from build [`BLOCKLIST_DEFAULT_ON_BUILD`]
//! (the 2022 feature update), and on older builds only when
//! hypervisor-enforced code integrity, S mode or the OS reputation-based
//! app control ([`os_ids::SMART_APP_CONTROL_STATE`]) is on.
//! An older build with none of them reads as blocklist off; if the build
//! cannot be read, as unknown.
//!
//! The loader options describe the running boot, not the stored boot
//! configuration, so a test-signing toggle that has been turned off still
//! reads as on until the next boot. That is what lets a governed toggle
//! confirm its revert ([`DevFeatureToggle::observe`]).
//!
//! A setting that cannot be read is `None`, never `false`: the posture
//! assessment treats it as unknown and flags it on non-developer devices
//! (ADR 0018).
//!
//! [`DevFeatureToggle::observe`]: palisade_policy::elevation::DevFeatureToggle::observe

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::elevation::DevFeaturePosture;

use crate::profile::os_ids;

/// The first OS build with the vulnerable-driver blocklist on by default
/// for every device (the 2022 feature update, build 22621).
pub const BLOCKLIST_DEFAULT_ON_BUILD: u32 = 22_621;

/// The loader options of the running boot that matter here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartOptions {
    /// `TESTSIGNING`.
    pub test_signing: bool,
    /// `DEBUG` (with or without a transport, such as `DEBUG=NET`).
    pub kernel_debug: bool,
    /// `BOOTDEBUG`.
    pub boot_debug: bool,
    /// `DISABLE_INTEGRITY_CHECKS`.
    pub integrity_checks_disabled: bool,
}

/// Parses `SystemStartOptions`: space-separated, case-insensitive options,
/// some with `=value`.
#[must_use]
pub fn parse_start_options(text: &str) -> StartOptions {
    let mut out = StartOptions::default();
    for token in text.split_ascii_whitespace() {
        let name = token.split_once('=').map_or(token, |(n, _)| n);
        match name.to_ascii_uppercase().as_str() {
            "TESTSIGNING" => out.test_signing = true,
            "DEBUG" => out.kernel_debug = true,
            "BOOTDEBUG" => out.boot_debug = true,
            "DISABLE_INTEGRITY_CHECKS" => out.integrity_checks_disabled = true,
            _ => {}
        }
    }
    out
}

fn dword(registry: &dyn Registry, path: &str, name: &str) -> Result<Option<u32>, ()> {
    match registry.value(Hive::LocalMachine, path, name) {
        Ok(Some(RegistryValue::Dword(v))) => Ok(Some(v)),
        Ok(None) => Ok(None),
        // Wrong type, or a read error: unknown.
        Ok(Some(_)) | Err(_) => Err(()),
    }
}

/// Reads the developer-feature posture from `registry`.
pub fn read_posture(registry: &dyn Registry) -> DevFeaturePosture {
    let developer_mode = match dword(
        registry,
        os_ids::APP_MODEL_UNLOCK,
        os_ids::ALLOW_DEV_WITHOUT_LICENSE,
    ) {
        Ok(v) => Some(v == Some(1)),
        Err(()) => None,
    };

    let start = match registry.value(
        Hive::LocalMachine,
        os_ids::CONTROL_KEY,
        os_ids::SYSTEM_START_OPTIONS,
    ) {
        Ok(Some(RegistryValue::String(s) | RegistryValue::ExpandString(s))) => {
            Some(parse_start_options(&s))
        }
        Ok(_) | Err(_) => None,
    };

    // HVCI is off unless the scenario says `Enabled` = 1; a missing key
    // means it was never turned on.
    let hvci_disabled = match dword(registry, os_ids::HVCI_SCENARIO, "Enabled") {
        Ok(v) => Some(v != Some(1)),
        Err(()) => None,
    };
    let driver_blocklist_disabled = match dword(
        registry,
        os_ids::CI_CONFIG,
        os_ids::VULNERABLE_DRIVER_BLOCKLIST,
    ) {
        Ok(Some(v)) => Some(v == 0),
        // No value: the OS default for this device applies.
        Ok(None) => blocklist_default_on(registry, hvci_disabled).map(|on| !on),
        Err(()) => None,
    };

    DevFeaturePosture {
        developer_mode,
        test_signing: start.map(|s| s.test_signing),
        kernel_debug: start.map(|s| s.kernel_debug),
        boot_debug: start.map(|s| s.boot_debug),
        integrity_checks_disabled: start.map(|s| s.integrity_checks_disabled),
        hvci_disabled,
        driver_blocklist_disabled,
    }
}

/// Whether the vulnerable-driver blocklist is on by default on this device,
/// when no explicit value sets it. `None` if that cannot be told.
fn blocklist_default_on(registry: &dyn Registry, hvci_disabled: Option<bool>) -> Option<bool> {
    let build = match registry.value(
        Hive::LocalMachine,
        os_ids::CURRENT_VERSION,
        os_ids::CURRENT_BUILD_NUMBER,
    ) {
        Ok(Some(RegistryValue::String(s))) => s.trim().parse::<u32>().ok(),
        Ok(_) | Err(_) => None,
    };
    if build.is_some_and(|b| b >= BLOCKLIST_DEFAULT_ON_BUILD) || hvci_disabled == Some(false) {
        return Some(true);
    }
    let policy = |name| dword(registry, os_ids::CI_POLICY_KEY, name);
    let smart_app_control = policy(os_ids::SMART_APP_CONTROL_STATE);
    let s_mode = policy(os_ids::S_MODE_POLICY);
    if smart_app_control == Ok(Some(1)) || s_mode == Ok(Some(1)) {
        return Some(true);
    }
    // An older build with none of the enforcing features: off by default.
    // Anything we could not read leaves it unknown.
    if build.is_some() && hvci_disabled.is_some() && smart_app_control.is_ok() && s_mode.is_ok() {
        Some(false)
    } else {
        None
    }
}

/// The posture of the running system: the registry on Windows; unknown
/// elsewhere.
pub fn current() -> DevFeaturePosture {
    #[cfg(windows)]
    {
        read_posture(&crate::platform::windows::WindowsRegistry)
    }
    #[cfg(not(windows))]
    {
        DevFeaturePosture::default()
    }
}

#[cfg(test)]
mod tests {
    use palisade_core::platform::{ErrorKind, PlatformError};
    use palisade_core::test_util::MockRegistry;
    use palisade_policy::elevation::{
        DevFeature, DevFeatureToggle, PostureSetting, TogglePolicy, ToggleRequest, ToggleState,
        assess_posture,
    };
    use palisade_policy::exceptions::RiskLevel;
    use palisade_policy::model::Timestamp;

    use super::*;

    fn with_start_options(opts: &str) -> MockRegistry {
        let mut r = MockRegistry::new();
        r.set_value(
            Hive::LocalMachine,
            os_ids::CONTROL_KEY,
            os_ids::SYSTEM_START_OPTIONS,
            RegistryValue::String(opts.to_owned()),
        );
        r
    }

    #[test]
    fn start_options_parse_case_insensitively_with_values() {
        let o = parse_start_options(
            " NOEXECUTE=ALWAYSON  testsigning DEBUG=NET BOOTDEBUG DISABLE_INTEGRITY_CHECKS",
        );
        assert!(o.test_signing && o.kernel_debug && o.boot_debug && o.integrity_checks_disabled);
        assert_eq!(
            parse_start_options(" NOEXECUTE=ALWAYSON  FVEBOOT=2"),
            StartOptions::default()
        );
        // Whole options only.
        assert_eq!(
            parse_start_options("NODEBUG TESTSIGNINGX"),
            StartOptions::default()
        );
    }

    fn set_build(r: &mut MockRegistry, build: &str) {
        r.set_value(
            Hive::LocalMachine,
            os_ids::CURRENT_VERSION,
            os_ids::CURRENT_BUILD_NUMBER,
            RegistryValue::String(build.to_owned()),
        );
    }

    #[test]
    fn clean_registry_reads_clean() {
        let mut r = with_start_options(" NOEXECUTE=ALWAYSON");
        set_build(&mut r, "19045");
        r.set_value(
            Hive::LocalMachine,
            os_ids::HVCI_SCENARIO,
            "Enabled",
            RegistryValue::Dword(1),
        );
        let p = read_posture(&r);
        assert_eq!(p.developer_mode, Some(false));
        assert_eq!(p.test_signing, Some(false));
        assert_eq!(p.kernel_debug, Some(false));
        assert_eq!(p.boot_debug, Some(false));
        assert_eq!(p.integrity_checks_disabled, Some(false));
        assert_eq!(p.hvci_disabled, Some(false));
        assert_eq!(p.driver_blocklist_disabled, Some(false));
    }

    #[test]
    fn weakened_registry_reads_weakened() {
        let mut r = with_start_options("TESTSIGNING DEBUG BOOTDEBUG DISABLE_INTEGRITY_CHECKS");
        r.set_value(
            Hive::LocalMachine,
            os_ids::APP_MODEL_UNLOCK,
            os_ids::ALLOW_DEV_WITHOUT_LICENSE,
            RegistryValue::Dword(1),
        );
        r.set_value(
            Hive::LocalMachine,
            os_ids::CI_CONFIG,
            os_ids::VULNERABLE_DRIVER_BLOCKLIST,
            RegistryValue::Dword(0),
        );
        let p = read_posture(&r);
        assert_eq!(
            p,
            DevFeaturePosture {
                developer_mode: Some(true),
                test_signing: Some(true),
                kernel_debug: Some(true),
                boot_debug: Some(true),
                integrity_checks_disabled: Some(true),
                hvci_disabled: Some(true),
                driver_blocklist_disabled: Some(true),
            }
        );
        let report = assess_posture("fin-ws-07", false, RiskLevel::Low, &p, &[]);
        assert_eq!(report.flagged().count(), PostureSetting::ALL.len());
    }

    #[test]
    fn absent_blocklist_value_follows_the_os_default() {
        let blocklist_disabled = |build: Option<&str>, setup: &dyn Fn(&mut MockRegistry)| {
            let mut r = with_start_options(" NOEXECUTE=ALWAYSON");
            if let Some(b) = build {
                set_build(&mut r, b);
            }
            setup(&mut r);
            read_posture(&r).driver_blocklist_disabled
        };
        let none = |_: &mut MockRegistry| {};
        let hvci_on = |r: &mut MockRegistry| {
            r.set_value(
                Hive::LocalMachine,
                os_ids::HVCI_SCENARIO,
                "Enabled",
                RegistryValue::Dword(1),
            );
        };
        let ci_policy = |name: &'static str| {
            move |r: &mut MockRegistry| {
                r.set_value(
                    Hive::LocalMachine,
                    os_ids::CI_POLICY_KEY,
                    name,
                    RegistryValue::Dword(1),
                );
            }
        };
        // On by default from the 2022 feature update.
        assert_eq!(blocklist_disabled(Some("22621"), &none), Some(false));
        assert_eq!(blocklist_disabled(Some("26100"), &none), Some(false));
        // Older builds: off unless an enforcing feature is on.
        assert_eq!(blocklist_disabled(Some("19045"), &none), Some(true));
        assert_eq!(blocklist_disabled(Some("22000"), &none), Some(true));
        assert_eq!(blocklist_disabled(Some("19045"), &hvci_on), Some(false));
        assert_eq!(
            blocklist_disabled(Some("19045"), &ci_policy(os_ids::SMART_APP_CONTROL_STATE)),
            Some(false)
        );
        assert_eq!(
            blocklist_disabled(Some("19045"), &ci_policy(os_ids::S_MODE_POLICY)),
            Some(false)
        );
        // Unknown build and no enforcing feature: unknown, not off.
        assert_eq!(blocklist_disabled(None, &none), None);
        assert_eq!(blocklist_disabled(Some("garbage"), &none), None);
        // An explicit value wins over the default either way.
        let explicit = |v: u32| {
            move |r: &mut MockRegistry| {
                r.set_value(
                    Hive::LocalMachine,
                    os_ids::CI_CONFIG,
                    os_ids::VULNERABLE_DRIVER_BLOCKLIST,
                    RegistryValue::Dword(v),
                );
            }
        };
        assert_eq!(blocklist_disabled(Some("26100"), &explicit(0)), Some(true));
        assert_eq!(blocklist_disabled(Some("19045"), &explicit(1)), Some(false));
    }

    #[test]
    fn older_build_without_blocklist_is_flagged_critical() {
        let mut r = with_start_options(" NOEXECUTE=ALWAYSON");
        set_build(&mut r, "19045");
        let p = read_posture(&r);
        let report = assess_posture("fin-ws-07", false, RiskLevel::Low, &p, &[]);
        let row = report
            .findings
            .iter()
            .find(|f| f.setting == PostureSetting::DriverBlocklistDisabled)
            .unwrap();
        assert_eq!(row.on, Some(true));
        assert!(row.flagged);
        assert_eq!(row.risk, RiskLevel::Critical);
    }

    #[test]
    fn wrong_types_and_missing_start_options_are_unknown() {
        let mut r = MockRegistry::new();
        r.set_value(
            Hive::LocalMachine,
            os_ids::APP_MODEL_UNLOCK,
            os_ids::ALLOW_DEV_WITHOUT_LICENSE,
            RegistryValue::String("1".into()),
        );
        let p = read_posture(&r);
        assert_eq!(p.developer_mode, None);
        assert_eq!(p.test_signing, None);
        assert_eq!(p.kernel_debug, None);
    }

    struct Broken;

    impl Registry for Broken {
        fn key_exists(&self, _: Hive, _: &str) -> palisade_core::platform::Result<bool> {
            Err(PlatformError::new(ErrorKind::AccessDenied, "denied"))
        }
        fn value(
            &self,
            _: Hive,
            _: &str,
            _: &str,
        ) -> palisade_core::platform::Result<Option<RegistryValue>> {
            Err(PlatformError::new(ErrorKind::AccessDenied, "denied"))
        }
        fn subkeys(&self, _: Hive, _: &str) -> palisade_core::platform::Result<Vec<String>> {
            Err(PlatformError::new(ErrorKind::AccessDenied, "denied"))
        }
    }

    #[test]
    fn unreadable_registry_is_unknown_and_flags_on_non_dev_devices() {
        let p = read_posture(&Broken);
        assert_eq!(p, DevFeaturePosture::default());
        let report = assess_posture("fin-ws-07", false, RiskLevel::Low, &p, &[]);
        assert!(
            report
                .flagged()
                .any(|f| f.setting == PostureSetting::TestSigning)
        );
    }

    #[test]
    fn running_boot_options_confirm_a_test_signing_revert() {
        let t0 = Timestamp(1_800_000_000);
        let mut toggle = DevFeatureToggle::request(
            ToggleRequest {
                id: "r".into(),
                device_id: "dev-ws-01".into(),
                device_groups: vec!["driver_dev".into()],
                requested_by: "alice".into(),
                device_is_server: false,
                feature: DevFeature::TestSigning,
                justification: "driver bring-up".into(),
                duration_secs: 3600,
                requested_at: t0,
                ticket_ref: None,
            },
            &TogglePolicy::default(),
        )
        .unwrap();
        toggle.approve("bob", t0).unwrap();
        toggle.record_mfa();
        toggle.activate(t0).unwrap();
        assert!(toggle.tick(Timestamp(t0.0 + 3600)));
        // Still the same boot: the loader options still say TESTSIGNING.
        toggle.observe(
            &read_posture(&with_start_options("TESTSIGNING")),
            Timestamp(t0.0 + 3700),
        );
        assert_eq!(toggle.state, ToggleState::RevertPending);
        // After the reboot.
        toggle.observe(
            &read_posture(&with_start_options(" NOEXECUTE=ALWAYSON")),
            Timestamp(t0.0 + 9000),
        );
        assert_eq!(toggle.state, ToggleState::Reverted);
    }

    #[cfg(not(windows))]
    #[test]
    fn other_oses_report_unknown() {
        assert_eq!(current(), DevFeaturePosture::default());
    }
}
