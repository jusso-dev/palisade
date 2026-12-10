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
//! | Vulnerable-driver blocklist off | `…\Control\CI\Config\VulnerableDriverBlocklistEnable` = 0 |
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
    // The blocklist is on by default; only an explicit 0 turns it off.
    let driver_blocklist_disabled = match dword(
        registry,
        os_ids::CI_CONFIG,
        os_ids::VULNERABLE_DRIVER_BLOCKLIST,
    ) {
        Ok(v) => Some(v == Some(0)),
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

    #[test]
    fn clean_registry_reads_clean() {
        let mut r = with_start_options(" NOEXECUTE=ALWAYSON");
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
