use std::path::PathBuf;

use palisade_core::test_util::MockRegistry;

use super::*;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp(tag: &str) -> Dir {
    let dir =
        std::env::temp_dir().join(format!("palisade-agent-image-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

fn machine(guid: &str) -> MockRegistry {
    let mut r = MockRegistry::new();
    r.set_value(
        Hive::LocalMachine,
        os_keys::CRYPTOGRAPHY,
        "MachineGuid",
        RegistryValue::String(guid.to_owned()),
    );
    r
}

const TEMPLATE: &str = "11111111-2222-3333-4444-555555555555";
const CLONE: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";

/// A data folder as an enrolled template leaves it.
fn populate(dir: &Path) {
    for name in PER_DEVICE_FILES {
        fs::write(dir.join(name), b"per-device").unwrap();
    }
    for name in KEPT_DIRS.iter().chain(PER_DEVICE_DIRS) {
        fs::create_dir_all(dir.join(name)).unwrap();
        fs::write(dir.join(name).join("data"), b"x").unwrap();
    }
    fs::create_dir_all(dir.join("queue/segment")).unwrap();
    fs::write(dir.join("queue/segment/1"), b"event").unwrap();
    fs::write(dir.join("agent.toml"), b"").unwrap();
}

#[test]
fn sealing_removes_the_device_identity_and_keeps_the_baseline() {
    let dir = temp("seal");
    populate(&dir.0);
    let template = machine(TEMPLATE);
    let report = seal(&template, &dir.0).unwrap();
    for name in PER_DEVICE_FILES {
        assert!(!dir.0.join(name).exists(), "{name}");
        assert!(report.removed.contains(&(*name).to_owned()), "{name}");
    }
    assert!(report.removed.contains(&"queue/*".to_owned()));
    assert_eq!(fs::read_dir(dir.0.join("queue")).unwrap().count(), 0);
    for name in KEPT_DIRS {
        assert!(dir.0.join(name).join("data").exists(), "{name}");
    }
    assert!(dir.0.join("agent.toml").exists());
    assert_eq!(fs::read_to_string(dir.0.join(SEAL_FILE)).unwrap(), TEMPLATE);
    assert!(!dir.0.join("image.sealed.tmp").exists());

    // The template itself, rebooted before capture, does not enrol.
    let state = identity_state(&template, &dir.0).unwrap();
    assert_eq!(state, IdentityState::SealedTemplate);
    assert!(!state.may_enrol() && !state.identity_usable());

    // Sealing again is harmless.
    let again = seal(&template, &dir.0).unwrap();
    assert!(
        again
            .removed
            .iter()
            .all(|r| r == "queue/*" || r == "spool/*")
    );
}

#[test]
fn a_clone_gets_a_new_identity_once() {
    let dir = temp("clone");
    populate(&dir.0);
    seal(&machine(TEMPLATE), &dir.0).unwrap();
    let clone = machine(CLONE);
    let state = identity_state(&clone, &dir.0).unwrap();
    assert_eq!(state, IdentityState::FirstBootClone);
    assert!(state.may_enrol() && !state.identity_usable());

    finish_reidentify(&clone, &dir.0).unwrap();
    assert!(!dir.0.join(SEAL_FILE).exists());
    assert_eq!(
        fs::read_to_string(dir.0.join(IDENTITY_FILE)).unwrap(),
        CLONE.to_ascii_lowercase()
    );
    let state = identity_state(&clone, &dir.0).unwrap();
    assert_eq!(state, IdentityState::Normal);
    assert!(state.may_enrol() && state.identity_usable());
    // Finishing twice is harmless.
    finish_reidentify(&clone, &dir.0).unwrap();
}

#[test]
fn an_identity_from_another_machine_is_never_used() {
    let dir = temp("copied");
    record_identity_machine(&machine(TEMPLATE), &dir.0).unwrap();
    assert_eq!(
        identity_state(&machine(TEMPLATE), &dir.0).unwrap(),
        IdentityState::Normal
    );
    // Case and whitespace do not matter.
    assert_eq!(
        identity_state(
            &machine(&format!(" {} ", TEMPLATE.to_ascii_uppercase())),
            &dir.0
        )
        .unwrap(),
        IdentityState::Normal
    );
    let state = identity_state(&machine(CLONE), &dir.0).unwrap();
    assert_eq!(state, IdentityState::CopiedIdentity);
    assert!(state.may_enrol() && !state.identity_usable());
    // An empty or damaged marker matches no machine.
    fs::write(dir.0.join(IDENTITY_FILE), b"").unwrap();
    assert_eq!(
        identity_state(&machine(TEMPLATE), &dir.0).unwrap(),
        IdentityState::CopiedIdentity
    );
}

#[test]
fn without_a_machine_guid_nothing_is_trusted_or_sealed() {
    let dir = temp("noguid");
    // Nothing to check: carry on.
    assert_eq!(
        identity_state(&MockRegistry::new(), &dir.0).unwrap(),
        IdentityState::Normal
    );
    record_identity_machine(&machine(TEMPLATE), &dir.0).unwrap();
    for r in [MockRegistry::new(), machine("  "), {
        let mut r = MockRegistry::new();
        r.set_value(
            Hive::LocalMachine,
            os_keys::CRYPTOGRAPHY,
            "MachineGuid",
            RegistryValue::Dword(1),
        );
        r
    }] {
        let state = identity_state(&r, &dir.0).unwrap();
        assert!(matches!(state, IdentityState::Unknown(_)), "{state:?}");
        assert!(!state.may_enrol() && !state.identity_usable());
        assert!(state.to_string().contains("MachineGuid"));
        // Sealing without the GUID changes nothing.
        assert!(seal(&r, &dir.0).is_err());
        assert!(dir.0.join(IDENTITY_FILE).exists());
        assert!(!dir.0.join(SEAL_FILE).exists());
        assert!(finish_reidentify(&r, &dir.0).is_err());
    }
    for state in [
        IdentityState::Normal,
        IdentityState::SealedTemplate,
        IdentityState::FirstBootClone,
        IdentityState::CopiedIdentity,
    ] {
        assert!(!state.to_string().is_empty());
    }
}

#[test]
fn the_seal_removes_the_enrolment_token() {
    assert!(PER_DEVICE_FILES.contains(&crate::bootstrap::PROTECTED_FILE));
    assert!(PER_DEVICE_FILES.contains(&crate::bootstrap::HANDOFF_FILE));
    // The policy cache is kept: clones enforce before their first check-in.
    assert!(KEPT_DIRS.contains(&"policy"));
    assert!(!PER_DEVICE_DIRS.contains(&"policy"));
}

#[test]
fn sealing_a_custom_data_directory_removes_its_credential_and_keeps_policy() {
    let install = temp("custom-install");
    let data = temp("custom-data");
    let credential = data.0.join(crate::comms::identity::IDENTITY_FILE);
    fs::write(&credential, b"credential").unwrap();
    fs::create_dir(data.0.join("policy")).unwrap();
    fs::write(data.0.join("policy/bundle"), b"cached bundle").unwrap();
    seal_with_data_dir(&machine(TEMPLATE), &install.0, &data.0).unwrap();
    assert!(!credential.exists());
    assert_eq!(
        fs::read(data.0.join("policy/bundle")).unwrap(),
        b"cached bundle"
    );
    assert_eq!(
        identity_state(&machine(TEMPLATE), &data.0).unwrap(),
        IdentityState::SealedTemplate
    );
}

#[test]
fn unreadable_ownership_and_failed_spool_cleanup_prevent_use() {
    let dir = temp("closed");
    let identity = dir.0.join(crate::comms::identity::IDENTITY_FILE);
    fs::write(&identity, b"stored credential").unwrap();
    let binding = DeviceBinding::new(&dir.0, &MockRegistry::new());
    assert!(!binding.may_load().unwrap());
    assert!(binding.prepare(&identity).is_err());
    assert_eq!(fs::read(&identity).unwrap(), b"stored credential");
    fs::write(dir.0.join("spool"), b"not a directory").unwrap();
    assert!(seal(&machine(TEMPLATE), &dir.0).is_err());
    assert_eq!(fs::read(&identity).unwrap(), b"stored credential");
    assert!(!dir.0.join(SEAL_FILE).exists());
}

#[test]
fn interrupted_seal_blocks_identity_until_cleanup_finishes() {
    let dir = temp("interrupted-seal");
    // Force a failure after cleanup has started.
    fs::create_dir(dir.0.join("device.crt")).unwrap();
    let template = machine(TEMPLATE);
    let id = HostId("019a0000-0000-7000-8000-000000000001".parse().unwrap());
    let binding = DeviceBinding::new(&dir.0, &template);
    assert_eq!(binding.origin().unwrap(), None);
    assert!(seal_with_template(&template, &dir.0, &dir.0.join("data"), Some(id)).is_err());
    assert_eq!(binding.origin().unwrap(), None);
    for registry in [&template, &machine(CLONE)] {
        let state = identity_state(registry, &dir.0).unwrap();
        assert!(!state.identity_usable() && !state.may_enrol());
    }
    fs::remove_dir(dir.0.join("device.crt")).unwrap();
    seal(&template, &dir.0).unwrap();
    let clone = DeviceBinding::new(&dir.0, &machine(CLONE));
    assert_eq!(clone.origin().unwrap(), Some(ImageOrigin::Template(id)));
    assert!(!dir.0.join(SEAL_IN_PROGRESS).exists());
    assert_eq!(
        identity_state(&template, &dir.0).unwrap(),
        IdentityState::SealedTemplate
    );
}

fn template_signals() -> MachineSignals {
    MachineSignals {
        machine_guid: Some(TEMPLATE.to_owned()),
        smbios_uuid: Some("10000000-0000-0000-0000-000000000001".to_owned()),
        machine_sid: Some("S-1-5-21-1000-2000-3000".to_owned()),
        ad_computer_guid: Some("20000000-0000-0000-0000-000000000001".to_owned()),
    }
}

#[test]
fn multi_signal_clone_detection_requires_at_least_two_signals() {
    let dir = temp("multi-signal");
    let baseline = StaticCloneSignalProvider::new(template_signals());
    record_identity_signals(&baseline, &dir.0).unwrap();

    // 0 changed signals -> Normal.
    let same = assess_clone(&baseline, &dir.0).unwrap();
    assert_eq!(same.state, IdentityState::Normal);
    assert!(!same.is_clone);
    assert!(same.triggered.is_empty());

    // 1 changed signal alone (e.g. SMBIOS UUID changed after motherboard swap
    // or AD object GUID changed after domain rejoin) -> NOT classified as clone.
    let one_change = StaticCloneSignalProvider::new(MachineSignals {
        smbios_uuid: Some("99999999-0000-0000-0000-000000000009".to_owned()),
        ..template_signals()
    });
    let single = assess_clone(&one_change, &dir.0).unwrap();
    assert_eq!(single.state, IdentityState::Normal);
    assert!(!single.is_clone);
    assert_eq!(single.triggered, vec![CloneSignal::SmbiosUuidChanged]);

    // 2 changed signals without seal (SMBIOS UUID + AD computer GUID, even if
    // the VDI platform preserved the machine SID) -> CopiedIdentity clone.
    let two_changes = StaticCloneSignalProvider::new(MachineSignals {
        smbios_uuid: Some("99999999-0000-0000-0000-000000000009".to_owned()),
        ad_computer_guid: Some("88888888-0000-0000-0000-000000000008".to_owned()),
        ..template_signals()
    });
    let copied = assess_clone(&two_changes, &dir.0).unwrap();
    assert_eq!(copied.state, IdentityState::CopiedIdentity);
    assert!(copied.is_clone);
    assert_eq!(
        copied.triggered,
        vec![
            CloneSignal::SmbiosUuidChanged,
            CloneSignal::AdComputerGuidChanged,
        ]
    );
    assert!(copied.triggered.len() >= MIN_CLONE_SIGNALS);

    // 3 changed signals -> CopiedIdentity clone with all three reported.
    let three_changes = StaticCloneSignalProvider::new(MachineSignals {
        smbios_uuid: Some("99999999-0000-0000-0000-000000000009".to_owned()),
        machine_sid: Some("S-1-5-21-9000-8000-7000".to_owned()),
        ad_computer_guid: Some("88888888-0000-0000-0000-000000000008".to_owned()),
        ..template_signals()
    });
    let all_changed = assess_clone(&three_changes, &dir.0).unwrap();
    assert_eq!(all_changed.state, IdentityState::CopiedIdentity);
    assert!(all_changed.is_clone);
    assert_eq!(all_changed.triggered.len(), 3);
}

#[test]
fn sealed_template_with_one_hardware_change_is_a_clone_and_reidentifies() {
    let dir = temp("multi-signal-sealed");
    let template = StaticCloneSignalProvider::new(template_signals());
    write_sealed_signals(&template, &dir.0).unwrap();

    // Template rebooted before capture: only SealFlagPresent (1 signal) -> SealedTemplate.
    let rebooted = assess_clone(&template, &dir.0).unwrap();
    assert_eq!(rebooted.state, IdentityState::SealedTemplate);
    assert!(!rebooted.is_clone);
    assert_eq!(rebooted.triggered, vec![CloneSignal::SealFlagPresent]);

    // Clone with only SMBIOS UUID changed + SealFlagPresent (2 signals) -> FirstBootClone.
    let clone = StaticCloneSignalProvider::new(MachineSignals {
        smbios_uuid: Some("AAAAAAAA-0000-0000-0000-000000000001".to_owned()),
        ..template_signals()
    });
    let first_boot = assess_clone(&clone, &dir.0).unwrap();
    assert_eq!(first_boot.state, IdentityState::FirstBootClone);
    assert!(first_boot.is_clone);
    assert_eq!(
        first_boot.triggered,
        vec![CloneSignal::SmbiosUuidChanged, CloneSignal::SealFlagPresent]
    );

    // Finish re-identification: seal marker removed, new baseline recorded.
    finish_reidentify_signals(&clone, &dir.0).unwrap();
    assert!(!dir.0.join(SEAL_FILE).exists());
    let settled = assess_clone(&clone, &dir.0).unwrap();
    assert_eq!(settled.state, IdentityState::Normal);
    assert!(!settled.is_clone);
}

#[test]
fn multi_signal_fails_closed_when_signals_are_unreadable() {
    let dir = temp("multi-signal-unreadable");
    let template = StaticCloneSignalProvider::new(template_signals());
    record_identity_signals(&template, &dir.0).unwrap();

    let empty = StaticCloneSignalProvider::new(MachineSignals::default());
    let assessed = assess_clone(&empty, &dir.0).unwrap();
    assert!(matches!(assessed.state, IdentityState::Unknown(_)));
    assert!(!assessed.is_clone);
    assert!(!assessed.state.may_enrol());
    assert!(!assessed.state.identity_usable());
    assert!(write_sealed_signals(&empty, &dir.0).is_err());
    assert!(record_identity_signals(&empty, &dir.0).is_err());
}

#[test]
fn registry_clone_signal_provider_reads_all_signals_including_binary_sid() {
    let mut reg = MockRegistry::new();
    reg.set_value(
        Hive::LocalMachine,
        os_keys::CRYPTOGRAPHY,
        "MachineGuid",
        RegistryValue::String(TEMPLATE.to_owned()),
    );
    reg.set_value(
        Hive::LocalMachine,
        os_keys::HARDWARE_CONFIG,
        "LastConfig",
        RegistryValue::String("{ABCDEF01-2345-6789-ABCD-EF0123456789}".to_owned()),
    );
    // Construct a Windows PolAccountDomS-like binary blob: 16-byte header + raw
    // S-1-5-21-100-200-300 SID (24 bytes).
    let mut blob = vec![0x18u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    blob.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 5]);
    blob.extend_from_slice(&21u32.to_le_bytes());
    blob.extend_from_slice(&100u32.to_le_bytes());
    blob.extend_from_slice(&200u32.to_le_bytes());
    blob.extend_from_slice(&300u32.to_le_bytes());
    reg.set_value(
        Hive::LocalMachine,
        os_keys::ACCOUNT_DOMAIN_SID,
        "",
        RegistryValue::Binary(blob),
    );
    reg.set_value(
        Hive::LocalMachine,
        os_keys::NETLOGON_PARAMETERS,
        "ComputerObjectGuid",
        RegistryValue::String("{11112222-3333-4444-5555-666677778888}".to_owned()),
    );

    let provider = RegistryCloneSignalProvider::new(&reg);
    let signals = provider.read_signals();
    assert_eq!(signals.machine_guid.as_deref(), Some(TEMPLATE));
    assert_eq!(
        signals.smbios_uuid.as_deref(),
        Some("abcdef01-2345-6789-abcd-ef0123456789")
    );
    assert_eq!(signals.machine_sid.as_deref(), Some("S-1-5-21-100-200-300"));
    assert_eq!(
        signals.ad_computer_guid.as_deref(),
        Some("11112222-3333-4444-5555-666677778888")
    );
}

#[test]
fn vdi_profile_detects_policy_os_hints_identity_modes_and_clamps_timeout() {
    use palisade_policy::model::{VdiIdentityMode, VdiSettings};
    use std::time::Duration;

    // Default host with no policy and no OS hints -> persistent.
    let empty_reg = MockRegistry::new();
    let provider = RegistryVdiHintProvider::new(&empty_reg, |_| None);
    let profile = detect_vdi_profile(None, &provider);
    assert!(!profile.non_persistent);
    assert!(profile.hints.is_empty());
    assert_eq!(profile.identity_mode, VdiIdentityMode::PerClone);
    assert_eq!(profile.logoff_flush_timeout, DEFAULT_LOGOFF_FLUSH_TIMEOUT);
    assert_eq!(profile.persistent_id, None);

    // OS hints trigger non-persistent detection even without policy.
    let mut reg = MockRegistry::new();
    reg.set_value(
        Hive::LocalMachine,
        os_keys::VHD_BOOT,
        "NativeVhdBoot",
        RegistryValue::Dword(1),
    );
    reg.set_value(
        Hive::LocalMachine,
        os_keys::SVC_RDV_GUEST_AGENT,
        "Start",
        RegistryValue::Dword(2),
    );
    let provider = RegistryVdiHintProvider::new(&reg, |k| {
        (k == VDI_PERSISTENT_ID_ENV).then(|| "pool-vm-042".to_owned())
    });
    let settings = VdiSettings {
        non_persistent: true,
        identity_mode: VdiIdentityMode::ReuseByPersistentId,
        stale_after_hours: 12,
        logoff_flush_timeout_secs: 99, // clamped to 10 s
    };
    let profile = detect_vdi_profile(Some(&settings), &provider);
    assert!(profile.non_persistent);
    assert_eq!(
        profile.hints,
        vec![
            VdiHint::PolicyEnabled,
            VdiHint::DifferencingVhdBoot,
            VdiHint::VdiGuestAgentService,
        ]
    );
    assert_eq!(profile.identity_mode, VdiIdentityMode::ReuseByPersistentId);
    assert_eq!(profile.logoff_flush_timeout, Duration::from_secs(10));
    assert_eq!(profile.persistent_id.as_deref(), Some("pool-vm-042"));

    // Registry persistent ID overrides environment variable.
    reg.set_value(
        Hive::LocalMachine,
        os_keys::AGENT_SETTINGS,
        "VdiPersistentId",
        RegistryValue::String("reg-persistent-7".to_owned()),
    );
    let provider_reg = RegistryVdiHintProvider::new(&reg, |k| {
        (k == VDI_PERSISTENT_ID_ENV).then(|| "env-ignored".to_owned())
    });
    let profile_reg = detect_vdi_profile(Some(&settings), &provider_reg);
    assert_eq!(
        profile_reg.persistent_id.as_deref(),
        Some("reg-persistent-7")
    );

    // ReuseByHostname omits persistent_id.
    let by_host = VdiSettings {
        identity_mode: VdiIdentityMode::ReuseByHostname,
        logoff_flush_timeout_secs: 6,
        ..settings
    };
    let profile_host = detect_vdi_profile(Some(&by_host), &provider_reg);
    assert_eq!(profile_host.identity_mode, VdiIdentityMode::ReuseByHostname);
    assert_eq!(profile_host.logoff_flush_timeout, Duration::from_secs(6));
    assert_eq!(profile_host.persistent_id, None);
}
