//! Comprehensive unit tests for `palisade_driver::release` (#112).

use std::string::String;
use std::vec::Vec;

use palisade_core::driver_abi::{ABI_VERSION, pack_abi_version};

use super::abi::{
    AbiEnforcementAction, AbiMismatchReason, AbiNegotiator, AbiOperatingState, AbiTelemetryKind,
    CompatibilityMode,
};
use super::crash::{
    BUGCHECK_FLAG_ELAM_ACTIVE, BUGCHECK_FLAG_PASS_THROUGH, BUGCHECK_FLAG_UPGRADE_PENDING,
    BUGCHECK_SECONDARY_DATA_GUID, BUGCHECK_SECONDARY_DATA_LEN, BootKillSwitch,
    BootKillSwitchAction, BugCheckParseError, BugCheckSecondaryData, DiagnosticLevel,
    KILL_SWITCH_KEY_PATH, KILL_SWITCH_VALUE_NAME, POOL_TAG_BUGCHECK, POOL_TAG_CONTEXT,
    POOL_TAG_DRIVER, POOL_TAG_ELAM, POOL_TAG_REGISTRY, POOL_TAG_RING, PoolTag, TRACE_KEYWORD_ABI,
    TRACE_KEYWORD_ALL, TRACE_KEYWORD_LIFECYCLE, TRACE_KEYWORD_VERDICT, TraceController,
    lookup_pool_tag,
};
use super::elam::{
    BootDriverClassification, BootDriverInfo, ElamCertEntry, ElamConfig, ElamFallbackReason,
    ElamHashAlgorithm, ElamResourceError, ReportOnlyBootClassifier, SERVICE_PROTECTION_PROPERTY,
    ServiceProtectionProperty, ServiceProtectionResolution, render_elam_resource_rc,
    resolve_service_protection,
};
use super::hvci::{
    ATTESTATION_SIGNED_EKU_OID, CERTIFIED_DRIVER_EKU_OID, CODE_SIGNING_EKU_OID, HvciViolation,
    IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT, IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    IMAGE_SCN_MEM_DISCARDABLE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
    PeImageSummary, PeSectionInfo, PoolTypeKind, SigningChainInfo, SigningRoute, SigningViolation,
    TargetSku, verify_hvci_readiness, verify_signing_chain,
};
use super::inf::{
    ArtifactKind, BuildArtifact, BuildSpecError, DEFAULT_MINIFILTER_ALTITUDE, ElamInfConfig,
    InfError, MinifilterClass, MinifilterInfConfig, REQUIRED_LINKER_FLAGS, ReproducibilityIssue,
    ReproducibleBuildSpec, SbomManifest, ServiceStartType, SymbolDistribution, TargetArch,
    diff_builds, unix_secs_to_ymd,
};
use super::upgrade::{
    AuthorisationScope, DriverUpgradeMachine, InstallMechanism, InstallPlanError, InstallRequest,
    InstallStep, UninstallAuthorisation, UninstallError, UninstallRequest, UninstallStep,
    UpgradeError, UpgradeState, authorise_uninstall, build_install_plan,
};
use super::{DriverVersion, FixedTextBuf};

// ---------------------------------------------------------------------------
// INF, reproducible build spec, SBOM & reproducibility diff tests
// ---------------------------------------------------------------------------

#[test]
fn minifilter_inf_is_deterministic_and_covers_x64_and_arm64() {
    let cfg = MinifilterInfConfig::default();
    let mut first = FixedTextBuf::<8192>::new();
    let mut second = FixedTextBuf::<8192>::new();
    cfg.render(&mut first).unwrap();
    cfg.render(&mut second).unwrap();
    assert!(!first.overflowed());
    assert_eq!(first.as_str(), second.as_str());

    let text = first.as_str();
    assert!(text.contains("Class       = ActivityMonitor"));
    assert!(text.contains("LoadOrderGroup   = \"FSFilter Activity Monitor\""));
    assert!(text.contains("StartType        = 1"));
    assert!(text.contains("[DefaultInstall.NTamd64]"));
    assert!(text.contains("[DefaultInstall.NTarm64]"));
    assert!(text.contains("[DefaultUninstall.NTamd64]"));
    assert!(text.contains("[DefaultUninstall.NTarm64]"));
    assert!(text.contains("DefaultInstance  = \"Palisade Instance\""));
    assert!(text.contains(&std::format!(
        "InstanceAltitude = \"{DEFAULT_MINIFILTER_ALTITUDE}\""
    )));
    assert!(text.contains("DriverVer   = 01/01/2025,0.1.0.0"));
    assert!(!text.contains("SafeBoot\\Minimal"));
}

#[test]
fn minifilter_inf_boot_start_and_av_class_emit_safe_boot_keys() {
    let cfg = MinifilterInfConfig {
        class: MinifilterClass::AntiVirus,
        start_type: ServiceStartType::Boot,
        altitude: "328010.5",
        ..MinifilterInfConfig::default()
    };
    let mut out = String::new();
    cfg.render(&mut out).unwrap();
    assert!(out.contains("Class       = AntiVirus"));
    assert!(out.contains("LoadOrderGroup   = \"FSFilter Anti-Virus\""));
    assert!(out.contains("StartType        = 0"));
    assert!(out.contains("SafeBoot\\Minimal\\%ServiceName%"));
    assert!(out.contains("SafeBoot\\Network\\%ServiceName%"));
    assert!(out.contains("InstanceAltitude = \"328010.5\""));
}

#[test]
fn minifilter_inf_rejects_invalid_altitude_and_arches() {
    for bad_alt in ["", "39999", "430000", "365100.", "abc", "365100.1.2"] {
        let cfg = MinifilterInfConfig {
            altitude: bad_alt,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(cfg.validate(), Err(InfError::InvalidAltitude), "{bad_alt}");
    }
    let no_arch = MinifilterInfConfig {
        architectures: &[],
        ..MinifilterInfConfig::default()
    };
    assert_eq!(no_arch.validate(), Err(InfError::NoTargetArchitectures));

    let dup_arch = MinifilterInfConfig {
        architectures: &[TargetArch::X64, TargetArch::X64],
        ..MinifilterInfConfig::default()
    };
    assert_eq!(dup_arch.validate(), Err(InfError::DuplicateArchitecture));

    let bad_id = MinifilterInfConfig {
        service_name: "Palisade\nInjected",
        ..MinifilterInfConfig::default()
    };
    assert_eq!(bad_id.validate(), Err(InfError::InvalidIdentifier));
}

#[test]
fn elam_inf_uses_boot_start_and_early_launch_group() {
    let cfg = ElamInfConfig::default();
    let mut out = String::new();
    cfg.render(&mut out).unwrap();
    assert!(out.contains("Class       = EarlyLaunchAntimalware"));
    assert!(out.contains("StartType      = 0"));
    assert!(out.contains("LoadOrderGroup = \"Early-Launch\""));
    assert!(out.contains("[DefaultInstall.NTamd64]"));
    assert!(out.contains("[DefaultInstall.NTarm64]"));
}

#[test]
fn unix_epoch_date_conversion_matches_known_dates() {
    assert_eq!(unix_secs_to_ymd(0), (1970, 1, 1));
    assert_eq!(unix_secs_to_ymd(1_709_164_800), (2024, 2, 29)); // leap day
    assert_eq!(unix_secs_to_ymd(1_735_689_600), (2025, 1, 1));
}

#[test]
fn reproducible_build_spec_validates_pins_flags_and_symbols() {
    let good = ReproducibleBuildSpec {
        source_date_epoch: 1_735_689_600,
        wdk_version: "10.0.26100.2454",
        rust_toolchain: "1.94.0",
        wdk_crates_pin: "hand-bound-0.1.0",
        architectures: &[TargetArch::X64, TargetArch::Arm64],
        linker_flags: REQUIRED_LINKER_FLAGS,
        symbols: SymbolDistribution {
            private_symbol_store: "https://symbols.internal.example/palisade",
            public_stripped_store: "https://symbols.palisade.example/public",
            strip_public_pdbs: true,
        },
    };
    assert_eq!(good.validate(), Ok(()));

    let mut missing_epoch = good;
    missing_epoch.source_date_epoch = 0;
    assert_eq!(
        missing_epoch.validate(),
        Err(BuildSpecError::MissingSourceDateEpoch)
    );

    let mut missing_arm64 = good;
    missing_arm64.architectures = &[TargetArch::X64];
    assert_eq!(
        missing_arm64.validate(),
        Err(BuildSpecError::MissingArchitecture(TargetArch::Arm64))
    );

    let mut missing_ic = good;
    missing_ic.linker_flags = &["/guard:cf", "/CETCOMPAT", "/Brepro", "/PDBALTPATH:%_PDB%"];
    assert_eq!(
        missing_ic.validate(),
        Err(BuildSpecError::MissingLinkerFlag("/INTEGRITYCHECK"))
    );

    let mut unstripped = good;
    unstripped.symbols.strip_public_pdbs = false;
    assert_eq!(
        unstripped.validate(),
        Err(BuildSpecError::UnstrippedPublicSymbols)
    );
}

#[test]
fn sbom_manifest_sorts_deterministically_and_reproducibility_diff_detects_drift() {
    let sys_x64 = BuildArtifact {
        path: "x64/palisade.sys",
        arch: Some(TargetArch::X64),
        kind: ArtifactKind::DriverSys,
        size_bytes: 131_072,
        sha256: [0x11; 32],
    };
    let sys_arm64 = BuildArtifact {
        path: "arm64/palisade.sys",
        arch: Some(TargetArch::Arm64),
        kind: ArtifactKind::DriverSys,
        size_bytes: 135_168,
        sha256: [0x22; 32],
    };
    let inf = BuildArtifact {
        path: "palisade.inf",
        arch: None,
        kind: ArtifactKind::Inf,
        size_bytes: 2_048,
        sha256: [0x33; 32],
    };

    // Different input ordering must produce byte-identical SBOM manifests.
    let order_a = [sys_x64, inf, sys_arm64];
    let order_b = [sys_arm64, sys_x64, inf];
    let manifest_a = SbomManifest {
        product: "palisade-driver",
        version: DriverVersion::new(0, 1, 0, 42),
        source_date_epoch: 1_735_689_600,
        wdk_version: "10.0.26100.2454",
        rust_toolchain: "1.94.0",
        artifacts: &order_a,
    };
    let manifest_b = SbomManifest {
        artifacts: &order_b,
        ..manifest_a
    };
    let mut rendered_a = String::new();
    let mut rendered_b = String::new();
    manifest_a.render(&mut rendered_a).unwrap();
    manifest_b.render(&mut rendered_b).unwrap();
    assert_eq!(rendered_a, rendered_b);
    assert!(rendered_a.contains("format=palisade-driver-sbom-v1"));

    // Identical builds (even in different slice order) are reproducible.
    assert!(diff_builds(&order_a, &order_b).is_reproducible());

    // Mutate one hash, one size, drop one file, and add an unexpected file.
    let mut bad_x64 = sys_x64;
    bad_x64.sha256[31] ^= 0xFF;
    let mut bad_inf = inf;
    bad_inf.size_bytes += 4;
    let extra_pdb = BuildArtifact {
        path: "x64/palisade.pdb",
        arch: Some(TargetArch::X64),
        kind: ArtifactKind::PublicStrippedPdb,
        size_bytes: 40_960,
        sha256: [0x44; 32],
    };
    let drifted = [bad_x64, bad_inf, extra_pdb];
    let diff = diff_builds(&order_a, &drifted);
    assert!(!diff.is_reproducible());
    let issues: Vec<_> = diff.issues().collect();
    assert!(issues.contains(&ReproducibilityIssue::HashMismatch {
        path: "x64/palisade.sys",
    }));
    assert!(issues.contains(&ReproducibilityIssue::SizeMismatch {
        path: "palisade.inf",
        first_size: 2_048,
        second_size: 2_052,
    }));
    assert!(issues.contains(&ReproducibilityIssue::MissingInSecond {
        path: "arm64/palisade.sys",
    }));
    assert!(issues.contains(&ReproducibilityIssue::UnexpectedInSecond {
        path: "x64/palisade.pdb",
    }));
}

// ---------------------------------------------------------------------------
// Static HVCI readiness & signing chain / EKU validation tests
// ---------------------------------------------------------------------------

fn clean_pe_sections() -> [PeSectionInfo<'static>; 4] {
    [
        PeSectionInfo {
            name: ".text",
            virtual_address: 0x1000,
            virtual_size: 0x4200,
            raw_size: 0x4400,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        },
        PeSectionInfo {
            name: ".rdata",
            virtual_address: 0x6000,
            virtual_size: 0x1200,
            raw_size: 0x1400,
            characteristics: IMAGE_SCN_MEM_READ,
        },
        PeSectionInfo {
            name: ".data",
            virtual_address: 0x8000,
            virtual_size: 0x0800,
            raw_size: 0x0800,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        },
        PeSectionInfo {
            name: "INIT",
            virtual_address: 0x9000,
            virtual_size: 0x0600,
            raw_size: 0x0600,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_DISCARDABLE,
        },
    ]
}

#[test]
fn hvci_verifier_accepts_compliant_x64_and_arm64_images() {
    let sections = clean_pe_sections();
    let imports = [
        "ExAllocatePool2",
        "FltRegisterFilter",
        "ObRegisterCallbacks",
    ];
    let pool_types = [PoolTypeKind::NonPagedNx, PoolTypeKind::PagedNx];

    let x64 = PeImageSummary {
        arch: TargetArch::X64,
        section_alignment: 0x1000,
        file_alignment: 0x0200,
        dll_characteristics: IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY
            | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | IMAGE_DLLCHARACTERISTICS_GUARD_CF,
        extended_dll_characteristics: IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT,
        sections: &sections,
        imports: &imports,
        pool_types: &pool_types,
    };
    assert!(verify_hvci_readiness(&x64).is_ready());

    // ARM64 does not require x64 CET shadow-stack flag.
    let arm64 = PeImageSummary {
        arch: TargetArch::Arm64,
        extended_dll_characteristics: 0,
        ..x64
    };
    assert!(verify_hvci_readiness(&arm64).is_ready());
}

#[test]
fn hvci_verifier_rejects_rwx_unaligned_executable_pool_and_missing_mitigations() {
    let bad_sections = [
        PeSectionInfo {
            name: ".rwx",
            virtual_address: 0x1000,
            virtual_size: 0x1000,
            raw_size: 0x1000,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        },
        PeSectionInfo {
            name: ".misalign",
            virtual_address: 0x2200,
            virtual_size: 0x0400,
            raw_size: 0x0400,
            characteristics: IMAGE_SCN_MEM_READ,
        },
    ];
    let bad_imports = ["ExAllocatePool", "ExAllocatePoolWithTag"];
    let bad_pools = [PoolTypeKind::NonPagedExecutable];

    let bad = PeImageSummary {
        arch: TargetArch::X64,
        section_alignment: 0x1000,
        file_alignment: 0x0200,
        dll_characteristics: 0,
        extended_dll_characteristics: 0,
        sections: &bad_sections,
        imports: &bad_imports,
        pool_types: &bad_pools,
    };
    let report = verify_hvci_readiness(&bad);
    assert!(!report.is_ready());
    let violations: Vec<_> = report.violations().collect();
    assert!(violations.contains(&HvciViolation::WritableExecutableSection { section: ".rwx" }));
    assert!(
        violations.contains(&HvciViolation::UnalignedSectionAddress {
            section: ".misalign",
            virtual_address: 0x2200,
        })
    );
    assert!(violations.contains(&HvciViolation::MissingIntegrityCheck));
    assert!(violations.contains(&HvciViolation::MissingNxCompat));
    assert!(violations.contains(&HvciViolation::MissingControlFlowGuard));
    assert!(violations.contains(&HvciViolation::MissingCetCompat));
    assert!(
        violations.contains(&HvciViolation::BannedExecutablePoolImport {
            symbol: "ExAllocatePool",
        })
    );
    assert!(
        violations.contains(&HvciViolation::BannedExecutablePoolImport {
            symbol: "ExAllocatePoolWithTag",
        })
    );
    assert!(violations.contains(&HvciViolation::ExecutablePoolTypeUsed));

    // Sub-page section alignment must also fail.
    let subpage = PeImageSummary {
        section_alignment: 0x0200,
        ..bad
    };
    let subpage_violations: Vec<_> = verify_hvci_readiness(&subpage).violations().collect();
    assert!(
        subpage_violations.contains(&HvciViolation::InvalidSectionAlignment { alignment: 0x0200 })
    );
}

#[test]
fn signing_chain_verification_covers_all_four_routes_and_eku_rules() {
    // 1. Lab test-signed works on LabVm, rejected on production.
    let lab = SigningChainInfo {
        route: SigningRoute::LabTestSigned,
        target_sku: TargetSku::LabVm,
        chain_valid: true,
        sha256_file_hash: true,
        sha256_page_hash: true,
        rfc3161_timestamped: false,
        cross_signed: false,
        ekus: &[CODE_SIGNING_EKU_OID],
    };
    assert!(verify_signing_chain(&lab).is_valid());

    let lab_on_prod = SigningChainInfo {
        target_sku: TargetSku::ProductionClient,
        ..lab
    };
    let v: Vec<_> = verify_signing_chain(&lab_on_prod).violations().collect();
    assert!(v.contains(&SigningViolation::LabSignatureNotAllowedInProduction));

    // 2. Release attestation works on ProductionClient, rejected on ProductionServer.
    let attestation = SigningChainInfo {
        route: SigningRoute::ReleaseAttestation,
        target_sku: TargetSku::ProductionClient,
        chain_valid: true,
        sha256_file_hash: true,
        sha256_page_hash: true,
        rfc3161_timestamped: true,
        cross_signed: false,
        ekus: &[CODE_SIGNING_EKU_OID, ATTESTATION_SIGNED_EKU_OID],
    };
    assert!(verify_signing_chain(&attestation).is_valid());

    let attestation_on_server = SigningChainInfo {
        target_sku: TargetSku::ProductionServer,
        ..attestation
    };
    let v: Vec<_> = verify_signing_chain(&attestation_on_server)
        .violations()
        .collect();
    assert!(v.contains(&SigningViolation::AttestationNotSufficientForSku));

    // 3. HLK certified works on Server and StrictCertifiedOnly, rejects missing EKU.
    let hlk = SigningChainInfo {
        route: SigningRoute::HlkCertified,
        target_sku: TargetSku::StrictCertifiedOnly,
        chain_valid: true,
        sha256_file_hash: true,
        sha256_page_hash: true,
        rfc3161_timestamped: true,
        cross_signed: false,
        ekus: &[CODE_SIGNING_EKU_OID, CERTIFIED_DRIVER_EKU_OID],
    };
    assert!(verify_signing_chain(&hlk).is_valid());

    let hlk_missing_eku = SigningChainInfo {
        ekus: &[CODE_SIGNING_EKU_OID],
        ..hlk
    };
    assert!(
        verify_signing_chain(&hlk_missing_eku)
            .violations()
            .any(|x| x == SigningViolation::MissingCertificationEku)
    );

    // 4. Custom kernel signer works on Server/Client, rejected under StrictCertifiedOnly without cert EKU.
    let custom = SigningChainInfo {
        route: SigningRoute::CustomKernelSigner,
        target_sku: TargetSku::ProductionServer,
        chain_valid: true,
        sha256_file_hash: true,
        sha256_page_hash: true,
        rfc3161_timestamped: true,
        cross_signed: false,
        ekus: &[CODE_SIGNING_EKU_OID],
    };
    assert!(verify_signing_chain(&custom).is_valid());

    let custom_strict = SigningChainInfo {
        target_sku: TargetSku::StrictCertifiedOnly,
        ..custom
    };
    assert!(
        verify_signing_chain(&custom_strict)
            .violations()
            .any(|x| x == SigningViolation::CustomSignerRequiresPolicyAllowlist)
    );

    // Legacy cross-signed certificates are always rejected.
    let cross_signed = SigningChainInfo {
        cross_signed: true,
        ..attestation
    };
    assert!(
        verify_signing_chain(&cross_signed)
            .violations()
            .any(|x| x == SigningViolation::LegacyCrossSignedRejected)
    );
}

// ---------------------------------------------------------------------------
// ELAM resource, report-only boot callback & PPL opt-out fallback tests
// ---------------------------------------------------------------------------

#[test]
fn elam_resource_encodes_cert_hashes_and_rejects_invalid_entries() {
    let sha256_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let entries = [ElamCertEntry {
        tbs_hash_hex: sha256_hex,
        algorithm: ElamHashAlgorithm::Sha256,
        eku_oids: &["1.3.6.1.4.1.55555.1.1"],
    }];
    let mut rc = String::new();
    render_elam_resource_rc(&entries, &mut rc).unwrap();
    assert!(rc.contains("MicrosoftElamCertificateInfo MSElamCertInfoID"));
    assert!(rc.contains("1,"));
    assert!(rc.contains("0x800C,"));
    assert!(rc.contains("A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"));
    assert!(rc.contains("L\"1.3.6.1.4.1.55555.1.1\\0\""));

    // Empty list rejected.
    assert_eq!(
        render_elam_resource_rc(&[], &mut String::new()),
        Err(ElamResourceError::EmptyEntries)
    );

    // Code-signing EKU must NOT be placed in the ELAM resource.
    let forbidden_eku = [ElamCertEntry {
        tbs_hash_hex: sha256_hex,
        algorithm: ElamHashAlgorithm::Sha256,
        eku_oids: &[CODE_SIGNING_EKU_OID],
    }];
    assert_eq!(
        render_elam_resource_rc(&forbidden_eku, &mut String::new()),
        Err(ElamResourceError::CodeSigningEkuForbiddenInResource)
    );

    // More than 3 EKUs rejected.
    let too_many_ekus = [ElamCertEntry {
        tbs_hash_hex: sha256_hex,
        algorithm: ElamHashAlgorithm::Sha256,
        eku_oids: &["1.2.1", "1.2.2", "1.2.3", "1.2.4"],
    }];
    assert_eq!(
        render_elam_resource_rc(&too_many_ekus, &mut String::new()),
        Err(ElamResourceError::TooManyEkus)
    );

    // Wrong digest length rejected.
    let bad_hex = [ElamCertEntry {
        tbs_hash_hex: "deadbeef",
        algorithm: ElamHashAlgorithm::Sha256,
        eku_oids: &[],
    }];
    assert_eq!(
        render_elam_resource_rc(&bad_hex, &mut String::new()),
        Err(ElamResourceError::InvalidHashHex)
    );
}

#[test]
fn elam_boot_classifier_is_strictly_report_only_and_never_blocks() {
    let mut classifier = ReportOnlyBootClassifier::new();
    let benign = BootDriverInfo {
        image_name: r"\SystemRoot\System32\drivers\disk.sys",
        registry_path: r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\disk",
        image_hash: [0x10; 32],
        hash_algorithm: ElamHashAlgorithm::Sha256,
        flagged_anomalous: false,
    };
    let anomalous = BootDriverInfo {
        image_name: r"\SystemRoot\System32\drivers\unsigned_boot.sys",
        registry_path: r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\unsigned_boot",
        image_hash: [0xEE; 32],
        hash_algorithm: ElamHashAlgorithm::Sha256,
        flagged_anomalous: true,
    };

    let c1 = classifier.classify(&benign);
    let c2 = classifier.classify(&anomalous);
    assert_eq!(c1, BootDriverClassification::Unknown);
    assert_eq!(c2, BootDriverClassification::Unknown);
    assert!(!c1.blocks_boot_driver());
    assert!(!c2.blocks_boot_driver());
    assert_eq!(classifier.total_observed(), 2);
    assert_eq!(classifier.anomalous_observed(), 1);
    assert_eq!(classifier.observations().count(), 2);
}

#[test]
fn elam_opt_out_property_and_handle_callback_fallback() {
    assert_eq!(
        SERVICE_PROTECTION_PROPERTY,
        "PALISADE_ENABLE_SERVICE_PROTECTION"
    );
    assert_eq!(
        ServiceProtectionProperty::parse(Some("0")),
        Ok(ServiceProtectionProperty::OptedOut)
    );
    assert_eq!(
        ServiceProtectionProperty::parse(Some("1")),
        Ok(ServiceProtectionProperty::Enabled)
    );
    assert_eq!(
        ServiceProtectionProperty::parse(None),
        Ok(ServiceProtectionProperty::Enabled)
    );
    assert!(ServiceProtectionProperty::parse(Some("yes")).is_err());

    let enabled_cfg = ElamConfig {
        elam_feature_enabled: true,
        elam_signature_valid: true,
        has_signer_hashes: true,
    };

    // Active when compiled, signed, configured, and not opted out.
    let active = resolve_service_protection(&enabled_cfg, Some("1"));
    assert_eq!(active, ServiceProtectionResolution::PplAntimalwareLight);
    assert!(active.uses_ppl());
    assert!(active.uses_handle_callbacks());

    // Explicit PALISADE_ENABLE_SERVICE_PROTECTION=0 opts out to handle-callback fallback.
    let opted_out = resolve_service_protection(&enabled_cfg, Some("0"));
    assert_eq!(
        opted_out,
        ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::InstallOptOut,
        }
    );
    assert!(!opted_out.uses_ppl());
    assert!(opted_out.uses_handle_callbacks());

    // Disabled ELAM feature falls back to handle-callback protection.
    let disabled_cfg = ElamConfig::default();
    assert_eq!(
        resolve_service_protection(&disabled_cfg, None),
        ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::ElamFeatureDisabled,
        }
    );

    // Unsigned ELAM falls back to handle-callback protection.
    let unsigned_cfg = ElamConfig {
        elam_signature_valid: false,
        ..enabled_cfg
    };
    assert_eq!(
        resolve_service_protection(&unsigned_cfg, None),
        ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::ElamNotSigned,
        }
    );

    // Invalid property value fails safe to handle-callback fallback.
    assert_eq!(
        resolve_service_protection(&enabled_cfg, Some("bogus")),
        ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::InvalidPropertyValue,
        }
    );
}

// ---------------------------------------------------------------------------
// ABI N-1 negotiation & fail-safe pass-through tests
// ---------------------------------------------------------------------------

#[test]
fn abi_negotiation_supports_n_minus_one_and_enters_pass_through_on_mismatch() {
    let driver_v = pack_abi_version(1, 3);
    let mut neg = AbiNegotiator::new(driver_v);
    assert_eq!(neg.state(), AbiOperatingState::AwaitingHandshake);
    assert_eq!(neg.enforcement_action(), AbiEnforcementAction::Unconnected);

    // Exact match (1.3 -> 1.3) enforces.
    let r1 = neg.negotiate(pack_abi_version(1, 3));
    assert!(r1.driver_stays_loaded);
    assert_eq!(
        r1.state,
        AbiOperatingState::Enforcing {
            agent_version: pack_abi_version(1, 3),
            mode: CompatibilityMode::ExactMatch,
        }
    );
    assert_eq!(r1.event.kind, AbiTelemetryKind::HandshakeExactMatch);
    assert_eq!(
        neg.enforcement_action(),
        AbiEnforcementAction::EnforceWithAgent
    );

    // N-1 minor (1.2 with driver 1.3) enforces.
    let r2 = neg.negotiate(pack_abi_version(1, 2));
    assert!(r2.driver_stays_loaded);
    assert_eq!(
        r2.state,
        AbiOperatingState::Enforcing {
            agent_version: pack_abi_version(1, 2),
            mode: CompatibilityMode::NMinusOne,
        }
    );
    assert_eq!(r2.event.kind, AbiTelemetryKind::HandshakeNMinusOne);

    // N-2 minor (1.1 with driver 1.3) stays loaded in fail-safe pass-through.
    let r3 = neg.negotiate(pack_abi_version(1, 1));
    assert!(r3.driver_stays_loaded);
    assert!(neg.is_pass_through());
    assert_eq!(
        r3.event.kind,
        AbiTelemetryKind::MismatchEnteredPassThrough(AbiMismatchReason::MinorTooOld {
            driver_minor: 3,
            agent_minor: 1,
        })
    );
    assert_eq!(
        neg.enforcement_action(),
        AbiEnforcementAction::FailSafePassThrough
    );
    assert_eq!(neg.counters().passthrough_allows, 1);

    // Newer minor (1.4 with driver 1.3) stays loaded in fail-safe pass-through.
    let r4 = neg.negotiate(pack_abi_version(1, 4));
    assert!(r4.driver_stays_loaded);
    assert_eq!(
        r4.event.kind,
        AbiTelemetryKind::MismatchEnteredPassThrough(AbiMismatchReason::MinorTooNew {
            driver_minor: 3,
            agent_minor: 4,
        })
    );

    // Major mismatch (2.0 with driver 1.3) stays loaded in fail-safe pass-through.
    let r5 = neg.negotiate(pack_abi_version(2, 0));
    assert!(r5.driver_stays_loaded);
    assert!(neg.is_pass_through());
    assert_eq!(
        r5.event.kind,
        AbiTelemetryKind::MismatchEnteredPassThrough(AbiMismatchReason::MajorMismatch {
            driver_major: 1,
            agent_major: 2,
        })
    );
    assert_eq!(
        neg.enforcement_action(),
        AbiEnforcementAction::FailSafePassThrough
    );

    // Agent upgrades to 1.3 and reconnects -> automatically recovers to enforcing.
    let r6 = neg.negotiate(pack_abi_version(1, 3));
    assert!(r6.driver_stays_loaded);
    assert!(!neg.is_pass_through());
    assert_eq!(
        r6.event.kind,
        AbiTelemetryKind::RecoveredAfterUpgrade(CompatibilityMode::ExactMatch)
    );
    assert_eq!(neg.counters().recoveries_after_upgrade, 1);
    assert_eq!(neg.counters().major_mismatches, 1);
    assert_eq!(neg.counters().minor_mismatches, 2);
    assert_eq!(neg.buffered_event_count(), 6);
    assert_eq!(neg.last_event().map(|e| e.sequence), Some(6));
}

// ---------------------------------------------------------------------------
// Crash triage, pool tags, bugcheck secondary data, tracing & WinRE kill switch
// ---------------------------------------------------------------------------

#[test]
fn pool_tag_registry_contains_plsd_and_plsc_with_unique_printable_tags() {
    assert_eq!(POOL_TAG_DRIVER.as_str(), "PlsD");
    assert_eq!(POOL_TAG_CONTEXT.as_str(), "PlsC");
    assert_eq!(POOL_TAG_DRIVER.as_u32_le(), u32::from_le_bytes(*b"PlsD"));
    assert!(lookup_pool_tag(POOL_TAG_DRIVER).is_some());
    assert!(lookup_pool_tag(POOL_TAG_CONTEXT).is_some());
    assert!(lookup_pool_tag(POOL_TAG_RING).is_some());
    assert!(lookup_pool_tag(POOL_TAG_ELAM).is_some());
    assert!(lookup_pool_tag(POOL_TAG_BUGCHECK).is_some());
    assert!(lookup_pool_tag(PoolTag::new(*b"XXXX")).is_none());

    for (i, entry) in POOL_TAG_REGISTRY.iter().enumerate() {
        assert!(entry.tag.is_printable_ascii());
        assert!(entry.tag.as_str().starts_with("Pls"));
        assert!(!entry.subsystem.is_empty());
        assert!(!entry.description.is_empty());
        for other in &POOL_TAG_REGISTRY[i + 1..] {
            assert_ne!(entry.tag, other.tag, "duplicate pool tag");
        }
    }
}

#[test]
fn bugcheck_secondary_data_round_trips_and_detects_corruption() {
    let mut data = BugCheckSecondaryData::new(DriverVersion::new(1, 2, 3, 45), ABI_VERSION, 99, 17);
    data.flags =
        BUGCHECK_FLAG_PASS_THROUGH | BUGCHECK_FLAG_ELAM_ACTIVE | BUGCHECK_FLAG_UPGRADE_PENDING;
    data.active_process_contexts = 412;
    data.ring_dropped_events = 3;
    assert_eq!(data.tag_guid, BUGCHECK_SECONDARY_DATA_GUID);

    let encoded = data.to_bytes();
    assert_eq!(encoded.len(), BUGCHECK_SECONDARY_DATA_LEN);
    let decoded = BugCheckSecondaryData::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, data);

    // Format `!analyze` summary.
    let mut summary = String::new();
    decoded.format_analyze_summary(&mut summary).unwrap();
    assert!(summary.contains("DriverVersion    : 1.2.3.45"));
    assert!(summary.contains("PolicyGeneration : 99"));
    assert!(summary.contains("InFlightRequests : 17"));
    assert!(summary.contains("ProcessContexts  : 412"));

    // Wrong length rejected.
    assert_eq!(
        BugCheckSecondaryData::from_bytes(&encoded[..32]),
        Err(BugCheckParseError::InvalidLength { actual: 32 })
    );

    // Bad magic rejected.
    let mut bad_magic = encoded;
    bad_magic[0] = b'X';
    assert_eq!(
        BugCheckSecondaryData::from_bytes(&bad_magic),
        Err(BugCheckParseError::BadMagic)
    );

    // Unsupported version rejected.
    let mut bad_ver = encoded;
    bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
    assert_eq!(
        BugCheckSecondaryData::from_bytes(&bad_ver),
        Err(BugCheckParseError::UnsupportedVersion { version: 99 })
    );

    // Bit flip in payload caught by CRC-32 checksum.
    let mut corrupted = encoded;
    corrupted[24] ^= 0x01;
    assert!(matches!(
        BugCheckSecondaryData::from_bytes(&corrupted),
        Err(BugCheckParseError::ChecksumMismatch { .. })
    ));
}

#[test]
fn trace_controller_respects_agent_diagnostic_levels_and_keywords() {
    let mut ctrl = TraceController::new();
    // Inactive until enabled by the agent.
    assert!(!ctrl.should_emit(DiagnosticLevel::Error, TRACE_KEYWORD_LIFECYCLE));

    ctrl.configure(
        DiagnosticLevel::Info,
        TRACE_KEYWORD_LIFECYCLE | TRACE_KEYWORD_ABI,
    );
    assert!(ctrl.should_emit(DiagnosticLevel::Error, TRACE_KEYWORD_LIFECYCLE));
    assert!(ctrl.should_emit(DiagnosticLevel::Info, TRACE_KEYWORD_ABI));
    assert!(!ctrl.should_emit(DiagnosticLevel::Debug, TRACE_KEYWORD_ABI));
    assert!(!ctrl.should_emit(DiagnosticLevel::Error, TRACE_KEYWORD_VERDICT));

    ctrl.configure(DiagnosticLevel::Off, TRACE_KEYWORD_ALL);
    assert!(!ctrl.should_emit(DiagnosticLevel::Error, TRACE_KEYWORD_LIFECYCLE));
    assert_eq!(DiagnosticLevel::from_u8(5), Some(DiagnosticLevel::Trace));
    assert_eq!(DiagnosticLevel::from_u8(6), None);
}

#[test]
fn winre_boot_kill_switch_reads_once_at_boot_and_latches() {
    assert!(KILL_SWITCH_KEY_PATH.ends_with(r"Services\PalisadeDriver\Parameters"));
    assert_eq!(KILL_SWITCH_VALUE_NAME, "Disabled");

    // Absent or 0 loads normally, and subsequent runtime flips cannot disable it.
    let mut normal = BootKillSwitch::new();
    assert_eq!(normal.latched_action(), None);
    assert_eq!(
        normal.evaluate_at_boot(Some(0)),
        BootKillSwitchAction::LoadNormal
    );
    assert_eq!(
        normal.evaluate_at_boot(Some(1)),
        BootKillSwitchAction::LoadNormal
    );

    // Non-zero value set from WinRE aborts driver load cleanly.
    let mut disabled = BootKillSwitch::new();
    assert_eq!(
        disabled.evaluate_at_boot(Some(1)),
        BootKillSwitchAction::AbortLoadKillSwitchActive { raw_value: 1 }
    );
    assert_eq!(
        disabled.evaluate_at_boot(Some(0)),
        BootKillSwitchAction::AbortLoadKillSwitchActive { raw_value: 1 }
    );
}

// ---------------------------------------------------------------------------
// Staged install, reboot-swap upgrade & E18 authorised-code uninstall tests
// ---------------------------------------------------------------------------

#[test]
fn install_plan_validates_arch_hvci_signature_and_orders_steps() {
    let base = InstallRequest {
        host_arch: TargetArch::X64,
        package_arch: TargetArch::X64,
        target_sku: TargetSku::ProductionClient,
        signing_route: SigningRoute::ReleaseAttestation,
        hvci_verified: true,
        signature_verified: true,
        start_type: ServiceStartType::Boot,
        mechanism: InstallMechanism::SetupCopyOemInf,
        include_elam: true,
    };
    let plan = build_install_plan(&base).unwrap();
    let steps: Vec<_> = plan.steps().collect();
    assert!(plan.reboot_required());
    assert_eq!(steps.first(), Some(&InstallStep::VerifySignatureAndHvci));
    assert!(steps.contains(&InstallStep::ConfigureSafeBootKeys));
    assert!(steps.contains(&InstallStep::InstallOptionalElam));
    assert_eq!(steps.last(), Some(&InstallStep::VerifyAgentAbiHandshake));

    // Architecture mismatch rejected.
    let arch_err = InstallRequest {
        package_arch: TargetArch::Arm64,
        ..base
    };
    assert_eq!(
        build_install_plan(&arch_err),
        Err(InstallPlanError::ArchitectureMismatch {
            host: TargetArch::X64,
            package: TargetArch::Arm64,
        })
    );

    // Lab test-signed driver rejected on production SKU.
    let lab_prod = InstallRequest {
        signing_route: SigningRoute::LabTestSigned,
        ..base
    };
    assert_eq!(
        build_install_plan(&lab_prod),
        Err(InstallPlanError::LabDriverRefusedOnProductionSku)
    );
}

#[test]
fn upgrade_state_machine_enforces_old_driver_and_reports_old_version_until_reboot() {
    let v1 = DriverVersion::new(1, 0, 0, 10);
    let v2 = DriverVersion::new(1, 1, 0, 20);
    let mut machine = DriverUpgradeMachine::new(v1);

    // Unverified candidate refused.
    assert_eq!(
        machine.stage_upgrade(v2, [0xAA; 32], false, true),
        Err(UpgradeError::UnverifiedCandidate)
    );
    // Same version refused.
    assert_eq!(
        machine.stage_upgrade(v1, [0xAA; 32], true, true),
        Err(UpgradeError::AlreadyAtVersion)
    );

    // Stage v2: old driver v1 MUST keep enforcing and reporting v1 until reboot.
    machine.stage_upgrade(v2, [0xAA; 32], true, true).unwrap();
    assert!(machine.reboot_required());
    assert_eq!(machine.enforcing_version(), v1);
    assert_eq!(machine.reported_version(), v1);
    assert_eq!(machine.staged_version(), Some(v2));

    // Reboot completion without scheduling swap fails.
    assert_eq!(
        machine.on_reboot_complete(v2, [0xAA; 32]),
        Err(UpgradeError::SwapNotScheduled)
    );

    // Schedule boot swap; still enforcing & reporting v1 before reboot.
    machine.schedule_boot_swap().unwrap();
    assert_eq!(machine.enforcing_version(), v1);
    assert_eq!(machine.reported_version(), v1);

    // After reboot with matching SHA-256, v2 becomes enforcing & reported.
    let final_state = machine.on_reboot_complete(v2, [0xAA; 32]).unwrap();
    assert_eq!(
        final_state,
        UpgradeState::CompletedAfterReboot {
            running: v2,
            previous: v1,
        }
    );
    assert!(!machine.reboot_required());
    assert_eq!(machine.enforcing_version(), v2);
    assert_eq!(machine.reported_version(), v2);
    assert_eq!(machine.staged_version(), None);

    // Downgrade rejected by default, allowed when explicitly authorised, and rollback tracked.
    assert_eq!(
        machine.stage_upgrade(v1, [0xBB; 32], true, true),
        Err(UpgradeError::DowngradeNotAllowed)
    );
    machine.set_allow_downgrade(true);
    machine.stage_upgrade(v1, [0xBB; 32], true, true).unwrap();
    machine.schedule_boot_swap().unwrap();
    // Simulate reboot where swap failed and v2 booted again -> RolledBack.
    let rolled = machine.on_reboot_complete(v2, [0xAA; 32]).unwrap();
    assert_eq!(
        rolled,
        UpgradeState::RolledBack {
            running: v2,
            failed_target: v1,
        }
    );
}

#[test]
fn controlled_e18_uninstall_requires_valid_single_use_authorisation_code() {
    let secret_digest = [0x5A; 32];
    let wrong_digest = [0xA5; 32];

    let mut wrong_scope = UninstallAuthorisation::new(
        secret_digest,
        AuthorisationScope::ServiceStop,
        2_000_000_000,
    );
    let req = UninstallRequest {
        presented_code_digest: secret_digest,
        now_epoch_secs: 1_900_000_000,
        ppl_active: true,
        elam_installed: true,
    };
    assert_eq!(
        authorise_uninstall(&mut wrong_scope, &req),
        Err(UninstallError::WrongScope)
    );

    let mut auth = UninstallAuthorisation::new(
        secret_digest,
        AuthorisationScope::DriverUninstall,
        2_000_000_000,
    );

    // Wrong code rejected without consuming token.
    let bad_code = UninstallRequest {
        presented_code_digest: wrong_digest,
        ..req
    };
    assert_eq!(
        authorise_uninstall(&mut auth, &bad_code),
        Err(UninstallError::InvalidAuthorisationCode)
    );
    assert!(!auth.is_consumed());

    // Expired code rejected without consuming token.
    let expired = UninstallRequest {
        now_epoch_secs: 2_000_000_001,
        ..req
    };
    assert_eq!(
        authorise_uninstall(&mut auth, &expired),
        Err(UninstallError::CodeExpired)
    );
    assert!(!auth.is_consumed());

    // Valid code succeeds, consumes token, clears PPL first and removes ELAM after service removal.
    let plan = authorise_uninstall(&mut auth, &req).unwrap();
    assert!(auth.is_consumed());
    assert!(plan.reboot_required());
    let steps: Vec<_> = plan.steps().collect();
    let pos = |step: UninstallStep| steps.iter().position(|s| *s == step).unwrap();
    assert!(
        pos(UninstallStep::ClearServiceLaunchProtection) < pos(UninstallStep::StopAgentService)
    );
    assert!(pos(UninstallStep::DeleteDriverService) < pos(UninstallStep::RemoveElamDriver));
    assert_eq!(steps.last(), Some(&UninstallStep::EmitUninstallAuditEvent));

    // Replaying the consumed code is refused.
    assert_eq!(
        authorise_uninstall(&mut auth, &req),
        Err(UninstallError::CodeAlreadyConsumed)
    );
}

#[test]
fn inf_rejects_injection_traversal_sbom_newlines_and_duplicate_diff_paths() {
    for bad in [
        "[Injected]",
        "a]b",
        "evil.sys,src.sys,2",
        "foo=bar",
        "%13%evil.sys",
        r"..\evil.sys",
        "sub/evil.sys",
        "foo..bar.sys",
        "evil\x7f.sys",
        ".hidden.sys",
        "-flag.sys",
    ] {
        let cfg_bin = MinifilterInfConfig {
            binary_name: bad,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(
            cfg_bin.validate(),
            Err(InfError::InvalidIdentifier),
            "binary {bad:?}"
        );

        let cfg_svc = MinifilterInfConfig {
            service_name: bad,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(
            cfg_svc.validate(),
            Err(InfError::InvalidIdentifier),
            "service {bad:?}"
        );

        let cfg_cat = MinifilterInfConfig {
            catalog_file: bad,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(
            cfg_cat.validate(),
            Err(InfError::InvalidIdentifier),
            "catalog {bad:?}"
        );

        let elam = ElamInfConfig {
            binary_name: bad,
            ..ElamInfConfig::default()
        };
        assert_eq!(
            elam.validate(),
            Err(InfError::InvalidIdentifier),
            "elam {bad:?}"
        );
    }

    for bad_display in [
        "[Section]",
        "A]B",
        "A,B",
        "A=B",
        "%ServiceName%",
        r"Foo\Bar",
        "Foo/Bar",
        "Foo..Bar",
        "Foo\x7fBar",
    ] {
        let cfg_prov = MinifilterInfConfig {
            provider: bad_display,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(
            cfg_prov.validate(),
            Err(InfError::InvalidIdentifier),
            "provider {bad_display:?}"
        );

        let cfg_inst = MinifilterInfConfig {
            default_instance: bad_display,
            ..MinifilterInfConfig::default()
        };
        assert_eq!(
            cfg_inst.validate(),
            Err(InfError::InvalidIdentifier),
            "instance {bad_display:?}"
        );
    }

    // SBOM manifest rejects CR/LF in metadata and artifact paths.
    let good_art = BuildArtifact {
        path: "x64/palisade.sys",
        arch: Some(TargetArch::X64),
        kind: ArtifactKind::DriverSys,
        size_bytes: 4096,
        sha256: [0x11; 32],
    };
    let bad_art = BuildArtifact {
        path: "x64/palisade.sys\nartifact fake",
        ..good_art
    };
    for bad_manifest in [
        SbomManifest {
            product: "palisade\nfake=1",
            version: DriverVersion::new(1, 0, 0, 0),
            source_date_epoch: 1_735_689_600,
            wdk_version: "10.0.26100.2454",
            rust_toolchain: "1.94.0",
            artifacts: &[good_art],
        },
        SbomManifest {
            product: "palisade-driver",
            version: DriverVersion::new(1, 0, 0, 0),
            source_date_epoch: 1_735_689_600,
            wdk_version: "10.0\r\ninjected",
            rust_toolchain: "1.94.0",
            artifacts: &[good_art],
        },
        SbomManifest {
            product: "palisade-driver",
            version: DriverVersion::new(1, 0, 0, 0),
            source_date_epoch: 1_735_689_600,
            wdk_version: "10.0.26100.2454",
            rust_toolchain: "1.94.0",
            artifacts: &[bad_art],
        },
    ] {
        let mut out = String::new();
        assert!(bad_manifest.render(&mut out).is_err());
        assert!(out.is_empty());
    }

    // diff_builds detects duplicate paths even when the first occurrence matches.
    let mut tampered_dup = good_art;
    tampered_dup.sha256 = [0xEE; 32];
    let first = [good_art];
    let second_with_dup = [good_art, tampered_dup];
    let diff = diff_builds(&first, &second_with_dup);
    assert!(!diff.is_reproducible());
    let issues: Vec<_> = diff.issues().collect();
    assert!(issues.contains(&ReproducibilityIssue::DuplicatePath {
        path: "x64/palisade.sys",
    }));
    assert!(issues.contains(&ReproducibilityIssue::HashMismatch {
        path: "x64/palisade.sys",
    }));

    let first_with_dup = [good_art, good_art];
    let diff_first_dup = diff_builds(&first_with_dup, &first);
    assert!(!diff_first_dup.is_reproducible());
    assert!(diff_first_dup.issues().any(|i| i
        == ReproducibilityIssue::DuplicatePath {
            path: "x64/palisade.sys"
        }));
}

#[test]
fn upgrade_machine_verifies_sha256_rejects_zero_digest_and_enforces_monotonic_floor() {
    let v0 = DriverVersion::new(0, 9, 0, 0);
    let v0_5 = DriverVersion::new(0, 9, 5, 0);
    let v1 = DriverVersion::new(1, 0, 0, 0);
    let v2 = DriverVersion::new(2, 0, 0, 0);

    let mut m = DriverUpgradeMachine::new(v1);
    assert_eq!(m.min_allowed_version(), v1);

    // All-zero SHA-256 rejected.
    assert_eq!(
        m.stage_upgrade(v2, [0u8; 32], true, true),
        Err(UpgradeError::InvalidDigest)
    );

    // TOCTOU swap: same version v2 boots, but with a different SHA-256 -> TamperingDetected.
    m.stage_upgrade(v2, [0xAA; 32], true, true).unwrap();
    m.schedule_boot_swap().unwrap();
    let tampered = m.on_reboot_complete(v2, [0xBB; 32]).unwrap();
    assert_eq!(
        tampered,
        UpgradeState::TamperingDetected {
            booted: v2,
            expected_previous: v1,
            staged_target: v2,
        }
    );

    // Unexpected downgrade boot: v0 boots instead of v1 or v2 -> TamperingDetected,
    // and monotonic min_allowed_version stays at v1 so staging v0_5 (< v1) is blocked.
    let mut m2 = DriverUpgradeMachine::new(v1);
    m2.stage_upgrade(v2, [0xCC; 32], true, true).unwrap();
    m2.schedule_boot_swap().unwrap();
    let downgrade_tamper = m2.on_reboot_complete(v0, [0xDD; 32]).unwrap();
    assert_eq!(
        downgrade_tamper,
        UpgradeState::TamperingDetected {
            booted: v0,
            expected_previous: v1,
            staged_target: v2,
        }
    );
    assert_eq!(m2.min_allowed_version(), v1);
    assert_eq!(
        m2.stage_upgrade(v0_5, [0xEE; 32], true, true),
        Err(UpgradeError::DowngradeNotAllowed)
    );
    // Recovering to >= min_allowed_version (v1 or v2) still succeeds.
    assert!(m2.stage_upgrade(v2, [0xCC; 32], true, true).is_ok());
}

#[test]
fn hvci_verifier_rejects_zero_va_overflow_and_overlapping_sections() {
    let imports = ["ExAllocatePool2"];
    let pools = [PoolTypeKind::NonPagedNx];
    let base = PeImageSummary {
        arch: TargetArch::X64,
        section_alignment: 0x1000,
        file_alignment: 0x0200,
        dll_characteristics: IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY
            | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
            | IMAGE_DLLCHARACTERISTICS_GUARD_CF,
        extended_dll_characteristics: IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT,
        sections: &[],
        imports: &imports,
        pool_types: &pools,
    };

    // Overlapping RX .text [0x1000, 0x3000) and RW .data [0x2000, 0x3000).
    let overlapping = [
        PeSectionInfo {
            name: ".text",
            virtual_address: 0x1000,
            virtual_size: 0x2000,
            raw_size: 0x2000,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        },
        PeSectionInfo {
            name: ".data",
            virtual_address: 0x2000,
            virtual_size: 0x1000,
            raw_size: 0x1000,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        },
    ];
    let overlap_img = PeImageSummary {
        sections: &overlapping,
        ..base
    };
    let overlap_report = verify_hvci_readiness(&overlap_img);
    assert!(!overlap_report.is_ready());
    let overlap_v: Vec<_> = overlap_report.violations().collect();
    assert!(overlap_v.contains(&HvciViolation::OverlappingSections {
        first: ".text",
        second: ".data",
    }));

    // Zero virtual_address and 32-bit RVA overflow are both rejected.
    let zero_and_overflow = [
        PeSectionInfo {
            name: ".zero",
            virtual_address: 0,
            virtual_size: 0x1000,
            raw_size: 0x1000,
            characteristics: IMAGE_SCN_MEM_READ,
        },
        PeSectionInfo {
            name: ".wrap",
            virtual_address: 0xFFFF_F000,
            virtual_size: 0x2000,
            raw_size: 0x2000,
            characteristics: IMAGE_SCN_MEM_READ,
        },
    ];
    let zo_img = PeImageSummary {
        sections: &zero_and_overflow,
        ..base
    };
    let zo_report = verify_hvci_readiness(&zo_img);
    assert!(!zo_report.is_ready());
    let zo_v: Vec<_> = zo_report.violations().collect();
    assert!(zo_v.contains(&HvciViolation::ZeroSectionAddress { section: ".zero" }));
    assert!(zo_v.contains(&HvciViolation::SectionAddressOverflow { section: ".wrap" }));
}
