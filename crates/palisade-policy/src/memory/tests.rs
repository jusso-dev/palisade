use std::collections::{BTreeMap, BTreeSet};

use super::bypass::{BypassError, BypassOrigin, MAX_TRIAGE_BYPASS_SECS};
use super::events::{OsMitigationAudit, TerminationReason, map_os_audit};
use super::flags::{
    self, BOTTOM_UP_ASLR_ALWAYS_ON, CONTROL_FLOW_GUARD_ALWAYS_ON, DEP_ENABLE,
    FORCE_RELOCATE_IMAGES_ALWAYS_ON, FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS,
    HIGH_ENTROPY_ASLR_ALWAYS_ON, IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON, IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    PROHIBIT_DYNAMIC_CODE_ALWAYS_ON, SIGNED_IMAGES_OS_OR_STORE, audit_bits,
};
use super::plan::relocation_exemption;
use super::*;
use crate::exceptions::{ExceptionKind, ExceptionRegister, RelaxationKind};
use crate::model::Timestamp;

const NOW: Timestamp = Timestamp(1_800_000_000);
const DAY: i64 = 86_400;
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn image(path: &str) -> ImageRef {
    ImageRef::path(path)
}

fn signed(path: &str, publisher: &str, product: &str) -> ImageRef {
    ImageRef {
        path: path.into(),
        sha256: None,
        publisher: Some(publisher.into()),
        product: Some(product.into()),
    }
}

fn target(img: ImageRef) -> ProcessTarget {
    ProcessTarget {
        image: img,
        ..ProcessTarget::default()
    }
}

fn settings(modes: &[(MemoryFeature, FeatureMode)]) -> MemoryProtectionSettings {
    MemoryProtectionSettings {
        features: modes.iter().copied().collect(),
        ..MemoryProtectionSettings::default()
    }
}

fn bypass(features: &[MemoryFeature], process: ImageMatcher) -> MemoryBypass {
    MemoryBypass {
        id: "byp-1".into(),
        process,
        features: features.iter().copied().collect(),
        include_children: false,
        libraries: Vec::new(),
        justification: "legacy line-of-business app".into(),
        requested_by: "alice".into(),
        approved_by: vec!["bob".into()],
        origin: BypassOrigin::Administrator,
        created_at: NOW,
        expires_at: Timestamp(NOW.0 + 7 * DAY),
    }
}

fn by_hash(h: &str) -> ImageMatcher {
    ImageMatcher::Sha256 { digest: h.into() }
}

// ---------------------------------------------------------------------------
// Flag mapping
// ---------------------------------------------------------------------------

#[test]
fn flag_mapping_matches_the_os_layout() {
    let enforce = |f| match flags::mechanism(f) {
        Mechanism::OsMitigation { enforce, .. } => enforce.policy1,
        _ => panic!("{f} is not an OS mitigation"),
    };
    assert_eq!(enforce(MemoryFeature::NxEnforce), 0x1);
    assert_eq!(enforce(MemoryFeature::ForceRelocateImages), 0x300);
    assert_eq!(enforce(MemoryFeature::BottomUpRandomisation), 0x1_0000);
    assert_eq!(enforce(MemoryFeature::HighEntropy), 0x10_0000);
    assert_eq!(enforce(MemoryFeature::DynamicCodeProhibit), 0x10_0000_0000);
    assert_eq!(enforce(MemoryFeature::ControlFlowGuard), 0x100_0000_0000);
    assert_eq!(enforce(MemoryFeature::SignedImagesOnly), 0x3000_0000_0000);
    assert_eq!(
        enforce(MemoryFeature::BlockRemoteImages),
        0x10_0000_0000_0000
    );
    assert_eq!(
        enforce(MemoryFeature::BlockLowIntegrityImages),
        0x100_0000_0000_0000
    );
    assert_eq!(
        flags::mechanism(MemoryFeature::ChildProcessBlock),
        Mechanism::ChildProcessAttribute
    );
    for f in [
        MemoryFeature::ShellcodeApiGuard,
        MemoryFeature::ImageHijackDetect,
        MemoryFeature::KillOnBan,
    ] {
        assert_eq!(flags::mechanism(f), Mechanism::Driver);
        assert!(f.needs_driver());
    }
    assert!(MemoryFeature::ChildProcessBlock.needs_driver());
    assert!(!MemoryFeature::NxEnforce.needs_driver());
}

#[test]
fn every_os_mitigation_field_is_distinct() {
    let mut seen = 0u64;
    for f in MemoryFeature::ALL {
        if let Mechanism::OsMitigation { enforce, audit } = flags::mechanism(f) {
            let shift = enforce.policy1.trailing_zeros() / 4 * 4;
            let field = if shift == 0 { 0x1 } else { 0xF << shift };
            assert_eq!(seen & field, 0, "{f} shares a field");
            seen |= field;
            if let Some(a) = audit {
                assert_eq!(a.policy1, audit_bits(enforce.policy1));
                assert!(flags::field_on(
                    MitigationMask::from_policy1(enforce.policy1),
                    enforce
                ));
            }
        }
    }
}

#[test]
fn audit_bits_set_one_per_field() {
    assert_eq!(audit_bits(0), 0);
    assert_eq!(audit_bits(DEP_ENABLE), 0x1);
    assert_eq!(audit_bits(FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS), 0x100);
    assert_eq!(
        audit_bits(SIGNED_IMAGES_OS_OR_STORE | PROHIBIT_DYNAMIC_CODE_ALWAYS_ON),
        (0x1 << 44) | (0x1 << 36)
    );
}

#[test]
fn field_on_reads_values_not_bits() {
    let reloc = MitigationMask::from_policy1(FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS);
    // Always on, and on with relocations required, both count.
    assert!(flags::field_on(
        MitigationMask::from_policy1(FORCE_RELOCATE_IMAGES_ALWAYS_ON),
        reloc
    ));
    assert!(flags::field_on(reloc, reloc));
    // Always off (2) and defer (0) do not.
    assert!(!flags::field_on(
        MitigationMask::from_policy1(0x2 << 8),
        reloc
    ));
    assert!(!flags::field_on(MitigationMask::EMPTY, reloc));
    // The lowest field holds flags.
    let dep = MitigationMask::from_policy1(DEP_ENABLE);
    assert!(flags::field_on(MitigationMask::from_policy1(0x3), dep));
    assert!(!flags::field_on(MitigationMask::from_policy1(0x2), dep));
    // An empty request is trivially satisfied.
    assert!(flags::field_on(
        MitigationMask::EMPTY,
        MitigationMask::EMPTY
    ));
}

#[test]
fn registry_bytes_round_trip() {
    let m = MitigationMask {
        policy1: DEP_ENABLE | BOTTOM_UP_ASLR_ALWAYS_ON | CONTROL_FLOW_GUARD_ALWAYS_ON,
        policy2: 0x10,
    };
    let bytes = m.to_registry_bytes();
    assert_eq!(bytes[0], 0x01);
    assert_eq!(bytes[2], 0x01);
    assert_eq!(bytes[8], 0x10);
    assert_eq!(MitigationMask::from_registry_bytes(&bytes), Some(m));
    assert_eq!(
        MitigationMask::from_registry_bytes(&bytes[..8]),
        Some(MitigationMask::from_policy1(m.policy1))
    );
    let mut long = bytes.to_vec();
    long.extend_from_slice(&[0xFF; 8]);
    assert_eq!(MitigationMask::from_registry_bytes(&long), Some(m));
    assert_eq!(MitigationMask::from_registry_bytes(&[1, 2, 3]), None);
    assert_eq!(MitigationMask::from_registry_bytes(&[]), None);
    assert!(m.contains(MitigationMask::from_policy1(DEP_ENABLE)));
    assert!(!MitigationMask::EMPTY.contains(m));
    assert_eq!(m.to_string(), "0x0000010000010001:0x0000000000000010");
}

#[test]
fn features_in_lists_on_fields() {
    let m = MitigationMask::from_policy1(
        DEP_ENABLE | HIGH_ENTROPY_ASLR_ALWAYS_ON | IMAGE_LOAD_NO_REMOTE_ALWAYS_ON,
    );
    assert_eq!(
        flags::features_in(m),
        vec![
            MemoryFeature::NxEnforce,
            MemoryFeature::HighEntropy,
            MemoryFeature::BlockRemoteImages
        ]
    );
    assert!(flags::features_in(MitigationMask::EMPTY).is_empty());
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

#[test]
fn feature_names_round_trip() {
    for f in MemoryFeature::ALL {
        assert_eq!(MemoryFeature::parse(f.as_str()), Some(f));
        assert_eq!(f.to_string(), f.as_str());
        let json = serde_json::to_value(f).unwrap();
        assert_eq!(json, serde_json::json!(f.as_str()));
    }
    assert_eq!(
        MemoryFeature::parse(" nx_enforce "),
        Some(MemoryFeature::NxEnforce)
    );
    assert_eq!(MemoryFeature::parse("nope"), None);
    for m in [FeatureMode::Off, FeatureMode::Audit, FeatureMode::Enforce] {
        assert_eq!(
            serde_json::to_value(m).unwrap(),
            serde_json::json!(m.as_str())
        );
    }
}

#[test]
fn kill_on_ban_is_off_by_default_and_report_only_when_enabled() {
    let mut s = MemoryProtectionSettings::default();
    assert_eq!(s.mode(MemoryFeature::KillOnBan), FeatureMode::Off);
    assert_eq!(
        MemoryProtectionSettings::recommended().mode(MemoryFeature::KillOnBan),
        FeatureMode::Off
    );
    s.enable_kill_on_ban();
    assert_eq!(s.mode(MemoryFeature::KillOnBan), FeatureMode::Audit);
    s.features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Off);
    s.enable_kill_on_ban();
    assert_eq!(s.mode(MemoryFeature::KillOnBan), FeatureMode::Audit);
    // Enabling again never escalates an explicit enforce or lowers it.
    s.features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Enforce);
    s.enable_kill_on_ban();
    assert_eq!(s.mode(MemoryFeature::KillOnBan), FeatureMode::Enforce);
}

#[test]
fn settings_deserialise_from_policy_json() {
    let s: MemoryProtectionSettings = serde_json::from_value(serde_json::json!({
        "features": { "nx_enforce": "enforce", "shellcode_api_guard": "audit" },
        "overrides": [{
            "id": "office",
            "matcher": { "kind": "publisher", "subject": "Example Corp", "product": "Office Suite" },
            "features": { "child_process_block": "enforce" }
        }],
        "compatibility": [{
            "id": "jit",
            "matcher": { "kind": "sha256", "digest": HASH_A },
            "features": ["dynamic_code_prohibit"],
            "reason": "JIT runtime"
        }],
        "never_kill": [{ "kind": "file_name", "name": "backup.exe" }]
    }))
    .unwrap();
    assert_eq!(s.mode(MemoryFeature::NxEnforce), FeatureMode::Enforce);
    assert_eq!(s.overrides.len(), 1);
    assert!(s.validate().is_empty(), "{:?}", s.validate());
    let back: MemoryProtectionSettings =
        serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert_eq!(back, s);
    assert!(
        serde_json::from_value::<MemoryProtectionSettings>(serde_json::json!({ "bogus": 1 }))
            .is_err()
    );
}

#[test]
fn validation_rejects_malformed_entries_and_warns_on_risky_ones() {
    let mut s = settings(&[(MemoryFeature::SignedImagesOnly, FeatureMode::Enforce)]);
    s.overrides = vec![
        ProcessOverride {
            id: "x".into(),
            matcher: ImageMatcher::FileName {
                name: r"C:\dir\a.exe".into(),
            },
            features: BTreeMap::new(),
        },
        ProcessOverride {
            id: "x".into(),
            matcher: ImageMatcher::Sha256 {
                digest: "zz".into(),
            },
            features: [(MemoryFeature::KillOnBan, FeatureMode::Enforce)].into(),
        },
    ];
    s.compatibility = vec![CompatibilityEntry {
        id: String::new(),
        matcher: ImageMatcher::PathGlob {
            pattern: r"C:\*".into(),
        },
        features: BTreeSet::new(),
        reason: " ".into(),
    }];
    s.never_kill = vec![ImageMatcher::Publisher {
        subject: String::new(),
        product: None,
    }];
    s.hijack_parents = vec![ImageMatcher::Publisher {
        subject: "Corp".into(),
        product: Some(" ".into()),
    }];
    let findings = s.validate();
    let errors: Vec<_> = findings
        .iter()
        .filter(|f| f.error)
        .map(|f| f.path.as_str())
        .collect();
    for want in [
        "/overrides/0/matcher",
        "/overrides/0/features",
        "/overrides/1/id",
        "/overrides/1/matcher",
        "/overrides/1/features/kill_on_ban",
        "/compatibility/0/id",
        "/compatibility/0/matcher",
        "/compatibility/0/reason",
        "/never_kill/0",
        "/hijack_parents/0",
    ] {
        assert!(errors.contains(&want), "missing {want} in {errors:?}");
    }
    assert!(
        findings
            .iter()
            .any(|f| !f.error && f.path == "/features/signed_images_only")
    );

    let mut enforce_kill = MemoryProtectionSettings::default();
    enforce_kill
        .features
        .insert(MemoryFeature::KillOnBan, FeatureMode::Enforce);
    assert!(
        enforce_kill
            .validate()
            .iter()
            .any(|f| !f.error && f.path == "/features/kill_on_ban")
    );

    let huge = MemoryProtectionSettings {
        never_kill: vec![
            ImageMatcher::FileName {
                name: "a.exe".into()
            };
            MAX_LIST_ENTRIES + 1
        ],
        ..MemoryProtectionSettings::default()
    };
    assert!(
        huge.validate()
            .iter()
            .any(|f| f.error && f.path == "/never_kill")
    );
}

#[test]
fn image_matchers() {
    let img = ImageRef {
        path: r"C:\Program Files\App\App.EXE".into(),
        sha256: Some(HASH_A.to_ascii_uppercase()),
        publisher: Some("Example Corp".into()),
        product: Some("App".into()),
    };
    assert!(
        ImageMatcher::FileName {
            name: "app.exe".into()
        }
        .matches(&img)
    );
    assert!(
        !ImageMatcher::FileName {
            name: "other.exe".into()
        }
        .matches(&img)
    );
    assert!(
        ImageMatcher::PathGlob {
            pattern: r"c:\program files\*\app.exe".into()
        }
        .matches(&img)
    );
    assert!(by_hash(HASH_A).matches(&img));
    assert!(!by_hash(HASH_B).matches(&img));
    assert!(
        ImageMatcher::Publisher {
            subject: "example corp".into(),
            product: None
        }
        .matches(&img)
    );
    assert!(
        !ImageMatcher::Publisher {
            subject: "example corp".into(),
            product: Some("Other".into())
        }
        .matches(&img)
    );
    assert!(!by_hash(HASH_A).matches(&image(r"C:\x.exe")));
    assert_eq!(img.file_name(), "App.EXE");
    assert_eq!(image("/usr/bin/tool").file_name(), "tool");
}

// ---------------------------------------------------------------------------
// Planner
// ---------------------------------------------------------------------------

#[test]
fn recommended_plan_enforces_os_mitigations_and_audits_driver_checks() {
    let s = MemoryProtectionSettings::recommended();
    let plan = plan_process(
        &s,
        &[],
        MemoryCapabilities::FULL,
        &target(image(r"C:\a.exe")),
        NOW,
    );
    assert_eq!(
        plan.enforce.policy1,
        DEP_ENABLE
            | FORCE_RELOCATE_IMAGES_REQUIRE_RELOCS
            | BOTTOM_UP_ASLR_ALWAYS_ON
            | HIGH_ENTROPY_ASLR_ALWAYS_ON
            | CONTROL_FLOW_GUARD_ALWAYS_ON
            | IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
            | IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON
    );
    assert!(plan.audit.is_empty());
    assert!(!plan.child_process_attribute);
    assert_eq!(plan.decisions.len(), MemoryFeature::ALL.len());
    assert_eq!(
        plan.runtime_features(),
        BTreeMap::from([
            (MemoryFeature::ShellcodeApiGuard, FeatureMode::Audit),
            (MemoryFeature::ImageHijackDetect, FeatureMode::Audit),
        ])
    );
    assert_eq!(plan.effective(MemoryFeature::KillOnBan), FeatureMode::Off);
    assert!(check_compliance(&plan, plan.enforce).compliant());
}

#[test]
fn opt_in_features_need_a_per_process_override() {
    let mut s = settings(&[
        (MemoryFeature::DynamicCodeProhibit, FeatureMode::Enforce),
        (MemoryFeature::SignedImagesOnly, FeatureMode::Audit),
        (MemoryFeature::ChildProcessBlock, FeatureMode::Enforce),
    ]);
    let t = target(signed(
        r"C:\Office\word.exe",
        "Example Corp",
        "Office Suite",
    ));
    let plan = plan_process(&s, &[], MemoryCapabilities::FULL, &t, NOW);
    assert!(plan.enforce.is_empty() && plan.audit.is_empty());
    assert_eq!(
        plan.effective(MemoryFeature::ChildProcessBlock),
        FeatureMode::Off
    );

    s.overrides.push(ProcessOverride {
        id: "office".into(),
        matcher: ImageMatcher::Publisher {
            subject: "Example Corp".into(),
            product: Some("Office Suite".into()),
        },
        features: [
            (MemoryFeature::DynamicCodeProhibit, FeatureMode::Enforce),
            (MemoryFeature::SignedImagesOnly, FeatureMode::Audit),
            (MemoryFeature::ChildProcessBlock, FeatureMode::Enforce),
            (MemoryFeature::NxEnforce, FeatureMode::Off),
        ]
        .into(),
    });
    s.features
        .insert(MemoryFeature::NxEnforce, FeatureMode::Enforce);
    let mut t = t;
    t.launched_by_palisade = true;
    let plan = plan_process(&s, &[], MemoryCapabilities::FULL, &t, NOW);
    assert_eq!(plan.enforce.policy1, PROHIBIT_DYNAMIC_CODE_ALWAYS_ON);
    assert_eq!(plan.audit.policy1, 0x1 << 44);
    assert!(plan.child_process_attribute);
    let d = plan.decision(MemoryFeature::NxEnforce).unwrap();
    assert_eq!(
        (d.effective, &d.reason),
        (FeatureMode::Off, &DecisionReason::Override("office".into()))
    );
    // A process the override does not match keeps the fleet-wide modes.
    let other = plan_process(
        &s,
        &[],
        MemoryCapabilities::FULL,
        &target(image(r"C:\b.exe")),
        NOW,
    );
    assert_eq!(other.enforce.policy1, DEP_ENABLE);
}

#[test]
fn compatibility_entries_exclude_hash_or_publisher_matched_apps() {
    let mut s = MemoryProtectionSettings::recommended();
    s.compatibility.push(CompatibilityEntry {
        id: "browser-sandbox".into(),
        matcher: ImageMatcher::Publisher {
            subject: "Browser Vendor".into(),
            product: None,
        },
        features: [
            MemoryFeature::ShellcodeApiGuard,
            MemoryFeature::ControlFlowGuard,
        ]
        .into(),
        reason: "has its own sandbox and JIT".into(),
    });
    s.compatibility.push(CompatibilityEntry {
        id: "everything".into(),
        matcher: by_hash(HASH_B),
        features: BTreeSet::new(),
        reason: "legacy".into(),
    });
    s.enable_kill_on_ban();
    let browser = target(signed(r"C:\b\browser.exe", "Browser Vendor", "Browser"));
    let plan = plan_process(&s, &[], MemoryCapabilities::FULL, &browser, NOW);
    let d = plan.decision(MemoryFeature::ShellcodeApiGuard).unwrap();
    assert_eq!(
        d.reason,
        DecisionReason::Compatibility("browser-sandbox".into())
    );
    assert_eq!(d.effective, FeatureMode::Off);
    assert_eq!(plan.enforce.policy1 & CONTROL_FLOW_GUARD_ALWAYS_ON, 0);
    assert_ne!(plan.enforce.policy1 & DEP_ENABLE, 0);

    let mut legacy = image(r"C:\legacy.exe");
    legacy.sha256 = Some(HASH_B.into());
    let plan = plan_process(&s, &[], MemoryCapabilities::FULL, &target(legacy), NOW);
    assert!(plan.enforce.is_empty());
    // Compatibility never exempts a process from kill-on-ban.
    assert_eq!(plan.effective(MemoryFeature::KillOnBan), FeatureMode::Audit);
}

#[test]
fn processes_that_already_have_the_mitigation_are_skipped() {
    let s = settings(&[
        (MemoryFeature::NxEnforce, FeatureMode::Enforce),
        (MemoryFeature::ControlFlowGuard, FeatureMode::Enforce),
    ]);
    let mut t = target(image(r"C:\a.exe"));
    t.existing = MitigationMask::from_policy1(DEP_ENABLE);
    let plan = plan_process(&s, &[], MemoryCapabilities::FULL, &t, NOW);
    assert_eq!(plan.enforce.policy1, CONTROL_FLOW_GUARD_ALWAYS_ON);
    let d = plan.decision(MemoryFeature::NxEnforce).unwrap();
    assert_eq!(
        (d.effective, &d.reason),
        (FeatureMode::Enforce, &DecisionReason::AlreadyEnabled)
    );
    // Still counted as expected by compliance.
    let report = check_compliance(
        &plan,
        MitigationMask::from_policy1(DEP_ENABLE | CONTROL_FLOW_GUARD_ALWAYS_ON),
    );
    assert!(report.compliant(), "{report:?}");
}

#[test]
fn audit_only_applies_where_the_os_can_audit() {
    let s = settings(&[
        (MemoryFeature::NxEnforce, FeatureMode::Audit),
        (MemoryFeature::BlockRemoteImages, FeatureMode::Audit),
    ]);
    let plan = plan_process(
        &s,
        &[],
        MemoryCapabilities::FULL,
        &target(image("a.exe")),
        NOW,
    );
    assert!(plan.enforce.is_empty());
    assert_eq!(
        plan.audit.policy1,
        audit_bits(IMAGE_LOAD_NO_REMOTE_ALWAYS_ON)
    );
    let nx = plan.decision(MemoryFeature::NxEnforce).unwrap();
    assert_eq!(
        (nx.effective, &nx.reason),
        (FeatureMode::Audit, &DecisionReason::NoOsAudit)
    );
    // Reported at runtime instead of through OS bits.
    assert_eq!(
        plan.runtime_features().get(&MemoryFeature::NxEnforce),
        Some(&FeatureMode::Audit)
    );
    let blind = MemoryCapabilities {
        driver: false,
        etw: false,
        os_mitigations: true,
    };
    let plan = plan_process(&s, &[], blind, &target(image("a.exe")), NOW);
    assert_eq!(
        plan.decision(MemoryFeature::NxEnforce).unwrap().reason,
        DecisionReason::Unavailable
    );
}

#[test]
fn driver_features_degrade_to_audit_without_the_driver() {
    let s = settings(&[
        (MemoryFeature::ShellcodeApiGuard, FeatureMode::Enforce),
        (MemoryFeature::ImageHijackDetect, FeatureMode::Enforce),
        (MemoryFeature::KillOnBan, FeatureMode::Enforce),
        (MemoryFeature::NxEnforce, FeatureMode::Enforce),
    ]);
    let t = target(image("a.exe"));
    let plan = plan_process(&s, &[], MemoryCapabilities::NO_DRIVER, &t, NOW);
    for f in [
        MemoryFeature::ShellcodeApiGuard,
        MemoryFeature::ImageHijackDetect,
        MemoryFeature::KillOnBan,
    ] {
        let d = plan.decision(f).unwrap();
        assert_eq!(
            (d.requested, d.effective, &d.reason),
            (
                FeatureMode::Enforce,
                FeatureMode::Audit,
                &DecisionReason::DegradedNoDriver
            ),
            "{f}"
        );
    }
    assert_eq!(plan.enforce.policy1, DEP_ENABLE);

    let none = MemoryCapabilities {
        driver: false,
        etw: false,
        os_mitigations: false,
    };
    let plan = plan_process(&s, &[], none, &t, NOW);
    assert!(
        plan.decisions
            .iter()
            .filter(|d| d.requested != FeatureMode::Off)
            .all(|d| d.effective == FeatureMode::Off && d.reason == DecisionReason::Unavailable)
    );
}

#[test]
fn child_process_block_uses_the_attribute_or_degrades() {
    let mut s = MemoryProtectionSettings::default();
    s.overrides.push(ProcessOverride {
        id: "doc".into(),
        matcher: ImageMatcher::FileName {
            name: "word.exe".into(),
        },
        features: [(MemoryFeature::ChildProcessBlock, FeatureMode::Enforce)].into(),
    });
    let mut t = target(image(r"C:\word.exe"));
    let with_driver = plan_process(&s, &[], MemoryCapabilities::FULL, &t, NOW);
    assert_eq!(
        with_driver.effective(MemoryFeature::ChildProcessBlock),
        FeatureMode::Enforce
    );
    assert!(!with_driver.child_process_attribute);
    let degraded = plan_process(&s, &[], MemoryCapabilities::NO_DRIVER, &t, NOW);
    assert_eq!(
        degraded
            .decision(MemoryFeature::ChildProcessBlock)
            .unwrap()
            .reason,
        DecisionReason::DegradedNoDriver
    );
    t.launched_by_palisade = true;
    let launched = plan_process(&s, &[], MemoryCapabilities::NO_DRIVER, &t, NOW);
    assert_eq!(
        launched.effective(MemoryFeature::ChildProcessBlock),
        FeatureMode::Enforce
    );
    assert!(launched.child_process_attribute);
}

// ---------------------------------------------------------------------------
// Bypasses
// ---------------------------------------------------------------------------

#[test]
fn bypass_applies_until_it_expires() {
    let s = settings(&[(MemoryFeature::NxEnforce, FeatureMode::Enforce)]);
    let mut img = image(r"C:\lob.exe");
    img.sha256 = Some(HASH_A.into());
    let t = target(img);
    let b = bypass(&[MemoryFeature::NxEnforce], by_hash(HASH_A));
    b.validate().unwrap();

    let during = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &t,
        Timestamp(NOW.0 + DAY),
    );
    assert_eq!(
        during.decision(MemoryFeature::NxEnforce).unwrap().reason,
        DecisionReason::Bypass("byp-1".into())
    );
    assert!(during.enforce.is_empty());

    let at_expiry = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &t,
        b.expires_at,
    );
    assert_eq!(at_expiry.enforce.policy1, DEP_ENABLE);
    let before = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &t,
        Timestamp(NOW.0 - 1),
    );
    assert_eq!(before.enforce.policy1, DEP_ENABLE);
}

#[test]
fn bypass_include_children_follows_the_lineage() {
    let s = settings(&[(MemoryFeature::ShellcodeApiGuard, FeatureMode::Enforce)]);
    let parent = signed(r"C:\ide\ide.exe", "IDE Corp", "IDE");
    let mut b = bypass(
        &[MemoryFeature::ShellcodeApiGuard],
        ImageMatcher::Publisher {
            subject: "IDE Corp".into(),
            product: None,
        },
    );
    let child = ProcessTarget {
        image: image(r"C:\tools\compiler.exe"),
        ancestors: vec![image(r"C:\shell.exe"), parent],
        ..ProcessTarget::default()
    };
    let plan = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &child,
        NOW,
    );
    assert_eq!(
        plan.effective(MemoryFeature::ShellcodeApiGuard),
        FeatureMode::Enforce
    );
    b.include_children = true;
    let plan = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &child,
        NOW,
    );
    assert_eq!(
        plan.effective(MemoryFeature::ShellcodeApiGuard),
        FeatureMode::Off
    );
}

#[test]
fn library_scoped_relocation_bypass() {
    let s = settings(&[(MemoryFeature::ForceRelocateImages, FeatureMode::Enforce)]);
    let mut b = bypass(&[MemoryFeature::ForceRelocateImages], by_hash(HASH_A));
    b.libraries = vec![ImageMatcher::FileName {
        name: "oldlib.dll".into(),
    }];
    b.validate().unwrap();
    let mut img = image(r"C:\app.exe");
    img.sha256 = Some(HASH_A.into());
    let t = target(img);
    let plan = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::FULL,
        &t,
        NOW,
    );
    let d = plan.decision(MemoryFeature::ForceRelocateImages).unwrap();
    assert_eq!(
        (d.effective, &d.reason),
        (
            FeatureMode::Audit,
            &DecisionReason::LibraryBypass("byp-1".into())
        )
    );
    assert!(plan.enforce.is_empty());
    assert!(
        plan.runtime_features()
            .contains_key(&MemoryFeature::ForceRelocateImages)
    );
    assert_eq!(
        relocation_exemption(
            std::slice::from_ref(&b),
            &t,
            &image(r"C:\app\OldLib.dll"),
            NOW
        ),
        Some("byp-1")
    );
    assert_eq!(
        relocation_exemption(std::slice::from_ref(&b), &t, &image(r"C:\app\new.dll"), NOW),
        None
    );
    let none = plan_process(
        &s,
        std::slice::from_ref(&b),
        MemoryCapabilities::NO_DRIVER,
        &t,
        NOW,
    );
    assert_eq!(
        none.effective(MemoryFeature::ForceRelocateImages),
        FeatureMode::Off
    );

    b.features.insert(MemoryFeature::NxEnforce);
    assert_eq!(b.validate(), Err(BypassError::LibrariesNeedRelocationOnly));
}

#[test]
fn self_approval_can_never_bypass_memory_protection() {
    let mut b = bypass(&[MemoryFeature::NxEnforce], by_hash(HASH_A));
    b.origin = BypassOrigin::SelfApproval;
    assert_eq!(b.validate(), Err(BypassError::SelfApprovalForbidden));
    assert!(!b.is_active_at(NOW));
    let s = settings(&[(MemoryFeature::NxEnforce, FeatureMode::Enforce)]);
    let mut img = image("a.exe");
    img.sha256 = Some(HASH_A.into());
    let plan = plan_process(&s, &[b], MemoryCapabilities::FULL, &target(img), NOW);
    assert_eq!(plan.enforce.policy1, DEP_ENABLE);
}

#[test]
fn bypass_validation() {
    let ok = bypass(&[MemoryFeature::NxEnforce], by_hash(HASH_A));
    let check = |f: &dyn Fn(&mut MemoryBypass), want: BypassError| {
        let mut b = ok.clone();
        f(&mut b);
        assert_eq!(b.validate(), Err(want.clone()), "{want}");
        assert!(!want.to_string().is_empty());
    };
    check(&|b| b.id = " ".into(), BypassError::EmptyId);
    check(&|b| b.features.clear(), BypassError::NoFeatures);
    check(
        &|b| b.justification.clear(),
        BypassError::MissingJustification,
    );
    check(
        &|b| b.process = ImageMatcher::Sha256 { digest: "x".into() },
        BypassError::InvalidMatcher("`sha256` needs 64 hex digits"),
    );
    check(
        &|b| b.approved_by = vec!["ALICE".into()],
        BypassError::ApprovalRequired,
    );
    check(&|b| b.approved_by.clear(), BypassError::ApprovalRequired);
    check(&|b| b.expires_at = b.created_at, BypassError::InvalidExpiry);
    check(
        &|b| b.expires_at = Timestamp(b.created_at.0 + 366 * DAY),
        BypassError::InvalidExpiry,
    );
    check(
        &|b| {
            b.features.insert(MemoryFeature::KillOnBan);
        },
        BypassError::KillOnBanNotBypassable,
    );
    check(
        &|b| {
            b.origin = BypassOrigin::EventTriage;
            b.expires_at = Timestamp(b.created_at.0 + MAX_TRIAGE_BYPASS_SECS + 1);
        },
        BypassError::TriageTooLong,
    );
    check(
        &|b| {
            b.origin = BypassOrigin::EventTriage;
            b.process = ImageMatcher::FileName {
                name: "a.exe".into(),
            };
        },
        BypassError::TriageNeedsIdentity,
    );
    check(
        &|b| b.origin = BypassOrigin::SelfApproval,
        BypassError::SelfApprovalForbidden,
    );
    assert_eq!(ok.validate(), Ok(()));
}

#[test]
fn bypass_goes_through_the_exception_register() {
    let b = bypass(
        &[MemoryFeature::NxEnforce, MemoryFeature::ControlFlowGuard],
        by_hash(HASH_A),
    );
    let rec = b.to_exception_record("reg-1");
    assert_eq!(rec.kind, ExceptionKind::MemoryProtectionBypass);
    assert_eq!(
        rec.kind.relaxation_kind(),
        RelaxationKind::MemoryProtectionBypass
    );
    assert_eq!(rec.object_ref, "byp-1");
    assert!(rec.scope_summary.contains("nx_enforce, control_flow_guard"));
    rec.validate().unwrap();
    let mut reg = ExceptionRegister::new();
    reg.insert(rec.clone()).unwrap();
    assert_eq!(reg.active_at(NOW).len(), 1);
    assert!(reg.active_at(b.expires_at).is_empty());

    // The register rejects a high-risk entry without an approver.
    let mut unapproved = rec;
    unapproved.approved_by.clear();
    assert!(unapproved.validate().is_err());
    assert_eq!(
        ExceptionKind::parse("memory_protection_bypass"),
        Some(ExceptionKind::MemoryProtectionBypass)
    );
}

#[test]
fn triage_bypass_creates_a_scoped_audited_exception() {
    let req = TriageBypassRequest {
        event_id: "evt-9".into(),
        process: by_hash(HASH_A),
        feature: MemoryFeature::ShellcodeApiGuard,
        include_children: true,
        justification: "false positive on build tool".into(),
        requested_by: "analyst".into(),
        approved_by: vec!["lead".into()],
        duration_secs: 3 * DAY,
    };
    let (b, audit) = req.clone().into_bypass("byp-t", NOW).unwrap();
    assert_eq!(b.origin, BypassOrigin::EventTriage);
    assert_eq!(
        b.features,
        BTreeSet::from([MemoryFeature::ShellcodeApiGuard])
    );
    assert_eq!(b.expires_at, Timestamp(NOW.0 + 3 * DAY));
    assert_eq!(
        (
            audit.event_id.as_str(),
            audit.bypass_id.as_str(),
            audit.actor.as_str()
        ),
        ("evt-9", "byp-t", "analyst")
    );
    assert_eq!(audit.expires_at, b.expires_at);

    let mut long = req.clone();
    long.duration_secs = 31 * DAY;
    assert_eq!(
        long.into_bypass("x", NOW).unwrap_err(),
        BypassError::TriageTooLong
    );
    let mut weak = req;
    weak.process = ImageMatcher::PathGlob {
        pattern: r"C:\*".into(),
    };
    assert_eq!(
        weak.into_bypass("x", NOW).unwrap_err(),
        BypassError::TriageNeedsIdentity
    );
}

// ---------------------------------------------------------------------------
// Registry fallback
// ---------------------------------------------------------------------------

#[test]
fn registry_plan_groups_by_file_name_and_narrows_conflicts() {
    let mut s = settings(&[
        (MemoryFeature::NxEnforce, FeatureMode::Enforce),
        (MemoryFeature::ControlFlowGuard, FeatureMode::Enforce),
        (MemoryFeature::BlockRemoteImages, FeatureMode::Audit),
        (MemoryFeature::ShellcodeApiGuard, FeatureMode::Enforce),
    ]);
    s.compatibility.push(CompatibilityEntry {
        id: "old".into(),
        matcher: by_hash(HASH_B),
        features: [MemoryFeature::ControlFlowGuard].into(),
        reason: "crashes".into(),
    });
    let mut old = image(r"D:\Old\Tool.exe");
    old.sha256 = Some(HASH_B.into());
    let images = vec![image(r"C:\New\tool.exe"), old, image(r"C:\other.exe")];
    let plans = plan_registry_images(&s, &[], &images, NOW);
    assert_eq!(plans.len(), 2);
    let other = &plans[0];
    assert_eq!(other.image_name, "other.exe");
    assert_eq!(
        other.enforce.policy1,
        DEP_ENABLE | CONTROL_FLOW_GUARD_ALWAYS_ON
    );
    assert_eq!(
        other.audit.policy1,
        audit_bits(IMAGE_LOAD_NO_REMOTE_ALWAYS_ON)
    );
    assert!(!other.narrowed);
    let tool = &plans[1];
    assert_eq!(tool.image_name, "tool.exe");
    assert_eq!(tool.enforce.policy1, DEP_ENABLE);
    assert!(tool.narrowed);

    // Nothing to apply: no entry.
    assert!(
        plan_registry_images(&MemoryProtectionSettings::default(), &[], &images, NOW).is_empty()
    );
}

// ---------------------------------------------------------------------------
// Compliance
// ---------------------------------------------------------------------------

#[test]
fn compliance_reports_missing_and_extra_mitigations() {
    let s = settings(&[
        (MemoryFeature::NxEnforce, FeatureMode::Enforce),
        (MemoryFeature::BottomUpRandomisation, FeatureMode::Enforce),
        (MemoryFeature::BlockRemoteImages, FeatureMode::Audit),
    ]);
    let plan = plan_process(
        &s,
        &[],
        MemoryCapabilities::FULL,
        &target(image("a.exe")),
        NOW,
    );
    let report = check_compliance(
        &plan,
        MitigationMask::from_policy1(DEP_ENABLE | CONTROL_FLOW_GUARD_ALWAYS_ON),
    );
    assert!(!report.compliant());
    assert_eq!(report.missing, vec![MemoryFeature::BottomUpRandomisation]);
    assert_eq!(report.extra, vec![MemoryFeature::ControlFlowGuard]);
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

#[test]
fn shellcode_origin_classification() {
    let s = MemoryProtectionSettings::default();
    let guarded = s.effective_shellcode_apis();
    assert_eq!(
        guarded,
        BTreeSet::from([
            SensitiveApi::ProcessCreate,
            SensitiveApi::RemoteThreadCreate
        ])
    );
    let call = |api, start, stack: &[CallerRegion]| ApiCallOrigin {
        api,
        start_region: start,
        stack_regions: stack.to_vec(),
        protection: PageProtection::ExecuteReadWrite,
    };
    let f = classify_api_call(
        &call(SensitiveApi::ProcessCreate, CallerRegion::Private, &[]),
        &guarded,
    )
    .unwrap();
    assert_eq!(
        (f.api, f.caller_region, f.protection),
        (
            SensitiveApi::ProcessCreate,
            CallerRegion::Private,
            PageProtection::ExecuteReadWrite
        )
    );
    // A return address in private memory deep in the stack counts too.
    let f = classify_api_call(
        &call(
            SensitiveApi::RemoteThreadCreate,
            CallerRegion::Image,
            &[CallerRegion::Image, CallerRegion::Stack],
        ),
        &guarded,
    )
    .unwrap();
    assert_eq!(f.caller_region, CallerRegion::Stack);
    // Image-backed, or unknown, is not a finding.
    for region in [CallerRegion::Image, CallerRegion::Unknown] {
        assert!(
            classify_api_call(
                &call(SensitiveApi::ProcessCreate, region, &[region]),
                &guarded
            )
            .is_none()
        );
    }
    // An API outside the guarded set is ignored.
    assert!(
        classify_api_call(
            &call(SensitiveApi::FileDelete, CallerRegion::Private, &[]),
            &guarded
        )
        .is_none()
    );
    let custom = MemoryProtectionSettings {
        shellcode_apis: [SensitiveApi::FileDelete].into(),
        ..MemoryProtectionSettings::default()
    };
    assert!(
        classify_api_call(
            &call(SensitiveApi::FileDelete, CallerRegion::Mapped, &[]),
            &custom.effective_shellcode_apis()
        )
        .is_some()
    );
    for api in [
        SensitiveApi::ProcessCreate,
        SensitiveApi::RemoteThreadCreate,
        SensitiveApi::FileDelete,
        SensitiveApi::FileWrite,
        SensitiveApi::ImageMap,
    ] {
        assert_eq!(
            serde_json::to_value(api).unwrap(),
            serde_json::json!(api.as_str())
        );
    }
    for (p, s) in [
        (PageProtection::ExecuteRead, "rx"),
        (PageProtection::ExecuteReadWrite, "rwx"),
        (PageProtection::NoExecute, "nx"),
        (PageProtection::Unknown, "unknown"),
    ] {
        assert_eq!(p.as_str(), s);
    }
}

fn clean_child() -> ChildImageObservation {
    ChildImageObservation {
        parent: image(r"C:\Office\word.exe"),
        requested_path: r"C:\Windows\System32\notepad.exe".into(),
        requested_sha256: Some(HASH_A.into()),
        mapped_path: r"c:/windows/system32/NOTEPAD.EXE".into(),
        mapped_sha256: Some(HASH_A.to_ascii_uppercase()),
        main_image_remapped: false,
        backing_file_transacted: false,
        backing_file_deleted: false,
        entry_outside_image: false,
    }
}

#[test]
fn image_hijack_detection_scenarios() {
    assert!(detect_image_hijack(&clean_child()).is_empty());

    // Hollowing: suspended child, main image unmapped and replaced.
    let mut hollow = clean_child();
    hollow.main_image_remapped = true;
    hollow.entry_outside_image = true;
    assert_eq!(
        detect_image_hijack(&hollow),
        vec![
            HijackIndicator::ImageRemapped,
            HijackIndicator::EntryOutsideImage
        ]
    );

    // Doppelganging: transacted file, different content.
    let mut doppel = clean_child();
    doppel.backing_file_transacted = true;
    doppel.mapped_sha256 = Some(HASH_B.into());
    assert_eq!(
        detect_image_hijack(&doppel),
        vec![
            HijackIndicator::HashMismatch,
            HijackIndicator::TransactedFile
        ]
    );

    // Image replacement: a different file, then deleted.
    let mut replaced = clean_child();
    replaced.mapped_path = r"C:\Users\x\AppData\Local\Temp\evil.exe".into();
    replaced.mapped_sha256 = None;
    replaced.backing_file_deleted = true;
    assert_eq!(
        detect_image_hijack(&replaced),
        vec![HijackIndicator::PathMismatch, HijackIndicator::DeletedFile]
    );

    let s = MemoryProtectionSettings {
        hijack_parents: vec![ImageMatcher::FileName {
            name: "word.exe".into(),
        }],
        ..MemoryProtectionSettings::default()
    };
    assert!(s.verifies_children_of(&image(r"C:\Office\WORD.EXE")));
    assert!(!s.verifies_children_of(&image(r"C:\shell.exe")));
    assert!(MemoryProtectionSettings::default().verifies_children_of(&image("x.exe")));
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

#[test]
fn event_names_and_wire_form() {
    let events = [
        MemoryEvent::NxViolation {
            image: "a.exe".into(),
            mode: FeatureMode::Audit,
        },
        MemoryEvent::RelocationViolation {
            image: "a.exe".into(),
            library: Some("old.dll".into()),
            mode: FeatureMode::Enforce,
        },
        MemoryEvent::ShellcodeApiCall {
            image: "a.exe".into(),
            api: SensitiveApi::ProcessCreate,
            caller_region: CallerRegion::Private,
            protection: PageProtection::ExecuteReadWrite,
            mode: FeatureMode::Enforce,
        },
        MemoryEvent::ImageHijack {
            parent: "word.exe".into(),
            requested_image: "notepad.exe".into(),
            actual_image: "evil.exe".into(),
            indicators: vec![HijackIndicator::PathMismatch],
            mode: FeatureMode::Enforce,
        },
        MemoryEvent::ProcessTerminated {
            pid: 42,
            image: "bad.exe".into(),
            user: Some("S-1-5-21-1-2-3-1001".into()),
            modules: vec!["bad.dll".into()],
            rule: "rule-1".into(),
            reason: TerminationReason::BannedModule,
            terminated: true,
            spared: None,
        },
        MemoryEvent::MitigationApplied {
            image: "a.exe".into(),
            flags: MitigationMask::from_policy1(DEP_ENABLE),
            audit_flags: MitigationMask::EMPTY,
            features: vec![MemoryFeature::NxEnforce],
        },
    ];
    for (e, name) in events.iter().zip(MemoryEvent::NAMES) {
        assert_eq!(e.name(), name);
        let json = serde_json::to_value(e).unwrap();
        assert_eq!(json["type"], name);
        let back: MemoryEvent = serde_json::from_value(json).unwrap();
        assert_eq!(&back, e);
    }
    let json = serde_json::to_value(&events[2]).unwrap();
    assert_eq!(json["api"], "process_create");
    assert_eq!(json["caller_region"], "private");
    assert_eq!(json["protection"], "execute_read_write");
    let json = serde_json::to_value(&events[4]).unwrap();
    assert_eq!(json["reason"], "banned_module");
    assert_eq!(TerminationReason::ImageHijack.as_str(), "image_hijack");
}

#[test]
fn os_mitigation_audits_map_into_memory_events() {
    assert_eq!(
        OsMitigationKind::from_event_id(1),
        Some((OsMitigationKind::DynamicCode, false))
    );
    assert_eq!(
        OsMitigationKind::from_event_id(4),
        Some((OsMitigationKind::ChildProcess, true))
    );
    assert_eq!(
        OsMitigationKind::from_event_id(12),
        Some((OsMitigationKind::UnsignedImage, true))
    );
    assert_eq!(OsMitigationKind::from_event_id(9), None);
    assert_eq!(OsMitigationKind::from_event_id(0), None);

    let nx = map_os_audit(&OsMitigationAudit {
        kind: OsMitigationKind::DataExecution,
        enforced: true,
        image: "a.exe".into(),
        target: None,
    });
    assert_eq!(nx.name(), "memory.nx_violation");
    let reloc = map_os_audit(&OsMitigationAudit {
        kind: OsMitigationKind::Relocation,
        enforced: false,
        image: "a.exe".into(),
        target: Some("old.dll".into()),
    });
    assert_eq!(
        reloc,
        MemoryEvent::RelocationViolation {
            image: "a.exe".into(),
            library: Some("old.dll".into()),
            mode: FeatureMode::Audit
        }
    );
    let remote = map_os_audit(&OsMitigationAudit {
        kind: OsMitigationKind::RemoteImage,
        enforced: false,
        image: "a.exe".into(),
        target: Some(r"\\share\x.dll".into()),
    });
    assert_eq!(
        remote,
        MemoryEvent::MitigationApplied {
            image: "a.exe".into(),
            flags: MitigationMask::EMPTY,
            audit_flags: MitigationMask::from_policy1(audit_bits(IMAGE_LOAD_NO_REMOTE_ALWAYS_ON)),
            features: vec![MemoryFeature::BlockRemoteImages],
        }
    );
    let child = map_os_audit(&OsMitigationAudit {
        kind: OsMitigationKind::ChildProcess,
        enforced: true,
        image: "word.exe".into(),
        target: Some("cmd.exe".into()),
    });
    assert_eq!(
        child,
        MemoryEvent::MitigationApplied {
            image: "word.exe".into(),
            flags: MitigationMask::EMPTY,
            audit_flags: MitigationMask::EMPTY,
            features: vec![MemoryFeature::ChildProcessBlock],
        }
    );
    for kind in [
        OsMitigationKind::DynamicCode,
        OsMitigationKind::ChildProcess,
        OsMitigationKind::LowIntegrityImage,
        OsMitigationKind::RemoteImage,
        OsMitigationKind::UnsignedImage,
        OsMitigationKind::DataExecution,
        OsMitigationKind::Relocation,
    ] {
        let name = map_os_audit(&OsMitigationAudit {
            kind,
            enforced: true,
            image: "a.exe".into(),
            target: None,
        })
        .name();
        assert!(MemoryEvent::NAMES.contains(&name));
    }
}
