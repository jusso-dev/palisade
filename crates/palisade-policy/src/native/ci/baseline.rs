//! The operating-system baseline every enforced allowlist starts from (ADR 0002).
//!
//! An OS-native allowlist blocks everything it does not name, the operating
//! system included. [`apply_os_baseline`] adds the signers that keep a machine
//! bootable and manageable whatever the administrator's rules say: the OS's own
//! components, early-launch anti-malware, hardware-abstraction extensions,
//! certified drivers, and applications from the OS store. They are the signers
//! of the example "OS only" policy the operating system ships
//! (`%WINDIR%\schemas\CodeIntegrity\ExamplePolicies`), without its test root,
//! which would trust test-signed code on a machine with test signing on.
//!
//! The baseline names no file: a component is recognised by a well-known root
//! and an extended key usage only the OS vendor issues. Other software by the
//! same vendor (an office suite, a browser, a cloud provider's guest agent) is
//! not part of the operating system and needs a rule.

#![forbid(unsafe_code)]

use palisade_core::codeintegrity::VersionEx;

use crate::native::ci::ir::{
    AllowedSigner, CertRoot, CiPolicy, Eku, FileRule, FileRuleKind, Origin, SCENARIO_KERNEL,
    SCENARIO_USER, Signer,
};
use crate::native::os_ids::{
    CERTIFIED_DRIVER_EKU_HEX, OS_POLICY_REFRESH_EXE, OS_POLICY_REFRESH_PCA_TBS, OS_STORE_PCA_TBS,
    OS_VENDOR_SIGNER_CN,
};

/// An extended key usage: its short name, and its encoded object identifier.
type EkuSpec = (&'static str, &'static str);

const EKU_COMPONENT: EkuSpec = ("COMPONENT", "010A2B0601040182370A0306");
const EKU_CERTIFIED_DRIVER: EkuSpec = ("CERTIFIED_DRIVER", CERTIFIED_DRIVER_EKU_HEX);
const EKU_EARLY_LAUNCH: EkuSpec = ("EARLY_LAUNCH", "010A2B0601040182373D0401");
const EKU_HAL_EXTENSION: EkuSpec = ("HAL_EXTENSION", "010A2B0601040182373D0501");
const EKU_RUNTIME_EXTENSION: EkuSpec = ("RUNTIME_EXTENSION", "010A2B0601040182370A0315");
const EKU_STORE: EkuSpec = ("STORE", "010A2B0601040182374C0301");
const EKU_CODE_GENERATION: EkuSpec = ("CODE_GENERATION", "010A2B0601040182374C0501");
const EKU_ANTI_MALWARE: EkuSpec = ("ANTI_MALWARE", "010A2B0601040182374C0B01");

/// The current product root, and the two older ones certified drivers still
/// chain to.
const ROOT_PRODUCT: u8 = 0x06;
const ROOT_PRODUCT_1997: u8 = 0x04;
const ROOT_PRODUCT_2001: u8 = 0x05;
/// The root that signs anti-malware and runtime components.
const ROOT_STANDARD: u8 = 0x07;
/// The root of media components.
const ROOT_MEDIA: u8 = 0x0C;
/// The root of preview builds of the operating system.
const ROOT_PREVIEW: u8 = 0x0E;

/// Signers of both the kernel and the user scenario.
const EVERYWHERE: &[(u8, EkuSpec)] = &[
    (ROOT_PRODUCT, EKU_COMPONENT),
    (ROOT_PRODUCT, EKU_EARLY_LAUNCH),
    (ROOT_PRODUCT, EKU_HAL_EXTENSION),
    (ROOT_PRODUCT, EKU_CERTIFIED_DRIVER),
    (ROOT_PRODUCT_2001, EKU_CERTIFIED_DRIVER),
    (ROOT_PRODUCT_1997, EKU_CERTIFIED_DRIVER),
    (ROOT_PREVIEW, EKU_COMPONENT),
    (ROOT_PREVIEW, EKU_EARLY_LAUNCH),
    (ROOT_PREVIEW, EKU_HAL_EXTENSION),
    (ROOT_PREVIEW, EKU_CERTIFIED_DRIVER),
];

/// Signers of the user scenario only.
const USER_ONLY: &[(u8, Option<EkuSpec>)] = &[
    (ROOT_PREVIEW, Some(EKU_STORE)),
    (ROOT_PRODUCT, Some(EKU_RUNTIME_EXTENSION)),
    (ROOT_PREVIEW, Some(EKU_RUNTIME_EXTENSION)),
    (ROOT_STANDARD, Some(EKU_RUNTIME_EXTENSION)),
    (ROOT_PRODUCT, Some(EKU_CODE_GENERATION)),
    (ROOT_STANDARD, Some(EKU_ANTI_MALWARE)),
    (ROOT_MEDIA, None),
];

/// Prefix of every symbolic ID the baseline adds, which marks a match on it as
/// the baseline's and not a rule's.
pub const BASELINE_ID_PREFIX: &str = "ID_SIGNER_OS_";

/// Adds the operating system's own signers to `policy`, in both scenarios.
/// Adding them twice changes nothing.
pub fn apply_os_baseline(policy: &mut CiPolicy) {
    for (root, eku) in EVERYWHERE {
        let kernel = add_signer(policy, "K", CertRoot::Wellknown(*root), Some(*eku));
        allow(policy, SCENARIO_KERNEL, &kernel);
        let user = add_signer(policy, "U", CertRoot::Wellknown(*root), Some(*eku));
        allow(policy, SCENARIO_USER, &user);
    }
    for (root, eku) in USER_ONLY {
        let id = add_signer(policy, "U", CertRoot::Wellknown(*root), *eku);
        allow(policy, SCENARIO_USER, &id);
    }

    let store = add_signer(
        policy,
        "U",
        CertRoot::Tbs(OS_STORE_PCA_TBS.to_owned()),
        Some(EKU_STORE),
    );
    allow(policy, SCENARIO_USER, &store);
    // A desktop application from the store runs as an ordinary process signed
    // with the store's certificate, so the kernel has to trust that too.
    if !policy.ci_signers.contains(&store) {
        policy.ci_signers.push(store);
    }

    // The tool that activates a policy on builds without the inbox one.
    let attrib = "ID_FILEATTRIB_OS_POLICY_REFRESH";
    if !policy.file_rules.iter().any(|r| r.id == attrib) {
        let mut rule = FileRule::new(attrib, FileRuleKind::FileAttrib);
        rule.file_name = Some(OS_POLICY_REFRESH_EXE.to_owned());
        rule.minimum_file_version = Some(VersionEx::new(10, 0, 19042, 0));
        rule.origin = Origin::UpstreamTemplate;
        policy.file_rules.push(rule);
    }
    let refresh = add_signer(
        policy,
        "U",
        CertRoot::Tbs(OS_POLICY_REFRESH_PCA_TBS.to_owned()),
        None,
    );
    if let Some(signer) = policy.signers.iter_mut().find(|s| s.id == refresh) {
        signer.cert_publisher = Some(OS_VENDOR_SIGNER_CN.to_owned());
        signer.file_attrib_refs = vec![attrib.to_owned()];
    }
    allow(policy, SCENARIO_USER, &refresh);
}

fn add_signer(
    policy: &mut CiPolicy,
    scenario: &str,
    root: CertRoot,
    eku: Option<EkuSpec>,
) -> String {
    let root_name = match &root {
        CertRoot::Wellknown(n) => format!("{n:02X}"),
        CertRoot::Tbs(hash) => hash.chars().take(8).collect(),
    };
    let eku_name = eku.map_or("ANY", |(name, _)| name);
    let id = format!("{BASELINE_ID_PREFIX}{scenario}_{root_name}_{eku_name}");
    if policy.signers.iter().any(|s| s.id == id) {
        return id;
    }
    let cert_ekus = eku
        .map(|spec| vec![ensure_eku(policy, spec)])
        .unwrap_or_default();
    policy.signers.push(Signer {
        id: id.clone(),
        name: format!("OS baseline: root {root_name}, {eku_name}"),
        sign_time_after: None,
        cert_root: root,
        cert_ekus,
        cert_issuer: None,
        cert_publisher: None,
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::UpstreamTemplate,
        backref: None,
    });
    id
}

fn ensure_eku(policy: &mut CiPolicy, (name, value): EkuSpec) -> String {
    if let Some(existing) = policy
        .ekus
        .iter()
        .find(|e| e.value_hex.eq_ignore_ascii_case(value))
    {
        return existing.id.clone();
    }
    let id = format!("ID_EKU_OS_{name}");
    policy.ekus.push(Eku {
        id: id.clone(),
        friendly_name: Some(format!("OS baseline: {name}")),
        value_hex: value.to_owned(),
        comment: None,
        origin: Origin::UpstreamTemplate,
        backref: None,
    });
    id
}

fn allow(policy: &mut CiPolicy, scenario: u32, signer_id: &str) {
    let Some(set) = policy
        .scenarios
        .iter_mut()
        .find(|s| s.value == scenario)
        .map(|s| &mut s.product_signers)
    else {
        return;
    };
    if !set.allowed_signers.iter().any(|a| a.signer_id == signer_id) {
        set.allowed_signers.push(AllowedSigner {
            signer_id: signer_id.to_owned(),
            except_deny_rules: Vec::new(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::bin::{compile_cip, decompile_cip};
    use crate::native::ci::ir::deterministic_guid;
    use crate::native::ci::managed_installer::policy_trusts_os_signer;
    use crate::native::ci::xml::{ValidationSeverity, validate_xml_ir};
    use crate::native::simulate::{SimulatedFile, simulate_single_policy};
    use palisade_core::codeintegrity::RuleOption;

    fn baseline() -> CiPolicy {
        let mut policy = CiPolicy::new_base(deterministic_guid("os-baseline"), "OS baseline");
        policy.options.insert(RuleOption::EnabledUmci);
        policy.options.insert(RuleOption::EnabledUnsignedPolicy);
        apply_os_baseline(&mut policy);
        policy
    }

    fn component(kernel: bool, root: u8, eku: &str) -> SimulatedFile {
        SimulatedFile {
            path: r"C:\Windows\System32\component.exe".to_owned(),
            is_kernel_mode: kernel,
            wellknown_roots: vec![root],
            eku_hex_values: vec![eku.to_owned()],
            on_os_volume: true,
            ..SimulatedFile::default()
        }
    }

    #[test]
    fn os_components_and_certified_drivers_run_and_other_software_does_not() {
        let policy = baseline();
        assert!(policy_trusts_os_signer(&policy));
        for kernel in [true, false] {
            for eku in [EKU_COMPONENT.1, EKU_CERTIFIED_DRIVER.1, EKU_EARLY_LAUNCH.1] {
                let file = component(kernel, ROOT_PRODUCT, eku);
                assert!(
                    simulate_single_policy(&policy, &file).allowed,
                    "{kernel} {eku}"
                );
            }
        }
        // The vendor's root alone is not the operating system.
        let other = SimulatedFile {
            eku_hex_values: Vec::new(),
            ..component(false, ROOT_PRODUCT, "")
        };
        assert!(!simulate_single_policy(&policy, &other).allowed);
        // Store applications are for user mode only.
        assert!(
            !simulate_single_policy(&policy, &component(true, ROOT_PREVIEW, EKU_STORE.1)).allowed
        );
        let unsigned = SimulatedFile {
            path: r"C:\Users\Public\tool.exe".to_owned(),
            ..SimulatedFile::default()
        };
        assert!(!simulate_single_policy(&policy, &unsigned).allowed);
    }

    #[test]
    fn the_baseline_is_valid_idempotent_and_survives_the_binary_format() {
        let mut policy = baseline();
        let errors: Vec<_> = validate_xml_ir(&policy)
            .into_iter()
            .filter(|i| i.severity == ValidationSeverity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:?}");

        let once = policy.clone();
        apply_os_baseline(&mut policy);
        assert_eq!(policy, once);

        let back = decompile_cip(&compile_cip(&policy).unwrap()).unwrap();
        assert_eq!(back.signers.len(), policy.signers.len());
        assert_eq!(back.ekus.len(), policy.ekus.len());
        assert_eq!(back.ci_signers.len(), 1);
    }
}
