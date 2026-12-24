//! The pure-Rust `.cip` compiler against the operating system's own converter.
//!
//! `golden/native/os-converted.cip` is [`every_rule_kind`] converted on a
//! Windows Server 2025 machine (build 26100) from the XML this crate emits.
//! A policy the compiler lays out differently is one the OS may refuse to
//! load, so the bytes have to be the same.
//!
//! To make the fixture again, write the XML with
//! `PALISADE_NATIVE_XML_OUT=<file> cargo test -p palisade-policy --test
//! os_converted_policy`, convert it on Windows with the OS policy module's
//! converter, and replace the fixture with the result.

use palisade_core::codeintegrity::{RuleOption, VersionEx};
use palisade_policy::interop::ci_xml::{Source, import_set};
use palisade_policy::interop::{ImportOptions, SourceFormat, detect_format};
use palisade_policy::native::ci::baseline::apply_os_baseline;
use palisade_policy::native::ci::bin::{
    FormatVersion, compile_cip, compile_cip_with_version, decompile_cip, inspect_cip,
};
use palisade_policy::native::ci::ir::{
    AllowedSigner, CertRoot, CiPolicy, DeniedSigner, FileRule, FileRuleKind, Macro, Origin,
    Setting, SettingValue, Signer, deterministic_guid,
};
use palisade_policy::native::ci::xml::{XmlEmitOptions, emit_xml};

const CONVERTED: &[u8] = include_bytes!("golden/native/os-converted.cip");

fn signer(id: &str, publisher: Option<&str>, attribs: &[&str]) -> Signer {
    Signer {
        id: id.to_owned(),
        name: "Example Code Signing CA".to_owned(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs("1A".repeat(32)),
        cert_ekus: Vec::new(),
        cert_issuer: None,
        cert_publisher: publisher.map(str::to_owned),
        cert_oem_id: None,
        file_attrib_refs: attribs.iter().map(|a| (*a).to_owned()).collect(),
        comment: None,
        origin: Origin::Palisade,
        backref: None,
    }
}

/// A policy with every kind of rule the agent deploys.
fn every_rule_kind() -> CiPolicy {
    let mut p = CiPolicy::new_base(
        deterministic_guid("palisade:test:every-rule-kind"),
        "Every rule kind",
    );
    p.version = VersionEx::new(10, 1, 2, 3);
    p.options.extend([
        RuleOption::EnabledUmci,
        RuleOption::EnabledUnsignedPolicy,
        RuleOption::EnabledAdvancedBootOptionsMenu,
        RuleOption::EnabledBootAuditOnFailure,
        RuleOption::EnabledUpdatePolicyNoReboot,
    ]);
    apply_os_baseline(&mut p);

    let mut add = |scenarios: &[usize], rule: FileRule| {
        for s in scenarios {
            p.scenarios[*s]
                .product_signers
                .file_rules_ref
                .push(rule.id.clone());
        }
        p.file_rules.push(rule);
    };
    let mut hash = FileRule::new("ID_ALLOW_A_HASH", FileRuleKind::Allow);
    hash.friendly_name = Some("Allow by hash".to_owned());
    hash.hash = Some("2B".repeat(32));
    add(&[0, 1], hash);
    let mut hash = FileRule::new("ID_DENY_D_HASH", FileRuleKind::Deny);
    hash.hash = Some("3C".repeat(20));
    add(&[1], hash);
    let mut path = FileRule::new("ID_ALLOW_A_PATH", FileRuleKind::Allow);
    path.file_path = Some("%OSDRIVE%\\Apps\\*".to_owned());
    add(&[1], path);
    let mut name = FileRule::new("ID_DENY_D_NAME", FileRuleKind::Deny);
    name.file_name = Some("tool.exe".to_owned());
    name.minimum_file_version = Some(VersionEx::MAX);
    add(&[0, 1], name);
    let mut package = FileRule::new("ID_DENY_D_PACKAGE", FileRuleKind::Deny);
    package.package_family_name = Some("Example.App_1a2b3c4d5e6f7".to_owned());
    package.package_version = Some(VersionEx::ZERO);
    add(&[1], package);
    let mut attrib = FileRule::new("ID_FILEATTRIB_F_PRODUCT", FileRuleKind::FileAttrib);
    attrib.product_name = Some("Example Suite".to_owned());
    attrib.minimum_file_version = Some(VersionEx::new(1, 2, 0, 0));
    attrib.maximum_file_version = Some(VersionEx::new(1, 9, 0, 0));
    attrib.app_ids = Some("$(AppId1)".to_owned());
    p.file_rules.push(attrib);
    p.macros.push(Macro {
        id: "AppId1".to_owned(),
        value: "host.exe".to_owned(),
    });

    p.signers.push(signer(
        "ID_SIGNER_S_PRODUCT",
        Some("Example Ltd"),
        &["ID_FILEATTRIB_F_PRODUCT"],
    ));
    p.signers
        .push(signer("ID_SIGNER_S_DENIED", Some("Denied Ltd"), &[]));
    let user = &mut p.scenarios[1].product_signers;
    user.allowed_signers.push(AllowedSigner {
        signer_id: "ID_SIGNER_S_PRODUCT".to_owned(),
        except_deny_rules: Vec::new(),
    });
    user.denied_signers.push(DeniedSigner {
        signer_id: "ID_SIGNER_S_DENIED".to_owned(),
        except_allow_rules: Vec::new(),
    });

    p.upsert_setting(Setting {
        provider: "Palisade".to_owned(),
        key: "Policy".to_owned(),
        value_name: "Owner".to_owned(),
        value: SettingValue::String("palisade-agent".to_owned()),
        comment: None,
        origin: Origin::Palisade,
    });
    p
}

#[test]
fn the_compiler_writes_the_bytes_the_os_converter_writes() {
    let policy = every_rule_kind();
    if let Some(out) = std::env::var_os("PALISADE_NATIVE_XML_OUT") {
        std::fs::write(out, emit_xml(&policy, &XmlEmitOptions::default()).unwrap()).unwrap();
    }
    let ours = compile_cip_with_version(&policy, FormatVersion::V9).unwrap();
    let differs = ours.iter().zip(CONVERTED).position(|(a, b)| a != b);
    assert_eq!(differs, None, "first different byte");
    assert_eq!(ours.len(), CONVERTED.len());
}

#[test]
fn a_policy_the_os_converted_reads_back() {
    let policy = every_rule_kind();
    let read = decompile_cip(CONVERTED).unwrap();
    assert_eq!(read.policy_id, policy.policy_id);
    assert_eq!(read.friendly_name, "Every rule kind");
    assert_eq!(read.version, policy.version);
    assert_eq!(read.options, policy.options);
    assert_eq!(read.signers.len(), policy.signers.len());
    assert_eq!(read.settings, {
        let mut s = policy.settings.clone();
        s.iter_mut().for_each(|s| s.origin = Origin::Manual);
        s
    });
    // Denies, allows, then file attributes, each with its hash rules first.
    let kinds: Vec<_> = read.file_rules.iter().map(|r| r.kind).collect();
    assert!(kinds.is_sorted_by_key(|k| k.binary_type()), "{kinds:?}");
    assert!(read.file_rules[0].hash.is_some());
    assert!(read.opaque_bin_sections.is_empty());
    assert_eq!(inspect_cip(CONVERTED).unwrap().format_version, 9);
    // The version the agent deploys is older, and says the same.
    let deployed = decompile_cip(&compile_cip(&policy).unwrap()).unwrap();
    assert_eq!(deployed.file_rules, read.file_rules);
    assert_eq!(deployed.signers, read.signers);
}

#[test]
fn a_policy_the_os_converted_can_be_imported() {
    assert_eq!(detect_format(CONVERTED), Some(SourceFormat::CiBinary));
    let options = ImportOptions {
        allow_experimental_binary: true,
        ..ImportOptions::default()
    };
    let source = Source {
        label: "converted.cip",
        bytes: CONVERTED,
    };
    import_set(&[source], &options).unwrap();
}
