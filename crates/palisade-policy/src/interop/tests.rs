//! Unit and round-trip tests of the import/export converters (#194).

use palisade_core::ObjectType;
use palisade_core::codeintegrity::{HvciOptions, RuleOption, VersionEx};

use super::ci_xml::{self, Source};
use super::list::{self, Column, ColumnMap, ListOptions, ListTarget};
use super::merge::{MergeMode, merge};
use super::*;
use crate::model::{Field, Match, Mode, Operator, RuleSetKind, SubjectComponent};
use crate::native::ci::ir::{
    AllowedSigner, CertRoot, CiPolicy, DeniedSigner, Eku, FileRule, FileRuleKind, Macro, Origin,
    Setting, SettingValue, Signer, deterministic_guid,
};
use crate::native::ci::translate::{EmptyFileIdentityStore, TranslateOptions, translate_policy};
use crate::native::ci::xml::{XmlEmitOptions, emit_xml};
use crate::native::os_ids::{
    CERTIFIED_DRIVER_EKU_HEX, CERTIFIED_DRIVER_EKU_OID, RULECOLL_ROOT_ELEMENT,
};

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const S1: &str = "3333333333333333333333333333333333333333";
const TBS: &str = "4444444444444444444444444444444444444444444444444444444444444444";

fn xml(p: &CiPolicy) -> Vec<u8> {
    emit_xml(p, &XmlEmitOptions::default()).unwrap()
}

fn criteria(m: &Match) -> Vec<&crate::model::Criterion> {
    let mut out = Vec::new();
    let mut stack = vec![m];
    while let Some(n) = stack.pop() {
        match n {
            Match::Criterion(c) => out.push(c),
            other => stack.extend(other.children()),
        }
    }
    out
}

fn all_rules(doc: &crate::model::PolicyDocument) -> Vec<&crate::model::Rule> {
    doc.rule_sets.iter().flat_map(|s| &s.rules).collect()
}

fn has_field(rule: &crate::model::Rule, f: Field) -> bool {
    criteria(&rule.match_).iter().any(|c| c.field == f)
}

/// A supplemental with a custom FilePublisher signer.
fn supplemental_with_signer() -> CiPolicy {
    let base = deterministic_guid("base");
    let mut p = CiPolicy::new_supplemental(deterministic_guid("supp"), base, "Line of business");
    let mut fa = FileRule::new("ID_FILEATTRIB_F_1", FileRuleKind::FileAttrib);
    fa.friendly_name = Some("Editor".into());
    fa.file_name = Some("editor.exe".into());
    fa.product_name = Some("Example Editor".into());
    fa.minimum_file_version = Some(VersionEx::new(2, 0, 0, 0));
    p.file_rules.push(fa);
    p.signers.push(Signer {
        id: "ID_SIGNER_S_1".into(),
        name: "Example PCA".into(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs(TBS.to_ascii_uppercase()),
        cert_ekus: Vec::new(),
        cert_issuer: None,
        cert_publisher: Some("Example Software Ltd".into()),
        cert_oem_id: None,
        file_attrib_refs: vec!["ID_FILEATTRIB_F_1".into()],
        comment: None,
        origin: Origin::Manual,
        backref: None,
    });
    p.scenarios[1]
        .product_signers
        .allowed_signers
        .push(AllowedSigner {
            signer_id: "ID_SIGNER_S_1".into(),
            except_deny_rules: Vec::new(),
        });
    p
}

#[test]
fn supplemental_custom_signer_becomes_publisher_product_version_rule() {
    let out = ci_xml::import(&xml(&supplemental_with_signer()), &ImportOptions::default()).unwrap();
    let rules = all_rules(&out.document);
    assert_eq!(rules.len(), 1);
    let r = rules[0];
    assert!(r.enabled);
    assert!(has_field(r, Field::SignerTbsHash));
    assert!(has_field(r, Field::SignerPublisher));
    assert!(has_field(r, Field::MetaProductName));
    assert!(has_field(r, Field::MetaOriginalFilename));
    let ver = criteria(&r.match_)
        .into_iter()
        .find(|c| c.field == Field::MetaFileVersion)
        .unwrap();
    assert_eq!(ver.operator, Operator::VersionGe);
    assert_eq!(ver.values, ["2.0.0.0"]);
    assert!(r.name.contains("FilePublisher"));
    assert!(!r.object_types.contains(&ObjectType::Driver));
    assert!(r.object_types.contains(&ObjectType::Executable));
    // The supplemental is linked to its base by its BasePolicyID.
    let set = &out.document.rule_sets[0];
    let base = deterministic_guid("base").to_braced_upper();
    assert!(
        set.metadata
            .tags
            .iter()
            .any(|t| t == &format!("native-base-policy-id:{base}"))
    );
    assert_eq!(out.carry_over.policies[0].policy_type, "supplemental");
    assert_eq!(out.carry_over.policies[0].base_policy_id, base);
    assert_eq!(out.report.summary.unsupported, 0);
}

#[test]
fn recompiling_an_imported_signer_rule_gives_an_equivalent_signer() {
    let src = supplemental_with_signer();
    let out = ci_xml::import(&xml(&src), &ImportOptions::default()).unwrap();
    let opts = TranslateOptions {
        policy_type: crate::native::ci::ir::PolicyType::Supplemental,
        base_policy_id: Some(src.base_policy_id),
        ..TranslateOptions::default()
    };
    let (recompiled, report) =
        translate_policy(&out.document, &EmptyFileIdentityStore, &opts).unwrap();
    assert!(
        report.untranslatable.is_empty(),
        "{:?}",
        report.untranslatable
    );
    assert_eq!(recompiled.signers.len(), 1);
    let (a, b) = (&src.signers[0], &recompiled.signers[0]);
    assert_eq!(a.cert_root, b.cert_root);
    assert_eq!(a.cert_publisher, b.cert_publisher);
    let fa = |p: &CiPolicy, s: &Signer| {
        p.file_rules
            .iter()
            .find(|r| r.id == s.file_attrib_refs[0])
            .cloned()
            .unwrap()
    };
    let (fa_a, fa_b) = (fa(&src, a), fa(&recompiled, b));
    assert_eq!(fa_a.minimum_file_version, fa_b.minimum_file_version);
    // The recompiled FileAttrib keeps one name level (the translator's
    // choice), which is one of the source's.
    assert!(
        fa_b.file_name == fa_a.file_name || fa_b.product_name == fa_a.product_name,
        "{fa_b:?}"
    );
}

#[test]
fn an_imported_signer_needs_every_eku_it_lists() {
    let mut src = supplemental_with_signer();
    for (id, value_hex) in [
        ("ID_EKU_E_1", CERTIFIED_DRIVER_EKU_HEX),
        // 1.3.6.1.5.5.7.3.3, code signing.
        ("ID_EKU_E_2", "01082B06010505070303"),
    ] {
        src.ekus.push(Eku {
            id: id.into(),
            friendly_name: None,
            value_hex: value_hex.into(),
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
        src.signers[0].cert_ekus.push(id.into());
    }
    let out = ci_xml::import(&xml(&src), &ImportOptions::default()).unwrap();
    let rules = all_rules(&out.document);
    let eku = criteria(&rules[0].match_)
        .into_iter()
        .find(|c| c.field == Field::SignerEku)
        .unwrap();
    assert_eq!(eku.values.len(), 2);
    assert_eq!(eku.operator, Operator::AllOf);
}

fn base_with_everything() -> CiPolicy {
    let mut p = CiPolicy::new_base(deterministic_guid("everything"), "Corp base");
    p.options.insert(RuleOption::EnabledUmci);
    p.options.insert(RuleOption::EnabledAuditMode);
    p.options.insert(RuleOption::EnabledManagedInstaller);
    p.options.insert(RuleOption::EnabledReputationAuthorization);
    p.options.insert(RuleOption::DisabledScriptEnforcement);
    p.hvci_options = HvciOptions::ENABLED;
    p.ekus.push(Eku {
        id: "ID_EKU_E_CD".into(),
        friendly_name: None,
        value_hex: CERTIFIED_DRIVER_EKU_HEX.into(),
        comment: None,
        origin: Origin::Manual,
        backref: None,
    });
    p.macros.push(Macro {
        id: "Hosts".into(),
        value: "host.exe;other.exe".into(),
    });
    // Paired SHA-256 / SHA-1 / page hashes of one file.
    for (id, name, hash) in [
        ("ID_ALLOW_A_1", "Tool Hash Sha256", H1),
        ("ID_ALLOW_A_2", "Tool Hash Sha1", S1),
        ("ID_ALLOW_A_3", "Tool Hash Page Sha256", H2),
    ] {
        let mut r = FileRule::new(id, FileRuleKind::Allow);
        r.friendly_name = Some(name.into());
        r.hash = Some(hash.to_ascii_uppercase());
        p.file_rules.push(r);
    }
    let mut path = FileRule::new("ID_ALLOW_A_4", FileRuleKind::Allow);
    path.friendly_name = Some("Program files".into());
    path.file_path = Some("%OSDRIVE%\\Program Files\\Corp\\*".into());
    p.file_rules.push(path);
    let mut name = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
    name.friendly_name = Some("Block tool".into());
    name.file_name = Some("badtool.exe".into());
    name.maximum_file_version = Some(VersionEx::new(3, 0, 0, 0));
    p.file_rules.push(name);
    let mut hosted = FileRule::new("ID_DENY_D_2", FileRuleKind::Deny);
    hosted.friendly_name = Some("Block plugin in hosts".into());
    hosted.internal_name = Some("plugin".into());
    hosted.app_ids = Some("$(Hosts)".into());
    p.file_rules.push(hosted);
    let mut except = FileRule::new("ID_DENY_D_3", FileRuleKind::Deny);
    except.friendly_name = Some("Exception".into());
    except.hash = Some(H2.to_ascii_uppercase());
    p.file_rules.push(except);
    let mut unused = FileRule::new("ID_ALLOW_A_9", FileRuleKind::Allow);
    unused.file_name = Some("unused.exe".into());
    p.file_rules.push(unused);
    p.signers.push(Signer {
        id: "ID_SIGNER_S_DRV".into(),
        name: "Driver vendor".into(),
        sign_time_after: Some("2024-01-01T00:00:00Z".into()),
        cert_root: CertRoot::Tbs(TBS.to_ascii_uppercase()),
        cert_ekus: vec!["ID_EKU_E_CD".into()],
        cert_issuer: None,
        cert_publisher: Some("Driver Vendor Inc".into()),
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::Manual,
        backref: None,
    });
    p.signers.push(Signer {
        id: "ID_SIGNER_S_BAD".into(),
        name: "Revoked".into(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs("AB".repeat(32)),
        cert_ekus: Vec::new(),
        cert_issuer: None,
        cert_publisher: None,
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::Manual,
        backref: None,
    });
    p.signers.push(Signer {
        id: "ID_SIGNER_S_UPD".into(),
        name: "Policy signer".into(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs("CD".repeat(32)),
        cert_ekus: Vec::new(),
        cert_issuer: None,
        cert_publisher: None,
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::Manual,
        backref: None,
    });
    p.update_policy_signers.push("ID_SIGNER_S_UPD".into());
    p.supplemental_policy_signers.push("ID_SIGNER_S_UPD".into());
    p.scenarios[0]
        .product_signers
        .allowed_signers
        .push(AllowedSigner {
            signer_id: "ID_SIGNER_S_DRV".into(),
            except_deny_rules: vec!["ID_DENY_D_3".into()],
        });
    p.scenarios[1]
        .product_signers
        .denied_signers
        .push(DeniedSigner {
            signer_id: "ID_SIGNER_S_BAD".into(),
            except_allow_rules: Vec::new(),
        });
    for id in [
        "ID_ALLOW_A_1",
        "ID_ALLOW_A_2",
        "ID_ALLOW_A_3",
        "ID_ALLOW_A_4",
        "ID_DENY_D_1",
        "ID_DENY_D_2",
    ] {
        p.scenarios[1]
            .product_signers
            .file_rules_ref
            .push(id.into());
    }
    p.scenarios[0]
        .product_signers
        .file_rules_ref
        .push("ID_DENY_D_1".into());
    p.settings.push(Setting {
        provider: "Corp".into(),
        key: "K".into(),
        value_name: "V".into(),
        value: SettingValue::DWord(7),
        comment: None,
        origin: Origin::Manual,
    });
    p
}

#[test]
fn every_code_integrity_element_is_mapped_or_reported() {
    let out = ci_xml::import(&xml(&base_with_everything()), &ImportOptions::default()).unwrap();
    let doc = &out.document;
    assert_eq!(doc.policy.mode, Mode::Audit);
    let rules = all_rules(doc);

    // Paired hashes become one rule; the allow keeps only the SHA-256.
    let hash_rule = rules.iter().find(|r| r.name == "Tool").unwrap();
    let hc = criteria(&hash_rule.match_);
    assert_eq!(hc.len(), 1);
    assert_eq!(hc[0].field, Field::HashAuthenticodeSha256);
    assert_eq!(hc[0].values, [H1]);
    assert_eq!(
        out.report
            .items
            .iter()
            .filter(|i| i.source.starts_with("ID_ALLOW_A_") && i.fidelity == Fidelity::Approximated)
            .count(),
        2,
        "the SHA-1 and page hashes are folded"
    );

    // Path with a native trailing `*` becomes a `**` wildcard.
    let path = rules.iter().find(|r| r.name == "Program files").unwrap();
    let pc = criteria(&path.match_);
    assert_eq!(pc[0].operator, Operator::Wildcard);
    assert_eq!(pc[0].values, ["%OSDRIVE%\\Program Files\\Corp\\**"]);
    // Script enforcement is off: user-mode rules do not cover scripts.
    assert!(
        !path
            .object_types
            .iter()
            .any(|t| matches!(t, ObjectType::Script(_)))
    );

    // Deny name rule in both scenarios: drivers too, with the deny version asymmetry.
    let deny = rules.iter().find(|r| r.name == "Block tool").unwrap();
    assert!(deny.object_types.contains(&ObjectType::Driver));
    let v = criteria(&deny.match_)
        .into_iter()
        .find(|c| c.field == Field::MetaFileVersion)
        .unwrap();
    assert_eq!(v.operator, Operator::VersionGe);

    // Macro expanded into hosting applications.
    let hosted = rules
        .iter()
        .find(|r| r.name == "Block plugin in hosts")
        .unwrap();
    let parent = criteria(&hosted.match_)
        .into_iter()
        .find(|c| c.field == Field::ParentFileName)
        .unwrap();
    assert_eq!(parent.values, ["host.exe", "other.exe"]);

    // Kernel signer with the certified-driver EKU, a sign-time and an exception.
    let drv = rules
        .iter()
        .find(|r| r.name.starts_with("Driver vendor"))
        .unwrap();
    assert!(
        drv.name.contains("CertifiedDriverPublisher"),
        "{}",
        drv.name
    );
    assert_eq!(drv.object_types, [ObjectType::Driver]);
    let eku = criteria(&drv.match_)
        .into_iter()
        .find(|c| c.field == Field::SignerEku)
        .unwrap();
    assert_eq!(eku.values, [CERTIFIED_DRIVER_EKU_OID]);
    let tbs = criteria(&drv.match_)
        .into_iter()
        .find(|c| c.field == Field::SignerTbsHash)
        .unwrap();
    assert_eq!(
        tbs.signer.as_ref().unwrap().signed_after.as_deref(),
        Some("2024-01-01T00:00:00Z")
    );
    assert!(matches!(&drv.match_, Match::All(c) if c.iter().any(|n| matches!(n, Match::Not(_)))));

    // Denied signer goes to a deny rule set.
    let bad = doc
        .rule_sets
        .iter()
        .find(|s| s.rules.iter().any(|r| r.name.starts_with("Revoked")))
        .unwrap();
    assert_eq!(bad.kind, RuleSetKind::Blocklist);

    // Unreferenced file rule and policy-only signer are informational.
    let info = |src: &str| {
        out.report
            .items
            .iter()
            .find(|i| i.source == src)
            .unwrap()
            .fidelity
    };
    assert_eq!(info("ID_ALLOW_A_9"), Fidelity::Informational);
    assert_eq!(info("ID_SIGNER_S_UPD"), Fidelity::Informational);

    // Options, flags, settings and signer lists are kept for recompilation.
    let carry = &out.carry_over.policies[0];
    assert!(
        carry
            .options
            .contains(&"enabled_managed_installer".to_owned())
    );
    assert!(carry.options.contains(&"enabled_audit_mode".to_owned()));
    assert_eq!(carry.hvci_options, HvciOptions::ENABLED.bits());
    assert_eq!(
        carry.settings.get("Corp/K/V").map(String::as_str),
        Some("7")
    );
    assert_eq!(
        carry.macros.get("Hosts").map(String::as_str),
        Some("host.exe;other.exe")
    );
    assert_eq!(carry.update_policy_signers, ["Policy signer"]);
    assert_eq!(carry.supplemental_policy_signers, ["Policy signer"]);

    // Every rule carries its native ID, and no unsupported item remains.
    for r in &rules {
        assert!(r.metadata.tags.iter().any(|t| t.starts_with("native-id:")));
    }
    assert_eq!(out.report.summary.unsupported, 0, "{:#?}", out.report.items);
}

#[test]
fn enforced_source_is_imported_in_audit_unless_asked() {
    let mut p = supplemental_with_signer();
    p.policy_type = crate::native::ci::ir::PolicyType::Base;
    p.base_policy_id = p.policy_id;
    let bytes = xml(&p);
    let out = ci_xml::import(&bytes, &ImportOptions::default()).unwrap();
    assert_eq!(out.document.policy.mode, Mode::Audit);
    let out = ci_xml::import(
        &bytes,
        &ImportOptions {
            force_audit: false,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.document.policy.mode, Mode::Enforce);
}

/// The OS's example "default OS" base: well-known roots only.
fn default_os_template() -> CiPolicy {
    let mut p = CiPolicy::new_base(deterministic_guid("default-os"), "Default OS");
    p.options.insert(RuleOption::EnabledUmci);
    p.options.insert(RuleOption::EnabledAuditMode);
    for (i, root) in [0x06u8, 0x07, 0x0A].into_iter().enumerate() {
        let id = format!("ID_SIGNER_S_{i}");
        p.signers.push(Signer {
            id: id.clone(),
            name: format!("Root {i}"),
            sign_time_after: None,
            cert_root: CertRoot::Wellknown(root),
            cert_ekus: Vec::new(),
            cert_issuer: None,
            cert_publisher: None,
            cert_oem_id: None,
            file_attrib_refs: Vec::new(),
            comment: None,
            origin: Origin::UpstreamTemplate,
            backref: None,
        });
        for sc in &mut p.scenarios {
            sc.product_signers.allowed_signers.push(AllowedSigner {
                signer_id: id.clone(),
                except_deny_rules: Vec::new(),
            });
        }
    }
    p
}

#[test]
fn default_os_template_maps_to_the_template_with_nothing_unsupported() {
    let out = ci_xml::import(&xml(&default_os_template()), &ImportOptions::default()).unwrap();
    assert_eq!(out.report.summary.unsupported, 0, "{:#?}", out.report.items);
    assert_eq!(out.report.summary.approximated, 0);
    assert!(
        out.document
            .policy
            .metadata
            .tags
            .iter()
            .any(|t| t == "template:default-os")
    );
    assert!(out.document.rule_sets.is_empty());
}

#[test]
fn allow_all_and_block_rules_template_is_recognised() {
    let mut p = CiPolicy::new_base(deterministic_guid("rbr"), "Recommended block rules");
    let mut all_rule = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
    all_rule.file_name = Some("*".into());
    p.file_rules.push(all_rule);
    let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
    deny.file_name = Some("lolbin.exe".into());
    p.file_rules.push(deny);
    for sc in &mut p.scenarios {
        sc.product_signers
            .file_rules_ref
            .push("ID_ALLOW_A_1".into());
    }
    p.scenarios[1]
        .product_signers
        .file_rules_ref
        .push("ID_DENY_D_1".into());
    let out = ci_xml::import(&xml(&p), &ImportOptions::default()).unwrap();
    assert!(
        out.document
            .policy
            .metadata
            .tags
            .iter()
            .any(|t| t == "template:recommended-block-rules")
    );
    // The allow-all rule is never imported as a rule.
    let rules = all_rules(&out.document);
    assert_eq!(rules.len(), 1);
    assert!(matches!(rules[0].action, crate::model::Action::Deny(_)));
}

#[test]
fn inbox_and_reserved_policies_are_skipped() {
    // The emitter refuses reserved IDs, so write an ordinary policy and
    // give it the inbox blocklist's GUID in the text.
    let stand_in = deterministic_guid("stand-in");
    let mut p = CiPolicy::new_base(stand_in, "Inbox driver blocklist");
    let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
    deny.hash = Some(H1.into());
    p.file_rules.push(deny);
    p.scenarios[0]
        .product_signers
        .file_rules_ref
        .push("ID_DENY_D_1".into());
    let text = String::from_utf8(xml(&p)).unwrap().replace(
        &stand_in.to_braced_upper(),
        crate::native::os_ids::OS_INBOX_DRIVER_BLOCKLIST_GUID,
    );
    let out = ci_xml::import(text.as_bytes(), &ImportOptions::default()).unwrap();
    assert!(out.document.rule_sets.is_empty());
    assert!(
        out.document
            .policy
            .metadata
            .tags
            .iter()
            .any(|t| t == "managed-blocklist:vulnerable-drivers")
    );
}

#[test]
fn base_and_supplemental_set_is_linked_and_order_independent() {
    let base = deterministic_guid("base");
    let mut b = CiPolicy::new_base(base, "Base");
    b.options
        .insert(RuleOption::EnabledAllowSupplementalPolicies);
    let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
    deny.hash = Some(H2.into());
    b.file_rules.push(deny);
    b.scenarios[1]
        .product_signers
        .file_rules_ref
        .push("ID_DENY_D_1".into());
    let s = supplemental_with_signer();
    let (bx, sx) = (xml(&b), xml(&s));
    let one = ci_xml::import_set(
        &[
            Source {
                label: "base.xml",
                bytes: &bx,
            },
            Source {
                label: "supp.xml",
                bytes: &sx,
            },
        ],
        &ImportOptions::default(),
    )
    .unwrap();
    let two = ci_xml::import_set(
        &[
            Source {
                label: "supp.xml",
                bytes: &sx,
            },
            Source {
                label: "base.xml",
                bytes: &bx,
            },
        ],
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(one.document, two.document);
    assert_eq!(one.document.rule_sets.len(), 2);
    let linked = one
        .report
        .items
        .iter()
        .find(|i| i.construct == "policy" && i.detail.contains("linked by BasePolicyID"));
    assert!(linked.is_some());
}

#[test]
fn import_is_deterministic_and_regenerate_ids_changes_every_id() {
    let bytes = xml(&base_with_everything());
    let a = ci_xml::import(&bytes, &ImportOptions::default()).unwrap();
    let b = ci_xml::import(&bytes, &ImportOptions::default()).unwrap();
    assert_eq!(a.document, b.document);
    let c = ci_xml::import(
        &bytes,
        &ImportOptions {
            id_salt: Some("again".into()),
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_ne!(a.document.policy.id, c.document.policy.id);
    let ids =
        |d: &crate::model::PolicyDocument| -> std::collections::BTreeSet<crate::model::RuleId> {
            all_rules(d).iter().map(|r| r.id).collect()
        };
    assert!(ids(&a.document).is_disjoint(&ids(&c.document)));
}

#[test]
fn import_disabled_and_governance_defaults_apply() {
    let opts = ImportOptions {
        import_disabled: true,
        governance: GovernanceDefaults {
            owner: Some("app-team".into()),
            ticket: Some("CHG-1".into()),
            review_by: Date::parse("2027-06-30"),
        },
        ..ImportOptions::default()
    };
    let out = ci_xml::import(&xml(&supplemental_with_signer()), &opts).unwrap();
    for r in all_rules(&out.document) {
        assert!(!r.enabled);
        assert_eq!(r.metadata.owner.as_deref(), Some("app-team"));
        assert_eq!(r.metadata.ticket_ref.as_deref(), Some("CHG-1"));
        assert_eq!(r.metadata.review_by, Date::parse("2027-06-30"));
        assert_eq!(r.metadata.source, Some(crate::model::RuleSource::Import));
    }
}

#[test]
fn compiled_binary_import_is_experimental_and_reports_lost_names() {
    let p = supplemental_with_signer();
    let cip = crate::native::ci::bin::compile_cip(&p).unwrap();
    assert_eq!(detect_format(&cip), Some(SourceFormat::CiBinary));
    let err = ci_xml::import(&cip, &ImportOptions::default()).unwrap_err();
    assert!(matches!(err, ImportError::Format(_)));
    let out = ci_xml::import(
        &cip,
        &ImportOptions {
            allow_experimental_binary: true,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.report.source_format, SourceFormat::CiBinary);
    assert!(
        out.report
            .of(Fidelity::Approximated)
            .any(|i| i.detail.contains("names, comments and macro names"))
    );
    let r = all_rules(&out.document);
    assert_eq!(r.len(), 1);
    assert!(has_field(r[0], Field::SignerTbsHash));
}

#[test]
fn truncated_or_malformed_sources_fail_cleanly() {
    let bytes = xml(&base_with_everything());
    for cut in [10, bytes.len() / 3, bytes.len() / 2, bytes.len() - 5] {
        let _ = ci_xml::import(&bytes[..cut], &ImportOptions::default());
    }
    assert!(ci_xml::import(b"<NotAPolicy/>", &ImportOptions::default()).is_err());
    assert!(ci_xml::import(b"", &ImportOptions::default()).is_err());
}

#[test]
fn every_draft_validates_and_compiles_back() {
    for p in [
        base_with_everything(),
        supplemental_with_signer(),
        default_os_template(),
    ] {
        let out = ci_xml::import(&xml(&p), &ImportOptions::default()).unwrap();
        out.document.clone().validate().unwrap();
        let yaml = crate::dsl::to_string(&out.document).unwrap();
        let back = crate::dsl::from_str(&yaml).unwrap().into_document();
        assert_eq!(back, out.document);
    }
}

#[test]
fn palisade_compile_import_is_semantically_stable() {
    use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder};
    let c = |f, op, v: &str| Match::Criterion(crate::model::Criterion::new(f, op, [v]));
    let doc = PolicyBuilder::new()
        .mode(Mode::Audit)
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(
                    1,
                    c(Field::HashSha256, Operator::Equals, H1),
                ))
                .rule(RuleBuilder::allow(
                    2,
                    Match::All(vec![
                        c(Field::SignerTbsHash, Operator::Equals, TBS),
                        c(
                            Field::SignerPublisher,
                            Operator::Equals,
                            "Example Software Ltd",
                        ),
                        c(Field::MetaOriginalFilename, Operator::Equals, "editor.exe"),
                        c(Field::MetaFileVersion, Operator::VersionGe, "1.2.0.0"),
                    ]),
                ))
                .rule(RuleBuilder::allow(
                    3,
                    c(Field::PathFull, Operator::Wildcard, "%OSDRIVE%\\Apps\\**"),
                )),
        )
        .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(
            4,
            c(Field::HashAuthenticodeSha256, Operator::Equals, H2),
        )))
        .build();
    let (ci, _) =
        translate_policy(&doc, &EmptyFileIdentityStore, &TranslateOptions::default()).unwrap();
    let out = ci_xml::import(&xml(&ci), &ImportOptions::default()).unwrap();
    let (ci2, _) = translate_policy(
        &out.document,
        &EmptyFileIdentityStore,
        &TranslateOptions::default(),
    )
    .unwrap();
    // compile(import(compile(x))) has the same file rules and signers as compile(x).
    let key = |p: &CiPolicy| {
        let mut v: Vec<String> = p
            .file_rules
            .iter()
            .map(|r| {
                format!(
                    "{:?}|{:?}|{:?}|{:?}|{:?}",
                    r.kind, r.hash, r.file_path, r.file_name, r.minimum_file_version
                )
            })
            .collect();
        v.extend(
            p.signers
                .iter()
                .map(|s| format!("{:?}|{:?}", s.cert_root, s.cert_publisher)),
        );
        v.sort();
        v
    };
    assert_eq!(key(&ci), key(&ci2));
}

fn legacy_xml() -> String {
    let root = RULECOLL_ROOT_ELEMENT;
    format!(
        r#"<{root} Version="1">
  <RuleCollection Type="Exe" EnforcementMode="Enabled">
    <FilePublisherRule Id="a9e18c21-ff8f-43cf-b9fc-db40eed693ba" Name="Editor" Description="Signed editor" UserOrGroupSid="S-1-5-32-545" Action="Allow">
      <Conditions>
        <FilePublisherCondition PublisherName="O=EXAMPLE SOFTWARE LTD, L=SYDNEY, S=NSW, C=AU" ProductName="EXAMPLE EDITOR" BinaryName="EDITOR.EXE">
          <BinaryVersionRange LowSection="2.0.0.0" HighSection="*" />
        </FilePublisherCondition>
      </Conditions>
    </FilePublisherRule>
    <FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="Program files" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
      <Exceptions><FilePathCondition Path="%PROGRAMFILES%\Corp\Writable\*" /></Exceptions>
    </FilePathRule>
    <FilePathRule Id="a61c8b2c-a319-4cd0-9690-d2177cad7b51" Name="Windows" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
    </FilePathRule>
    <FileHashRule Id="fd686d83-a829-4351-8ff4-27c7de5755d2" Name="Bad tool" Description="" UserOrGroupSid="S-1-1-0" Action="Deny">
      <Conditions>
        <FileHashCondition>
          <FileHash Type="SHA256" Data="0x{h1}" SourceFileName="bad.exe" SourceFileLength="1024" />
          <FileHash Type="SHA256Flat" Data="0x{h2}" SourceFileName="bad.exe" SourceFileLength="1024" />
        </FileHashCondition>
      </Conditions>
    </FileHashRule>
    <RuleCollectionExtensions>
      <ThresholdExtensions><Services EnforcementMode="Enabled" /></ThresholdExtensions>
      <RedstoneExtensions><SystemApps Allow="Enabled" /></RedstoneExtensions>
    </RuleCollectionExtensions>
  </RuleCollection>
  <RuleCollection Type="Dll" EnforcementMode="AuditOnly">
    <FilePathRule Id="3737732c-99b7-41d4-9037-9cddfb0de0d0" Name="All DLLs in Windows" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePathCondition Path="%WINDIR%\System32\*" /></Conditions>
    </FilePathRule>
  </RuleCollection>
  <RuleCollection Type="Script" EnforcementMode="Enabled">
    <FileHashRule Id="2c4fd3bd-ef5a-4f4f-9a29-6a4d3a8c1f10" Name="Login script" Description="" UserOrGroupSid="S-1-5-21-1-2-3-513" Action="Allow">
      <Conditions><FileHashCondition><FileHash Type="SHA256" Data="0x{h1}" SourceFileName="login.ps1" /></FileHashCondition></Conditions>
    </FileHashRule>
  </RuleCollection>
  <RuleCollection Type="Msi" EnforcementMode="AuditOnly">
    <FilePublisherRule Id="b7af7102-efde-4369-8a89-7a6a392d1473" Name="Signed installers" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
  </RuleCollection>
  <RuleCollection Type="Appx" EnforcementMode="Enabled">
    <FilePublisherRule Id="a9e18c21-ff8f-43cf-b9fc-db40eed693bb" Name="Corp app" Description="" UserOrGroupSid="S-1-1-0" Action="Allow">
      <Conditions><FilePublisherCondition PublisherName="CN=Corp" ProductName="Corp.App" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions>
    </FilePublisherRule>
  </RuleCollection>
</{root}>"#,
        h1 = H1.to_ascii_uppercase(),
        h2 = H2.to_ascii_uppercase()
    )
}

#[test]
fn legacy_five_collections_keep_modes_sids_and_exceptions() {
    let out = legacy_xml::import(
        legacy_xml().as_bytes(),
        &ImportOptions {
            force_audit: false,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    let doc = &out.document;
    let modes = &doc.policy.mode_options.mode_by_type;
    assert_eq!(modes.get(&ObjectType::Executable), Some(&Mode::Enforce));
    assert_eq!(modes.get(&ObjectType::Library), Some(&Mode::Audit));
    assert_eq!(modes.get(&ObjectType::Installer), Some(&Mode::Audit));
    assert_eq!(modes.get(&ObjectType::PackagedApp), Some(&Mode::Enforce));
    assert_eq!(
        modes.get(&ObjectType::Script(palisade_core::ScriptKind::Powershell)),
        Some(&Mode::Enforce)
    );
    // Collections that are not all enforced leave the base mode at audit.
    assert_eq!(doc.policy.mode, Mode::Audit);

    let rules = all_rules(doc);
    let editor = rules.iter().find(|r| r.name == "Editor").unwrap();
    let sids: Vec<&str> = criteria(&editor.match_)
        .iter()
        .filter(|c| matches!(c.field, Field::UserSid | Field::UserGroups))
        .flat_map(|c| c.values.iter().map(String::as_str))
        .collect();
    assert_eq!(sids, ["S-1-5-32-545", "S-1-5-32-545"]);
    let publisher = criteria(&editor.match_)
        .into_iter()
        .find(|c| c.field == Field::SignerPublisher)
        .unwrap();
    assert_eq!(publisher.values, ["EXAMPLE SOFTWARE LTD"]);
    assert_eq!(
        publisher.signer.as_ref().unwrap().component,
        Some(SubjectComponent::O)
    );
    assert!(has_field(editor, Field::MetaProductName));
    assert!(has_field(editor, Field::MetaOriginalFilename));

    let pf = rules.iter().find(|r| r.name == "Program files").unwrap();
    assert!(matches!(&pf.match_, Match::All(c) if matches!(c[1], Match::Not(_))));

    let bad = rules.iter().find(|r| r.name == "Bad tool").unwrap();
    assert!(has_field(bad, Field::HashAuthenticodeSha256));
    assert!(has_field(bad, Field::HashSha256));

    let script = rules.iter().find(|r| r.name == "Login script").unwrap();
    assert!(
        script
            .object_types
            .iter()
            .all(|t| matches!(t, ObjectType::Script(_)))
    );

    // Any-publisher allow is kept disabled; Windows directory allow raises PAL2001.
    let any_pub = rules
        .iter()
        .find(|r| r.name == "Signed installers")
        .unwrap();
    assert!(!any_pub.enabled);
    assert!(
        out.report
            .items
            .iter()
            .any(|i| i.lints.iter().any(|l| l == "PAL2001"))
    );

    // Packaged app publisher rule maps the package name onto the family name.
    let app = rules.iter().find(|r| r.name == "Corp app").unwrap();
    assert!(has_field(app, Field::PackageFamilyName));

    // Extensions are recorded.
    let carry = &out.carry_over.policies[0];
    assert_eq!(
        carry
            .collection_settings
            .get("Exe/Services")
            .map(String::as_str),
        Some("Enabled")
    );
    assert_eq!(
        carry
            .collection_settings
            .get("Exe/SystemApps")
            .map(String::as_str),
        Some("Enabled")
    );
    assert_eq!(out.report.summary.unsupported, 0, "{:#?}", out.report.items);
}

#[test]
fn legacy_empty_not_configured_collection_is_reported() {
    let root = RULECOLL_ROOT_ELEMENT;
    let x = format!(
        r#"<{root} Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured" /></{root}>"#
    );
    let out = legacy_xml::import(x.as_bytes(), &ImportOptions::default()).unwrap();
    assert!(
        out.report
            .items
            .iter()
            .any(|i| i.detail.contains("does not override"))
    );
    assert!(out.document.rule_sets.is_empty());
}

#[test]
fn legacy_round_trips_through_the_compiler() {
    let out = legacy_xml::import(legacy_xml().as_bytes(), &ImportOptions::default()).unwrap();
    let (rc, _) = crate::native::rulecoll::translate_to_rulecoll(
        &out.document,
        &crate::native::rulecoll::RuleCollTranslateOptions {
            include_hardened_baseline: false,
            ..Default::default()
        },
    )
    .unwrap();
    let hashes: Vec<_> = rc
        .collections
        .iter()
        .flat_map(|c| &c.rules)
        .filter_map(|r| match &r.condition {
            crate::native::rulecoll::RuleCondition::Hash { hashes } => Some(hashes.len()),
            _ => None,
        })
        .collect();
    assert!(!hashes.is_empty());
}

#[test]
fn csv_with_bom_semicolons_quotes_and_mapping() {
    let csv = "\u{feff}Name;SHA256;Owner;Review By;Ignored\r\n\"Tool; one\";0x{h1};alice;2027-01-31;x\r\n\"Tool \"\"two\"\"\";{h2};;;\r\n";
    let csv = csv
        .replace("{h1}", &H1.to_ascii_uppercase())
        .replace("{h2}", H2);
    assert_eq!(detect_format(csv.as_bytes()), Some(SourceFormat::Csv));
    let out = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    let rules = all_rules(&out.document);
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].name, "Tool; one");
    assert_eq!(rules[0].metadata.owner.as_deref(), Some("alice"));
    assert_eq!(rules[0].metadata.review_by, Date::parse("2027-01-31"));
    assert_eq!(criteria(&rules[0].match_)[0].values, [H1]);
    assert_eq!(rules[1].name, "Tool \"two\"");
}

#[test]
fn invalid_rows_are_reported_with_their_number() {
    let csv = format!("hash,path\n{H1},\nnothex,\n,relative\\path\n12345,\n");
    let err = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap_err();
    let ImportError::Rows(rows) = err else {
        panic!("{err:?}")
    };
    assert_eq!(rows.iter().map(|r| r.row).collect::<Vec<_>>(), [3, 4, 5]);
    assert!(rows[0].reason.contains("hexadecimal"));
    assert!(rows[1].reason.contains("not absolute"));
    assert!(rows[2].reason.contains("hex digits"));
    let out = list::import(
        csv.as_bytes(),
        &ListOptions {
            skip_invalid: true,
            ..ListOptions::default()
        },
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(all_rules(&out.document).len(), 1);
    assert_eq!(out.report.summary.unsupported, 3);
}

#[test]
fn json_ndjson_and_column_map() {
    let json = format!(
        r#"[{{"digest":"{H1}","label":"A","action":"deny"}},{{"digest":"{H2}","label":"B"}}]"#
    );
    let map = ColumnMap {
        columns: [
            ("digest".to_owned(), Column::Hash),
            ("label".to_owned(), Column::Name),
        ]
        .into_iter()
        .collect(),
    };
    let opts = ListOptions {
        map: map.clone(),
        target: Some(ListTarget {
            rule_set: "Blocked".into(),
            kind: RuleSetKind::Blocklist,
        }),
        ..ListOptions::default()
    };
    let out = list::import(json.as_bytes(), &opts, &ImportOptions::default()).unwrap();
    let rules = all_rules(&out.document);
    assert_eq!(
        rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["A", "B"]
    );
    assert_eq!(out.document.rule_sets[0].kind, RuleSetKind::Blocklist);

    let ndjson = format!(
        "{{\"sha256\":\"{H1}\",\"publisher\":\"CN=Example\",\"product\":\"P\"}}\n\n{{\"path\":\"%PROGRAMFILES%\\\\App\\\\**\"}}\n"
    );
    assert_eq!(detect_format(ndjson.as_bytes()), Some(SourceFormat::Ndjson));
    let out = list::import(
        ndjson.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(all_rules(&out.document).len(), 2);

    // An allow row cannot go into a blocklist target.
    let mixed = format!("[{{\"sha256\":\"{H1}\",\"action\":\"allow\"}}]");
    assert!(list::import(mixed.as_bytes(), &opts, &ImportOptions::default()).is_err());
}

#[test]
fn ioc_hash_list_goes_to_a_deny_list() {
    let text = format!("# IOC feed\n{H1} dropper\n\n{S1}\n");
    assert_eq!(detect_format(text.as_bytes()), Some(SourceFormat::HashList));
    let out = list::import(
        text.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(out.document.rule_sets[0].kind, RuleSetKind::Blocklist);
    let rules = all_rules(&out.document);
    assert_eq!(rules.len(), 2);
    assert_eq!(criteria(&rules[1].match_)[0].field, Field::HashSha1);
    assert!(
        rules
            .iter()
            .all(|r| matches!(r.action, crate::model::Action::Deny(_)))
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "bounds the import time of a large list"
)]
fn hundred_thousand_hash_rows_import_quickly() {
    let mut csv = String::from("sha256,name\n");
    for i in 0..100_000u32 {
        csv.push_str(&format!("{:064x},row {i}\n", u128::from(i) + 1));
    }
    let start = std::time::Instant::now();
    let out = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(all_rules(&out.document).len(), 100_000);
    assert!(start.elapsed().as_secs() < 120, "{:?}", start.elapsed());
}

#[test]
fn merge_adds_updates_by_id_and_equivalence_and_replace_removes() {
    let csv1 = format!("sha256,name\n{H1},One\n{H2},Two\n");
    let first = list::import(
        csv1.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    let existing = first.document;

    // Same content, fresh IDs: merge matches by equivalence and keeps the old IDs.
    let regenerated = list::import(
        csv1.as_bytes(),
        &ListOptions::default(),
        &ImportOptions {
            id_salt: Some("x".into()),
            ..ImportOptions::default()
        },
    )
    .unwrap()
    .document;
    let mut draft = regenerated.clone();
    draft.rule_sets[0]
        .name
        .clone_from(&existing.rule_sets[0].name);
    let (merged, changes) = merge(&existing, &draft, MergeMode::Merge).unwrap();
    assert!(changes.created.is_empty());
    assert_eq!(changes.unchanged, 2);
    assert_eq!(merged, existing);
    assert_eq!(changes.updated.len(), 0, "{changes:?}");
    assert_eq!(merged.policy.revision, existing.policy.revision);

    // A new row is created; a renamed one is updated.
    let h3 = "5".repeat(64);
    let csv2 = format!("sha256,name\n{H1},One renamed\n{h3},Three\n");
    let d2 = list::import(
        csv2.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap()
    .document;
    let (merged, changes) = merge(&existing, &d2, MergeMode::Merge).unwrap();
    assert_eq!(changes.updated.len(), 1);
    assert_eq!(changes.created.len(), 1);
    assert_eq!(merged.rule_sets[0].rules.len(), 3);
    assert_eq!(merged.policy.revision, existing.policy.revision + 1);

    let (replaced, changes) = merge(&existing, &d2, MergeMode::Replace).unwrap();
    assert_eq!(replaced.rule_sets[0].rules.len(), 2);
    assert!(!changes.removed.is_empty());
}

#[test]
fn rules_the_validator_rejects_are_dropped_and_reported() {
    // An allow whose only identity is SHA-1 is rejected (ADR 0008).
    let csv = format!("sha256,name\n{H1},Strong\n{S1},Weak\n");
    let out = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    let rules = all_rules(&out.document);
    assert_eq!(
        rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        ["Strong"]
    );
    let weak = out.report.items.iter().find(|i| i.source == "3").unwrap();
    assert_eq!(weak.fidelity, Fidelity::Unsupported);
    assert!(
        weak.detail.contains("weak_hash_only_allow"),
        "{}",
        weak.detail
    );
    assert!(weak.rule_ids.is_empty());
    out.document.validate().unwrap();
}

#[test]
fn csv_export_flattens_rules_and_defuses_formulas() {
    let csv = format!("sha256,name,owner\n{H1},=cmd,ops\n");
    let out = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    let text = export::rules_csv(&out.document);
    let mut lines = text.lines();
    assert_eq!(lines.next().unwrap(), export::CSV_HEADER.join(","));
    let row = lines.next().unwrap();
    assert!(row.contains("'=cmd"));
    assert!(row.contains(&format!("hash.sha256 equals {H1}")));
    assert!(row.contains(",ops,"));
    // The CSV reads back with the generic CSV parser.
    let parsed = list::parse_csv(&text, ',').unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].len(), parsed[1].len());
}

#[test]
fn fidelity_report_renders_json_and_markdown() {
    let out = ci_xml::import(&xml(&base_with_everything()), &ImportOptions::default()).unwrap();
    let json = serde_json::to_value(&out.report).unwrap();
    assert_eq!(json["source_format"], "ci_xml");
    assert!(json["summary"]["mapped"].as_u64().unwrap() > 0);
    let md = out.report.to_markdown();
    assert!(md.starts_with("# Import fidelity report"));
    assert!(md.contains("## mapped"));
    assert!(md.contains("## approximated"));
}

#[test]
fn format_detection() {
    let root = RULECOLL_ROOT_ELEMENT;
    assert_eq!(
        detect_format(
            format!("<?xml version=\"1.0\"?>\n<!-- c --><{root} Version=\"1\"/>").as_bytes()
        ),
        Some(SourceFormat::LegacyXml)
    );
    assert_eq!(
        detect_format(&xml(&default_os_template())),
        Some(SourceFormat::CiXml)
    );
    assert_eq!(
        detect_format(b"schema_version: 1.0.0\n"),
        Some(SourceFormat::PalisadeYaml)
    );
    assert_eq!(detect_format(b"<Other/>"), None);
    let utf16: Vec<u8> = [0xFF, 0xFE]
        .into_iter()
        .chain(
            format!("<{root} Version=\"1\"/>")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    assert_eq!(detect_format(&utf16), Some(SourceFormat::LegacyXml));
}

#[test]
fn eku_values_decode_to_dotted_oids() {
    assert_eq!(
        ci_xml::eku_oid(CERTIFIED_DRIVER_EKU_HEX).as_deref(),
        Some(CERTIFIED_DRIVER_EKU_OID)
    );
    // 1.3.6.1.5.5.7.3.3 (code signing).
    assert_eq!(
        ci_xml::eku_oid("01082B06010505070303").as_deref(),
        Some("1.3.6.1.5.5.7.3.3")
    );
    assert_eq!(ci_xml::eku_oid("0105FF"), None);
    assert_eq!(ci_xml::eku_oid("zz"), None);
}

#[test]
fn version_asymmetry_matches_the_compiler() {
    use crate::native::ci::translate::map_version_constraint;
    for (op, vals, deny) in [
        (Operator::VersionGe, vec!["1.0.0.0"], false),
        (Operator::VersionLe, vec!["2.0.0.0"], false),
        (Operator::VersionBetween, vec!["1.0.0.0", "2.0.0.0"], false),
        (Operator::VersionGe, vec!["1.0.0.0"], true),
        (Operator::VersionLe, vec!["2.0.0.0"], true),
        (Operator::VersionBetween, vec!["1.0.0.0", "2.0.0.0"], true),
    ] {
        let vals: Vec<String> = vals.into_iter().map(str::to_owned).collect();
        let range = map_version_constraint(Some(op), &vals, deny).unwrap();
        let tree = ci_xml::version_tree(range.min, range.max, deny).unwrap();
        let Match::Criterion(c) = &tree else { panic!() };
        assert_eq!((c.operator, c.values.clone()), (op, vals), "deny={deny}");
    }
    assert!(ci_xml::version_tree(Some(VersionEx::MAX), None, true).is_none());
}

#[test]
fn names_are_cleaned_and_bounded() {
    assert_eq!(clean_name("  a\u{202e}b\tc  ", "x"), "a b c");
    assert_eq!(clean_name("\u{7}", "fallback"), "fallback");
    assert_eq!(clean_name(&"n".repeat(500), "x").chars().count(), 128);
}

// ---------------------------------------------------------------------
// Edge paths of the list importer, the exporter, merge, the report and
// the native importers.
// ---------------------------------------------------------------------

fn list_opts(format: SourceFormat) -> ListOptions {
    ListOptions {
        format: Some(format),
        ..ListOptions::default()
    }
}

fn blocklist_opts() -> ListOptions {
    ListOptions {
        target: Some(ListTarget {
            rule_set: "Blocked".into(),
            kind: RuleSetKind::Blocklist,
        }),
        ..ListOptions::default()
    }
}

fn row_err(csv: &str, opts: &ListOptions) -> String {
    match list::import(csv.as_bytes(), opts, &ImportOptions::default()).unwrap_err() {
        ImportError::Rows(rows) => rows[0].reason.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_known_header_maps_to_its_column() {
    for (h, c) in [
        ("SHA-256", Column::Hash),
        ("Authenticode", Column::AuthenticodeSha256),
        ("Full Path", Column::Path),
        ("Signer", Column::Publisher),
        ("product_name", Column::Product),
        ("binary_name", Column::Filename),
        ("original_filename", Column::Filename),
        ("min_version", Column::Version),
        ("Minimum Version", Column::Version),
        ("max_version", Column::MaxVersion),
        ("maximum-version", Column::MaxVersion),
        ("disposition", Column::Action),
        ("title", Column::Name),
        ("justification", Column::Comment),
        ("owner", Column::Owner),
        ("ticket_ref", Column::Ticket),
        ("change", Column::Ticket),
        ("review", Column::ReviewBy),
        ("expires_at", Column::Expires),
        ("expiry", Column::Expires),
        ("\"Expires\"", Column::Expires),
    ] {
        assert_eq!(Column::from_header(h), Some(c), "{h}");
    }
    assert_eq!(Column::from_header("unrelated"), None);
}

#[test]
fn csv_parser_handles_multiline_fields_blank_lines_and_errors() {
    let rows = list::parse_csv("a,b\r\n\"x\ny\",z\r\n\r\nlast,row", ',').unwrap();
    assert_eq!(rows, [["a", "b"], ["x\ny", "z"], ["last", "row"]]);
    let rows = list::parse_csv("a\rb\r", ',').unwrap();
    assert_eq!(rows, [["a"], ["b"]]);
    let err = list::parse_csv("a\n\"open\nstill", ',').unwrap_err();
    assert_eq!(err.row, 2);
    assert!(err.reason.contains("unterminated"));
    assert_eq!(list::detect_delimiter("a|b|c"), '|');
    assert_eq!(list::detect_delimiter("a\tb"), '\t');
    assert_eq!(list::detect_delimiter("single"), ',');
    // An unterminated quote fails the CSV import as a row error.
    let err = list::import(
        b"sha256\n\"abc",
        &list_opts(SourceFormat::Csv),
        &ImportOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ImportError::Rows(_)));
}

#[test]
fn list_sources_that_cannot_be_read_fail_cleanly() {
    let imp = |bytes: &[u8], o: &ListOptions| list::import(bytes, o, &ImportOptions::default());
    assert!(matches!(
        imp(b"", &ListOptions::default()),
        Err(ImportError::Format(_))
    ));
    assert!(matches!(
        imp(b"", &list_opts(SourceFormat::Csv)),
        Err(ImportError::Parse(_))
    ));
    assert!(matches!(
        imp(b"sha256\n", &list_opts(SourceFormat::Csv)),
        Err(ImportError::Parse(m)) if m.contains("no rows")
    ));
    assert!(matches!(
        imp(b"{\"a\":1}", &list_opts(SourceFormat::Json)),
        Err(ImportError::Parse(m)) if m.contains("JSON array")
    ));
    assert!(matches!(
        imp(b"[1", &list_opts(SourceFormat::Json)),
        Err(ImportError::Parse(_))
    ));
    assert!(matches!(
        imp(b"[1]", &list_opts(SourceFormat::Json)),
        Err(ImportError::Rows(r)) if r[0].reason.contains("not a JSON object")
    ));
    assert!(matches!(
        imp(b"{\"a\":1}\nnot json\n", &list_opts(SourceFormat::Ndjson)),
        Err(ImportError::Rows(r)) if r[0].row == 2
    ));
    assert!(matches!(
        imp(b"<SiPolicy/>", &list_opts(SourceFormat::CiXml)),
        Err(ImportError::Format(m)) if m.contains("not a list format")
    ));
    assert!(matches!(
        imp(&[0xC3, 0x28], &list_opts(SourceFormat::Csv)),
        Err(ImportError::Parse(m)) if m.contains("UTF-8")
    ));
    let mixed = ListOptions {
        target: Some(ListTarget {
            rule_set: "Mixed".into(),
            kind: RuleSetKind::Mixed,
        }),
        ..ListOptions::default()
    };
    assert!(matches!(
        imp(format!("sha256\n{H1}\n").as_bytes(), &mixed),
        Err(ImportError::Format(_))
    ));
    let too_many = "x\n".repeat(list::MAX_ROWS + 1);
    assert!(matches!(
        imp(too_many.as_bytes(), &list_opts(SourceFormat::HashList)),
        Err(ImportError::Parse(m)) if m.contains("at most")
    ));
}

#[test]
fn list_rows_cover_every_column_and_hash_kind() {
    let md5 = "a".repeat(32);
    let sha384 = "b".repeat(96);
    let sha512 = "c".repeat(128);
    let csv = format!(
        "authenticode_sha256,md5,sha384,sha512,path,filename,version,max_version,ticket,expires,action,name\n\
         {H1},{md5},{sha384},{sha512},C:\\Tools\\bad.exe,bad.exe,1.0,2.0,CHG-7,2027-01-01,deny,Everything\n\
         {H2},,,,,,3,,,2027-02-03T04:05:06Z,block,\n\
         ,,,,\\\\server\\share\\x.exe,,,4.0,,,deny,\n"
    );
    let out = list::import(csv.as_bytes(), &blocklist_opts(), &ImportOptions::default()).unwrap();
    let rules = all_rules(&out.document);
    assert_eq!(rules.len(), 3, "{:#?}", out.report.items);
    let first = rules[0];
    assert!(matches!(&first.match_, Match::All(c) if matches!(c[0], Match::Any(_))));
    for f in [
        Field::HashAuthenticodeSha256,
        Field::HashMd5,
        Field::HashSha384,
        Field::HashSha512,
        Field::PathFull,
        Field::MetaOriginalFilename,
    ] {
        assert!(has_field(first, f), "{f:?}");
    }
    let ops: Vec<Operator> = criteria(&first.match_)
        .iter()
        .filter(|c| c.field == Field::MetaFileVersion)
        .map(|c| c.operator)
        .collect();
    assert_eq!(ops, [Operator::VersionBetween]);
    assert_eq!(first.metadata.ticket_ref.as_deref(), Some("CHG-7"));
    assert!(first.expires_at.is_some());
    assert!(rules[1].expires_at.is_some());
    assert!(
        criteria(&rules[1].match_)
            .iter()
            .any(|c| c.operator == Operator::VersionGe)
    );
    assert!(
        criteria(&rules[2].match_)
            .iter()
            .any(|c| c.operator == Operator::VersionLe)
    );
    assert_eq!(rules[2].name, "\\\\server\\share\\x.exe");

    // JSON null and number values become an empty and a text value.
    let json = format!(r#"[{{"sha256":"{H1}","comment":null,"name":5}}]"#);
    let out = list::import(
        json.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap();
    assert_eq!(all_rules(&out.document)[0].name, "5");
}

#[test]
fn invalid_list_rows_give_their_reason() {
    let d = ListOptions::default();
    assert!(
        row_err(&format!("sha256,action\n{H1},maybe\n"), &d).contains("neither allow nor deny")
    );
    assert!(row_err(&format!("sha256,action\n{H1},deny\n"), &d).contains("cannot go into"));
    assert!(row_err("path\nC:\\a\u{1}b\n", &d).contains("control character"));
    let long = format!("path\nC:\\{}\n", "a".repeat(2100));
    assert!(row_err(&long, &d).contains("longer than"));
    assert!(row_err("filename\ndir\\tool.exe\n", &d).contains("path separator"));
    assert!(row_err("filename,version\ntool.exe,abc\n", &d).contains("not a dotted version"));
    assert!(row_err("filename,max_version\ntool.exe,abc\n", &d).contains("not a dotted version"));
    assert!(row_err("name,owner\nOnly a name,ops\n", &d).contains("no hash, path"));
    assert!(row_err(&format!("sha256,review_by\n{H1},soon\n"), &d).contains("review_by"));
    assert!(row_err(&format!("sha256,expires\n{H1},never\n"), &d).contains("expires"));
    assert!(row_err("publisher\nL=Sydney\n", &d).contains("neither CN nor O"));
    // A row with only a version is named after its row number.
    let out = list::import(
        b"version\n1.2.3.4\n",
        &ListOptions {
            skip_invalid: true,
            ..ListOptions::default()
        },
        &ImportOptions::default(),
    );
    if let Ok(out) = out {
        assert!(out.report.items.iter().any(|i| i.source == "2"));
    }
}

#[test]
fn csv_export_covers_every_tree_shape_and_unreferenced_sets() {
    use crate::library::{LibraryId, LibraryRef, Pin};
    use crate::model::Criterion;
    let c = |f, v: &str| Match::Criterion(Criterion::new(f, Operator::Equals, [v]));
    assert_eq!(export::match_summary(&Match::All(Vec::new())), "everything");
    let flag = Match::Criterion(Criterion::new(
        Field::SignerTbsHash,
        Operator::Exists,
        Vec::<String>::new(),
    ));
    let tree = Match::All(vec![
        c(Field::HashSha256, H1),
        Match::Any(vec![c(Field::PathFull, "C:\\a"), flag]),
        Match::Not(Box::new(c(Field::MetaProductName, "P"))),
    ]);
    let s = export::match_summary(&tree);
    assert!(s.contains(" AND ("), "{s}");
    assert!(s.contains(" OR "), "{s}");
    assert!(s.contains("NOT ("), "{s}");
    assert!(s.contains("signer.tbs_hash exists"), "{s}");
    let r = Match::Ref(LibraryRef {
        id: LibraryId(derive_uuid7(None, "lib")),
        pin: Pin::Latest,
    });
    assert!(export::match_summary(&r).starts_with("ref "));
    assert_eq!(export::csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(export::csv_cell("-1"), "'-1");

    let csv = format!("sha256,name,expires\n{H1},Tool,2027-01-01\n");
    let mut doc = list::import(
        csv.as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap()
    .document;
    doc.policy.rule_sets.clear();
    let text = export::rules_csv(&doc);
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains("2027-01-01"), "{text}");
}

#[test]
fn merge_creates_sets_replaces_in_place_and_rejects_invalid_results() {
    let existing = list::import(
        format!("sha256,name\n{H1},One\n{H2},Two\n").as_bytes(),
        &ListOptions::default(),
        &ImportOptions::default(),
    )
    .unwrap()
    .document;

    // A draft rule set with no target is added.
    let other = list::import(
        format!("sha256,name\n{},Three\n", "6".repeat(64)).as_bytes(),
        &ListOptions {
            target: Some(ListTarget {
                rule_set: "Other".into(),
                kind: RuleSetKind::Allowlist,
            }),
            ..ListOptions::default()
        },
        &ImportOptions::default(),
    )
    .unwrap()
    .document;
    let (merged, changes) = merge(&existing, &other, MergeMode::Merge).unwrap();
    assert_eq!(changes.created_rule_sets.len(), 1);
    assert_eq!(changes.created.len(), 1);
    assert_eq!(merged.rule_sets.len(), 2);
    assert_eq!(merged.policy.rule_sets.len(), 2);

    // Replace keeps unchanged rules and reports changed ones.
    let mut draft = existing.clone();
    draft.rule_sets[0].rules[1].name = "Two renamed".into();
    let (_, changes) = merge(&existing, &draft, MergeMode::Replace).unwrap();
    assert_eq!(changes.unchanged, 1);
    assert_eq!(changes.updated.len(), 1);
    assert!(changes.removed.is_empty());

    // A new rule set that reuses existing rule IDs does not validate.
    let mut dup = existing.clone();
    dup.rule_sets[0].id = crate::model::RuleSetId(derive_uuid7(None, "dup-set"));
    dup.rule_sets[0].name = "Duplicate".into();
    let err = merge(&existing, &dup, MergeMode::Merge).unwrap_err();
    let ImportError::Invalid(findings) = err else {
        panic!("{err:?}")
    };
    assert!(!findings.is_empty());
    assert!(findings.iter().all(|f| f.severity == "error"));
}

#[test]
fn report_helpers_errors_and_detection_edges() {
    for f in [
        Fidelity::Mapped,
        Fidelity::Approximated,
        Fidelity::Unsupported,
        Fidelity::Informational,
    ] {
        assert!(!f.as_str().is_empty());
    }
    for f in [
        SourceFormat::CiXml,
        SourceFormat::CiBinary,
        SourceFormat::LegacyXml,
        SourceFormat::Csv,
        SourceFormat::Json,
        SourceFormat::Ndjson,
        SourceFormat::HashList,
        SourceFormat::PalisadeYaml,
    ] {
        assert!(!f.as_str().is_empty());
    }
    assert_eq!(md_cell("a|b\nc\rd"), "a\\|b c d");

    let mut report = FidelityReport::new(SourceFormat::Csv);
    assert!(report.is_lossless());
    report.push("row", "2", Fidelity::Unsupported, "bad | row");
    report.recount();
    assert!(!report.is_lossless());
    assert!(report.to_markdown().contains("## unsupported (1)"));

    for (sev, name) in [
        (crate::validate::Severity::Error, "error"),
        (crate::validate::Severity::Warning, "warning"),
        (crate::validate::Severity::Info, "info"),
    ] {
        let e = crate::validate::ValidationError {
            code: crate::validate::ErrorCode::DuplicateId,
            severity: sev,
            path: "/rule_sets/0".into(),
            message: "m".into(),
        };
        let d = DraftFinding::from(&e);
        assert_eq!(d.severity, name);
        assert_eq!(d.path, "/rule_sets/0");
    }

    let rows: Vec<list::RowError> = (1..=25)
        .map(|row| list::RowError {
            row,
            reason: "r".into(),
        })
        .collect();
    let shown = ImportError::Rows(rows).to_string();
    assert!(shown.starts_with("25 invalid row(s)"));
    assert_eq!(shown.lines().count(), 21);
    assert!(
        ImportError::Parse("p".into())
            .to_string()
            .contains("cannot read")
    );
    assert!(
        ImportError::Format("f".into())
            .to_string()
            .contains("unsupported source")
    );
    let inv = ImportError::Invalid(vec![DraftFinding {
        code: "c".into(),
        severity: "error".into(),
        path: "/p".into(),
        message: "m".into(),
    }]);
    assert!(inv.to_string().contains("c /p: m"));

    assert_eq!(
        detect_format(&[0x30, 0x82, 0x01, 0x00, 0x02]),
        Some(SourceFormat::CiBinary)
    );
    assert_eq!(
        detect_format(b"{\"schema_version\": \"1.0.0\",\n\"policy\": {}}"),
        Some(SourceFormat::PalisadeYaml)
    );
    assert_eq!(
        detect_format(b"# yaml-language-server: $schema=x\n"),
        Some(SourceFormat::PalisadeYaml)
    );
    assert_eq!(rule_position("/rule_sets/1/rules/2/name"), Some((1, 2)));
    assert_eq!(rule_position("/policy/name"), None);
    assert_eq!(rule_position("/rule_sets/0/name"), None);
    assert_eq!(rule_position("/rule_sets/x/rules/0"), None);
}

#[test]
fn pruning_reports_rules_without_items_and_fails_on_document_errors() {
    use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder};
    let weak = Match::Criterion(crate::model::Criterion::new(
        Field::HashSha1,
        Operator::Equals,
        [S1],
    ));
    let strong = Match::Criterion(crate::model::Criterion::new(
        Field::HashSha256,
        Operator::Equals,
        [H1],
    ));
    let mut doc = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(1, strong))
                .rule(RuleBuilder::allow(2, weak)),
        )
        .build();
    let mut report = FidelityReport::new(SourceFormat::Csv);
    prune_until_valid(&mut doc, &mut report, &BTreeMap::new()).unwrap();
    assert_eq!(doc.rule_sets[0].rules.len(), 1);
    assert_eq!(report.summary.unsupported, 1);
    assert_eq!(report.items[0].construct, "rule");

    // A duplicate rule set ID is not a rule error: the import fails.
    let mut doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            3,
            Match::Criterion(crate::model::Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                [H1],
            )),
        )))
        .build();
    let mut copy = doc.rule_sets[0].clone();
    copy.rules[0].id = crate::model::RuleId(derive_uuid7(None, "other-rule"));
    doc.rule_sets.push(copy);
    let err = prune_until_valid(&mut doc, &mut report, &BTreeMap::new()).unwrap_err();
    assert!(matches!(err, ImportError::Invalid(_)));
}

fn tbs_signer(id: &str, name: &str) -> Signer {
    Signer {
        id: id.into(),
        name: name.into(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs(TBS.to_ascii_uppercase()),
        cert_ekus: Vec::new(),
        cert_issuer: None,
        cert_publisher: None,
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: None,
        origin: Origin::Manual,
        backref: None,
    }
}

fn allow_signer(p: &mut CiPolicy, sc: usize, id: &str, except: &[&str]) {
    p.scenarios[sc]
        .product_signers
        .allowed_signers
        .push(AllowedSigner {
            signer_id: id.into(),
            except_deny_rules: except.iter().map(|s| (*s).to_owned()).collect(),
        });
}

fn file_rule(id: &str, kind: FileRuleKind, f: impl FnOnce(&mut FileRule)) -> FileRule {
    let mut r = FileRule::new(id, kind);
    f(&mut r);
    r
}

fn refer(p: &mut CiPolicy, sc: usize, id: &str) {
    p.scenarios[sc]
        .product_signers
        .file_rules_ref
        .push(id.into());
}

fn report_has(out: &ImportOutcome, needle: &str) -> bool {
    out.report.items.iter().any(|i| i.detail.contains(needle))
}

/// A base policy with one of nearly every signer, file rule and setting
/// shape the importer handles specially.
fn base_with_edge_cases() -> CiPolicy {
    use crate::native::ci::ir::{AppIdTag, AppIdTags, AppSetting};
    let mut p = CiPolicy::new_base(deterministic_guid("edges"), "Edges");
    p.options.insert(RuleOption::EnabledUmci);
    p.options.insert(RuleOption::EnabledInheritDefaultPolicy);
    p.options.insert(RuleOption::RequiredEvSigners);
    for (id, hex) in [
        ("ID_EKU_E_CD", CERTIFIED_DRIVER_EKU_HEX.to_owned()),
        ("ID_EKU_E_BAD", "0105FF".to_owned()),
        ("ID_EKU_E_REF", "01082B06010505070303".to_owned()),
    ] {
        p.ekus.push(Eku {
            id: id.into(),
            friendly_name: None,
            value_hex: hex,
            comment: None,
            origin: Origin::Manual,
            backref: None,
        });
    }
    p.macros.push(Macro {
        id: "Empty".into(),
        value: String::new(),
    });

    // File rules referenced from the user scenario.
    let user_rules = [
        file_rule("ID_ALLOW_A_PKG", FileRuleKind::Allow, |r| {
            r.package_family_name = Some("Corp.App_*".into());
            r.package_version = Some(VersionEx::new(1, 0, 0, 0));
        }),
        file_rule("ID_ALLOW_A_PKG2", FileRuleKind::Allow, |r| {
            r.package_family_name = Some("Corp.Other_abc".into());
        }),
        file_rule("ID_ALLOW_A_WILD", FileRuleKind::Allow, |r| {
            r.file_name = Some("tool*.exe".into());
            r.app_ids = Some("host.exe; ;other.exe".into());
        }),
        file_rule("ID_ALLOW_A_NOHOST", FileRuleKind::Allow, |r| {
            r.file_name = Some("plugin.dll".into());
            r.app_ids = Some("$(Empty)".into());
            r.extra_attrs.insert("FutureAttr".into(), "1".into());
        }),
        file_rule("ID_ALLOW_A_NOTHING", FileRuleKind::Allow, |r| {
            r.friendly_name = Some("Nothing to test".into());
        }),
        file_rule("ID_ALLOW_A_ALL", FileRuleKind::Allow, |r| {
            r.file_name = Some("*".into());
        }),
        file_rule("ID_ALLOW_A_HOSTED", FileRuleKind::Allow, |r| {
            r.friendly_name = Some("Hosted Hash Sha256".into());
            r.hash = Some(H1.into());
            r.app_ids = Some("host.exe".into());
        }),
        file_rule("ID_DENY_D_S1", FileRuleKind::Deny, |r| {
            r.friendly_name = Some("Bad Hash Sha1".into());
            r.hash = Some(S1.into());
        }),
        file_rule("ID_DENY_D_PS1", FileRuleKind::Deny, |r| {
            r.friendly_name = Some("Bad Hash Page Sha1".into());
            r.hash = Some(S1.into());
        }),
        file_rule("ID_DENY_D_PS256", FileRuleKind::Deny, |r| {
            r.friendly_name = Some("Bad Hash Page Sha256".into());
            r.hash = Some(H2.into());
        }),
        file_rule("ID_DENY_D_PLAIN", FileRuleKind::Deny, |r| {
            r.friendly_name = Some("Plain".into());
            r.hash = Some("5".repeat(40));
        }),
    ];
    for r in user_rules {
        let id = r.id.clone();
        p.file_rules.push(r);
        refer(&mut p, 1, &id);
    }
    // More hashes of one file than fit in one criterion.
    for i in 0..30u32 {
        let id = format!("ID_ALLOW_A_BIG{i}");
        p.file_rules.push(file_rule(&id, FileRuleKind::Allow, |r| {
            r.friendly_name = Some("Big Hash Sha256".into());
            r.hash = Some(format!("{:064X}", i + 100));
        }));
        refer(&mut p, 1, &id);
    }

    // Exceptions and file attributes used by signers.
    for r in [
        file_rule("ID_DENY_D_EXSHA1", FileRuleKind::Deny, |r| {
            r.hash = Some(S1.into());
        }),
        file_rule("ID_DENY_D_EXNAME", FileRuleKind::Deny, |r| {
            r.file_name = Some("excluded.exe".into());
        }),
        file_rule("ID_DENY_D_EXNONE", FileRuleKind::Deny, |_| {}),
        file_rule("ID_ALLOW_A_EXOK", FileRuleKind::Allow, |r| {
            r.file_name = Some("allowed.exe".into());
        }),
        file_rule("ID_FILEATTRIB_F_NAMED", FileRuleKind::FileAttrib, |r| {
            r.product_name = Some("Driver Suite".into());
        }),
        file_rule("ID_FILEATTRIB_F_VER", FileRuleKind::FileAttrib, |r| {
            r.minimum_file_version = Some(VersionEx::new(1, 0, 0, 0));
        }),
        file_rule("ID_FILEATTRIB_F_EMPTY", FileRuleKind::FileAttrib, |_| {}),
        file_rule("ID_FILEATTRIB_F_REF", FileRuleKind::FileAttrib, |r| {
            r.file_name = Some("ref.exe".into());
        }),
    ] {
        p.file_rules.push(r);
    }

    let mut s = tbs_signer("ID_SIGNER_S_CDFP", "Certified file publisher");
    s.cert_ekus = vec!["ID_EKU_E_CD".into()];
    s.cert_publisher = Some("Driver Vendor".into());
    s.file_attrib_refs = vec!["ID_FILEATTRIB_F_NAMED".into()];
    p.signers.push(s);
    allow_signer(&mut p, 0, "ID_SIGNER_S_CDFP", &[]);

    let mut s = tbs_signer("ID_SIGNER_S_CD", "Certified");
    s.cert_ekus = vec!["ID_EKU_E_CD".into(), "ID_EKU_E_BAD".into()];
    s.sign_time_after = Some("2024-01-01T00:00:00Z".into());
    p.signers.push(s);
    allow_signer(&mut p, 0, "ID_SIGNER_S_CD", &[]);

    let mut s = tbs_signer("ID_SIGNER_S_SV", "Signed version");
    s.cert_issuer = Some("Example CA".into());
    s.file_attrib_refs = vec!["ID_FILEATTRIB_F_VER".into(), "ID_FILEATTRIB_F_EMPTY".into()];
    s.cert_oem_id = Some("oem".into());
    p.signers.push(s);
    allow_signer(&mut p, 1, "ID_SIGNER_S_SV", &[]);

    let mut s = tbs_signer("ID_SIGNER_S_PUB", "Publisher");
    s.cert_publisher = Some("Example Ltd".into());
    s.cert_ekus = vec!["ID_EKU_E_REF".into()];
    s.file_attrib_refs = vec!["ID_FILEATTRIB_F_REF".into()];
    p.signers.push(s);
    // The same signer in both scenarios with different exceptions: two
    // rules from one seed.
    allow_signer(&mut p, 0, "ID_SIGNER_S_PUB", &[]);
    allow_signer(
        &mut p,
        1,
        "ID_SIGNER_S_PUB",
        &["ID_DENY_D_EXSHA1", "ID_DENY_D_EXNAME", "ID_DENY_D_EXNONE"],
    );

    let mut s = tbs_signer("ID_SIGNER_S_ROOT", "Well-known root");
    s.cert_root = CertRoot::Wellknown(0x06);
    p.signers.push(s);
    allow_signer(&mut p, 1, "ID_SIGNER_S_ROOT", &[]);

    p.signers
        .push(tbs_signer("ID_SIGNER_S_DENY", "Denied with exception"));
    p.scenarios[1]
        .product_signers
        .denied_signers
        .push(DeniedSigner {
            signer_id: "ID_SIGNER_S_DENY".into(),
            except_allow_rules: vec!["ID_ALLOW_A_EXOK".into()],
        });

    p.signers
        .push(tbs_signer("ID_SIGNER_S_GHOST", "Renamed away"));
    allow_signer(&mut p, 1, "ID_SIGNER_S_GHOST", &[]);
    p.signers.push(tbs_signer("ID_SIGNER_S_UNUSED", "Unused"));
    p.signers.push(tbs_signer("ID_SIGNER_S_CI", "CI signer"));
    p.ci_signers.push("ID_SIGNER_S_CI".into());

    let mut ts = tbs_signer("ID_SIGNER_S_TEST", "Test signer");
    ts.cert_root = CertRoot::Tbs("EE".repeat(32));
    p.signers.push(ts);
    p.scenarios[1]
        .test_signers
        .allowed_signers
        .push(AllowedSigner {
            signer_id: "ID_SIGNER_S_TEST".into(),
            except_deny_rules: Vec::new(),
        });
    p.scenarios[1].minimum_hash_algorithm = Some(0x800C);
    p.scenarios[1].app_id_tags = Some(AppIdTags {
        enforce_dll: false,
        tags: vec![AppIdTag {
            key: "k".into(),
            value: "v".into(),
        }],
    });

    for (name, value) in [
        ("B", SettingValue::Boolean(true)),
        ("Bin", SettingValue::Binary(vec![0xAB, 0x01])),
        ("S", SettingValue::String("text".into())),
    ] {
        p.settings.push(Setting {
            provider: "Corp".into(),
            key: "K".into(),
            value_name: name.into(),
            value,
            comment: None,
            origin: Origin::Manual,
        });
    }
    p.app_settings.push(AppSetting {
        app_manifest: "app".into(),
        name: "Opt".into(),
        values: vec!["a".into(), "b".into()],
    });
    p
}

fn edge_xml() -> String {
    let bytes = emit_xml(
        &base_with_edge_cases(),
        &XmlEmitOptions {
            allow_unsupported_options: true,
            ..XmlEmitOptions::default()
        },
    )
    .unwrap();
    String::from_utf8(bytes)
        .unwrap()
        .replace(
            "<CertEKU ID=\"ID_EKU_E_REF\"",
            "<CertEKU ID=\"ID_EKU_E_GONE\"",
        )
        .replace(
            "<FileAttribRef RuleID=\"ID_FILEATTRIB_F_REF\"",
            "<FileAttribRef RuleID=\"ID_FILEATTRIB_F_GONE\"",
        )
        .replace(
            "<AllowedSigner SignerId=\"ID_SIGNER_S_GHOST\"",
            "<AllowedSigner SignerId=\"ID_SIGNER_S_NONE\"",
        )
        .replace(
            "SignTimeAfter=\"2024-01-01T00:00:00Z\"",
            "SignTimeAfter=\"2024-01-01T00:00:00\"",
        )
        .replace("</SiPolicy>", "<FutureExtension/></SiPolicy>")
}

#[test]
fn native_edge_cases_are_mapped_or_reported() {
    let out = ci_xml::import(edge_xml().as_bytes(), &ImportOptions::default()).unwrap();
    let rules = all_rules(&out.document);
    let named = |prefix: &str| {
        rules
            .iter()
            .filter(|r| r.name.starts_with(prefix))
            .copied()
            .collect::<Vec<_>>()
    };

    // Signer levels.
    assert!(named("Certified file publisher (CertifiedDriverFilePublisher)").len() == 1);
    assert!(named("Certified (CertifiedDriver)").len() == 1);
    assert!(named("Signed version (SignedVersion)").len() == 1);
    assert_eq!(named("Publisher (").len(), 2, "one per scenario");
    let cd = named("Certified (CertifiedDriver)")[0];
    let tbs = criteria(&cd.match_)
        .into_iter()
        .find(|c| c.field == Field::SignerTbsHash)
        .unwrap();
    assert_eq!(
        tbs.signer.as_ref().unwrap().signed_after.as_deref(),
        Some("2024-01-01T00:00:00Z")
    );
    let sv = named("Signed version")[0];
    assert!(!sv.enabled, "dropped OEM ID and attribute widen the allow");
    assert!(has_field(sv, Field::SignerIssuer));
    assert!(named("Denied with exception")[0].action.kind().as_str() == "deny");

    // Report entries for what cannot be expressed.
    for needle in [
        "value cannot be decoded",
        "EKU `ID_EKU_E_GONE` is not defined",
        "FileAttribRef `ID_FILEATTRIB_F_GONE` is not defined",
        "CertOemID",
        "FileAttrib `ID_FILEATTRIB_F_EMPTY`",
        "exception `ID_DENY_D_EXNONE` cannot be expressed",
        "1 ExceptAllowRule exception(s)",
        "referenced by a signing scenario but not defined",
        "not referenced by any signing scenario; not imported",
        "well-known root",
        "test signers only apply",
        "MinimumHashAlgorithm",
        "AppID tags have no Palisade equivalent",
        "CiSigners kept as compile settings",
        "an element this importer does not know",
        "reserved or unsupported by the OS",
        "minimum package version",
        "expand to nothing",
        "attribute `FutureAttr`",
        "no condition Palisade can test",
        "allow-all rule (`FileName=\"*\"`)",
    ] {
        assert!(
            report_has(&out, needle),
            "{needle}: {:#?}",
            out.report.items
        );
    }

    // File rules.
    let pkg = rules.iter().find(|r| r.name == "ID_ALLOW_A_PKG").unwrap();
    assert!(!pkg.enabled);
    assert_eq!(pkg.object_types, [ObjectType::PackagedApp]);
    let wild = rules.iter().find(|r| r.name == "ID_ALLOW_A_WILD").unwrap();
    let parent = criteria(&wild.match_)
        .into_iter()
        .find(|c| c.field == Field::ParentFileName)
        .unwrap();
    assert_eq!(parent.values, ["host.exe", "other.exe"]);
    let hosted = rules.iter().find(|r| r.name == "Hosted").unwrap();
    assert!(has_field(hosted, Field::ParentFileName));
    let big = rules.iter().find(|r| r.name == "Big").unwrap();
    assert!(
        criteria(&big.match_)
            .iter()
            .all(|c| c.values.len() <= crate::model::limits::MAX_VALUES_PER_CRITERION)
    );
    assert_eq!(
        criteria(&big.match_)
            .iter()
            .map(|c| c.values.len())
            .sum::<usize>(),
        30
    );
    let bad = rules.iter().find(|r| r.name == "Bad").unwrap();
    for f in [
        Field::HashAuthenticodeSha1,
        Field::HashPageSha1,
        Field::HashPageSha256,
    ] {
        assert!(has_field(bad, f), "{f:?}");
    }
    let plain = rules.iter().find(|r| r.name == "Plain").unwrap();
    assert!(has_field(plain, Field::HashAuthenticodeSha1));

    // Carry-over of settings, app settings and unknown elements.
    let carry = &out.carry_over.policies[0];
    assert_eq!(
        carry.settings.get("Corp/K/B").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        carry.settings.get("Corp/K/Bin").map(String::as_str),
        Some("AB01")
    );
    assert_eq!(
        carry.settings.get("Corp/K/S").map(String::as_str),
        Some("text")
    );
    assert_eq!(
        carry
            .settings
            .get("AppSettings/app/Opt")
            .map(String::as_str),
        Some("a;b")
    );
    assert_eq!(carry.ci_signers, ["CI signer"]);
    assert_eq!(carry.opaque_elements, ["FutureExtension"]);
}

#[test]
fn native_policy_kinds_and_sets_are_handled() {
    // An invalid scenario value is reported.
    let mut p = CiPolicy::new_base(deterministic_guid("scenario"), "Scenario");
    p.file_rules
        .push(file_rule("ID_DENY_D_1", FileRuleKind::Deny, |r| {
            r.hash = Some(H1.into());
        }));
    refer(&mut p, 0, "ID_DENY_D_1");
    let text = String::from_utf8(xml(&p)).unwrap().replace(
        "<SigningScenario Value=\"131\"",
        "<SigningScenario Value=\"99\"",
    );
    if let Ok(out) = ci_xml::import(text.as_bytes(), &ImportOptions::default()) {
        assert!(report_has(&out, "only scenarios 131"));
    }

    // An AppID tagging policy is not imported.
    let text = String::from_utf8(xml(&p))
        .unwrap()
        .replace("Base Policy", "AppID Tagging Policy");
    let out = ci_xml::import(text.as_bytes(), &ImportOptions::default()).unwrap();
    assert!(out.document.rule_sets.is_empty());
    assert!(report_has(&out, "AppID tagging policies"));
    assert_eq!(out.carry_over.policies[0].policy_type, "app_id_tagging");

    // A reserved (not blocklist) GUID is skipped.
    let reserved = "{A8012CFC-D8AE-493C-B2EA-510F035F1250}";
    let text = String::from_utf8(xml(&p))
        .unwrap()
        .replace(&deterministic_guid("scenario").to_braced_upper(), reserved);
    let out = ci_xml::import(text.as_bytes(), &ImportOptions::default()).unwrap();
    assert!(out.document.rule_sets.is_empty());
    assert!(report_has(&out, "managed by the OS"));

    // Allow-all with no denies is the allow-all template.
    let mut p = CiPolicy::new_base(deterministic_guid("allow-all"), "Allow all");
    p.file_rules
        .push(file_rule("ID_ALLOW_A_1", FileRuleKind::Allow, |r| {
            r.file_name = Some("*".into());
        }));
    refer(&mut p, 1, "ID_ALLOW_A_1");
    let out = ci_xml::import(&xml(&p), &ImportOptions::default()).unwrap();
    assert!(
        out.document
            .policy
            .metadata
            .tags
            .iter()
            .any(|t| t == "template:allow-all")
    );

    // Two enforcing bases that allow files: their allows are disabled.
    let base = |seed: &str, h: &str| {
        let mut p = CiPolicy::new_base(deterministic_guid(seed), seed);
        p.file_rules
            .push(file_rule("ID_ALLOW_A_1", FileRuleKind::Allow, |r| {
                r.hash = Some(h.into());
            }));
        refer(&mut p, 1, "ID_ALLOW_A_1");
        xml(&p)
    };
    let (a, b) = (base("one", H1), base("two", H2));
    let out = ci_xml::import_set(
        &[
            Source {
                label: "a.xml",
                bytes: &a,
            },
            Source {
                label: "b.xml",
                bytes: &b,
            },
        ],
        &ImportOptions {
            force_audit: false,
            ..ImportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.document.policy.mode, Mode::Enforce);
    assert!(report_has(&out, "several base policies"));
    assert!(all_rules(&out.document).iter().all(|r| !r.enabled));

    // A supplemental's deny rules and denied signers are ignored by the OS.
    let mut s = supplemental_with_signer();
    s.file_rules
        .push(file_rule("ID_DENY_D_1", FileRuleKind::Deny, |r| {
            r.hash = Some(H2.into());
        }));
    refer(&mut s, 1, "ID_DENY_D_1");
    s.signers.push(tbs_signer("ID_SIGNER_S_DENY", "Denied"));
    s.scenarios[1]
        .product_signers
        .denied_signers
        .push(DeniedSigner {
            signer_id: "ID_SIGNER_S_DENY".into(),
            except_allow_rules: Vec::new(),
        });
    let out = ci_xml::import(&xml(&s), &ImportOptions::default()).unwrap();
    assert!(report_has(&out, "deny rule in a supplemental policy"));
    assert!(report_has(&out, "denied signer in a supplemental policy"));
    assert!(report_has(&out, "which is not in the imported set"));

    // A binary that looks compiled but is not fails to decompile.
    let mut junk = vec![0x30, 0x82, 0x00, 0x10];
    junk.extend([0u8; 16]);
    let err = ci_xml::import(
        &junk,
        &ImportOptions {
            allow_experimental_binary: true,
            ..ImportOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, ImportError::Parse(_)));
    assert!(matches!(
        ci_xml::import(b"sha256\n", &ImportOptions::default()),
        Err(ImportError::Format(_))
    ));
}

fn legacy_doc(collections: &str) -> String {
    let root = RULECOLL_ROOT_ELEMENT;
    format!("<{root} Version=\"1\">{collections}</{root}>")
}

#[test]
fn legacy_edge_cases_are_mapped_or_reported() {
    let pubrule = |id: &str, name: &str, cond: &str, ex: &str| {
        format!(
            r#"<FilePublisherRule Id="{id}" Name="{name}" Description="d" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions>{cond}</Conditions>{ex}</FilePublisherRule>"#
        )
    };
    let pc = |p: &str, prod: &str, bin: &str, lo: &str, hi: &str| {
        format!(
            r#"<FilePublisherCondition PublisherName="{p}" ProductName="{prod}" BinaryName="{bin}"><BinaryVersionRange LowSection="{lo}" HighSection="{hi}" /></FilePublisherCondition>"#
        )
    };
    let rules = [
        pubrule(
            "11111111-0000-4000-8000-000000000001",
            "Plain publisher",
            &pc("Example Ltd", "Prod*", "tool?.exe", "1.0.0.0", "2.0.0.0"),
            "",
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000002",
            "CN and O",
            &pc("CN=Example, O=Example Org, C=AU", "*", "*", "*", "3.0.0.0"),
            &format!(
                "<Exceptions>{}{}</Exceptions>",
                pc("CN=Ex, O=Org", "*", "x.exe", "*", "*"),
                pc("L=Nowhere", "*", "*", "*", "*")
            ),
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000003",
            "Quoted",
            &pc("O=&quot;Example, Inc&quot;, C=US", "*", "*", "*", "*"),
            "",
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000004",
            "Any publisher of a product",
            &pc("*", "Corp Suite", "*", "*", "*"),
            "",
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000005",
            "Bad version",
            &pc("Example", "*", "*", "abc", "*"),
            "",
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000006",
            "Unterminated",
            &pc("O=&quot;Open, C=US", "*", "*", "*", "*"),
            "",
        ),
        pubrule(
            "11111111-0000-4000-8000-000000000007",
            "Bad part",
            &pc("=x", "*", "*", "*", "*"),
            "",
        ),
        format!(
            r#"<FileHashRule Id="11111111-0000-4000-8000-000000000008" Name="Sha1" Description="" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA1" Data="0X{s1}" SourceFileName="old.exe" /></FileHashCondition></Conditions></FileHashRule>"#,
            s1 = S1
        ),
        r#"<FileHashRule Id="11111111-0000-4000-8000-000000000009" Name="Empty hash" Description="" UserOrGroupSid="S-1-1-0" Action="Deny"><Conditions><FileHashCondition /></Conditions></FileHashRule>"#.to_owned(),
    ]
    .concat();
    let mi = r#"<RuleCollection Type="ManagedInstaller" EnforcementMode="AuditOnly"><FilePathRule Id="11111111-0000-4000-8000-00000000000a" Name="Installer" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%OSDRIVE%\Installer\*" /></Conditions></FilePathRule></RuleCollection>"#;
    let x = legacy_doc(&format!(
        r#"<RuleCollection Type="Exe" EnforcementMode="NotConfigured">{rules}</RuleCollection>{mi}<PolicyExtensions><X/></PolicyExtensions>"#
    ));
    let out = legacy_xml::import(x.as_bytes(), &ImportOptions::default()).unwrap();
    let all = all_rules(&out.document);
    let rule = |n: &str| *all.iter().find(|r| r.name == n).unwrap();

    let plain = rule("Plain publisher");
    let ops: Vec<(Field, Operator)> = criteria(&plain.match_)
        .iter()
        .map(|c| (c.field, c.operator))
        .collect();
    assert!(ops.contains(&(Field::SignerPublisher, Operator::Equals)));
    assert!(ops.contains(&(Field::MetaProductName, Operator::Wildcard)));
    assert!(ops.contains(&(Field::MetaOriginalFilename, Operator::Wildcard)));
    assert!(ops.contains(&(Field::MetaFileVersion, Operator::VersionBetween)));
    assert_eq!(plain.description.as_deref(), Some("d"));

    let cn = rule("CN and O");
    assert!(
        !cn.enabled,
        "publisher allow dropping O/C from DN widens scope and must import disabled"
    );
    assert!(
        criteria(&cn.match_)
            .iter()
            .any(|c| c.operator == Operator::VersionLe)
    );
    assert!(matches!(&cn.match_, Match::All(c) if matches!(c.last(), Some(Match::Not(_)))));
    let quoted = rule("Quoted");
    assert_eq!(criteria(&quoted.match_)[0].values, ["Example, Inc"]);
    assert!(rule("Any publisher of a product").enabled);
    assert!(has_field(rule("Sha1"), Field::HashSha1));

    for needle in [
        "NotConfigured with rules",
        "managed-installer rules",
        "publisher compared by CN only; O, C of the DN not compared",
        "an exception is compared more loosely",
        "exception dropped",
        "is not a version",
        "is not a distinguished name",
        "hash condition without hashes",
        "old.exe",
    ] {
        assert!(
            report_has(&out, needle),
            "{needle}: {:#?}",
            out.report.items
        );
    }
    assert!(
        out.report
            .items
            .iter()
            .any(|i| i.construct == "policy_extensions")
    );
    assert_eq!(out.carry_over.policies[0].opaque_elements.len(), 1);
}

#[test]
fn fidelity_report_push_matches_recount_for_every_status() {
    let mut report = FidelityReport::new(SourceFormat::HashList);
    for (idx, fidelity) in [
        Fidelity::Mapped,
        Fidelity::Approximated,
        Fidelity::Unsupported,
        Fidelity::Informational,
        Fidelity::Mapped,
        Fidelity::Approximated,
        Fidelity::Mapped,
    ]
    .into_iter()
    .enumerate()
    {
        let pushed_idx = report.push("hash", format!("row-{idx}"), fidelity, "checked");
        assert_eq!(pushed_idx, idx);
        let incremental = report.summary;
        report.recount();
        assert_eq!(incremental, report.summary);
    }
    assert_eq!(report.summary.mapped, 3);
    assert_eq!(report.summary.approximated, 2);
    assert_eq!(report.summary.unsupported, 1);
    assert_eq!(report.summary.informational, 1);
}
