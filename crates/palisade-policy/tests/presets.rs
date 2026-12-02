//! The match-tree presets of #33, each with a snapshot of its expansion.
//!
//! A preset is sugar for an ordinary tree, so its expansion is part of the
//! policy format: a change shows up as a snapshot diff. Review and accept
//! new snapshots with `cargo insta review`.

#![allow(clippy::unwrap_used)]

use palisade_core::RuleId;
use palisade_policy::model::preset::{
    MAX_METARULE_CONTEXT, PresetError, metarule, post_allow_attribute, publisher_product_version,
    signed_in_directory,
};
use palisade_policy::model::{Action, Criterion, DenyOptions, Field, Match, Operator};

fn settings() -> insta::Settings {
    let mut s = insta::Settings::clone_current();
    s.set_prepend_module_to_snapshot(false);
    s.set_omit_expression(true);
    s.set_snapshot_path("snapshots/presets");
    s
}

fn no_values(field: Field, operator: Operator) -> Criterion {
    Criterion::new(field, operator, Vec::<String>::new())
}

/// Every preset's tree passes validation as an allow rule.
fn validates(tree: &Match) {
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Presets",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]
        },
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60",
            "name": "Set",
            "kind": "allowlist",
            "rules": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e61",
                "name": "Rule",
                "match": tree,
                "action": {"type": "allow"}
            }]
        }]
    });
    let doc = palisade_policy::model::PolicyDocument::from_json(&json.to_string()).unwrap();
    if let Err(e) = doc.validate() {
        panic!("{e:#?}");
    }
}

#[test]
fn metarule_expands_to_an_identity_and_its_context() {
    let tree = metarule(
        Criterion::new(Field::SignerPublisher, Operator::Equals, ["Example Ltd"]),
        vec![
            no_values(Field::UserIsAdmin, Operator::IsFalse),
            Criterion::new(Field::DeviceHostname, Operator::Wildcard, ["WS-*"]),
        ],
    )
    .unwrap();
    validates(&tree);
    settings().bind(|| insta::assert_json_snapshot!("metarule", tree));
    // One criterion alone is the identity itself.
    let alone = metarule(
        Criterion::new(Field::HashSha256, Operator::Equals, ["a".repeat(64)]),
        vec![],
    )
    .unwrap();
    assert!(matches!(alone, Match::Criterion(_)));
}

#[test]
fn metarule_rejects_what_the_form_does_not_allow() {
    let identity = || Criterion::new(Field::SignerPublisher, Operator::Equals, ["Example Ltd"]);
    let admin = || no_values(Field::UserIsAdmin, Operator::IsTrue);
    assert_eq!(metarule(admin(), vec![]), Err(PresetError::NotAnIdentity));
    assert_eq!(
        metarule(
            Criterion::new(Field::SignerPublisher, Operator::NotEquals, ["Example Ltd"]),
            vec![]
        ),
        Err(PresetError::NotAnIdentity)
    );
    assert_eq!(
        metarule(identity(), vec![admin(); MAX_METARULE_CONTEXT + 1]),
        Err(PresetError::TooManyContextCriteria(
            MAX_METARULE_CONTEXT + 1
        ))
    );
    assert_eq!(
        metarule(identity(), vec![admin(), identity()]),
        Err(PresetError::NotContext(1))
    );
    assert!(metarule(identity(), vec![admin(); MAX_METARULE_CONTEXT]).is_ok());
    for e in [
        PresetError::NotAnIdentity,
        PresetError::TooManyContextCriteria(5),
        PresetError::NotContext(2),
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn signed_in_directory_expands_to_a_directory_and_a_signer() {
    let tree = signed_in_directory(r" C:\Program Files\Example ", "Example Ltd", None);
    validates(&tree);
    settings().bind(|| insta::assert_json_snapshot!("signed_in_directory", tree));
    let with_product = signed_in_directory(
        r"C:\Program Files\Example",
        "Example Ltd",
        Some("Example Editor".to_owned()),
    );
    validates(&with_product);
    settings().bind(|| insta::assert_json_snapshot!("signed_in_directory_product", with_product));
}

#[test]
fn publisher_product_version_expands_to_a_version_floor() {
    let tree = publisher_product_version("Example Ltd", "Example Editor", "2.0");
    validates(&tree);
    settings().bind(|| insta::assert_json_snapshot!("publisher_product_version", tree));
}

#[test]
fn post_allow_attribute_expands_to_a_stage_five_rule() {
    let id: RuleId = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e62".parse().unwrap();
    let tree = Match::All(vec![
        Match::Criterion(Criterion::new(
            Field::ProcessCommandLine,
            Operator::Regex,
            [r"(?i)-enc|iex"],
        )),
        Match::Criterion(no_values(Field::UserIsAdmin, Operator::IsFalse)),
    ]);
    let rule = post_allow_attribute(
        id,
        "Block encoded commands for non-admins",
        tree,
        Action::Deny(DenyOptions::default()),
    )
    .unwrap();
    assert!(rule.attribute);
    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Presets",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60"]
        },
        "rule_sets": [{
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e60",
            "name": "Set",
            "kind": "mixed",
            "rules": [rule]
        }]
    });
    let doc = palisade_policy::model::PolicyDocument::from_json(&json.to_string()).unwrap();
    if let Err(e) = doc.validate() {
        panic!("{e:#?}");
    }
    settings().bind(|| insta::assert_json_snapshot!("post_allow_attribute", rule));

    // Audit is also allowed; allow is rejected.
    let audit = post_allow_attribute(
        id,
        "Audit non-admin run",
        Match::Criterion(no_values(Field::UserIsAdmin, Operator::IsFalse)),
        Action::Audit {},
    );
    assert!(audit.is_ok());
    assert_eq!(
        post_allow_attribute(
            id,
            "Invalid allow",
            Match::Criterion(no_values(Field::UserIsAdmin, Operator::IsFalse)),
            Action::Allow {},
        ),
        Err(PresetError::InvalidAttributeAction)
    );
    assert!(!PresetError::InvalidAttributeAction.to_string().is_empty());
}

#[test]
fn domain_controller_exclusions_preset_validates_on_dedicated_data_paths() {
    use palisade_policy::model::Timestamp;
    use palisade_policy::model::preset::{
        DOMAIN_CONTROLLER_SYSVOL_NETLOGON_NOTE, domain_controller_exclusions,
    };

    assert!(DOMAIN_CONTROLLER_SYSVOL_NETLOGON_NOTE.contains("SYSVOL"));
    assert!(DOMAIN_CONTROLLER_SYSVOL_NETLOGON_NOTE.contains("NETLOGON"));

    let created = Timestamp(1_764_000_000);
    let expires = Timestamp(1_764_000_000 + 180 * 86_400);
    let exclusions = domain_controller_exclusions(
        r"D:\AD\NTDS",
        Some(r"D:\AD\SYSVOL\staging"),
        "identity-ops",
        created,
        expires,
    );
    assert_eq!(exclusions.inventory_exclusions.len(), 2);
    assert_eq!(exclusions.hash_skip_paths.len(), 2);
    assert!(exclusions.monitoring_exclusions.is_empty());

    let json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "name": "Domain Controller Baseline",
            "revision": 1,
            "mode": "enforce",
            "exclusions": exclusions,
            "rule_sets": []
        },
        "rule_sets": []
    });
    let doc = palisade_policy::model::PolicyDocument::from_json(&json.to_string()).unwrap();
    let validated = doc.validate().expect("DC exclusions preset validates");
    assert!(!validated.warnings().is_empty());
}
