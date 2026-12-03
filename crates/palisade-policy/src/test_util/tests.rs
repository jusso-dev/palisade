//! Builders produce valid documents matching their inputs.

use super::*;
use crate::decision::{Outcome, ReasonCode};

#[test]
fn ids_options_facts_and_evaluation() {
    assert_eq!(policy_id(1), policy_id(1));
    assert_ne!(policy_id(1).to_string(), rule_set_id(1).to_string());
    assert_ne!(rule_set_id(1).to_string(), rule_id(1).to_string());
    assert_ne!(rule_id(1), rule_id(2));
    assert_eq!(
        rule_id(0xdead_beef).to_string(),
        "01936b2e-8c4a-7003-9f21-0000deadbeef"
    );

    let rule = RuleBuilder::audit(4, hash('c'))
        .object_types(&[])
        .disabled()
        .order(200_000)
        .priority(-3)
        .build();
    assert_eq!(
        (rule.id, rule.name.as_str(), rule.order, rule.priority),
        (rule_id(4), "Rule 4", Some(200_000), Some(-3))
    );
    assert!(rule.object_types.is_empty() && !rule.enabled);
    let set = RuleSetBuilder::mixed(9).read_only().build();
    assert!(set.read_only && !set.mandatory);
    let doc = PolicyBuilder::new()
        .precedence(PrecedenceModel::FirstMatch)
        .mode(Mode::Audit)
        .build();
    assert_eq!(
        (doc.policy.precedence_model, doc.policy.mode),
        (PrecedenceModel::FirstMatch, Mode::Audit)
    );

    let f = facts()
        .with(Field::MetaProductName, "Example Suite")
        .sha256('a')
        .build();
    assert_eq!(
        (f.get(Field::MetaProductName), f.get(Field::HashSha256)),
        (Some("Example Suite"), Some(sha256_of('a').as_str()))
    );

    let a = facts().sha256('a');
    let d = subject(&a).decide(&PolicyBuilder::new().validate());
    assert_eq!(
        (d.outcome(), d.reason_code()),
        (Outcome::Blocked, ReasonCode::ImplicitDenyUnknown)
    );

    let allow = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
        .validate();
    assert_eq!(subject(&a).decide(&allow).outcome(), Outcome::Allowed);
    assert_eq!(
        subject(&facts().sha256('b')).decide(&allow).outcome(),
        Outcome::Blocked
    );
    assert_eq!(
        subject(&a)
            .object_type(ObjectType::Library)
            .decide(&allow)
            .outcome(),
        Outcome::Blocked
    );

    let mandatory = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::mandatory_blocklist(1).rule(RuleBuilder::deny(1, hash('a'))))
        .rule_set(
            RuleSetBuilder::allowlist(2).rule(RuleBuilder::allow(2, publisher("Example Ltd"))),
        )
        .validate();
    let d = subject(&facts().sha256('a').signed_by("Example Ltd")).decide(&mandatory);
    assert_eq!(
        (d.outcome(), d.reason_code()),
        (Outcome::Blocked, ReasonCode::MandatoryDeny)
    );

    let audit = PolicyBuilder::new().mode(Mode::Audit).validate();
    assert_eq!(subject(&a).decide(&audit).outcome(), Outcome::Blocked);
    let d = subject(&a).decide_in_mode(&audit).unwrap();
    assert_eq!(
        (d.outcome(), d.would_have_been(), d.mode()),
        (Outcome::AllowedAudit, Outcome::Blocked, Mode::Audit)
    );

    let tree_policy = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            1,
            all(vec![under(r"C:\Tools"), not(hash('b'))]),
        )))
        .validate();
    for (h, path, expected) in [
        ('a', r"C:\Tools\x.exe", Outcome::Allowed),
        ('b', r"C:\Tools\x.exe", Outcome::Blocked),
        ('a', r"C:\Other\x.exe", Outcome::Blocked),
    ] {
        assert_eq!(
            subject(&facts().sha256(h).path(path))
                .decide(&tree_policy)
                .outcome(),
            expected
        );
    }

    let ctx_policy = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
        .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(
            2,
            all(vec![
                hash('a'),
                criterion(Field::UserIsAdmin, Operator::IsFalse, &[]),
            ]),
        )))
        .validate();
    let ctx = || {
        context()
            .user("S-1-5-21-1-2-3-1001", &[])
            .hostname("host-1")
    };
    assert_eq!(
        subject(&a)
            .context(ctx().admin(true))
            .decide(&ctx_policy)
            .outcome(),
        Outcome::Allowed
    );
    let d = subject(&a).context(ctx().admin(false)).decide(&ctx_policy);
    assert_eq!(
        (d.outcome(), d.reason_code()),
        (Outcome::Blocked, ReasonCode::ExplicitDeny)
    );
}

#[test]
#[should_panic(expected = "the test policy is not valid")]
fn an_invalid_policy_panics_with_its_errors() {
    let _ = PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(1, hash('a')))
                .rule(RuleBuilder::allow(1, hash('b'))),
        )
        .validate();
}

#[test]
#[should_panic(expected = "is not a stored fact")]
fn a_path_field_by_name_panics_instead_of_being_dropped() {
    let _ = facts().with(Field::PathExtension, "exe");
}

#[test]
#[should_panic(expected = "is not a stored fact")]
fn a_context_field_by_name_panics_instead_of_being_dropped() {
    let _ = facts().with(Field::UserName, "alice");
}

#[test]
#[should_panic(expected = "is not a hex digit")]
fn a_hash_needs_a_hex_digit() {
    let _ = sha256_of('z');
}
