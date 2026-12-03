//! `publisher_product` preset, TBS hash strength by position, and signer precedence tiers (#31).

#![allow(clippy::unwrap_used)]

use palisade_core::ObjectType;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::Outcome;
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{ObjectFacts, PathVariables, SignerStatus};
use palisade_policy::model::preset::PublisherProduct;
use palisade_policy::model::{
    Criterion, Field, Match, Operator, PrecedenceModel, PrecedenceOptions, SignerOptions,
    TbsPosition, TierTiebreak,
};
use palisade_policy::precedence::{Spec, Tier};
use palisade_policy::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, TRACE, facts, publisher,
};
use palisade_policy::validate::{ErrorCode, Severity, ValidatedPolicy};

const TBS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const LEAF_THUMB: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const LEAF_TBS: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const RULE: &str = "/rule_sets/0/rules/0/match";

fn allow_policy(tree: Match) -> PolicyBuilder {
    PolicyBuilder::new().rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, tree)))
}
fn deny_policy(tree: Match) -> PolicyBuilder {
    PolicyBuilder::new().rule_set(RuleSetBuilder::blocklist(1).rule(RuleBuilder::deny(1, tree)))
}
fn findings(p: PolicyBuilder) -> Vec<(ErrorCode, Severity, String)> {
    let list = match p.build().validate() {
        Ok(v) => v.warnings().to_vec(),
        Err(e) => e,
    };
    list.into_iter()
        .map(|f| (f.code, f.severity, f.path))
        .collect()
}
fn decide(policy: &ValidatedPolicy, facts: &ObjectFacts) -> Outcome {
    let (variables, context) = (PathVariables::new(), EvaluationContext::new());
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts,
        variables: &variables,
        context: &context,
    };
    Evaluator::new(policy)
        .unwrap()
        .evaluate(&subject, TRACE)
        .outcome()
}
fn crit(field: Field, operator: Operator, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, operator, values.iter().copied()))
}
fn eq(field: Field, value: &str) -> Match {
    crit(field, Operator::Equals, &[value])
}
fn tbs(position: Option<TbsPosition>, value: &str) -> Match {
    Match::Criterion(Criterion {
        signer: Some(Box::new(SignerOptions {
            position,
            ..SignerOptions::default()
        })),
        ..Criterion::new(Field::SignerTbsHash, Operator::Equals, [value])
    })
}
fn opts(f: impl FnOnce(&mut PrecedenceOptions)) -> PrecedenceOptions {
    let mut o = PrecedenceOptions::default();
    f(&mut o);
    o
}

fn evil_corp() -> ObjectFacts {
    let mut f = facts()
        .with(Field::MetaProductName, "Example Editor")
        .with(Field::MetaOriginalFilename, "editor.exe")
        .with(Field::MetaFileVersion, "2.5")
        .signer(SignerStatus::Valid, "Evil Corp")
        .build();
    let s = &mut f.signers.as_mut().unwrap()[0];
    s.leaf_thumbprint_sha256 = Some(LEAF_THUMB.to_owned());
    s.details.leaf_tbs_hash = Some(LEAF_TBS.to_owned());
    s.details.intermediate_tbs_hashes = Some(vec![]);
    s.details.root_tbs_hash = Some(TBS.to_owned());
    f
}

fn decide_pair(
    allow: Match,
    deny: Match,
    model: PrecedenceModel,
    options: PrecedenceOptions,
    mixed: bool,
    facts: &ObjectFacts,
) -> Outcome {
    let mut p = PolicyBuilder::new().precedence(model);
    p = if mixed {
        p.rule_set(
            RuleSetBuilder::mixed(1)
                .rule(RuleBuilder::allow(1, allow))
                .rule(RuleBuilder::deny(2, deny)),
        )
    } else {
        p.rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, allow)))
            .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(2, deny)))
    };
    let mut doc = p.build();
    doc.policy.precedence_options = options;
    decide(&doc.validate().unwrap(), facts)
}

#[test]
fn preset_builds_the_recommended_tree() {
    let tree = PublisherProduct::new("Example Software Ltd", "Example Editor")
        .original_filename("editor.exe")
        .min_version("2.0")
        .max_version("2.9")
        .into_match();
    let Match::All(children) = &tree else {
        panic!("not an `all`: {tree:?}")
    };
    let shape: Vec<_> = children
        .iter()
        .map(|c| match c {
            Match::Criterion(c) => (c.field, c.operator, c.values.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    let v = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        shape,
        [
            (
                Field::SignerPublisher,
                Operator::Equals,
                v(&["Example Software Ltd"])
            ),
            (
                Field::MetaProductName,
                Operator::Equals,
                v(&["Example Editor"])
            ),
            (
                Field::MetaOriginalFilename,
                Operator::Equals,
                v(&["editor.exe"])
            ),
            (
                Field::MetaFileVersion,
                Operator::VersionBetween,
                v(&["2.0", "2.9"])
            ),
        ]
    );
    let Match::All(ref c) = PublisherProduct::new("  Example Software Ltd\t", " Example Editor ")
        .min_version(" 2.0 ")
        .into_match()
    else {
        panic!()
    };
    let values: Vec<&str> = c
        .iter()
        .filter_map(|m| match m {
            Match::Criterion(c) => Some(c.values[0].as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(values, ["Example Software Ltd", "Example Editor", "2.0"]);
    let bad = PublisherProduct::new("Example Software Ltd", "   ")
        .min_version("two")
        .into_match();
    let codes: Vec<_> = findings(allow_policy(bad))
        .into_iter()
        .map(|(c, _, p)| (c, p))
        .collect();
    assert_eq!(
        codes,
        [
            (
                ErrorCode::InvalidValue,
                format!("{RULE}/all/1/criterion/values/0")
            ),
            (
                ErrorCode::InvalidValue,
                format!("{RULE}/all/2/criterion/values/0")
            ),
        ]
    );
    assert!(matches!(&PublisherProduct::new("P", "Q").into_match(), Match::All(c) if c.len() == 2));
    for (preset, op) in [
        (
            PublisherProduct::new("P", "Q").min_version("1.0"),
            Operator::VersionGe,
        ),
        (
            PublisherProduct::new("P", "Q").max_version("1.0"),
            Operator::VersionLe,
        ),
    ] {
        let Match::All(ref c) = preset.into_match() else {
            panic!()
        };
        assert!(matches!(&c[2], Match::Criterion(c) if c.operator == op));
    }
}

#[test]
fn preset_is_a_clean_allow_that_fails_closed() {
    let tree = PublisherProduct::new("Example Software Ltd", "Example Editor")
        .original_filename("editor.exe")
        .min_version("2.0")
        .max_version("2.9")
        .into_match();
    assert!(findings(allow_policy(tree.clone())).is_empty());
    assert_eq!(Spec::of(&tree).tier, Tier::SignerFileVersion);
    let policy = allow_policy(tree).validate();
    let object = |version: &str, status| {
        facts()
            .with(Field::MetaProductName, "Example Editor")
            .with(Field::MetaOriginalFilename, "EDITOR.EXE")
            .with(Field::MetaFileVersion, version)
            .signer(status, "Example Software Ltd")
            .build()
    };
    assert_eq!(
        decide(&policy, &object("2.5", SignerStatus::Valid)),
        Outcome::Allowed
    );
    assert_eq!(
        decide(&policy, &object("3.0", SignerStatus::Valid)),
        Outcome::Blocked
    );
    for status in [
        SignerStatus::DigestMismatch,
        SignerStatus::Revoked,
        SignerStatus::Expired,
        SignerStatus::UntrustedRoot,
    ] {
        assert_eq!(
            decide(&policy, &object("2.5", status)),
            Outcome::Blocked,
            "{status:?}"
        );
    }
    let mut unexamined = object("2.5", SignerStatus::Valid);
    unexamined.signers = None;
    assert_eq!(decide(&policy, &unexamined), Outcome::Blocked);
    let no_product = facts()
        .with(Field::MetaOriginalFilename, "editor.exe")
        .with(Field::MetaFileVersion, "2.5")
        .signer(SignerStatus::Valid, "Example Software Ltd")
        .build();
    assert_eq!(decide(&policy, &no_product), Outcome::Blocked);
    assert!(findings(allow_policy(publisher("Example Software Ltd"))).is_empty());
}

#[test]
fn tbs_strength_and_signer_precedence_tiers() {
    for pos in [
        None,
        Some(TbsPosition::Any),
        Some(TbsPosition::Intermediate),
        Some(TbsPosition::Root),
    ] {
        assert_eq!(
            findings(allow_policy(tbs(pos, TBS))),
            [(ErrorCode::WeakIdentity, Severity::Warning, RULE.to_owned())],
            "{pos:?}"
        );
        assert!(findings(deny_policy(tbs(pos, TBS))).is_empty());
    }
    assert!(findings(allow_policy(tbs(Some(TbsPosition::Leaf), TBS))).is_empty());
    let (sha1, sha256) = ("a".repeat(40), "b".repeat(64));
    for pos in [Some(TbsPosition::Leaf), Some(TbsPosition::Root), None] {
        assert_eq!(
            findings(allow_policy(tbs(pos, &sha1))),
            [(
                ErrorCode::WeakHashOnlyAllow,
                Severity::Error,
                RULE.to_owned()
            )],
            "{pos:?}"
        );
    }
    for (tree, tier) in [
        (eq(Field::SignerPublisher, "P"), Tier::Signer),
        (eq(Field::SignerLeafThumbprint, &sha256), Tier::Signer),
        (eq(Field::SignerLeafThumbprintSha1, &sha1), Tier::Signer),
        (tbs(Some(TbsPosition::Leaf), TBS), Tier::Signer),
        (tbs(None, TBS), Tier::Metadata),
        (tbs(Some(TbsPosition::Any), TBS), Tier::Metadata),
        (tbs(Some(TbsPosition::Intermediate), TBS), Tier::Metadata),
        (tbs(Some(TbsPosition::Root), TBS), Tier::Metadata),
        (eq(Field::SignerIssuer, "CA"), Tier::Metadata),
        (eq(Field::SignerPca, "PCA"), Tier::Metadata),
        (eq(Field::SignerRootThumbprint, &sha256), Tier::Metadata),
        (eq(Field::SignerRootThumbprintSha1, &sha1), Tier::Metadata),
        (
            crit(Field::SignerEku, Operator::MemberOf, &["1.3.6.1.5.5.7.3.3"]),
            Tier::Metadata,
        ),
        (
            Match::All(vec![
                tbs(Some(TbsPosition::Leaf), TBS),
                eq(Field::MetaProductName, "Editor"),
            ]),
            Tier::SignerProduct,
        ),
    ] {
        assert_eq!(Spec::of(&tree).tier, tier, "{tree:?}");
    }
    for pos in [None, Some(TbsPosition::Root)] {
        assert_eq!(
            Spec::of(&Match::All(vec![
                tbs(pos, TBS),
                eq(Field::MetaProductName, "Editor")
            ]))
            .tier,
            Tier::Metadata,
            "{pos:?}"
        );
        assert_eq!(
            Spec::of(&Match::All(vec![
                tbs(pos, TBS),
                eq(Field::MetaOriginalFilename, "editor.exe"),
                crit(Field::MetaFileVersion, Operator::VersionGe, &["2.0"])
            ]))
            .tier,
            Tier::Metadata,
            "{pos:?}"
        );
    }
}

#[test]
fn ca_tbs_and_leaf_certificate_precedence() {
    let (root, evil, prod, f) = (
        || tbs(Some(TbsPosition::Root), TBS),
        || publisher("Evil Corp"),
        || PublisherProduct::new("Evil Corp", "Example Editor").into_match(),
        evil_corp(),
    );
    let allow_ties = opts(|o| o.same_tier_tiebreak = TierTiebreak::Allow);
    let deny_ties = opts(|o| o.same_tier_tiebreak = TierTiebreak::Deny);
    let granular = opts(|o| o.granularity_tiebreak = true);

    let ca_cases = [
        (
            "specificity, CA + product vs publisher",
            Match::All(vec![root(), eq(Field::MetaProductName, "Example Editor")]),
            evil(),
            PrecedenceModel::Specificity,
            PrecedenceOptions::default(),
            false,
        ),
        (
            "specificity, CA + file + version vs publisher_product",
            Match::All(vec![
                root(),
                eq(Field::MetaOriginalFilename, "editor.exe"),
                crit(Field::MetaFileVersion, Operator::VersionGe, &["2.0"]),
            ]),
            prod(),
            PrecedenceModel::Specificity,
            PrecedenceOptions::default(),
            false,
        ),
        (
            "specificity, same_tier_tiebreak allow",
            root(),
            evil(),
            PrecedenceModel::Specificity,
            allow_ties,
            false,
        ),
        (
            "allow_wins, granularity_tiebreak, one mixed set",
            root(),
            evil(),
            PrecedenceModel::AllowWins,
            granular,
            true,
        ),
    ];
    let allowed: Vec<&str> = ca_cases
        .into_iter()
        .filter(|(_, a, d, m, o, mix)| {
            decide_pair(a.clone(), d.clone(), *m, *o, *mix, &f) != Outcome::Blocked
        })
        .map(|(name, ..)| name)
        .collect();
    assert!(
        allowed.is_empty(),
        "a CA-wide allow beat a publisher deny: {allowed:?}"
    );

    for leaf in [
        eq(Field::SignerLeafThumbprint, LEAF_THUMB),
        tbs(Some(TbsPosition::Leaf), LEAF_TBS),
    ] {
        for (label, allow, deny, model, options, mixed, expected) in [
            (
                "leaf allow, deny tie",
                leaf.clone(),
                evil(),
                PrecedenceModel::Specificity,
                deny_ties,
                false,
                Outcome::Blocked,
            ),
            (
                "leaf deny, deny tie",
                evil(),
                leaf.clone(),
                PrecedenceModel::Specificity,
                deny_ties,
                false,
                Outcome::Blocked,
            ),
            (
                "leaf allow, allow tie",
                leaf.clone(),
                evil(),
                PrecedenceModel::Specificity,
                allow_ties,
                false,
                Outcome::Allowed,
            ),
            (
                "leaf deny, allow tie",
                evil(),
                leaf.clone(),
                PrecedenceModel::Specificity,
                allow_ties,
                false,
                Outcome::Allowed,
            ),
            (
                "leaf allow vs tier-3 deny",
                leaf.clone(),
                prod(),
                PrecedenceModel::Specificity,
                allow_ties,
                false,
                Outcome::Blocked,
            ),
            (
                "tier-3 allow vs leaf deny",
                prod(),
                leaf.clone(),
                PrecedenceModel::Specificity,
                PrecedenceOptions::default(),
                false,
                Outcome::Allowed,
            ),
            (
                "leaf allow, allow_wins",
                leaf.clone(),
                evil(),
                PrecedenceModel::AllowWins,
                granular,
                true,
                Outcome::Allowed,
            ),
            (
                "leaf deny, allow_wins",
                evil(),
                leaf.clone(),
                PrecedenceModel::AllowWins,
                granular,
                true,
                Outcome::Allowed,
            ),
            (
                "leaf allow vs tier-3 deny, allow_wins",
                leaf.clone(),
                prod(),
                PrecedenceModel::AllowWins,
                granular,
                true,
                Outcome::Blocked,
            ),
            (
                "CA allow vs leaf deny, allow_wins",
                root(),
                leaf.clone(),
                PrecedenceModel::AllowWins,
                granular,
                true,
                Outcome::Blocked,
            ),
        ] {
            assert_eq!(
                decide_pair(allow, deny, model, options, mixed, &f),
                expected,
                "{label}: {leaf:?}"
            );
        }
    }
}
