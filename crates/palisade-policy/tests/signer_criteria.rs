//! Validation and serialisation of signer criteria (#31) through the public API.

#![allow(clippy::unwrap_used)]

use palisade_core::ObjectType;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::Outcome;
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{
    DigestAlgorithm, ObjectFacts, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{
    Criterion, Field, Match, Operator, PolicyDocument, SignerOptions, SignerSource,
    SubjectComponent, TbsPosition,
};
use palisade_policy::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, TRACE, all, facts, hash, publisher,
};
use palisade_policy::trace::{ObjectExtras, TraceLevel, TraceOptions, Tracer};
use palisade_policy::validate::{ErrorCode, Severity, ValidatedPolicy};

const TBS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const RULE: &str = "/rule_sets/0/rules/0/match";

fn signer_crit(field: Field, operator: Operator, values: &[&str], o: SignerOptions) -> Match {
    Match::Criterion(Criterion {
        signer: Some(Box::new(o)),
        ..Criterion::new(field, operator, values.iter().copied())
    })
}
fn crit(field: Field, operator: Operator, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, operator, values.iter().copied()))
}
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
fn pos_opts(position: Option<TbsPosition>) -> SignerOptions {
    SignerOptions {
        position,
        ..SignerOptions::default()
    }
}
fn valid_sig(pub_name: &str) -> SignerFact {
    let mut sig = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    sig.publisher = Some(pub_name.into());
    sig
}
fn decide_facts(policy: &ValidatedPolicy, facts: &ObjectFacts) -> Outcome {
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

#[test]
fn weak_and_sha1_signer_identities() {
    let (sha1, sha256, sha384) = ("a".repeat(40), "b".repeat(64), "c".repeat(96));
    for field in [
        Field::SignerLeafThumbprintSha1,
        Field::SignerRootThumbprintSha1,
    ] {
        assert_eq!(
            findings(allow_policy(crit(field, Operator::Equals, &[&sha1]))),
            [(
                ErrorCode::WeakHashOnlyAllow,
                Severity::Error,
                RULE.to_owned()
            )],
            "{field:?}"
        );
    }
    for tree in [
        crit(Field::SignerPca, Operator::Equals, &["Example PCA"]),
        crit(Field::SignerRootThumbprint, Operator::Equals, &[&sha256]),
        crit(Field::SignerEku, Operator::MemberOf, &["1.3.6.1.5.5.7.3.3"]),
    ] {
        assert_eq!(
            findings(allow_policy(tree.clone())),
            [(ErrorCode::WeakIdentity, Severity::Warning, RULE.to_owned())],
            "{tree:?}"
        );
        assert!(findings(deny_policy(tree)).is_empty());
    }
    let tbs = |values: &[&str]| {
        signer_crit(
            Field::SignerTbsHash,
            Operator::Equals,
            values,
            pos_opts(Some(TbsPosition::Leaf)),
        )
    };
    let (upper, sha1_b) = (format!("0x{}", sha1.to_uppercase()), "d".repeat(40));
    for values in [vec![sha1.as_str()], vec![upper.as_str(), sha1_b.as_str()]] {
        assert_eq!(
            findings(allow_policy(tbs(&values))),
            [(
                ErrorCode::WeakHashOnlyAllow,
                Severity::Error,
                RULE.to_owned()
            )],
            "{values:?}"
        );
    }
    assert!(findings(allow_policy(tbs(&[&sha256, &sha384]))).is_empty());
    assert_eq!(
        findings(allow_policy(tbs(&[&sha256, &sha1]))),
        [(ErrorCode::WeakIdentity, Severity::Warning, RULE.to_owned())]
    );
    assert!(findings(allow_policy(all(vec![hash('a'), tbs(&[&sha1])]))).is_empty());
    assert!(findings(deny_policy(tbs(&[&sha1]))).is_empty());

    let key = |pos| {
        signer_crit(
            Field::SignerSpkiSha256,
            Operator::Equals,
            &[&"5".repeat(64)],
            pos_opts(pos),
        )
    };
    assert!(findings(allow_policy(key(Some(TbsPosition::Leaf)))).is_empty());
    for pos in [
        None,
        Some(TbsPosition::Any),
        Some(TbsPosition::Intermediate),
        Some(TbsPosition::Root),
    ] {
        assert_eq!(
            findings(allow_policy(key(pos))),
            [(ErrorCode::WeakIdentity, Severity::Warning, RULE.to_owned())],
            "{pos:?}"
        );
        assert!(findings(deny_policy(key(pos))).is_empty());
    }
}

#[test]
fn relaxed_misplaced_and_invalid_signer_options() {
    let relaxed = |o| {
        all(vec![
            signer_crit(
                Field::SignerPublisher,
                Operator::Equals,
                &["Example Ltd"],
                o,
            ),
            crit(Field::MetaProductName, Operator::Equals, &["Editor"]),
        ])
    };
    let expired = SignerOptions {
        accept_status: Some(vec![SignerStatus::Valid, SignerStatus::Expired]),
        ..SignerOptions::default()
    };
    assert_eq!(
        findings(allow_policy(relaxed(expired.clone()))),
        [(
            ErrorCode::SignatureStatusRelaxed,
            Severity::Warning,
            format!("{RULE}/all/0/criterion/signer/accept_status")
        )]
    );
    assert!(findings(deny_policy(relaxed(expired))).is_empty());
    let tampered = SignerOptions {
        allow_digest_mismatch: true,
        ..SignerOptions::default()
    };
    let at = format!("{RULE}/all/0/criterion/signer/allow_digest_mismatch");
    for p in [
        allow_policy(relaxed(tampered.clone())),
        deny_policy(relaxed(tampered)),
    ] {
        assert_eq!(
            findings(p),
            [(
                ErrorCode::SignatureStatusRelaxed,
                Severity::Warning,
                at.clone()
            )]
        );
    }

    let mut product = Criterion::new(Field::MetaProductName, Operator::Equals, ["Editor"]);
    product.signer = Some(Box::new(SignerOptions {
        component: Some(SubjectComponent::O),
        ..SignerOptions::default()
    }));
    let tree = all(vec![
        hash('a'),
        Match::Criterion(product),
        signer_crit(
            Field::SignerPublisher,
            Operator::Equals,
            &["x"],
            SignerOptions {
                position: Some(TbsPosition::Leaf),
                accept_status: Some(vec![SignerStatus::DigestMismatch]),
                signed_after: Some("yesterday".into()),
                ..SignerOptions::default()
            },
        ),
    ]);
    let base = format!("{RULE}/all");
    assert_eq!(
        findings(deny_policy(tree)),
        [
            (
                ErrorCode::OptionNotApplicable,
                Severity::Error,
                format!("{base}/1/criterion/signer")
            ),
            (
                ErrorCode::OptionNotApplicable,
                Severity::Error,
                format!("{base}/2/criterion/signer/position")
            ),
            (
                ErrorCode::InvalidValue,
                Severity::Error,
                format!("{base}/2/criterion/signer/accept_status")
            ),
            (
                ErrorCode::InvalidValue,
                Severity::Error,
                format!("{base}/2/criterion/signer/signed_after")
            ),
        ]
    );
    let bad = signer_crit(
        Field::SignerTbsHash,
        Operator::Equals,
        &["abc"],
        SignerOptions::default(),
    );
    assert_eq!(
        findings(deny_policy(bad)),
        [(
            ErrorCode::InvalidValue,
            Severity::Error,
            format!("{RULE}/criterion/values/0")
        )]
    );
    let upper = signer_crit(
        Field::SignerTbsHash,
        Operator::Equals,
        &[&format!("0x{}", "A".repeat(40))],
        SignerOptions::default(),
    );
    let validated = deny_policy(upper).validate();
    let Match::Criterion(c) = &validated.document().rule_sets[0].rules[0].match_ else {
        panic!("not a criterion")
    };
    assert_eq!(c.values, ["a".repeat(40)]);
}

#[test]
fn signer_options_round_trip_through_json_and_yaml() {
    let doc = deny_policy(signer_crit(
        Field::SignerTbsHash,
        Operator::Equals,
        &[TBS],
        SignerOptions {
            position: Some(TbsPosition::Intermediate),
            accept_status: Some(vec![SignerStatus::Valid, SignerStatus::Expired]),
            allow_digest_mismatch: true,
            source: Some(SignerSource::Embedded),
            signature_index: Some(1),
            signed_after: Some("2024-01-01T00:00:00Z".into()),
            countersigned: true,
            min_key_bits: Some(3072),
            disallowed_algorithms: vec![DigestAlgorithm::Sha1],
            ..SignerOptions::default()
        },
    ))
    .build();
    let json = doc.to_json_pretty().unwrap();
    assert!(
        json.contains("\"position\": \"intermediate\"") && json.contains("\"accept_status\": [\n"),
        "{json}"
    );
    assert_eq!(PolicyDocument::from_json(&json).unwrap(), doc);
    assert_eq!(
        PolicyDocument::from_yaml(&doc.to_yaml().unwrap()).unwrap(),
        doc
    );
}

#[test]
fn tbs_and_key_hash_denies_and_traces() {
    let stolen = signer_crit(
        Field::SignerTbsHash,
        Operator::Equals,
        &[TBS],
        SignerOptions::default(),
    );
    let policy = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
            1,
            all(vec![
                publisher("Example Software Ltd"),
                crit(
                    Field::MetaProductName,
                    Operator::Equals,
                    &["Example Editor"],
                ),
            ]),
        )))
        .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(2, stolen)))
        .validate();
    let mut sig = valid_sig("Example Software Ltd");
    sig.details.intermediate_tbs_hashes = Some(vec![TBS.to_ascii_uppercase()]);
    let mut f = facts()
        .with(Field::MetaProductName, "Example Editor")
        .build();
    f.signers = Some(vec![sig.clone()]);
    assert_eq!(decide_facts(&policy, &f), Outcome::Blocked);
    sig.details.intermediate_tbs_hashes = Some(vec!["2".repeat(64)]);
    sig.details.leaf_tbs_hash = Some("3".repeat(64));
    sig.details.root_tbs_hash = Some("4".repeat(64));
    f.signers = Some(vec![sig.clone()]);
    assert_eq!(decide_facts(&policy, &f), Outcome::Allowed);
    sig.details = Default::default();
    f.signers = Some(vec![sig]);
    assert_eq!(decide_facts(&policy, &f), Outcome::Allowed);

    // Key-hash deny follows a reissued certificate; TBS deny does not.
    let key = "5".repeat(64);
    let leaf = || pos_opts(Some(TbsPosition::Leaf));
    let policy_denying = |deny: Match| {
        PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(
                1,
                all(vec![publisher("Example Software Ltd"), hash('a')]),
            )))
            .rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(2, deny)))
            .validate()
    };
    let by_key = policy_denying(signer_crit(
        Field::SignerSpkiSha256,
        Operator::Equals,
        &[&key.to_ascii_uppercase()],
        leaf(),
    ));
    let by_tbs = policy_denying(signer_crit(
        Field::SignerTbsHash,
        Operator::Equals,
        &[TBS],
        leaf(),
    ));
    let mut sig = valid_sig("Example Software Ltd");
    sig.details.leaf_tbs_hash = Some(TBS.into());
    sig.details.leaf_spki_sha256 = Some(key.clone());
    let mut f = facts().sha256('a').build();
    f.signers = Some(vec![sig.clone()]);
    assert_eq!(
        (decide_facts(&by_key, &f), decide_facts(&by_tbs, &f)),
        (Outcome::Blocked, Outcome::Blocked)
    );
    sig.details.leaf_tbs_hash = Some("9".repeat(64));
    f.signers = Some(vec![sig.clone()]);
    assert_eq!(
        (decide_facts(&by_key, &f), decide_facts(&by_tbs, &f)),
        (Outcome::Blocked, Outcome::Allowed)
    );
    let allow_key = allow_policy(signer_crit(
        Field::SignerSpkiSha256,
        Operator::Equals,
        &[&key],
        leaf(),
    ))
    .validate();
    sig.status = SignerStatus::Revoked;
    f.signers = Some(vec![sig.clone()]);
    assert_ne!(decide_facts(&allow_key, &f), Outcome::Allowed);
    sig.status = SignerStatus::Valid;
    f.signers = Some(vec![sig.clone()]);
    assert_eq!(decide_facts(&allow_key, &f), Outcome::Allowed);
    sig.details.leaf_spki_sha256 = None;
    f.signers = Some(vec![sig]);
    assert_ne!(decide_facts(&allow_key, &f), Outcome::Allowed);

    // Traces report the selected component and TBS position.
    let root = "4".repeat(64);
    let traced_policy = deny_policy(all(vec![
        hash('a'),
        signer_crit(
            Field::SignerTbsHash,
            Operator::Equals,
            &[&root],
            pos_opts(Some(TbsPosition::Root)),
        ),
        signer_crit(
            Field::SignerPublisher,
            Operator::Equals,
            &["Example Software"],
            SignerOptions {
                component: Some(SubjectComponent::O),
                ..SignerOptions::default()
            },
        ),
    ]))
    .validate();
    let mut sig = valid_sig("Example Software Ltd");
    sig.details.subject_organization = Some("Example Software".into());
    sig.details.leaf_tbs_hash = Some("3".repeat(64));
    sig.details.root_tbs_hash = Some(root.clone());
    let mut f = facts().sha256('a').build();
    f.signers = Some(vec![sig]);
    let (variables, context) = (PathVariables::new(), EvaluationContext::new());
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: &f,
        variables: &variables,
        context: &context,
    };
    let trace = Tracer::new(&traced_policy).unwrap().trace(
        &subject,
        &ObjectExtras::default(),
        &DeviceState::of(&traced_policy.document().policy),
        TRACE,
        &TraceOptions::at(TraceLevel::Full),
    );
    let observed: Vec<_> = trace
        .decisive
        .unwrap()
        .criteria
        .iter()
        .filter(|c| c.field != Field::HashSha256)
        .map(|c| (c.field, c.observed.clone().unwrap().values))
        .collect();
    assert_eq!(
        observed,
        [
            (Field::SignerTbsHash, vec![root.clone()]),
            (Field::SignerPublisher, vec!["Example Software".to_owned()])
        ]
    );
    let used: Vec<_> = trace
        .facts_used
        .iter()
        .filter(|o| o.field.starts_with("signer."))
        .map(|o| (o.field.clone(), o.values.clone()))
        .collect();
    assert_eq!(
        used,
        [
            (
                "signer.publisher".to_owned(),
                vec!["Example Software".to_owned()]
            ),
            ("signer.tbs_hash".to_owned(), vec![root])
        ]
    );
}
