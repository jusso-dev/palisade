//! Version-resource, PE and Windows Installer criteria (#328) through the public API.

#![allow(clippy::unwrap_used)]

use palisade_core::ObjectType;
use palisade_policy::context::EvaluationContext;
use palisade_policy::decision::Outcome;
use palisade_policy::evaluate::{Evaluator, Subject};
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::model::{Criterion, Field, Match, Operator};
use palisade_policy::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, TRACE, all, facts, hash,
};
use palisade_policy::validate::{ErrorCode, Severity};

const CODE: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}";

fn crit(field: Field, operator: Operator, values: &[&str]) -> Match {
    Match::Criterion(Criterion::new(field, operator, values.iter().copied()))
}
fn findings(p: PolicyBuilder) -> Vec<(ErrorCode, Severity)> {
    let list = match p.build().validate() {
        Ok(v) => v.warnings().to_vec(),
        Err(e) => e,
    };
    list.into_iter().map(|f| (f.code, f.severity)).collect()
}
fn allow(tree: Match) -> PolicyBuilder {
    PolicyBuilder::new().rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, tree)))
}
fn allow_with_deny(deny: Match) -> PolicyBuilder {
    allow(hash('a')).rule_set(RuleSetBuilder::blocklist(2).rule(RuleBuilder::deny(2, deny)))
}
fn decide(p: PolicyBuilder, f: &ObjectFacts) -> Outcome {
    let (policy, variables, context) =
        (p.validate(), PathVariables::new(), EvaluationContext::new());
    let subject = Subject {
        object_type: ObjectType::Executable,
        facts: f,
        variables: &variables,
        context: &context,
    };
    Evaluator::new(&policy)
        .unwrap()
        .evaluate(&subject, TRACE)
        .outcome()
}

#[test]
fn none_is_an_identity_alone() {
    for tree in [
        crit(Field::MetaLegalCopyright, Operator::Contains, &["Example"]),
        crit(Field::MetaLanguage, Operator::Equals, &["040904b0"]),
        crit(Field::MetaFileNameFallback, Operator::Equals, &["tool.exe"]),
        crit(Field::MetaFileSize, Operator::Gt, &["0"]),
        crit(Field::MetaPeMachine, Operator::Equals, &["amd64"]),
        crit(Field::MetaPeSubsystem, Operator::Equals, &["windows_gui"]),
        crit(Field::MetaIsDotnet, Operator::IsTrue, &[]),
        crit(Field::MsiProductCode, Operator::Equals, &[CODE]),
        crit(Field::MsiUpgradeCode, Operator::Equals, &[CODE]),
        crit(Field::MsiProductName, Operator::Equals, &["Suite"]),
        crit(Field::MsiManufacturer, Operator::Equals, &["Example"]),
        crit(Field::MsiProductVersion, Operator::VersionGe, &["1.0"]),
        crit(Field::MsiPackageCode, Operator::Equals, &[CODE]),
        crit(Field::MetaDetectedType, Operator::Equals, &["pe"]),
        crit(Field::MetaExtensionType, Operator::Equals, &["inert"]),
    ] {
        assert_eq!(
            findings(allow(tree.clone())),
            [(ErrorCode::WeakIdentity, Severity::Warning)],
            "{tree:?}"
        );
        assert!(findings(allow(all(vec![hash('a'), tree]))).is_empty());
    }
}

#[test]
fn pe_msi_denies_and_unknown_allows_behave_as_expected() {
    let renamed_p = || {
        allow_with_deny(all(vec![
            crit(Field::MetaDetectedType, Operator::Equals, &["pe"]),
            crit(Field::MetaExtensionType, Operator::Equals, &["inert"]),
        ]))
    };
    for (ext, expected) in [("inert", Outcome::Blocked), ("pe", Outcome::Allowed)] {
        let f = facts()
            .sha256('a')
            .with(Field::MetaDetectedType, "pe")
            .with(Field::MetaExtensionType, ext)
            .build();
        assert_eq!(decide(renamed_p(), &f), expected, "{ext}");
    }

    let upgrade_p = || allow_with_deny(crit(Field::MsiUpgradeCode, Operator::Equals, &[CODE]));
    let blocked = facts()
        .sha256('a')
        .with(Field::MsiUpgradeCode, &CODE.to_ascii_lowercase())
        .with(Field::MsiProductVersion, "3.0")
        .build();
    let other = facts()
        .sha256('a')
        .with(
            Field::MsiUpgradeCode,
            "{00000000-0000-0000-0000-000000000000}",
        )
        .build();
    assert_eq!(
        (decide(upgrade_p(), &blocked), decide(upgrade_p(), &other)),
        (Outcome::Blocked, Outcome::Allowed)
    );

    let dotnet_p = || {
        allow(all(vec![
            hash('a'),
            crit(Field::MetaIsDotnet, Operator::IsTrue, &[]),
            crit(Field::MetaFileSize, Operator::Lt, &["1000000"]),
        ]))
    };
    let known = facts()
        .sha256('a')
        .with(Field::MetaIsDotnet, "true")
        .with(Field::MetaFileSize, "4096")
        .build();
    assert_eq!(decide(dotnet_p(), &known), Outcome::Allowed);
    for (field, odd) in [(Field::MetaIsDotnet, "maybe"), (Field::MetaFileSize, "big")] {
        let mut f = known.clone();
        f.set(field, odd);
        assert_ne!(decide(dotnet_p(), &f), Outcome::Allowed, "{field:?}");
    }
    let mut missing = facts()
        .sha256('a')
        .with(Field::MetaFileSize, "4096")
        .build();
    assert_ne!(decide(dotnet_p(), &missing), Outcome::Allowed);
    missing.set(Field::MetaIsDotnet, "true");
    assert_eq!(decide(dotnet_p(), &missing), Outcome::Allowed);
}
