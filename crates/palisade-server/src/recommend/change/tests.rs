use palisade_policy::model::{Criterion, Field, Match, Operator, PolicyDocument};
use serde_json::json;

use super::*;
use crate::apps::fixture::{ids, uuid};

const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";

fn doc() -> PolicyDocument {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "P", "revision": 4, "mode": "audit",
                   "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Deny", "kind": "blocklist",
            "rules": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009", "name": "bad",
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["dd".repeat(32)]}},
                "action": {"type": "deny"}}]}],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

fn allow(n: u32, hash: &str) -> Rule {
    let mut r: Rule = serde_json::from_value(json!({
        "id": uuid(n).to_string(), "name": format!("allow {n}"),
        "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [hash]}},
        "action": {"type": "allow"},
    }))
    .unwrap();
    r.match_ = Match::Criterion(Criterion::new(Field::HashSha256, Operator::Equals, [hash]));
    r
}

#[test]
fn accepted_rules_go_into_a_new_draft_and_the_published_document_is_untouched() {
    let published = doc();
    let change = with_rules(&published, &[allow(1, &"aa".repeat(32))], &[], &mut ids()).unwrap();
    assert_eq!(published, doc(), "the input is never edited");
    assert_eq!(change.base_revision, 4);
    assert_eq!(change.document.policy.revision, 5);
    assert_eq!(change.added, [RuleId(uuid(1))]);
    let set = change.created_set.unwrap();
    let s = change
        .document
        .rule_sets
        .iter()
        .find(|s| s.id == set)
        .unwrap();
    assert_eq!(s.name, RECOMMENDED_SET);
    assert_eq!(s.rules.len(), 1);
    assert!(change.document.policy.rule_sets.contains(&set));

    // A second change reuses the allowlist.
    let second = with_rules(
        &change.document,
        &[allow(2, &"bb".repeat(32))],
        &[],
        &mut ids(),
    )
    .unwrap();
    assert_eq!(second.created_set, None);
    assert_eq!(second.document.rule_sets.len(), 2);
}

#[test]
fn reverting_the_latest_change_restores_the_document_exactly() {
    let published = doc();
    let change = with_rules(
        &published,
        &[allow(1, &"aa".repeat(32)), allow(2, &"bb".repeat(32))],
        &[],
        &mut ids(),
    )
    .unwrap();
    let back = revert(&change.document, &change, &mut ids()).unwrap();
    assert_eq!(back.removed, [RuleId(uuid(1)), RuleId(uuid(2))]);
    assert_eq!(back.document.policy.revision, 6);
    let mut expected = published;
    expected.policy.revision = 6;
    assert_eq!(back.document, expected);
}

#[test]
fn reverting_keeps_rules_added_later_and_their_allowlist() {
    let first = with_rules(&doc(), &[allow(1, &"aa".repeat(32))], &[], &mut ids()).unwrap();
    let second = with_rules(
        &first.document,
        &[allow(2, &"bb".repeat(32))],
        &[],
        &mut ids(),
    )
    .unwrap();
    let back = revert(&second.document, &first, &mut ids()).unwrap();
    let rules: Vec<RuleId> = back
        .document
        .rule_sets
        .iter()
        .flat_map(|s| s.rules.iter().map(|r| r.id))
        .collect();
    assert!(rules.contains(&RuleId(uuid(2))));
    assert!(!rules.contains(&RuleId(uuid(1))));
}

#[test]
fn only_new_allow_rules_are_accepted() {
    let mut deny = allow(1, &"aa".repeat(32));
    deny.action = serde_json::from_value(json!({"type": "deny"})).unwrap();
    assert_eq!(
        with_rules(&doc(), &[deny], &[], &mut ids()),
        Err(ChangeError::NotAnAllow(RuleId(uuid(1))))
    );
    let taken = RuleId("01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009".parse().unwrap());
    let mut dup = allow(1, &"aa".repeat(32));
    dup.id = taken;
    assert_eq!(
        with_rules(&doc(), &[dup], &[], &mut ids()),
        Err(ChangeError::Duplicate(taken))
    );
    let twice = [allow(1, &"aa".repeat(32)), allow(1, &"bb".repeat(32))];
    assert!(matches!(
        with_rules(&doc(), &twice, &[], &mut ids()),
        Err(ChangeError::Duplicate(_))
    ));
}

#[test]
fn a_rule_that_does_not_validate_is_refused() {
    let mut bad = allow(1, &"aa".repeat(32));
    bad.match_ = Match::Criterion(Criterion::new(
        Field::HashSha256,
        Operator::Equals,
        ["not a hash"],
    ));
    assert!(matches!(
        with_rules(&doc(), &[bad], &[], &mut ids()),
        Err(ChangeError::Invalid(_))
    ));
}

#[test]
fn removal_never_touches_a_mandatory_or_read_only_set() {
    let mut d = doc();
    d.rule_sets[0].mandatory = true;
    let deny = d.rule_sets[0].rules[0].id;
    let change = with_rules(&d, &[], &[deny], &mut ids()).unwrap();
    assert!(change.removed.is_empty());
    assert_eq!(change.document.rule_sets[0].rules.len(), 1);
}
