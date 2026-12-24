use palisade_core::Uuid7;
use palisade_policy::native::ci::ir::{
    CiPolicy, FileRule, FileRuleKind, RuleBackref, deterministic_guid,
};
use palisade_proto::events::{EventType, File, Hashes, LongText, Native, Timestamp};

use super::*;
use crate::native::enforcer::PolicyRefs;
use crate::pipeline::core::new_event;

fn rule_id() -> RuleId {
    "019ac000-0000-7000-8000-000000000009".parse().unwrap()
}

fn deployed(version: u64, name: &str) -> Deployed {
    let mut p = CiPolicy::new_base(deterministic_guid(name), name);
    let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
    deny.hash = Some("AB".repeat(32));
    deny.backref = Some(RuleBackref {
        palisade_rule_id: rule_id(),
        source_policy: None,
    });
    p.scenarios[1]
        .product_signers
        .file_rules_ref
        .push(deny.id.clone());
    p.file_rules.push(deny);
    Deployed {
        policy: PolicyRefs {
            id: PolicyId::from(
                "019ac000-0000-7000-8000-000000000001"
                    .parse::<Uuid7>()
                    .unwrap(),
            ),
            name: "Standard".to_owned(),
            version,
            bundle: Some("cd".repeat(32)),
        },
        enforcing: true,
        digest: format!("{name}{version}"),
        units: vec![p],
        unenforced: Vec::new(),
        notes: Vec::new(),
        at: 0,
    }
}

/// What the OS log says about a file with image hash `hash`, decided by the
/// policy `name`.
fn decision(name: &str, hash: &str, outcome: Outcome) -> Event {
    let mut e = new_event(
        EventType::ExecDecision,
        outcome,
        "execute",
        "The OS blocked a file.",
        Timestamp::MIN,
    )
    .unwrap();
    e.native = Some(Native {
        policy_guid: deterministic_guid(name)
            .to_string()
            .to_lowercase()
            .parse()
            .ok(),
        ..Native::default()
    });
    e.file = Some(File {
        path: LongText::new(r"\Device\HarddiskVolume4\Users\a\tool.exe").ok(),
        hashes: Hashes {
            authenticode_sha256: hash.repeat(32).parse().ok(),
            ..Hashes::default()
        },
        ..File::default()
    });
    e
}

#[test]
fn a_block_names_the_rule_or_the_default_that_caused_it() {
    let rules = NativeRules::default();
    let names = BTreeMap::from([(rule_id(), "No tool".to_owned())]);
    rules.remember(&deployed(7, "ours"), names);

    let mut event = decision("ours", "ab", Outcome::Blocked);
    assert_eq!(rules.attribute(&mut event), Decider::Palisade);
    let policy = event.policy.unwrap();
    assert_eq!(policy.rule_id, Some(rule_id()));
    assert_eq!(policy.rule_name.unwrap().as_str(), "No tool");
    assert_eq!(policy.version, Some(7));
    assert_eq!(policy.hash.unwrap().to_string(), "cd".repeat(32));

    let mut event = decision("ours", "ef", Outcome::Blocked);
    rules.attribute(&mut event);
    let policy = event.policy.unwrap();
    assert!(policy.rule_id.is_none());
    assert_eq!(policy.rule_type.unwrap().as_str(), "implicit_deny");

    let stopped = rules.take_stopped();
    assert_eq!(stopped.len(), 1, "the same path once: {stopped:?}");
    assert!(stopped[0].denied && stopped[0].blocked);
    assert!(rules.take_stopped().is_empty());
}

#[test]
fn other_policies_are_left_alone_and_audits_are_no_blocks() {
    let rules = NativeRules::default();
    rules.remember(&deployed(7, "ours"), BTreeMap::new());
    let mut event = decision("foreign", "ab", Outcome::Blocked);
    assert_eq!(rules.attribute(&mut event), Decider::Other);
    assert!(event.policy.is_none());
    assert!(rules.take_stopped().is_empty());
    let mut event = decision("ours", "ef", Outcome::Audited);
    assert_eq!(rules.attribute(&mut event), Decider::Palisade);
    let stopped = rules.take_stopped();
    assert!(!stopped[0].blocked && !stopped[0].denied);
}

#[test]
fn the_os_decides_every_rule_the_deployed_policy_holds() {
    let rules = NativeRules::default();
    assert!(!rules.os_decides(None), "nothing is deployed");
    rules.set_deployed(Some(BTreeSet::from([rule_id()])));
    assert!(rules.os_decides(None));
    assert!(!rules.os_decides(Some(rule_id())), "only the agent sees it");
    let other = "019ac000-0000-7000-8000-000000000008".parse().unwrap();
    assert!(rules.os_decides(Some(other)));
}

#[test]
fn a_replaced_policy_is_remembered_for_late_events() {
    let rules = NativeRules::default();
    rules.remember(&deployed(1, "audit"), BTreeMap::new());
    rules.remember(&deployed(2, "enforce"), BTreeMap::new());
    let mut event = decision("audit", "ab", Outcome::Audited);
    assert_eq!(rules.attribute(&mut event), Decider::Palisade);
    assert_eq!(event.policy.unwrap().version, Some(1));
    for n in 3..10 {
        rules.remember(&deployed(n, "enforce"), BTreeMap::new());
    }
    let mut event = decision("audit", "ab", Outcome::Audited);
    assert_eq!(rules.attribute(&mut event), Decider::Other);
}
