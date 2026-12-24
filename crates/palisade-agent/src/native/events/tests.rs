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
        default_deny: vec![ObjectType::Executable],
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

    // One path, stopped for two reasons.
    let stopped = rules.take_stopped();
    let denied: Vec<_> = stopped.iter().map(|f| f.denied).collect();
    assert_eq!(denied, [true, false]);
    assert!(stopped.iter().all(|f| f.blocked));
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
fn the_os_decides_what_the_deployed_version_holds() {
    let rules = NativeRules::default();
    let bundle = |byte: &str| byte.repeat(32).parse().ok();
    let other: RuleId = "019ac000-0000-7000-8000-000000000008".parse().unwrap();
    let exe = |rule| rules.os_decides(7, bundle("cd"), ObjectType::Executable, rule);
    rules.set_collecting(true);
    assert!(!exe(None), "nothing is deployed");
    rules.set_deployed(Some(Coverage {
        version: 7,
        bundle: Some("cd".repeat(32)),
        unheld: BTreeSet::from([rule_id()]),
        default_deny: vec![ObjectType::Executable],
    }));
    assert!(exe(None) && exe(Some(other)));
    assert!(!exe(Some(rule_id())), "only the agent sees it");
    // Libraries no rule names run under this native policy.
    let library = |rule| rules.os_decides(7, bundle("cd"), ObjectType::Library, rule);
    assert!(!library(None) && library(Some(other)));
    // The policy the agent evaluates is not the one the OS has.
    for (version, hash) in [(8, "cd"), (7, "ce")] {
        assert!(!rules.os_decides(version, bundle(hash), ObjectType::Executable, None));
    }
    // Nobody reads the log the OS writes them to.
    rules.set_collecting(false);
    assert!(!exe(None));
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

/// [`decision`], with the hash of the policy file that decided.
fn decision_by(policy: &Deployed, hash: &str, outcome: Outcome) -> Event {
    let mut event = decision("ours", hash, outcome);
    let file = sha256_lower(&compile_cip(&policy.units[0]).unwrap());
    event.native.as_mut().unwrap().policy_hash = file.parse().ok();
    event
}

fn numbered(version: u64) -> Deployed {
    let mut policy = deployed(version, "ours");
    policy.units[0].version = VersionEx::new(10, 1, 0, u16::try_from(version).unwrap());
    policy
}

#[test]
fn a_late_event_names_the_version_that_decided_or_none() {
    let rules = NativeRules::default();
    let (one, two) = (numbered(1), numbered(2));
    rules.remember(&one, BTreeMap::new());
    rules.remember(&two, BTreeMap::new());
    let version = |mut event: Event| {
        assert_eq!(rules.attribute(&mut event), Decider::Palisade);
        let policy = event.policy.unwrap();
        assert_eq!(policy.name.unwrap().as_str(), "Standard");
        (policy.version, policy.rule_id.is_some())
    };
    assert_eq!(
        version(decision_by(&one, "ab", Outcome::Blocked)),
        (Some(1), true)
    );
    assert_eq!(
        version(decision_by(&two, "ab", Outcome::Blocked)),
        (Some(2), true)
    );
    // Two versions share the GUID, and nothing says which it was.
    assert_eq!(
        version(decision("ours", "ab", Outcome::Blocked)),
        (None, false)
    );
    let forgotten = decision_by(&numbered(9), "ab", Outcome::Blocked);
    assert_eq!(version(forgotten), (None, false));
}

#[test]
fn rule_names_that_come_after_a_restart_are_used() {
    let rules = NativeRules::default();
    let policy = numbered(1);
    let name = || {
        let mut event = decision("ours", "ab", Outcome::Blocked);
        rules.attribute(&mut event);
        event
            .policy
            .unwrap()
            .rule_name
            .map(|n| n.as_str().to_owned())
    };
    rules.remember(&policy, BTreeMap::new());
    assert_eq!(name(), None);
    let names = BTreeMap::from([(rule_id(), "No tool".to_owned())]);
    rules.remember(&policy, names);
    assert_eq!(name().as_deref(), Some("No tool"));
    rules.remember(&policy, BTreeMap::new());
    assert_eq!(name().as_deref(), Some("No tool"));
}

#[test]
fn a_block_is_not_lost_behind_an_audit_of_the_same_file() {
    let rules = NativeRules::default();
    let (one, two) = (numbered(1), numbered(2));
    rules.remember(&one, BTreeMap::new());
    rules.remember(&two, BTreeMap::new());
    let stopped = |events: Vec<Event>| {
        for mut event in events {
            rules.attribute(&mut event);
        }
        let mut out: Vec<_> = rules
            .take_stopped()
            .iter()
            .map(|f| (f.denied, f.blocked))
            .collect();
        out.sort_unstable();
        out
    };
    let audit = |p, hash| decision_by(p, hash, Outcome::Audited);
    let block = |p, hash| decision_by(p, hash, Outcome::Blocked);
    assert_eq!(
        stopped(vec![audit(&one, "ef"), block(&two, "ef")]),
        [(false, true)]
    );
    assert_eq!(
        stopped(vec![block(&two, "ef"), audit(&one, "ef")]),
        [(false, true)]
    );
    // A deny and a missing allow are kept apart.
    let both = vec![block(&two, "ab"), block(&two, "ef")];
    assert_eq!(stopped(both), [(false, true), (true, true)]);
    // What an earlier version blocked says nothing about this one.
    assert_eq!(stopped(vec![block(&one, "ef")]), [(false, false)]);
}
