use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::PolicyDocument;
use serde_json::json;

use super::store::{MemoryReview, ReviewStore, Step};
use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha, uuid};
use crate::apps::grouping::group;
use crate::recommend::guard::{GuardId, GuardrailResult};
use crate::recommend::{Config, recommend};

const PF: &str = r"C:\Program Files";

fn tenant() -> palisade_proto::events::TenantId {
    palisade_proto::events::TenantId(uuid(0x7e00_0001))
}

fn group_id() -> Uuid7 {
    uuid(0x6000_0001)
}

fn doc() -> PolicyDocument {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 2,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Deny", "kind": "blocklist",
            "rules": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009", "name": "bad",
                "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": ["dd".repeat(32)]}},
                "action": {"type": "deny"}}]}],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

/// Three products, each signed and run on two devices.
fn evidence() -> Evidence {
    let mut b = Ev::default();
    for n in 1..=3u8 {
        b = b
            .file(
                &Rec::pe(sha(n), "exe")
                    .signed("Vendor", &format!("Suite{n}"))
                    .product("Vendor", &format!("Suite{n}"), "1.0.0.0")
                    .name(&format!("s{n}.exe")),
                &format!(r"{PF}\Suite{n}\s{n}.exe"),
                &[1, 2],
            )
            .runs(sha(n), 1, 3)
            .runs(sha(n), 2, 3);
    }
    b.build()
}

use crate::apps::Evidence;

fn recs() -> Vec<Recommendation> {
    let ev = evidence();
    let apps = group(&ev, &[], &mut ids()).applications;
    recommend(&ev, &apps, None, &Config::default(), at(0), &mut ids()).recommendations
}

fn clean() -> Simulation {
    Simulation {
        events: 6,
        newly_allowed: 6,
        ..Simulation::default()
    }
}

fn dest() -> Destination {
    Destination {
        group: Some(group_id()),
        allowlist: None,
        global: false,
        devices: 2,
    }
}

fn checked(recs: &[Recommendation], g: Vec<GuardrailResult>) -> Vec<Checked<'_>> {
    recs.iter()
        .map(|r| Checked {
            recommendation: r,
            guardrails: g.clone(),
            simulation: Some(clean()),
            destination: dest(),
        })
        .collect()
}

fn hold() -> GuardrailResult {
    GuardrailResult {
        id: GuardId::LowEvidence,
        severity: Severity::Hold,
        message: "few".into(),
        custom_id: None,
    }
}

fn block() -> GuardrailResult {
    GuardrailResult {
        id: GuardId::UserWritablePath,
        severity: Severity::Block,
        message: "writable".into(),
        custom_id: None,
    }
}

fn items(g: Vec<GuardrailResult>) -> Vec<Item> {
    let r = recs();
    intake(&[], &checked(&r, g), uuid(900), at(10), &mut ids()).items
}

#[test]
fn intake_proposes_new_recommendations_and_holds_held_ones() {
    let r = recs();
    assert_eq!(r.len(), 3);
    let i = intake(&[], &checked(&r, vec![]), uuid(900), at(10), &mut ids());
    assert_eq!(i.items.len(), 3);
    assert!(i.items.iter().all(|x| x.status == Status::Proposed));
    assert_eq!(i.entries.len(), 3);
    assert!(i.entries.iter().all(|e| e.action == Action::Proposed));
    let held = intake(
        &[],
        &checked(&r, vec![hold()]),
        uuid(900),
        at(10),
        &mut ids(),
    );
    assert!(held.items.iter().all(|x| x.status == Status::Held));
    assert!(held.entries[0].guardrails.contains(&"G013:hold".to_owned()));
}

#[test]
fn group_intake_preserves_a_global_review_with_the_same_key() {
    let recommendations = recs();
    let mut existing = items(vec![hold()]).remove(0);
    existing.destination.global = true;
    let scoped = checked(&recommendations[..1], vec![]);
    let intake = intake(
        std::slice::from_ref(&existing),
        &scoped,
        uuid(901),
        at(21),
        &mut ids(),
    );
    assert_eq!(intake.destination_conflicts, [existing.key]);
    assert!(intake.items.is_empty() && intake.entries.is_empty());
}

#[test]
fn regeneration_preserves_pending_authored_matches_and_their_audit_revision() {
    let recommendations = recs();
    let mut pending = items(vec![block()]).remove(0);
    pending.authored_from_revision = Some(1);
    pending.revision = 2;
    pending.simulation = None;
    let checked = checked(&recommendations[..1], vec![]);
    assert_eq!(pending.key, checked[0].recommendation.key);
    let refreshed = intake(
        std::slice::from_ref(&pending),
        &checked,
        uuid(901),
        at(21),
        &mut ids(),
    );
    assert!(refreshed.items.is_empty());
    assert!(refreshed.entries.is_empty());
}

#[test]
fn a_blocked_item_can_never_be_approved() {
    let mut i = items(vec![block()]).remove(0);
    let e = act(&mut i, Action::Approve, "ann", None, at(20)).unwrap_err();
    assert_eq!(e, ReviewError::Blocked(vec!["G001".into()]));
    assert_eq!(i.status, Status::Proposed);
    assert!(auto_approve(&mut i, at(20)).is_err());
    // Apply refuses it too, even if its status were forced.
    i.status = Status::Approved;
    assert!(matches!(
        apply(&doc(), &mut [i], "ann", at(30), &mut ids()),
        Err(ReviewError::Blocked(_))
    ));
}

#[test]
fn a_held_item_needs_two_different_approvers() {
    let mut i = items(vec![hold()]).remove(0);
    let e1 = act(&mut i, Action::Approve, "ann", None, at(20)).unwrap();
    assert_eq!((e1.from, e1.to), (Some(Status::Held), Status::Held));
    assert_eq!(
        act(&mut i, Action::Approve, "ANN", None, at(21)),
        Err(ReviewError::SecondApprover)
    );
    let e2 = act(&mut i, Action::Approve, "bob", Some("checked"), at(22)).unwrap();
    assert_eq!(e2.to, Status::Approved);
    assert_eq!(e2.reason.as_deref(), Some("checked"));
    assert_eq!(i.approvals.len(), 2);
}

#[test]
fn reviewer_hold_survives_refresh_edits_and_restore_and_prevents_auto_apply() {
    let recommendations = recs();
    let mut first = items(vec![hold()]).remove(0);
    act(
        &mut first,
        Action::Hold,
        "ann",
        Some("verify evidence"),
        at(20),
    )
    .unwrap();
    act(&mut first, Action::Approve, "ann", None, at(21)).unwrap();
    let refreshed = intake(
        std::slice::from_ref(&first),
        &checked(&recommendations, vec![]),
        uuid(901),
        at(22),
        &mut ids(),
    );
    let mut item = refreshed
        .items
        .into_iter()
        .find(|i| i.id == first.id)
        .unwrap();
    assert_eq!(item.status, Status::Held);
    assert!(item.approvals.is_empty());
    assert!(item.guardrails.is_empty());
    let rules = item.rules.clone();
    edit(&mut item, rules, vec![], Some(clean()), "ann", at(23)).unwrap();
    act(
        &mut item,
        Action::Dismiss {
            scope: DismissScope::Recommendation,
        },
        "ann",
        Some("verify later"),
        at(24),
    )
    .unwrap();
    act(&mut item, Action::Restore, "ann", None, at(25)).unwrap();
    let before = item.clone();
    assert_eq!(
        auto_approve(&mut item, at(26)),
        Err(ReviewError::SecondApprover)
    );
    assert!(
        auto_apply(
            &doc(),
            std::slice::from_mut(&mut item),
            &auto_on(),
            0,
            at(26),
            &mut ids()
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(item, before);
    act(&mut item, Action::Approve, "ann", None, at(27)).unwrap();
    assert_eq!(item.status, Status::Held);
    assert_eq!(
        act(&mut item, Action::Approve, " ANN ", None, at(28)),
        Err(ReviewError::SecondApprover)
    );
    act(&mut item, Action::Approve, "bob", None, at(29)).unwrap();
    assert_eq!(item.status, Status::Approved);
}

#[test]
fn previously_stored_manual_hold_survives_a_new_guardrail_and_its_removal() {
    let recs = recs();
    let first = items(vec![]).remove(0);
    let mut old = serde_json::to_value(&first).unwrap();
    old.as_object_mut().unwrap().remove("reviewer_hold");
    old["status"] = json!("held");
    let mut stored: Item = serde_json::from_value(old).unwrap();
    for results in [vec![hold()], vec![]] {
        stored = intake(
            std::slice::from_ref(&stored),
            &checked(&recs, results),
            uuid(901),
            at(22),
            &mut ids(),
        )
        .items
        .into_iter()
        .find(|i| i.id == first.id)
        .unwrap();
        assert_eq!(stored.status, Status::Held);
        assert_eq!(stored.reviewer_hold, Some(true));
    }
}

#[test]
fn clearing_a_guardrail_preserves_a_legacy_hold_until_two_people_approve() {
    let recommendations = recs();
    let first = items(vec![hold()]).remove(0);
    let mut old = serde_json::to_value(&first).unwrap();
    old.as_object_mut().unwrap().remove("reviewer_hold");
    let legacy: Item = serde_json::from_value(old).unwrap();
    let refresh = |item| {
        intake(
            &[item],
            &checked(&recommendations[..1], vec![]),
            uuid(901),
            at(22),
            &mut ids(),
        )
        .items
        .remove(0)
    };

    let mut held = refresh(legacy);
    assert!(held.guardrails.is_empty());
    assert_eq!(held.status, Status::Held);
    assert_eq!(held.reviewer_hold, Some(true));
    assert!(
        auto_select(std::slice::from_ref(&held), &auto_on(), 0)
            .chosen
            .is_empty()
    );
    assert_eq!(
        auto_approve(&mut held, at(23)),
        Err(ReviewError::SecondApprover)
    );
    act(&mut held, Action::Approve, "ann", None, at(24)).unwrap();
    assert_eq!(held.status, Status::Held);
    act(&mut held, Action::Approve, "bob", None, at(25)).unwrap();
    assert_eq!(held.status, Status::Approved);

    let cleared = refresh(first);
    assert_eq!(cleared.status, Status::Proposed);
    assert_eq!(
        auto_select(std::slice::from_ref(&cleared), &auto_on(), 0).chosen,
        [cleared.id]
    );
}

#[test]
fn a_clean_item_needs_one_approval_and_reviewers_are_attributed() {
    let mut i = items(vec![]).remove(0);
    let e = act(&mut i, Action::Approve, " ann ", None, at(20)).unwrap();
    assert_eq!(e.actor, "ann");
    assert_eq!(e.at, at(20));
    assert_eq!(i.status, Status::Approved);
    // Reserved and empty actors are refused.
    let mut j = items(vec![]).remove(1);
    for bad in ["", "  ", "auto", "engine", &"x".repeat(200)] {
        assert_eq!(
            act(&mut j, Action::Approve, bad, None, at(20)),
            Err(ReviewError::Actor),
            "{bad:?}"
        );
    }
}

#[test]
fn reject_hold_and_dismiss_need_a_reason() {
    let mut i = items(vec![]).remove(0);
    for a in [
        Action::Reject,
        Action::Hold,
        Action::Dismiss {
            scope: DismissScope::Recommendation,
        },
    ] {
        assert_eq!(
            act(&mut i, a.clone(), "ann", None, at(20)),
            Err(ReviewError::Reason)
        );
        assert_eq!(
            act(&mut i, a, "ann", Some("  "), at(20)),
            Err(ReviewError::Reason)
        );
    }
    act(&mut i, Action::Hold, "ann", Some("look closer"), at(20)).unwrap();
    assert_eq!(i.status, Status::Held);
    act(&mut i, Action::Reject, "bob", Some("not ours"), at(21)).unwrap();
    assert_eq!(i.status, Status::Rejected);
    assert!(matches!(
        act(&mut i, Action::Approve, "cat", None, at(22)),
        Err(ReviewError::Transition { .. })
    ));
    act(&mut i, Action::Restore, "cat", None, at(23)).unwrap();
    assert_eq!(i.status, Status::Held);
    assert!(i.approvals.is_empty());

    let mut unheld = items(vec![]).remove(0);
    act(&mut unheld, Action::Reject, "bob", Some("not ours"), at(21)).unwrap();
    act(&mut unheld, Action::Restore, "cat", None, at(23)).unwrap();
    assert_eq!(unheld.status, Status::Proposed);
}

#[test]
fn dismissed_items_stay_hidden_until_restored() {
    let r = recs();
    let mut first = intake(&[], &checked(&r, vec![]), uuid(900), at(10), &mut ids()).items;
    act(
        &mut first[0],
        Action::Dismiss {
            scope: DismissScope::Recommendation,
        },
        "ann",
        Some("not wanted"),
        at(20),
    )
    .unwrap();
    // A later run: the dismissed key is hidden, nothing is re-proposed.
    let again = intake(&first, &checked(&r, vec![]), uuid(901), at(30), &mut ids());
    assert_eq!(again.hidden, [first[0].key.clone()]);
    assert!(again.items.is_empty(), "{:#?}", again.items);
    // Restored, it comes back into review.
    act(&mut first[0], Action::Restore, "bob", None, at(40)).unwrap();
    let back = intake(&first, &checked(&r, vec![]), uuid(902), at(50), &mut ids());
    assert!(back.hidden.is_empty());
}

#[test]
fn dismissing_files_forever_hides_every_recommendation_with_them() {
    let r = recs();
    let mut first = intake(&[], &checked(&r, vec![]), uuid(900), at(10), &mut ids()).items;
    act(
        &mut first[1],
        Action::Dismiss {
            scope: DismissScope::Files,
        },
        "ann",
        Some("never"),
        at(20),
    )
    .unwrap();
    // A recommendation under another key with the same file is hidden.
    let mut other = r[1].clone();
    other.key = "app:other:signed:x".into();
    let c = checked(std::slice::from_ref(&other), vec![]);
    let i = intake(&first, &c, uuid(901), at(30), &mut ids());
    assert_eq!(i.hidden, [other.key.clone()]);
    // Cluster scope hides another part of the same application.
    let mut first = intake(&[], &checked(&r, vec![]), uuid(900), at(10), &mut ids()).items;
    act(
        &mut first[2],
        Action::Dismiss {
            scope: DismissScope::Cluster,
        },
        "ann",
        Some("never"),
        at(20),
    )
    .unwrap();
    let mut part = r[2].clone();
    part.key = format!("{}:other", r[2].key);
    part.evidence.files = vec![sha(99)];
    let c = checked(std::slice::from_ref(&part), vec![]);
    assert_eq!(
        intake(&first, &c, uuid(901), at(30), &mut ids()).hidden,
        [part.key.clone()]
    );
}

#[test]
fn newly_accepted_catalogue_risk_changes_an_open_review() {
    let r = recs();
    let first = items(vec![]);
    let risk = GuardrailResult {
        id: GuardId::CatalogueRisk,
        severity: Severity::Hold,
        message: "priority review".into(),
        custom_id: None,
    };
    let mut held = intake(
        &first,
        &checked(&r, vec![risk]),
        uuid(901),
        at(20),
        &mut ids(),
    )
    .items;
    assert_eq!(held.len(), r.len());
    assert!(held.iter().all(|i| i.status == Status::Held));
    act(&mut held[0], Action::Approve, "ann", None, at(21)).unwrap();
    let rescanned = intake(
        &held,
        &checked(&r, vec![block()]),
        uuid(902),
        at(22),
        &mut ids(),
    );
    assert!(rescanned.items[0].approvals.is_empty());
    assert!(matches!(
        blocked(&rescanned.items[0]),
        Some(ReviewError::Blocked(_))
    ));
}

#[test]
fn a_refreshed_recommendation_with_new_rules_loses_its_approvals() {
    let r = recs();
    let mut first = intake(
        &[],
        &checked(&r, vec![hold()]),
        uuid(900),
        at(10),
        &mut ids(),
    )
    .items;
    act(&mut first[0], Action::Approve, "ann", None, at(20)).unwrap();
    assert_eq!(first[0].approvals.len(), 1);
    let mut changed = r.clone();
    changed[0].chosen = changed[0].alternatives[0].clone();
    let i = intake(
        &first,
        &checked(&changed, vec![hold()]),
        uuid(901),
        at(30),
        &mut ids(),
    );
    let refreshed = i.items.iter().find(|x| x.id == first[0].id).unwrap();
    assert!(refreshed.approvals.is_empty());
    assert_eq!(refreshed.status, Status::Held);
    assert_eq!(refreshed.run, Some(uuid(901)));
    // Unchanged items are not rewritten.
    assert!(i.items.iter().all(|x| x.key == first[0].key));
    // Decided items are reported, not re-proposed.
    let mut decided = first.clone();
    decided[1].status = Status::Applied;
    let i = intake(
        &decided,
        &checked(&r, vec![hold()]),
        uuid(902),
        at(40),
        &mut ids(),
    );
    assert!(i.decided.contains(&decided[1].key));
}

#[test]
fn edits_clear_approvals_and_take_the_new_guardrail_results() {
    let mut i = items(vec![]).remove(0);
    act(&mut i, Action::Approve, "ann", None, at(20)).unwrap();
    let rules = i.rules.clone();
    let e = edit(&mut i, rules, vec![hold()], Some(clean()), "bob", at(21)).unwrap();
    assert_eq!(e.action, Action::Edit);
    assert_eq!((e.from, e.to), (Some(Status::Approved), Status::Held));
    assert!(i.approvals.is_empty());
}

#[test]
fn nominated_allowlists_survive_review_and_revert_and_must_remain_writable() {
    let mut published = doc();
    let mut set = published.rule_sets[0].clone();
    set.id = palisade_policy::model::RuleSetId(uuid(0x4444));
    set.kind = palisade_policy::model::RuleSetKind::Allowlist;
    set.name = "Team allowlist".into();
    set.rules.clear();
    let target = set.id;
    published.policy.rule_sets.push(target);
    published.rule_sets.push(set);
    let checks = recs();
    let mut checked = checked(&checks, vec![hold()]);
    let mut before = intake(&[], &checked, uuid(900), at(10), &mut ids()).items;
    act(&mut before[0], Action::Approve, "first", None, at(11)).unwrap();
    checked[0].destination.allowlist = Some(target);
    let refreshed = intake(&before, &checked, uuid(902), at(12), &mut ids());
    assert_eq!(refreshed.items.len(), 1);
    let mut named = refreshed.items[0].clone();
    assert!(named.approvals.is_empty());
    for reviewer in ["one", "two"] {
        act(&mut named, Action::Approve, reviewer, None, at(20)).unwrap();
    }
    let mut read_only = published.clone();
    read_only.rule_sets[1].read_only = true;
    assert!(
        apply(
            &read_only,
            std::slice::from_mut(&mut named),
            "ops",
            at(30),
            &mut ids()
        )
        .is_err()
    );
    assert_eq!(named.status, Status::Approved);
    let mut ordinary = before.remove(1);
    for reviewer in ["one", "two"] {
        act(&mut ordinary, Action::Approve, reviewer, None, at(20)).unwrap();
    }
    let expected = named.rules[0].id;
    let mut picked = [named, ordinary];
    let (record, _) = apply(&published, &mut picked, "ops", at(30), &mut ids()).unwrap();
    assert_eq!(record.change.document.rule_sets[1].rules[0].id, expected);
    assert!(record.change.created_set.is_some());
    let back = change::revert(&record.change.document, &record.change, &mut ids()).unwrap();
    published.policy.revision = back.document.policy.revision;
    assert_eq!(back.document, published);
}

#[test]
fn applying_makes_one_attributed_draft_and_revert_restores_the_policy() {
    let mut picked = items(vec![]);
    for (n, i) in picked.iter_mut().enumerate() {
        act(i, Action::Approve, &format!("rev{n}"), None, at(20)).unwrap();
    }
    let published = doc();
    let (record, entries) = apply(&published, &mut picked, "ann", at(30), &mut ids()).unwrap();
    assert_eq!(published, doc(), "the published policy is untouched");
    assert_eq!(record.change.document.policy.revision, 3);
    assert_eq!(record.items.len(), 3);
    assert_eq!(entries.len(), 3);
    assert!(picked.iter().all(|i| i.status == Status::Applied));
    let added: Vec<&palisade_policy::model::Rule> = record
        .change
        .document
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .filter(|r| record.change.added.contains(&r.id))
        .collect();
    assert_eq!(added.len(), 3);
    for r in &added {
        assert!(
            r.metadata
                .approved_by
                .as_deref()
                .unwrap()
                .starts_with("rev")
        );
        assert!(r.metadata.approved_at.is_some());
        assert!(
            r.metadata
                .justification
                .as_deref()
                .unwrap()
                .starts_with("Recommendation app:")
        );
        assert_ne!(r.metadata.created_by.as_deref(), Some(AUTO_ACTOR));
    }
    // Applied again: refused.
    assert!(apply(&published, &mut picked, "ann", at(31), &mut ids()).is_err());

    // Revert needs a reason, the change's own items, and makes a forward
    // draft equal to the published policy apart from the revision.
    let draft = record.change.document.clone();
    assert_eq!(
        revert(
            &draft,
            &record,
            &mut picked,
            "ann",
            None,
            at(40),
            &mut ids()
        ),
        Err(ReviewError::Reason)
    );
    assert!(
        revert(
            &draft,
            &record,
            &mut picked[..1],
            "ann",
            Some("x"),
            at(40),
            &mut ids()
        )
        .is_err()
    );
    let (back, original, entries) = revert(
        &draft,
        &record,
        &mut picked,
        "ann",
        Some("broke the build"),
        at(40),
        &mut ids(),
    )
    .unwrap();
    assert_eq!(original.reverted_by, Some(back.id));
    assert_eq!(entries.len(), 3);
    assert!(picked.iter().all(|i| i.status == Status::Reverted));
    let mut expected = published;
    expected.policy.revision = 4;
    assert_eq!(back.change.document, expected);
    assert!(
        revert(
            &back.change.document,
            &original,
            &mut picked,
            "ann",
            Some("again"),
            at(41),
            &mut ids()
        )
        .is_err()
    );
}

fn auto_on() -> AutoApply {
    AutoApply {
        mode: Mode::AutoApply,
        destinations: [group_id()].into(),
        ..AutoApply::default()
    }
}

#[test]
fn auto_apply_is_off_by_default_and_picks_nothing() {
    let i = items(vec![]);
    let s = auto_select(&i, &AutoApply::default(), 0);
    assert!(s.chosen.is_empty());
    assert!(s.skipped.iter().all(|(_, w)| w == "auto-apply is off"));
    let s = auto_select(
        &i,
        &AutoApply {
            mode: Mode::RecommendOnly,
            ..auto_on()
        },
        0,
    );
    assert!(s.chosen.is_empty());
}

#[test]
fn auto_apply_takes_only_clean_strong_items_to_named_destinations() {
    let mut i = items(vec![]);
    assert_eq!(auto_select(&i, &auto_on(), 0).chosen.len(), 3);
    i[0].guardrails = vec![hold()];
    i[1].guardrails = vec![GuardrailResult {
        id: GuardId::ExcessiveScope,
        severity: Severity::Warn,
        message: "w".into(),
        custom_id: None,
    }];
    i[2].identity = Identity::PublisherProduct;
    let s = auto_select(&i, &auto_on(), 0);
    assert!(s.chosen.is_empty(), "{s:#?}");
    let warn_ok = AutoApply {
        allow_warnings: true,
        ..auto_on()
    };
    assert_eq!(auto_select(&i, &warn_ok, 0).chosen, [i[1].id]);

    let mut i = items(vec![]);
    i[0].destination.group = Some(uuid(1));
    i[1].destination.global = true;
    i[2].simulation = None;
    let s = auto_select(&i, &auto_on(), 0);
    assert!(s.chosen.is_empty(), "{s:#?}");
    let global = AutoApply {
        allow_global: true,
        ..auto_on()
    };
    assert_eq!(auto_select(&i, &global, 0).chosen, [i[1].id]);
}

#[test]
fn edited_rules_and_historical_replays_are_checked_before_auto_apply() {
    let mut pending = items(vec![]);
    let tree = super::super::draft::publisher_tree("Vendor", "Suite", None);
    pending[0].rules[0].match_ = tree;
    pending[1].simulation.as_mut().unwrap().unreplayable = 1;
    pending[2].rules[0].match_ =
        super::super::draft::publisher_tree("Vendor", "Suite", Some("1.0.0.0"));
    pending[2].identity = Identity::PublisherProductVersion;
    assert_eq!(auto_select(&pending, &auto_on(), 0).chosen, [pending[2].id]);
}

#[test]
fn authored_ancestor_edits_record_g003_and_require_fresh_manual_approval() {
    use palisade_policy::model::Criterion;

    let mut item = items(vec![]).remove(0);
    act(&mut item, Action::Approve, "first reviewer", None, at(19)).unwrap();
    let original = item.rules.clone();
    let mut settings = Settings::default();
    settings.blocked_parents.insert("fleet-launcher.exe".into());

    for (field, name, blocked) in [
        (Field::ParentFileName, "fleet-launcher.exe", true),
        (Field::GrandparentFileName, "suite-updater.exe", false),
    ] {
        let mut rules = original.clone();
        rules[0].match_ = Match::All(vec![
            rules[0].match_.clone(),
            Match::Criterion(Criterion::new(field, Operator::Equals, [name])),
        ]);
        let audit = edit_with_settings(
            &mut item,
            rules,
            vec![],
            Some(clean()),
            "editor",
            at(20),
            &settings,
        )
        .unwrap();
        assert_eq!(item.status, Status::Proposed);
        assert!(item.approvals.is_empty());
        assert_eq!(audit.guardrails.contains(&"G003:block".to_owned()), blocked);
        assert!(auto_approve(&mut item, at(21)).is_err());

        let approved = act_with_settings(
            &mut item,
            Action::Approve,
            "reviewer",
            None,
            at(22),
            &settings,
        );
        if blocked {
            assert_eq!(approved, Err(ReviewError::Blocked(vec!["G003".into()])));
        } else {
            assert_eq!(approved.unwrap().to, Status::Approved);
            assert_eq!(item.approvals[0].actor, "reviewer");
            let mut legacy = item.clone();
            legacy.approvals.clear();
            assert!(
                matches!(apply(&doc(), &mut [legacy], "publisher", at(23), &mut ids()),
                Err(ReviewError::Items(reason)) if reason.contains("manual review"))
            );
            apply(
                &doc(),
                std::slice::from_mut(&mut item),
                "publisher",
                at(23),
                &mut ids(),
            )
            .unwrap();
            assert_eq!(item.status, Status::Applied);
        }
    }
}

#[test]
fn stale_publisher_proposals_with_ancestor_trust_stay_out_of_auto_apply() {
    use palisade_policy::model::Criterion;
    let mut pending = items(vec![]);
    // Stored items with clean replay and an eligible label can predate a guardrail change.
    for (item, (field, name)) in pending.iter_mut().zip([
        (Field::ParentFileName, "chrome.exe"),
        (Field::GrandparentFileName, "acme-updater.exe"),
    ]) {
        let mut tree = super::super::draft::publisher_tree("Vendor", "Suite", Some("1.0.0.0"));
        let Match::All(terms) = &mut tree else {
            panic!("expected publisher rule")
        };
        terms.push(Match::Criterion(Criterion::new(
            field,
            Operator::Equals,
            [name],
        )));
        item.identity = Identity::PublisherProductVersion;
        item.rules[0].match_ = tree;
    }
    let approved_id = pending[2].id;
    let (selection, step) = auto_apply(&doc(), &mut pending, &auto_on(), 0, at(20), &mut ids())
        .unwrap()
        .unwrap();
    assert_eq!(selection.chosen, [approved_id]);
    assert_eq!(step.changes[0].items, [approved_id]);
    for item in &mut pending[..2] {
        assert_eq!(item.status, Status::Proposed);
        assert!(item.change.is_none());
        assert!(auto_approve(item, at(21)).is_err());
        assert!(item.approvals.is_empty());
    }
    assert_eq!(
        act(&mut pending[0], Action::Approve, "reviewer", None, at(22)),
        Err(ReviewError::Blocked(vec!["G003".to_owned()]))
    );
    act(&mut pending[1], Action::Approve, "reviewer", None, at(22)).unwrap();
}

#[test]
fn auto_apply_respects_the_run_and_day_limits() {
    let i = items(vec![]);
    let s = AutoApply {
        max_per_run: 2,
        ..auto_on()
    };
    assert_eq!(auto_select(&i, &s, 0).chosen.len(), 2);
    let s = AutoApply {
        max_per_day: 10,
        ..auto_on()
    };
    assert_eq!(auto_select(&i, &s, 9).chosen.len(), 1);
    assert!(auto_select(&i, &s, 10).chosen.is_empty());
    assert!(auto_select(&i, &s, 50).chosen.is_empty());
}

#[test]
fn weaker_identities_can_never_be_configured_for_auto_apply() {
    let s = AutoApply {
        identities: [Identity::Path].into(),
        ..auto_on()
    };
    assert!(s.check().is_err());
    assert!(auto_select(&items(vec![]), &s, 0).chosen.is_empty());
    let s = AutoApply {
        identities: [Identity::PublisherProduct].into(),
        ..auto_on()
    };
    assert!(s.check().is_err());
    assert!(AutoApply::default().check().is_ok());
}

/// The issue's end-to-end test: run → auto-apply → simulate → revert →
/// simulate, the decisions return to the original.
#[tokio::test]
async fn auto_apply_end_to_end_with_revert_restoring_the_decisions() {
    let store = MemoryReview::default();
    let published = doc();
    let validated = published.clone().validate().unwrap();
    let evaluator = Evaluator::new(&validated).unwrap();
    let mut ev = Evidence::default();
    let mut events = Vec::new();
    let mut fresh = ids();
    // Deterministic protocol fixtures. The public inventory supplies no execution telemetry.
    for n in 1..=3u8 {
        for day in 0..=2 {
            let e = crate::apps::fixture::event(
                "exec.decision",
                1 + day % 2,
                json!({
                    "event_id": fresh(), "ts": at(i64::from(day) * 86_400),
                    "file": {"path_normalised": format!(r"{PF}\Suite{n}\s{n}.exe"), "hashes": {"sha256": sha(n)}}
                }),
            );
            ev.add_event(&e);
            events.push(e);
        }
    }
    let now = at(3 * 86_400);
    let apps = group(&ev, &[], &mut fresh).applications;
    let report = recommend(
        &ev,
        &apps,
        Some(&evaluator),
        &Config::default(),
        now,
        &mut fresh,
    );
    let destination = dest();
    let checked: Vec<_> = report
        .recommendations
        .iter()
        .map(|r| {
            let own = r.evidence.files.iter().copied().collect();
            let simulation =
                guard::simulate(&validated, &r.chosen.rules, &own, &events, &mut fresh).unwrap();
            assert_eq!((simulation.events, simulation.newly_allowed), (9, 3));
            let context = guard::Context {
                evidence: &ev,
                current: Some(&evaluator),
                destination: &destination,
                simulation: Some(&simulation),
                catalogue: None,
                malicious_files: None,
                provenance: None,
                reference_baseline: None,
                reputation: None,
            };
            let guardrails = guard::check(r, &context, &guard::Settings::default());
            assert!(guardrails.is_empty(), "{guardrails:?}");
            Checked {
                recommendation: r,
                guardrails,
                simulation: Some(simulation),
                destination: destination.clone(),
            }
        })
        .collect();
    let intake = intake(&[], &checked, uuid(900), now, &mut fresh);
    store
        .commit(
            tenant(),
            Step {
                items: intake.items,
                entries: intake.entries,
                ..Step::default()
            },
        )
        .await
        .unwrap();
    let mut pending = store
        .items(tenant(), &[Status::Proposed, Status::Held])
        .await
        .unwrap();
    let day = store.auto_applied_since(tenant(), at(0)).await.unwrap();
    let settings = AutoApply {
        max_per_run: 2,
        max_per_day: 2,
        ..auto_on()
    };
    let (selection, step) = auto_apply(&published, &mut pending, &settings, day, now, &mut fresh)
        .unwrap()
        .unwrap();
    assert_eq!(selection.chosen.len(), 2);
    let record = step.changes[0].clone();
    store.commit(tenant(), step).await.unwrap();
    assert_eq!(store.auto_applied_since(tenant(), at(0)).await.unwrap(), 2);
    for r in record
        .change
        .document
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .filter(|r| record.change.added.contains(&r.id))
    {
        assert_eq!(r.metadata.created_by.as_deref(), Some(AUTO_ACTOR));
        assert_eq!(r.metadata.approved_by.as_deref(), Some(AUTO_ACTOR));
        assert!(r.metadata.tags.iter().any(|t| t == "auto-applied"));
    }

    // Decisions before and after, by the real evaluator.
    let decide = |d: &PolicyDocument| -> Vec<bool> {
        let v = d.clone().validate().unwrap();
        let e = Evaluator::new(&v).unwrap();
        (1..=3u8)
            .map(|n| crate::recommend::draft::allows(&e, &ev.files[&sha(n)], None))
            .collect()
    };
    let before = decide(&published);
    assert_eq!(before, [false, false, false]);
    let applied = decide(&record.change.document);
    assert_eq!(applied.iter().filter(|a| **a).count(), 2);

    // The history has proposed, approve and apply for each applied item.
    for id in &record.items {
        let h = store.history(tenant(), *id).await.unwrap();
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].action, Action::Proposed);
        assert_eq!(h[1].action, Action::Approve);
        assert_eq!(h[2].action, Action::Apply { change: record.id });
        for action in &h[1..] {
            assert_eq!(action.actor, AUTO_ACTOR);
            assert_eq!(action.item, *id);
            assert!(!action.key.is_empty());
            assert_eq!(action.at, now);
            assert!(action.guardrails.is_empty());
            assert_eq!(action.simulation, Some((9, 3, 0)));
        }
    }
    // The kill switch: with auto-apply off, the next run applies nothing.
    let mut rest = store
        .items(tenant(), &[Status::Proposed, Status::Held])
        .await
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert!(
        auto_apply(
            &record.change.document,
            &mut rest,
            &AutoApply::default(),
            2,
            now,
            &mut ids()
        )
        .unwrap()
        .is_none()
    );

    // A second run selected a different item against a stale daily count.
    let (_, stale_step) = auto_apply(
        &record.change.document,
        &mut rest,
        &settings,
        0,
        now,
        &mut fresh,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        store.commit(tenant(), stale_step).await,
        Err(store::StoreError::AutoApplyLimit)
    );
    assert_eq!(
        store
            .item(tenant(), rest[0].id)
            .await
            .unwrap()
            .unwrap()
            .status,
        Status::Proposed
    );

    // Revert the run.
    let mut run_items = Vec::new();
    for id in &record.items {
        run_items.push(store.item(tenant(), *id).await.unwrap().unwrap());
    }
    let (back, original, entries) = revert(
        &record.change.document,
        &store.change(tenant(), record.id).await.unwrap().unwrap(),
        &mut run_items,
        "ann",
        Some("full-run revert"),
        now,
        &mut fresh,
    )
    .unwrap();
    store
        .commit(
            tenant(),
            Step {
                max_per_day: None,
                changes: vec![back.clone(), original],
                items: run_items,
                entries,
            },
        )
        .await
        .unwrap();
    assert_eq!(decide(&back.change.document), before);
    assert_eq!(
        back.change.document.policy.revision,
        published.policy.revision + 2
    );
    assert_ne!(
        back.change.document.to_json_pretty().unwrap(),
        published.to_json_pretty().unwrap()
    );
    let mut expected = published;
    expected.policy.revision = back.change.document.policy.revision;
    assert_eq!(
        back.change.document.to_json_pretty().unwrap().as_bytes(),
        expected.to_json_pretty().unwrap().as_bytes()
    );
    assert_eq!(
        store
            .change(tenant(), record.id)
            .await
            .unwrap()
            .unwrap()
            .reverted_by,
        Some(back.id)
    );
}

#[tokio::test]
async fn the_memory_store_refuses_stale_writes_and_keeps_tenants_apart() {
    let store = MemoryReview::default();
    let i = items(vec![]);
    let saved = store
        .commit(
            tenant(),
            Step {
                items: i.clone(),
                ..Step::default()
            },
        )
        .await
        .unwrap();
    assert!(saved.iter().all(|x| x.revision == 1));
    // A second writer with the old revision loses.
    assert_eq!(
        store
            .commit(
                tenant(),
                Step {
                    items: vec![i[0].clone()],
                    ..Step::default()
                },
            )
            .await,
        Err(super::store::StoreError::Stale(i[0].id))
    );
    let other = palisade_proto::events::TenantId(uuid(0x7e00_0002));
    assert!(store.items(other, &[]).await.unwrap().is_empty());
    assert_eq!(store.item(other, i[0].id).await.unwrap(), None);
    assert_eq!(store.items(tenant(), &[Status::Applied]).await.unwrap(), []);
}

#[test]
fn statuses_round_trip_by_name() {
    for s in [
        Status::Proposed,
        Status::Held,
        Status::Approved,
        Status::Rejected,
        Status::Dismissed,
        Status::Applied,
        Status::Reverted,
    ] {
        assert_eq!(Status::parse(s.as_str()), Some(s));
        assert_eq!(serde_json::to_value(s).unwrap(), json!(s.as_str()));
    }
    assert_eq!(Status::parse("nope"), None);
}

fn result(id: GuardId, severity: Severity) -> GuardrailResult {
    GuardrailResult {
        id,
        custom_id: None,
        severity,
        message: "test".to_owned(),
    }
}

#[test]
fn dual_approval_is_configurable_per_guardrail_id() {
    let rec = recs().remove(0);
    let mut settings = guard::Settings::default();
    // Removing LowEvidence from require_dual_approval_for lets a single reviewer approve.
    settings
        .require_dual_approval_for
        .remove(&GuardId::LowEvidence);
    let mut item = intake_with_settings(
        &[],
        &[Checked {
            recommendation: &rec,
            guardrails: vec![result(GuardId::LowEvidence, Severity::Hold)],
            simulation: None,
            destination: dest(),
        }],
        uuid(400),
        at(0),
        &settings,
        &mut ids(),
    )
    .items
    .remove(0);
    assert_eq!(item.status, Status::Held);
    act_with_settings(&mut item, Action::Approve, "ann", None, at(1), &settings).unwrap();
    assert_eq!(item.status, Status::Approved);

    // Adding ExcessiveScope to require_dual_approval_for forces two distinct reviewers.
    let mut stricter = guard::Settings::default();
    stricter
        .require_dual_approval_for
        .insert(GuardId::ExcessiveScope);
    let mut item2 = intake_with_settings(
        &[],
        &[Checked {
            recommendation: &rec,
            guardrails: vec![result(GuardId::ExcessiveScope, Severity::Warn)],
            simulation: None,
            destination: dest(),
        }],
        uuid(401),
        at(0),
        &stricter,
        &mut ids(),
    )
    .items
    .remove(0);
    assert_eq!(item2.status, Status::Held);
    act_with_settings(&mut item2, Action::Approve, "ann", None, at(1), &stricter).unwrap();
    assert_eq!(item2.status, Status::Held);
    act_with_settings(&mut item2, Action::Approve, "bob", None, at(2), &stricter).unwrap();
    assert_eq!(item2.status, Status::Approved);
}

#[test]
fn edit_metadata_updates_rule_name_review_by_and_destination() {
    let mut item = items(vec![]).remove(0);
    let review_at = palisade_policy::model::Date::parse("2027-06-01").unwrap();
    let mut new_dest = dest();
    new_dest.group = Some(uuid(0x0000_9999));
    let entry = edit_metadata(
        &mut item,
        Some("Allow Acme Suite (custom)"),
        Some(review_at),
        Some(new_dest.clone()),
        "ann",
        at(20),
    )
    .unwrap();
    assert_eq!(entry.action, Action::Edit);
    assert_eq!(item.rules[0].name, "Allow Acme Suite (custom)");
    assert_eq!(item.rules[0].metadata.review_by, Some(review_at));
    assert_eq!(item.destination, new_dest);
    // Reject blank rule name.
    assert!(edit_metadata(&mut item, Some("   "), None, None, "ann", at(21)).is_err());
}

#[test]
fn individual_item_undo_within_a_multi_item_change_leaves_siblings_applied() {
    let mut fresh = ids();
    let published = doc();
    let mut ev = Evidence::default();
    for n in 1..=3u8 {
        for day in 0..=2 {
            let e = crate::apps::fixture::event(
                "exec.decision",
                1 + day % 2,
                json!({
                    "event_id": fresh(),
                    "ts": at(i64::from(day) * 86_400),
                    "file": {"path_normalised": format!(r"{PF}\UndoApp{n}\a{n}.exe"), "hashes": {"sha256": sha(n)}}
                }),
            );
            ev.add_event(&e);
        }
    }
    let apps = group(&ev, &[], &mut fresh).applications;
    let report = recommend(
        &ev,
        &apps,
        None,
        &Config::default(),
        at(3 * 86_400),
        &mut fresh,
    );
    let checked: Vec<_> = report
        .recommendations
        .iter()
        .map(|r| Checked {
            recommendation: r,
            guardrails: vec![],
            simulation: None,
            destination: dest(),
        })
        .collect();
    let mut all = intake(&[], &checked, uuid(700), at(0), &mut fresh).items;
    assert_eq!(all.len(), 3);
    for it in &mut all {
        act(it, Action::Approve, "ann", None, at(1)).unwrap();
    }
    let (record, _) = apply(&published, &mut all, "ann", at(2), &mut fresh).unwrap();
    assert_eq!(record.items.len(), 3);

    // Undo only the middle item!
    let mut middle = all[1].clone();
    let (undo_record, undo_entry) = revert_item(
        &record.change.document,
        &record,
        &mut middle,
        "bob",
        Some("false positive on item 2"),
        at(3),
        &mut fresh,
    )
    .unwrap();
    assert_eq!(middle.status, Status::Reverted);
    assert_eq!(undo_record.items, vec![middle.id]);
    assert_eq!(undo_entry.actor, "bob");

    // Re-evaluating the new policy allows items 0 and 2, and blocks item 1!
    let validated = undo_record.change.document.validate().unwrap();
    let evaluator = Evaluator::new(&validated).unwrap();
    let allows_item =
        |it: &Item| crate::recommend::draft::allows(&evaluator, &ev.files[&it.files[0]], None);
    assert!(allows_item(&all[0]));
    assert!(!allows_item(&middle));
    assert!(allows_item(&all[2]));
}

#[test]
fn preview_bulk_combines_rules_and_runs_single_replay() {
    let mut fresh = ids();
    let published = doc();
    let validated = published.validate().unwrap();
    let mut ev = Evidence::default();
    let mut events = Vec::new();
    for n in 1..=2u8 {
        for day in 0..=2 {
            let e = crate::apps::fixture::event(
                "exec.decision",
                1 + day % 2,
                json!({
                    "event_id": fresh(),
                    "ts": at(i64::from(day) * 86_400),
                    "file": {"path_normalised": format!(r"{PF}\Bulk{n}\b{n}.exe"), "hashes": {"sha256": sha(n)}}
                }),
            );
            ev.add_event(&e);
            events.push(e);
        }
    }
    let apps = group(&ev, &[], &mut fresh).applications;
    let report = recommend(
        &ev,
        &apps,
        None,
        &Config::default(),
        at(3 * 86_400),
        &mut fresh,
    );
    let checked: Vec<_> = report
        .recommendations
        .iter()
        .map(|r| Checked {
            recommendation: r,
            guardrails: vec![],
            simulation: None,
            destination: dest(),
        })
        .collect();
    let all = intake(&[], &checked, uuid(710), at(0), &mut fresh).items;
    assert_eq!(all.len(), 2);

    let all_refs: Vec<&Item> = all.iter().collect();
    let preview = preview_bulk(
        &validated,
        &palisade_policy::scope::NoLibrary,
        &all_refs,
        &events,
        Some(&ev),
        &mut fresh,
    )
    .unwrap();
    assert_eq!(preview.items.len(), 2);
    assert_eq!(preview.rule_count, 2);
    assert_eq!(preview.simulation.events, 6);
    assert_eq!(preview.simulation.newly_allowed, 6);
    assert!(preview.simulation.outside.is_empty());
}

#[test]
fn auto_apply_supports_application_destinations_and_numeric_risk_threshold() {
    let rec = recs().remove(0);
    let app_id = uuid(0x00aa_0001);
    let mut app_item = intake(
        &[],
        &[Checked {
            recommendation: &rec,
            guardrails: vec![],
            simulation: Some(clean()),
            destination: dest(),
        }],
        uuid(720),
        at(0),
        &mut ids(),
    )
    .items
    .remove(0);
    app_item.cluster = format!("app:{app_id}");
    app_item.key = format!("app:{app_id}");

    // Matching application_destinations selects it even when `destinations` doesn't list its group.
    let app_only_settings = AutoApply {
        mode: Mode::AutoApply,
        destinations: Default::default(),
        application_destinations: [app_id].into(),
        max_risk: 10,
        ..AutoApply::default()
    };
    assert!(app_only_settings.check().is_ok());
    let picked = auto_select(&[app_item.clone()], &app_only_settings, 0);
    assert_eq!(picked.chosen, vec![app_item.id]);

    // Item with a warning has risk score 10; max_risk = 5 excludes it.
    let mut warned = app_item;
    warned.guardrails = vec![result(GuardId::DeveloperArtifacts, Severity::Warn)];
    assert_eq!(warned.risk_score(), 10);
    let tight = AutoApply {
        allow_warnings: true,
        max_risk: 5,
        ..app_only_settings
    };
    let skipped = auto_select(&[warned.clone()], &tight, 0);
    assert!(skipped.chosen.is_empty());
    assert!(skipped.skipped[0].1.contains("risk score"));
}

#[tokio::test]
async fn memory_review_persists_and_validates_group_profiles() {
    use crate::recommend::profile::{GroupProfile, Schedule, ScheduleCadence, VersionFloorPolicy};

    let store = MemoryReview::default();
    let group = uuid(0x0099_0001);
    assert_eq!(store.group_profile(tenant(), group).await.unwrap(), None);

    let mut profile = GroupProfile::default();
    profile.config.version_floor_policy = VersionFloorPolicy::ObservedMinMinusMajor;
    profile.schedule = Schedule {
        cadence: ScheduleCadence::Daily,
        hour_utc: 4,
        weekday: None,
    };
    store
        .save_group_profile(tenant(), group, profile.clone())
        .await
        .unwrap();
    assert_eq!(
        store.group_profile(tenant(), group).await.unwrap(),
        Some(profile)
    );

    // Invalid schedule (hour_utc = 24) is refused.
    let mut bad = GroupProfile::default();
    bad.schedule.hour_utc = 24;
    assert!(
        store
            .save_group_profile(tenant(), group, bad)
            .await
            .is_err()
    );
}
