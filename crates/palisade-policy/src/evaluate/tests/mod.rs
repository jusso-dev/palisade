//! Tests of the evaluation pipeline (#35).

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::decision::{Outcome, ReasonCode};
use crate::facts::{PathFact, SignatureSource, SignerFact, SignerStatus};
use crate::model::{ActionKind, Field, PolicyDocument, PrecedenceModel};
use palisade_core::path::VolumeMap;

const TRACE: TraceId = TraceId([7; 16]);
const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const MODELS: [&str; 5] = [
    "deny_wins",
    "allow_wins",
    "specificity",
    "first_match",
    "priority",
];

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn rule_id(n: u32) -> String {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
}
fn set_id(n: u32) -> String {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3d{n:04x}")
}
fn crit(f: &str, op: &str, v: &str) -> Value {
    json!({"criterion": {"field": f, "operator": op, "values": [v]}})
}
fn hash_a() -> Value {
    crit("hash.sha256", "equals", &sha('a'))
}
fn hash_b() -> Value {
    crit("hash.sha256", "equals", &sha('b'))
}
fn publisher() -> Value {
    crit("signer.publisher", "equals", "Example Ltd")
}
fn folder() -> Value {
    crit("path.directory", "starts_with", "C:\\Tools")
}

fn rule(n: u32, tree: Value, action: Value) -> Value {
    json!({"id": rule_id(n), "name": format!("Rule {n}"), "object_types": ["executable", "installer"], "match": tree, "action": action})
}
fn with(mut r: Value, key: &str, value: Value) -> Value {
    r.as_object_mut().unwrap().insert(key.to_owned(), value);
    r
}
fn merge(mut base: Value, extra: Value) -> Value {
    base.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    base
}
fn with_types(r: Value, types: &[&str]) -> Value {
    with(r, "object_types", json!(types))
}
fn allow() -> Value {
    json!({"type": "allow"})
}
fn deny() -> Value {
    json!({"type": "deny"})
}
fn audit() -> Value {
    json!({"type": "audit"})
}
fn trust() -> Value {
    json!({"type": "trust_source", "mode": "direct", "scope_paths": ["C:\\Apps"]})
}
fn attribute(n: u32, tree: Value, action: Value) -> Value {
    with(rule(n, tree, action), "attribute", true.into())
}
fn catch_all(n: u32, action: Value) -> Value {
    merge(
        rule(n, json!({"all": []}), action),
        json!({"catch_all": true, "name": "Default", "order": 999_990, "priority": i32::MAX}),
    )
}

/// A rule set: `(number, kind, mandatory, read_only, rules)`.
type Set = (u32, &'static str, bool, bool, Vec<Value>);

fn mixed(rules: Vec<Value>) -> Set {
    (1, "mixed", false, false, rules)
}

fn document(model: &str, options: Value, sets: Vec<Set>) -> PolicyDocument {
    let rule_sets: Vec<Value> = sets.iter().map(|(n, kind, mandatory, read_only, rules)| {
        json!({"id": set_id(*n), "name": format!("Set {n}"), "kind": kind, "mandatory": mandatory, "read_only": read_only, "rules": rules})
    }).collect();
    let doc = json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "Precedence", "revision": 3, "mode": "enforce",
                   "precedence_model": model, "precedence_options": options,
                   "rule_sets": sets.iter().map(|s| set_id(s.0)).collect::<Vec<_>>()},
        "rule_sets": rule_sets,
    });
    PolicyDocument::from_json(&doc.to_string()).unwrap()
}

fn validated(doc: PolicyDocument) -> ValidatedPolicy {
    doc.validate().unwrap_or_else(|e| panic!("{e:#?}"))
}
fn dw(rules: Vec<Value>) -> ValidatedPolicy {
    validated(document("deny_wins", json!({}), vec![mixed(rules)]))
}
fn dw_sets(sets: Vec<Set>) -> ValidatedPolicy {
    validated(document("deny_wins", json!({}), sets))
}
fn eval_m(model: &str, opts: Value, rules: Vec<Value>) -> Decision {
    decide(&validated(document(model, opts, vec![mixed(rules)])))
}

fn facts() -> ObjectFacts {
    ObjectFacts::new()
        .with_origin([])
        .with(Field::HashSha256, sha('a'))
        .with(Field::MetaFileVersion, "unknown build")
        .with_path(
            PathFact::new("C:\\Tools\\Sub\\tool.exe", &VolumeMap::new())
                .with_user_writable(false)
                .with_volume(crate::unknown::VolumeKind::Fixed),
        )
        .with_signers(vec![SignerFact {
            status: SignerStatus::Valid,
            source: SignatureSource::Embedded,
            publisher: Some("Example Ltd".to_owned()),
            issuer: None,
            leaf_thumbprint_sha256: None,
            details: Default::default(),
        }])
}

fn decide_ctx(
    policy: &ValidatedPolicy,
    facts: &ObjectFacts,
    context: &EvaluationContext,
    object_type: ObjectType,
) -> Decision {
    let variables = PathVariables::new();
    Evaluator::new(policy).unwrap().evaluate(
        &Subject {
            object_type,
            facts,
            variables: &variables,
            context,
        },
        TRACE,
    )
}
fn decide_with(policy: &ValidatedPolicy, facts: &ObjectFacts, t: ObjectType) -> Decision {
    decide_ctx(policy, facts, &EvaluationContext::new(), t)
}
fn decide(policy: &ValidatedPolicy) -> Decision {
    decide_with(policy, &facts(), ObjectType::Executable)
}

fn numbers(refs: &[RuleRef]) -> Vec<u32> {
    refs.iter()
        .map(|r| u32::from_str_radix(&r.rule_id.to_string()[9..13], 16).unwrap())
        .collect()
}
fn winner(d: &Decision) -> Option<u32> {
    d.matched_rule().map(|r| numbers(&[*r])[0])
}
fn trust_ids(d: &Decision) -> Vec<u32> {
    let refs: Vec<RuleRef> = d
        .directives()
        .trust_sources
        .iter()
        .map(|g| g.rule)
        .collect();
    numbers(&refs)
}
fn ordered(rules: Vec<Value>) -> Vec<Value> {
    rules
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            let i = u32::try_from(i).unwrap();
            merge(r, json!({"order": 200_000 + i, "priority": i}))
        })
        .collect()
}

#[test]
fn a_mandatory_deny_beats_everything_under_every_model() {
    for model in MODELS {
        let doc = document(
            model,
            json!({}),
            vec![
                mixed(ordered(vec![
                    rule(1, hash_a(), allow()),
                    rule(
                        2,
                        publisher(),
                        json!({"type": "allow_elevated", "token_profile": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e90", "condition": "always"}),
                    ),
                    rule(3, hash_a(), trust()),
                    rule(4, hash_a(), audit()),
                ])),
                (2, "blocklist", true, true, vec![rule(5, folder(), deny())]),
            ],
        );
        let d = decide(&validated(doc));
        assert_eq!(
            (
                d.outcome(),
                d.reason_code(),
                winner(&d),
                numbers(d.overridden()),
                numbers(d.annotations())
            ),
            (
                Outcome::Blocked,
                ReasonCode::MandatoryDeny,
                Some(5),
                vec![1, 2, 3],
                vec![4]
            ),
            "{model}"
        );
        assert!(d.directives().trust_sources.is_empty() && d.directives().elevation.is_none());
    }
}

#[test]
fn nothing_matching_is_the_implicit_deny() {
    let d = decide(&dw(vec![
        rule(1, hash_b(), allow()),
        rule(2, hash_a(), audit()),
        rule(3, hash_a(), trust()),
        rule(4, hash_a(), json!({"type": "defer"})),
    ]));
    assert_eq!(
        (
            d.reason_code(),
            d.matched_rule(),
            numbers(d.annotations()),
            numbers(d.overridden())
        ),
        (ReasonCode::ImplicitDenyUnknown, None, vec![2], vec![3])
    );
    assert!(d.directives().trust_sources.is_empty());
}

#[test]
fn mandatory_denies_exclusions_and_trust_sources() {
    // Mandatory deny beats exclusion; exclusion decides before model.
    let p = dw_sets(vec![
        mixed(vec![with_types(
            rule(1, hash_a(), json!({"type": "ignore"})),
            &["library"],
        )]),
        (
            2,
            "blocklist",
            true,
            false,
            vec![with_types(rule(2, hash_a(), deny()), &["library"])],
        ),
    ]);
    let d = decide_with(&p, &facts(), ObjectType::Library);
    assert_eq!(
        (d.reason_code(), numbers(d.overridden())),
        (ReasonCode::MandatoryDeny, vec![1])
    );

    let p = validated(document(
        "allow_wins",
        json!({}),
        vec![mixed(vec![
            with_types(rule(1, hash_a(), json!({"type": "ignore"})), &["library"]),
            with_types(rule(2, hash_a(), allow()), &["library"]),
            with_types(rule(3, hash_a(), deny()), &["library"]),
        ])],
    ));
    let d = decide_with(&p, &facts(), ObjectType::Library);
    assert_eq!(
        (d.outcome(), winner(&d), numbers(d.overridden())),
        (Outcome::Ignored, Some(1), vec![2, 3])
    );

    // Several mandatory denies choose the most specific.
    let d = decide(&dw_sets(vec![
        (1, "blocklist", true, false, vec![rule(1, folder(), deny())]),
        (2, "blocklist", true, false, vec![rule(2, hash_a(), deny())]),
    ]));
    assert_eq!((winner(&d), numbers(d.overridden())), (Some(2), vec![1]));

    // Trust sources attach only to an allowed object.
    let with_trust = |act| {
        dw(vec![
            rule(1, hash_a(), act),
            rule(2, hash_a(), trust()),
            rule(3, publisher(), trust()),
        ])
    };
    let allowed = decide(&with_trust(allow()));
    assert_eq!(
        (allowed.outcome(), trust_ids(&allowed)),
        (Outcome::Allowed, vec![2, 3])
    );
    assert!(allowed.overridden().is_empty());
    let blocked = decide(&with_trust(deny()));
    assert_eq!(
        (blocked.outcome(), numbers(blocked.overridden())),
        (Outcome::Blocked, vec![2, 3])
    );
    assert!(blocked.directives().trust_sources.is_empty());
}

#[test]
fn every_model_names_its_winner_and_every_overridden_rule() {
    let rules = || {
        ordered(vec![
            rule(1, folder(), allow()),
            rule(2, publisher(), deny()),
            rule(3, hash_a(), allow()),
            rule(4, hash_a(), audit()),
        ])
    };
    for (model, opts, expected) in [
        ("deny_wins", json!({}), 2),
        ("allow_wins", json!({}), 3),
        ("specificity", json!({}), 3),
        ("first_match", json!({}), 1),
        ("priority", json!({}), 1),
        ("priority", json!({"priority_direction": "higher_wins"}), 3),
    ] {
        let d = eval_m(model, opts, rules());
        let others: Vec<u32> = [1, 2, 3].into_iter().filter(|n| *n != expected).collect();
        assert_eq!(
            (
                winner(&d),
                numbers(d.overridden()),
                numbers(d.annotations())
            ),
            (Some(expected), others, vec![4]),
            "{model}"
        );
    }
}

#[test]
fn precedence_models_and_options() {
    let d = eval_m(
        "first_match",
        json!({}),
        vec![
            with(
                rule(1, hash_a(), json!({"type": "defer"})),
                "order",
                100_001.into(),
            ),
            with(rule(2, hash_a(), deny()), "order", 100_002.into()),
            with(rule(3, hash_a(), allow()), "order", 100_003.into()),
        ],
    );
    assert_eq!((winner(&d), numbers(d.overridden())), (Some(2), vec![3]));

    let sets = || {
        vec![
            (
                1,
                "allowlist",
                false,
                false,
                vec![with(rule(1, hash_a(), allow()), "order", 100_001.into())],
            ),
            (
                2,
                "blocklist",
                false,
                true,
                vec![with(rule(2, hash_a(), deny()), "order", 900_000.into())],
            ),
        ]
    };
    assert_eq!(
        winner(&decide(&validated(document(
            "first_match",
            json!({}),
            sets()
        )))),
        Some(2)
    );
    assert_eq!(
        winner(&decide(&validated(document(
            "first_match",
            json!({"curated_first": false}),
            sets()
        )))),
        Some(1)
    );

    let gran = || {
        vec![
            rule(1, folder(), allow()),
            rule(
                2,
                crit("path.full", "equals", "C:\\Tools\\Sub\\tool.exe"),
                deny(),
            ),
        ]
    };
    assert_eq!(
        eval_m("allow_wins", json!({}), gran()).outcome(),
        Outcome::Allowed
    );
    let g = eval_m("allow_wins", json!({"granularity_tiebreak": true}), gran());
    assert_eq!(
        (g.outcome(), numbers(g.overridden())),
        (Outcome::Blocked, vec![1])
    );
}

#[test]
fn unknown_facts_unparseable_versions_and_filtering() {
    let unknown_tree = json!({"all": [publisher(), crit("meta.product_name", "equals", "Tool")]});
    let case = |tree: &Value, opts: Value| {
        decide(&dw(vec![
            rule(1, tree.clone(), merge(deny(), opts)),
            rule(2, hash_a(), allow()),
        ]))
    };

    let d = case(&unknown_tree, json!({}));
    assert_eq!(winner(&d), Some(2));
    assert!(d.overridden().is_empty());
    let d = case(&unknown_tree, json!({"unknown_as": "match"}));
    assert_eq!(
        (d.outcome(), winner(&d), numbers(d.overridden())),
        (Outcome::Blocked, Some(1), vec![2])
    );
    assert_eq!(
        decide(&dw(vec![rule(1, unknown_tree, allow())])).reason_code(),
        ReasonCode::ImplicitDenyUnknown
    );

    let old = json!({"all": [publisher(), crit("meta.file_version", "version_lt", "2.0")]});
    assert_eq!(
        (
            winner(&case(&old, json!({}))),
            winner(&case(&old, json!({"on_unparseable": "match"}))),
            winner(&case(&old, json!({"unknown_as": "match"})))
        ),
        (Some(2), Some(1), Some(1))
    );

    let mtree = json!({"all": [hash_a(), crit("meta.product_name", "equals", "Tool")]});
    let mand = |u: &str| {
        decide(&validated(document(
            "allow_wins",
            json!({}),
            vec![
                (
                    1,
                    "allowlist",
                    false,
                    false,
                    vec![rule(1, hash_a(), allow())],
                ),
                (
                    2,
                    "blocklist",
                    true,
                    false,
                    vec![rule(
                        2,
                        mtree.clone(),
                        json!({"type": "deny", "unknown_as": u}),
                    )],
                ),
            ],
        )))
    };
    assert_eq!(
        (mand("no_match").outcome(), mand("match").reason_code()),
        (Outcome::Allowed, ReasonCode::MandatoryDeny)
    );

    let p = dw(vec![
        with_types(rule(1, hash_a(), deny()), &["installer"]),
        with(rule(2, hash_a(), deny()), "enabled", false.into()),
        rule(3, hash_a(), allow()),
    ]);
    let d = decide(&p);
    assert_eq!(winner(&d), Some(3));
    assert!(d.overridden().is_empty());
    assert_eq!(
        winner(&decide_with(&p, &facts(), ObjectType::Installer)),
        Some(1)
    );

    let mut unref = document(
        "deny_wins",
        json!({}),
        vec![
            (
                1,
                "allowlist",
                false,
                false,
                vec![rule(1, hash_a(), allow())],
            ),
            (2, "blocklist", true, false, vec![rule(2, hash_a(), deny())]),
        ],
    );
    unref.policy.rule_sets.truncate(1);
    assert_eq!(winner(&decide(&validated(unref))), Some(1));

    let v = serde_json::to_value(decide(&dw(vec![
        rule(1, hash_a(), allow()),
        rule(2, folder(), allow()),
        rule(3, hash_a(), trust()),
        rule(4, hash_a(), audit()),
    ])))
    .unwrap();
    assert_eq!(
        (
            &v["matched_rule"]["rule_id"],
            &v["overridden"][0]["rule_id"],
            &v["annotations"][0]["rule_id"]
        ),
        (&json!(rule_id(1)), &json!(rule_id(2)), &json!(rule_id(4)))
    );
    assert_eq!(
        (
            &v["directives"]["trust_sources"][0]["rule"]["rule_id"],
            &v["directives"]["trust_sources"][0]["mode"]
        ),
        (&json!(rule_id(3)), &json!("direct"))
    );
}

fn anchors() -> [(Value, bool); 6] {
    [
        (hash_a(), true),
        (publisher(), true),
        (
            crit("path.full", "equals", "C:\\Tools\\Sub\\tool.exe"),
            true,
        ),
        (folder(), true),
        (
            crit("path.directory", "starts_with", "C:\\Tools\\Sub"),
            true,
        ),
        (hash_b(), false),
    ]
}

fn anchor(doc: &mut PolicyDocument, picks: &[usize]) -> std::collections::BTreeSet<RuleId> {
    let anchors = anchors();
    let mut matching = std::collections::BTreeSet::new();
    for (rule, pick) in doc
        .rule_sets
        .iter_mut()
        .flat_map(|s| s.rules.iter_mut())
        .zip(picks.iter().cycle())
    {
        let (tree, matches) = &anchors[pick % anchors.len()];
        rule.match_ = serde_json::from_value(tree.clone()).unwrap();
        if *matches {
            matching.insert(rule.id);
        }
    }
    matching
}

fn applies(
    doc: &PolicyDocument,
    matching: &std::collections::BTreeSet<RuleId>,
    t: ObjectType,
    keep: impl Fn(&RuleSet, &Rule) -> bool,
) -> bool {
    doc.rule_sets
        .iter()
        .filter(|s| doc.policy.rule_sets.contains(&s.id))
        .flat_map(|s| s.rules.iter().map(move |r| (s, r)))
        .any(|(s, r)| {
            r.enabled
                && matching.contains(&r.id)
                && (r.object_types.is_empty() || r.object_types.contains(&t))
                && keep(s, r)
        })
}

fn shuffled(doc: &PolicyDocument, seed: u64) -> PolicyDocument {
    let mut doc = doc.clone();
    let mut s = seed | 1;
    let mut next = move |n: usize| {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        usize::try_from(s % u64::try_from(n.max(1)).unwrap()).unwrap()
    };
    for i in (1..doc.policy.rule_sets.len()).rev() {
        doc.policy.rule_sets.swap(i, next(i + 1));
    }
    for i in (1..doc.rule_sets.len()).rev() {
        doc.rule_sets.swap(i, next(i + 1));
    }
    for set in &mut doc.rule_sets {
        for i in (1..set.rules.len()).rev() {
            set.rules.swap(i, next(i + 1));
        }
    }
    doc
}

fn object_type() -> impl Strategy<Value = ObjectType> {
    proptest::sample::select(ObjectType::ALL.to_vec())
}
fn picks() -> impl Strategy<Value = Vec<usize>> {
    proptest::collection::vec(0usize..6, 1..12)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn decisions_do_not_depend_on_list_order(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        seed in any::<u64>(),
        t in object_type(),
    ) {
        let mut doc = doc;
        anchor(&mut doc, &picks);
        let policy = doc.clone().validate().unwrap();
        let first = decide_with(&policy, &facts(), t);
        prop_assert_eq!(&decide_with(&policy, &facts(), t), &first);
        let other = shuffled(&doc, seed).validate().unwrap();
        prop_assert_eq!(&decide_with(&other, &facts(), t), &first);
    }

    #[test]
    fn every_model_is_order_independent_on_the_same_rules(
        doc in crate::model::arbitrary::document(),
        options in crate::model::arbitrary::precedence_options(),
        picks in picks(),
        seed in any::<u64>(),
        t in object_type(),
    ) {
        for model in [
            PrecedenceModel::DenyWins,
            PrecedenceModel::AllowWins,
            PrecedenceModel::Specificity,
            PrecedenceModel::FirstMatch,
            PrecedenceModel::Priority,
        ] {
            let mut doc = doc.clone();
            doc.policy.precedence_model = model;
            doc.policy.precedence_options = options;
            crate::model::arbitrary::fit_to_model(model, &mut doc.rule_sets);
            anchor(&mut doc, &picks);
            let policy = doc.clone().validate().unwrap();
            let first = decide_with(&policy, &facts(), t);
            let other = shuffled(&doc, seed).validate().unwrap();
            prop_assert_eq!(&decide_with(&other, &facts(), t), &first, "{:?}", model);
        }
    }

    #[test]
    fn a_matching_mandatory_deny_always_blocks(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        t in object_type(),
    ) {
        let mut doc = doc;
        let matching = anchor(&mut doc, &picks);
        let policy = doc.clone().validate().unwrap();
        let d = decide_with(&policy, &facts(), t);
        if applies(&doc, &matching, t, |s, _| s.mandatory) {
            prop_assert_eq!(d.outcome(), Outcome::Blocked);
            prop_assert_eq!(d.reason_code(), ReasonCode::MandatoryDeny);
        } else {
            prop_assert_ne!(d.reason_code(), ReasonCode::MandatoryDeny);
        }
    }

    #[test]
    fn under_deny_wins_a_matching_deny_always_blocks(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        t in object_type(),
    ) {
        let mut doc = doc;
        doc.policy.precedence_model = PrecedenceModel::DenyWins;
        let matching = anchor(&mut doc, &picks);
        let policy = doc.clone().validate().unwrap();
        let d = decide_with(&policy, &facts(), t);
        let deny = applies(&doc, &matching, t, |_, r| r.action.kind() == ActionKind::Deny);
        if deny && d.outcome() != Outcome::Ignored {
            prop_assert_eq!(d.outcome(), Outcome::Blocked);
        }
        if d.outcome() == Outcome::Allowed {
            prop_assert!(!deny);
        }
    }

    #[test]
    fn under_allow_wins_a_matching_allow_decides(
        doc in crate::model::arbitrary::document(),
        picks in picks(),
        t in object_type(),
    ) {
        let mut doc = doc;
        doc.policy.precedence_model = PrecedenceModel::AllowWins;
        doc.policy.precedence_options.granularity_tiebreak = false;
        let matching = anchor(&mut doc, &picks);
        let policy = doc.clone().validate().unwrap();
        let d = decide_with(&policy, &facts(), t);
        let allow = applies(&doc, &matching, t, |s, r| !s.mandatory && r.action.kind().permits());
        if allow && !matches!(d.reason_code(), ReasonCode::MandatoryDeny | ReasonCode::Exclusion) {
            prop_assert_eq!(d.outcome(), Outcome::Allowed);
        }
    }
}

mod modes;
mod scopes;

#[test]
fn catch_all_probed_and_attribute_rules() {
    let confirm = |mut doc: PolicyDocument| {
        doc.policy.confirm_permit_all = Some(crate::model::CONFIRM_PERMIT_ALL.to_owned());
        doc
    };
    for model in MODELS {
        let d = decide(&validated(confirm(document(
            model,
            json!({}),
            vec![mixed(vec![catch_all(9, allow())])],
        ))));
        assert_eq!(
            (winner(&d), d.outcome()),
            (Some(9), Outcome::Allowed),
            "{model}"
        );
        for (rule_action, default, outcome) in [
            (deny(), allow(), Outcome::Blocked),
            (allow(), deny(), Outcome::Allowed),
        ] {
            let rules = vec![
                merge(
                    rule(1, hash_a(), rule_action),
                    json!({"order": 999_989, "priority": 1_000}),
                ),
                merge(
                    catch_all(9, default),
                    json!({"order": 100_001, "priority": -5}),
                ),
            ];
            let d = decide(&validated(confirm(document(
                model,
                json!({}),
                vec![mixed(rules)],
            ))));
            assert_eq!(
                (winner(&d), d.outcome(), numbers(d.overridden())),
                (Some(1), outcome, vec![9]),
                "{model}"
            );
        }
        let d = decide(&validated(confirm(document(
            model,
            json!({}),
            vec![
                mixed(vec![catch_all(9, allow())]),
                (2, "blocklist", true, true, vec![rule(5, hash_a(), deny())]),
            ],
        ))));
        assert_eq!(
            (winner(&d), d.reason_code()),
            (Some(5), ReasonCode::MandatoryDeny),
            "{model}"
        );
    }
    let d = decide(&dw(vec![with(
        catch_all(9, deny()),
        "enabled",
        false.into(),
    )]));
    assert_eq!(
        (winner(&d), d.reason_code()),
        (None, ReasonCode::ImplicitDenyUnknown)
    );
    assert_eq!(
        winner(&decide(&dw(vec![with(
            catch_all(9, deny()),
            "match",
            crit("device.hostname", "equals", "build-01")
        )]))),
        None
    );

    // Probed fact fails closed when missing, allows when present (#329).
    let key = json!({"criterion": {"field": "reg.key", "operator": "exists", "target": "HKLM\\Software\\Approved"}});
    let policy = dw(vec![rule(1, json!({"all": [hash_a(), key]}), allow())]);
    assert_eq!(
        decide(&policy).reason_code(),
        ReasonCode::ImplicitDenyUnknown
    );
    let mut ctx = EvaluationContext::new();
    ctx.probes.insert(
        Field::RegKey,
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\approved",
        None,
        crate::context::Probe::Present,
    );
    assert_eq!(
        decide_ctx(&policy, &facts(), &ctx, ObjectType::Executable).outcome(),
        Outcome::Allowed
    );

    // Attribute deny narrows an allow under every model; never acts without an allow.
    let narrow = crit("path.file_name", "equals", "tool.exe");
    for model in MODELS {
        let d = eval_m(
            model,
            json!({}),
            ordered(vec![
                rule(1, hash_a(), allow()),
                attribute(2, narrow.clone(), deny()),
            ]),
        );
        assert_eq!(
            (
                winner(&d),
                d.outcome(),
                d.reason_code(),
                numbers(d.overridden())
            ),
            (Some(2), Outcome::Blocked, ReasonCode::ExplicitDeny, vec![1]),
            "{model}"
        );
    }
    let d = decide(&dw(vec![attribute(2, narrow.clone(), deny())]));
    assert_eq!(
        (winner(&d), d.reason_code()),
        (None, ReasonCode::ImplicitDenyUnknown)
    );
    assert_eq!(
        winner(&decide(&dw(vec![
            rule(1, hash_a(), deny()),
            attribute(2, narrow.clone(), deny())
        ]))),
        Some(1)
    );
    let d = decide(&dw(vec![
        rule(1, hash_a(), allow()),
        attribute(3, narrow, audit()),
    ]));
    assert_eq!(
        (winner(&d), d.outcome(), numbers(d.annotations())),
        (Some(1), Outcome::Allowed, vec![3])
    );
    let d = decide(&dw(vec![
        rule(1, hash_a(), allow()),
        attribute(2, crit("path.file_name", "equals", "other.exe"), deny()),
    ]));
    assert_eq!(winner(&d), Some(1));
    assert!(d.overridden().is_empty());
}

#[test]
fn a_deny_on_a_share_is_unknown_for_a_spelling_the_share_may_fold() {
    let make = |deny_opts: Value| {
        dw(vec![
            rule(1, publisher(), allow()),
            rule(
                2,
                crit("path.full", "equals", "\\\\srv\\share\\setup.exe"),
                deny_opts,
            ),
        ])
    };
    let at = |raw: &str, fold_unknown: bool| {
        let mut path = PathFact::new(raw, &VolumeMap::new())
            .with_user_writable(false)
            .with_volume(crate::unknown::VolumeKind::Network);
        path.fold_unknown = fold_unknown;
        let mut f = facts();
        f.path = Some(path);
        f
    };
    let long_s = at("\\\\srv\\share\\\u{17f}etup.exe", true);
    let fail_closed = make(json!({"type": "deny", "unknown_as": "match"}));
    let d = decide_with(&fail_closed, &long_s, ObjectType::Executable);
    assert_eq!((d.outcome(), winner(&d)), (Outcome::Blocked, Some(2)));
    assert_eq!(
        winner(&decide_with(
            &fail_closed,
            &at("\\\\srv\\share\\\u{17f}etup.exe", false),
            ObjectType::Executable
        )),
        Some(1)
    );

    let default = make(deny());
    let (vars, ctx) = (PathVariables::new(), EvaluationContext::new());
    let watched = |p: &ValidatedPolicy, f: &ObjectFacts| {
        Evaluator::new(p)
            .unwrap()
            .evaluate_watched(
                &Subject {
                    object_type: ObjectType::Executable,
                    facts: f,
                    variables: &vars,
                    context: &ctx,
                },
                FactSet::ALL,
                &crate::mode::DeviceState::of(&p.document().policy),
                TRACE,
                &mut |_| false,
            )
            .unwrap()
            .unwrap()
    };
    let (d, unknown) = watched(&default, &long_s);
    assert_eq!((winner(&d), unknown), (Some(1), true));
    assert!(!watched(&default, &at("\\\\srv\\share\\\u{17f}etup.exe", false)).1);

    let path_allow = dw_sets(vec![(
        1,
        "allowlist",
        false,
        false,
        vec![rule(
            3,
            crit("path.full", "equals", "\\\\srv\\share\\setup.exe"),
            allow(),
        )],
    )]);
    let mut exact = at("\\\\srv\\share\\setup.exe", true);
    exact.path.as_mut().unwrap().volume = Some(crate::unknown::VolumeKind::Fixed);
    assert_ne!(
        winner(&decide_with(&path_allow, &exact, ObjectType::Executable)),
        Some(3)
    );
    exact.path.as_mut().unwrap().fold_unknown = false;
    assert_eq!(
        winner(&decide_with(&path_allow, &exact, ObjectType::Executable)),
        Some(3)
    );
}
