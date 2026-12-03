//! Tests of the precedence models (#35).

use proptest::prelude::*;

use super::*;
use crate::decision::RuleRef;
use crate::model::{Criterion, PolicyId};
use palisade_core::Uuid7;

const ALWAYS: Verdict = Verdict::AllowElevated(ElevationCondition::Always);
const IF_REQUIRED: Verdict = Verdict::AllowElevated(ElevationCondition::IfRequired);

fn uuid(n: u64) -> Uuid7 {
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&n.to_be_bytes()[2..]);
    b[6] = 0x70;
    b[8] = 0x80;
    Uuid7::from_bytes(b).unwrap()
}

fn cand_in(n: u64, set: u64, verdict: Verdict, tier: Tier) -> Candidate {
    Candidate {
        rule: RuleRef {
            rule_id: RuleId(uuid(n)),
            display_id: None,
            rule_set_id: RuleSetId(uuid(1_000 + set)),
            policy_id: PolicyId(uuid(9_999)),
            policy_revision: 1,
        },
        verdict,
        spec: Spec { tier, depth: 0 },
        order: None,
        priority: None,
        curated: false,
        band: 0,
    }
}
fn cand(n: u64, v: Verdict, t: Tier) -> Candidate {
    cand_in(n, 0, v, t)
}
fn set(candidates: &[Candidate]) -> MatchSet {
    MatchSet {
        candidates: candidates.to_vec(),
    }
}
fn winner(model: &impl Precedence, cs: &[Candidate]) -> Option<RuleId> {
    let m = set(cs);
    model
        .resolve(&m)
        .winner
        .map(|i| m.candidates[i].rule.rule_id)
}
fn id(n: u64) -> Option<RuleId> {
    Some(RuleId(uuid(n)))
}
fn resolver(model: PrecedenceModel) -> Resolver {
    Resolver::new(model, &PrecedenceOptions::default())
}
fn crit(f: Field, op: Operator, vals: &[&str]) -> Match {
    Match::Criterion(Criterion::new(f, op, vals.iter().copied()))
}

#[test]
fn all_precedence_models_and_tiebreakers() {
    for model in [
        PrecedenceModel::DenyWins,
        PrecedenceModel::AllowWins,
        PrecedenceModel::Specificity,
        PrecedenceModel::FirstMatch,
        PrecedenceModel::Priority,
    ] {
        assert_eq!(resolver(model).resolve(&MatchSet::default()).winner, None);
    }

    // deny_wins
    let dw = resolver(PrecedenceModel::DenyWins);
    assert_eq!(
        winner(
            &dw,
            &[
                cand(1, Verdict::Allow, Tier::Hash),
                cand(2, Verdict::Deny, Tier::PathDirectory)
            ]
        ),
        id(2)
    );
    let allows = [
        cand(3, IF_REQUIRED, Tier::Hash),
        cand(4, ALWAYS, Tier::Hash),
        cand(5, Verdict::Allow, Tier::Hash),
        cand(6, Verdict::AllowContained, Tier::Metadata),
    ];
    for n in 0..allows.len() {
        assert_eq!(
            winner(&dw, &allows[..=n]),
            id(3 + u64::try_from(n).unwrap())
        );
    }
    let perm_dw = Resolver::new(
        PrecedenceModel::DenyWins,
        &PrecedenceOptions {
            allow_tiebreak: AllowTiebreak::MostPermissive,
            ..PrecedenceOptions::default()
        },
    );
    assert_eq!(winner(&perm_dw, &allows), id(3));
    assert_eq!(
        winner(
            &dw,
            &[
                cand(7, Verdict::Deny, Tier::Signer),
                cand(8, Verdict::Deny, Tier::Hash),
                cand(9, Verdict::Deny, Tier::Hash)
            ]
        ),
        id(8)
    );

    // allow_wins + granularity + most_permissive
    let aw = resolver(PrecedenceModel::AllowWins);
    let (f_allow, h_deny, f_deny, other_allow) = (
        cand(1, Verdict::Allow, Tier::PathDirectory),
        cand(2, Verdict::Deny, Tier::Hash),
        cand(2, Verdict::Deny, Tier::PathFile),
        cand_in(3, 1, Verdict::Allow, Tier::PathDirectory),
    );
    assert_eq!(
        (
            winner(&aw, &[h_deny, f_allow]),
            winner(&aw, &[h_deny]),
            winner(&aw, &[f_allow, f_deny])
        ),
        (id(1), id(2), id(1))
    );
    let gran = Resolver::new(
        PrecedenceModel::AllowWins,
        &PrecedenceOptions {
            granularity_tiebreak: true,
            ..PrecedenceOptions::default()
        },
    );
    assert_eq!(
        (
            winner(&gran, &[f_allow, f_deny]),
            winner(&gran, &[f_allow, f_deny, other_allow])
        ),
        (id(2), id(3))
    );
    let len = Resolver::new(
        PrecedenceModel::AllowWins,
        &PrecedenceOptions {
            allow_tiebreak: AllowTiebreak::MostPermissive,
            ..PrecedenceOptions::default()
        },
    );
    let (e_d, a_a, a_e) = (
        cand(1, Verdict::Deny, Tier::Signer),
        cand_in(2, 1, Verdict::Allow, Tier::Signer),
        cand_in(3, 1, ALWAYS, Tier::Signer),
    );
    assert_eq!(
        (winner(&len, &[e_d, a_a]), winner(&len, &[e_d, a_a, a_e])),
        (id(2), id(3))
    );

    // specificity
    let sp = resolver(PrecedenceModel::Specificity);
    let sp_a = Resolver::new(
        PrecedenceModel::Specificity,
        &PrecedenceOptions {
            same_tier_tiebreak: TierTiebreak::Allow,
            ..PrecedenceOptions::default()
        },
    );
    let (ha, sd, sa) = (
        cand(1, Verdict::Allow, Tier::Hash),
        cand(2, Verdict::Deny, Tier::Signer),
        cand(3, Verdict::Allow, Tier::Signer),
    );
    assert_eq!(
        (
            winner(&sp, &[sd, ha]),
            winner(&sp, &[sd, sa]),
            winner(&sp_a, &[sd, sa])
        ),
        (id(1), id(2), id(3))
    );
    let shallow = Candidate {
        spec: Spec {
            tier: Tier::PathDirectory,
            depth: 1,
        },
        ..cand(4, Verdict::Allow, Tier::PathDirectory)
    };
    let deep = Candidate {
        spec: Spec {
            tier: Tier::PathDirectory,
            depth: 3,
        },
        ..cand(5, Verdict::Deny, Tier::PathDirectory)
    };
    assert_eq!(
        (
            winner(&sp, &[shallow, deep]),
            winner(&sp_a, &[shallow, deep])
        ),
        (id(5), id(5))
    );

    // first_match + curated_first
    let ord = |n, s, v, t, o, cur| Candidate {
        order: o,
        curated: cur,
        ..cand_in(n, s, v, t)
    };
    let fm = resolver(PrecedenceModel::FirstMatch);
    let fm_off = Resolver::new(
        PrecedenceModel::FirstMatch,
        &PrecedenceOptions {
            curated_first: false,
            ..PrecedenceOptions::default()
        },
    );
    let (late, early) = (
        ord(1, 0, Verdict::Deny, Tier::Hash, Some(200_000), false),
        ord(2, 0, Verdict::Allow, Tier::Metadata, Some(150_000), false),
    );
    assert_eq!(winner(&fm, &[late, early]), id(2));
    assert_eq!(
        winner(
            &fm,
            &[
                ord(3, 0, Verdict::Deny, Tier::Hash, Some(150_000), false),
                ord(4, 0, Verdict::Allow, Tier::Hash, Some(150_000), false)
            ]
        ),
        id(4)
    );
    assert_eq!(
        winner(&fm, &[cand(5, Verdict::Deny, Tier::Hash), late]),
        id(1)
    );
    let (custom, curated, late_cur) = (
        ord(1, 0, Verdict::Allow, Tier::Hash, Some(100_001), false),
        ord(2, 1, Verdict::Deny, Tier::Hash, Some(100_000), true),
        ord(3, 1, Verdict::Deny, Tier::Hash, Some(999_000), true),
    );
    assert_eq!(
        (
            winner(&fm, &[custom, late_cur]),
            winner(&fm_off, &[custom, late_cur]),
            winner(&fm_off, &[custom, curated])
        ),
        (id(3), id(1), id(2))
    );

    // priority
    let prio = |n, v, p| Candidate {
        priority: Some(p),
        ..cand(n, v, Tier::Hash)
    };
    let pr = resolver(PrecedenceModel::Priority);
    let pr_hi = Resolver::new(
        PrecedenceModel::Priority,
        &PrecedenceOptions {
            priority_direction: PriorityDirection::HigherWins,
            ..PrecedenceOptions::default()
        },
    );
    let (lo, hi) = (prio(1, Verdict::Allow, -5), prio(2, Verdict::Deny, 10));
    assert_eq!(
        (winner(&pr, &[hi, lo]), winner(&pr_hi, &[hi, lo])),
        (id(1), id(2))
    );
    let band = [
        prio(3, IF_REQUIRED, 0),
        prio(4, ALWAYS, 0),
        prio(5, Verdict::Allow, 0),
        prio(6, Verdict::AllowContained, 0),
        prio(7, Verdict::Deny, 0),
    ];
    for n in 0..band.len() {
        assert_eq!(winner(&pr, &band[..=n]), id(3 + u64::try_from(n).unwrap()));
    }
    let (min, max) = (
        prio(8, Verdict::Allow, i32::MIN),
        prio(9, Verdict::Allow, i32::MAX),
    );
    assert_eq!(
        (winner(&pr, &[max, min]), winner(&pr_hi, &[max, min])),
        (id(8), id(9))
    );
}

#[test]
fn tiers_directory_depth_and_compatibility_hashes() {
    let hash = crit(Field::HashSha256, Operator::Equals, &[&"a".repeat(64)]);
    let pub_ = crit(Field::SignerPublisher, Operator::Equals, &["Example Ltd"]);
    let prod = crit(Field::MetaProductName, Operator::Equals, &["Editor"]);
    let file = crit(Field::MetaOriginalFilename, Operator::Equals, &["edit.exe"]);
    let ver = crit(Field::MetaFileVersion, Operator::VersionGe, &["1.0"]);
    let full = crit(Field::PathFull, Operator::Equals, &["C:\\Tools\\a.exe"]);
    let dir = crit(
        Field::PathDirectory,
        Operator::StartsWith,
        &["C:\\Tools\\Sub"],
    );
    let ext = crit(Field::PathExtension, Operator::Equals, &["exe"]);
    let iss = crit(Field::SignerIssuer, Operator::Equals, &["Example CA"]);
    let adm = crit(Field::UserIsAdmin, Operator::IsTrue, &[]);
    let all = |v: &[&Match]| Match::All(v.iter().map(|m| (*m).clone()).collect());
    let any = |v: &[&Match]| Match::Any(v.iter().map(|m| (*m).clone()).collect());
    for (m, want) in [
        (hash.clone(), 1),
        (all(&[&pub_, &file, &ver]), 2),
        (all(&[&pub_, &all(&[&file, &ver])]), 2),
        (all(&[&pub_, &prod]), 3),
        (pub_.clone(), 4),
        (full, 5),
        (dir.clone(), 6),
        (ext.clone(), 7),
        (iss.clone(), 7),
        (all(&[&iss, &prod]), 7),
        (all(&[&dir, &hash]), 1),
        (any(&[&dir, &hash]), 6),
        (Match::Not(Box::new(hash.clone())), 7),
        (all(&[&adm, &pub_]), 4),
        (any(&[&adm, &hash]), 7),
        (all(&[&pub_, &any(&[&prod, &ext])]), 4),
    ] {
        assert_eq!(Spec::of(&m).tier.number(), want, "{m:?}");
    }

    use Operator::{Regex, StartsWith as Sw, Wildcard as Wc};
    let sd = |op, vals: &[&str]| Spec::of(&crit(Field::PathDirectory, op, vals));
    for (op, path, want) in [
        (Sw, "C:\\", 0),
        (Sw, "C:\\Tools", 1),
        (Sw, "C:\\Tools\\Sub\\", 2),
        (Wc, "C:\\Tools\\*\\Bin", 1),
        (Sw, "%PROGRAMFILES%\\App", 2),
        (Sw, "%TEMP%", 5),
        (Sw, "\\\\server\\share\\dir", 1),
        (Regex, "C:\\\\Tools\\\\.*", 0),
        (Sw, "C:\\a\\..\\..", 0),
        (Sw, "C:\\Tools\\.\\.\\.", 1),
        (Sw, "C:\\Tools\\Sub\\..", 1),
        (Sw, "C:\\A\\B\\..\\..\\Tools", 1),
        (Sw, "\\??\\C:\\Tools\\Sub", 2),
        (Sw, "\\\\?\\UNC\\server\\share", 0),
        (Sw, "\\\\?\\UNC\\server\\share\\dir", 1),
        (Sw, "C:\\\\Tools\\\\Sub", 2),
        (Sw, "C:/Tools/Sub", 2),
        (Wc, "*:\\Tools\\Sub", 0),
        (Wc, "?:\\Tools\\Sub", 0),
        (Wc, "\\\\*\\*\\Tools\\Sub\\Bin", 0),
        (Wc, "\\\\server\\*\\Tools\\Sub", 0),
        (Wc, "\\\\**\\Tools\\Sub\\Bin", 0),
        (Wc, "\\\\?\\UNC\\*\\share\\Tools\\Sub", 0),
        (Wc, "\\\\srv?\\share\\Tools", 0),
        (Wc, "\\\\server\\sh[a]re\\Tools", 0),
        (Sw, "\\\\server\\sh[a]re\\Tools", 1),
        (Sw, "C:\\Apps\\[v2]\\Sub", 3),
        (Wc, "C:\\Apps\\[v2]\\Sub", 1),
        (Sw, "%PROGRAMFILES%\\App\\Bin", 3),
        (Sw, "relative\\dir", 0),
    ] {
        assert_eq!(sd(op, &[path]).depth, want, "{op:?} {path}");
    }
    assert!(sd(Sw, &["\\\\corp-fs\\restricted\\Tools"]) < sd(Wc, &["\\\\*\\*\\Tools\\Sub\\Bin"]));
    assert!(sd(Sw, &["C:\\Tools\\Sub"]) < sd(Sw, &["C:\\Tools\\Sub\\.."]));
    assert_eq!(sd(Sw, &["C:\\A\\B\\C", "C:\\A"]).depth, 1);
    assert!(sd(Sw, &["C:\\A\\B"]) < sd(Sw, &["C:\\A"]));

    let deep = (0..10_000).fold(hash, |acc, _| Match::All(vec![acc]));
    assert_eq!(Spec::of(&deep), Spec::LEAST);

    for field in [
        Field::HashSha1,
        Field::HashMd5,
        Field::HashPageSha1,
        Field::HashAuthenticodeSha1,
        Field::HashSha256,
    ] {
        let crate::model::FieldClass::Hash { hex_len } = field.class() else {
            unreachable!()
        };
        assert_eq!(
            Spec::of(&Match::Criterion(Criterion::new(
                field,
                Operator::Equals,
                ["a".repeat(hex_len)]
            )))
            .tier,
            Tier::Hash
        );
    }
    assert_eq!(
        winner(
            &Specificity {
                same_tier_tiebreak: TierTiebreak::Deny,
                allow_tiebreak: AllowTiebreak::MostRestrictive
            },
            &[
                cand_in(2, 1, Verdict::Allow, Tier::Signer),
                cand_in(1, 1, Verdict::Deny, Tier::Hash)
            ]
        ),
        id(1)
    );
}

fn verdict() -> impl Strategy<Value = Verdict> {
    prop_oneof![
        Just(Verdict::Deny),
        Just(Verdict::AllowContained),
        Just(Verdict::Allow),
        Just(ALWAYS),
        Just(IF_REQUIRED)
    ]
}

fn tier() -> impl Strategy<Value = Tier> {
    proptest::sample::select(vec![
        Tier::Hash,
        Tier::SignerFileVersion,
        Tier::SignerProduct,
        Tier::Signer,
        Tier::PathFile,
        Tier::PathDirectory,
        Tier::Metadata,
    ])
}

fn candidates() -> impl Strategy<Value = Vec<Candidate>> {
    proptest::collection::btree_map(
        0u64..64,
        (
            0u64..3,
            verdict(),
            tier(),
            0u16..3,
            proptest::option::of(0u32..3),
            proptest::option::of(-1i32..2),
            any::<bool>(),
        ),
        0..12,
    )
    .prop_map(|m| {
        m.into_iter()
            .map(|(n, (s, verdict, tier, depth, order, priority, curated))| {
                let mut c = cand_in(n, s, verdict, tier);
                c.spec.depth = if tier == Tier::PathDirectory {
                    depth
                } else {
                    0
                };
                c.order = order;
                c.priority = priority;
                c.curated = curated;
                c
            })
            .collect()
    })
}

fn any_resolver() -> impl Strategy<Value = Resolver> {
    (
        proptest::sample::select(vec![
            PrecedenceModel::DenyWins,
            PrecedenceModel::AllowWins,
            PrecedenceModel::Specificity,
            PrecedenceModel::FirstMatch,
            PrecedenceModel::Priority,
        ]),
        crate::model::arbitrary::precedence_options(),
    )
        .prop_map(|(model, options)| Resolver::new(model, &options))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn winners_are_deterministic_and_order_independent(
        m in any_resolver(),
        (cs, shuffled) in candidates().prop_flat_map(|cs| (Just(cs.clone()), Just(cs).prop_shuffle())),
    ) {
        let first = winner(&m, &cs);
        prop_assert_eq!(winner(&m, &cs), first);
        prop_assert_eq!(winner(&m, &shuffled), first);
        prop_assert_eq!(first.is_some(), !cs.is_empty());
    }

    #[test]
    fn deny_wins_never_lets_an_allow_beat_a_deny(cs in candidates(), o in crate::model::arbitrary::precedence_options()) {
        let m = Resolver::new(PrecedenceModel::DenyWins, &o);
        let set = set(&cs);
        if let Some(i) = m.resolve(&set).winner {
            prop_assert_eq!(set.candidates[i].verdict.allows(), !cs.iter().any(|c| !c.verdict.allows()));
        }
    }

    #[test]
    fn allow_wins_lets_any_allow_decide(cs in candidates()) {
        let m = resolver(PrecedenceModel::AllowWins);
        let set = set(&cs);
        if let Some(i) = m.resolve(&set).winner {
            prop_assert_eq!(set.candidates[i].verdict.allows(), cs.iter().any(|c| c.verdict.allows()));
        }
    }

    #[test]
    fn specificity_picks_a_most_specific_rule(cs in candidates()) {
        let m = resolver(PrecedenceModel::Specificity);
        let set = set(&cs);
        if let Some(i) = m.resolve(&set).winner {
            let w = set.candidates[i].spec;
            prop_assert!(cs.iter().all(|c| c.spec >= w));
        }
    }
}
