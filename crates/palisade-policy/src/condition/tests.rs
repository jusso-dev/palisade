//! Tests for match-tree evaluation (#33).

use proptest::prelude::*;

use super::{CompiledMatch, TreeError, Unparseable};
use crate::context::EvaluationContext;
use crate::facts::{ObjectFacts, PathVariables};
use crate::model::limits::{MAX_CRITERIA_PER_RULE, MAX_TREE_DEPTH, MAX_VALUE_BYTES};
use crate::model::{ActionKind, Criterion, Field, Match, Operator};
use crate::ops::{CompileError, CompileErrorKind, EvalContext, Note, Notes, Tri};

use Tri::{Match as Yes, NoMatch as No, Unknown};

fn crit(f: Field, op: Operator, vals: &[&str]) -> Match {
    Match::Criterion(Criterion::new(f, op, vals.iter().copied()))
}

fn leaf(r: Tri) -> Match {
    match r {
        Yes => crit(Field::UserIsAdmin, Operator::IsTrue, &[]),
        No => crit(Field::UserIsAdmin, Operator::IsFalse, &[]),
        Unknown => crit(Field::UserIsElevated, Operator::IsTrue, &[]),
    }
}

fn context() -> EvaluationContext {
    let mut ctx = EvaluationContext::new();
    ctx.user.is_admin = Some(true);
    ctx
}

fn eval_tree(tree: &Match) -> (Tri, Notes) {
    let (v, c) = (PathVariables::new(), context());
    let e = CompiledMatch::compile(tree).unwrap().eval(
        &ObjectFacts::new(),
        &EvalContext {
            action: ActionKind::Deny,
            variables: &v,
            context: &c,
        },
    );
    (e.result, e.notes)
}

fn reference(tree: &Match) -> Tri {
    match tree {
        Match::All(cs) => cs.iter().map(reference).fold(Yes, Tri::and),
        Match::Any(cs) => cs.iter().map(reference).fold(No, Tri::or),
        Match::Not(c) => reference(c).not(),
        Match::Ref(_) => unreachable!("the generator makes no references"),
        Match::Criterion(c) => match (c.field, c.operator) {
            (Field::UserIsAdmin, Operator::IsTrue) => Yes,
            (Field::UserIsAdmin, Operator::IsFalse) => No,
            _ => Unknown,
        },
    }
}

fn permute(tree: &Match, seed: &mut u64) -> Match {
    match tree {
        Match::All(cs) | Match::Any(cs) => {
            let mut items: Vec<Match> = cs.iter().map(|c| permute(c, seed)).collect();
            for i in (1..items.len()).rev() {
                *seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let j = usize::try_from((*seed >> 33) % (i as u64 + 1)).unwrap();
                items.swap(i, j);
            }
            if matches!(tree, Match::All(_)) {
                Match::All(items)
            } else {
                Match::Any(items)
            }
        }
        Match::Not(c) => Match::Not(Box::new(permute(c, seed))),
        Match::Criterion(_) | Match::Ref(_) => tree.clone(),
    }
}

fn tree() -> impl Strategy<Value = Match> {
    prop_oneof![Just(Yes), Just(No), Just(Unknown)]
        .prop_map(leaf)
        .prop_recursive(6, 30, 5, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 1..5).prop_map(Match::All),
                proptest::collection::vec(inner.clone(), 1..5).prop_map(Match::Any),
                inner.prop_map(|m| Match::Not(Box::new(m))),
            ]
        })
        .prop_filter("within the limits", |t| {
            t.depth() <= MAX_TREE_DEPTH && super::leaf_count(t) <= MAX_CRITERIA_PER_RULE
        })
}

proptest! {
    #[test]
    fn evaluation_agrees_with_the_reference(t in tree()) {
        prop_assert_eq!(eval_tree(&t).0, reference(&t));
    }

    #[test]
    fn child_order_never_changes_the_result(t in tree(), seed in any::<u64>()) {
        let mut seed = seed;
        prop_assert_eq!(eval_tree(&permute(&t, &mut seed)).0, eval_tree(&t).0);
    }

    #[test]
    fn de_morgan_holds(t in proptest::collection::vec(tree(), 1..4)) {
        let lhs = Match::Not(Box::new(Match::All(t.clone())));
        let rhs = Match::Any(t.into_iter().map(|x| Match::Not(Box::new(x))).collect());
        if lhs.depth() <= MAX_TREE_DEPTH && rhs.depth() <= MAX_TREE_DEPTH && super::leaf_count(&lhs) <= MAX_CRITERIA_PER_RULE {
            prop_assert_eq!(eval_tree(&lhs).0, eval_tree(&rhs).0);
        }
    }
}

#[test]
fn kleene_logic_short_circuit_and_identity_with_context() {
    for (a, b, and_w, or_w) in [
        (Yes, Yes, Yes, Yes),
        (Yes, No, No, Yes),
        (Yes, Unknown, Unknown, Yes),
        (No, Yes, No, Yes),
        (No, No, No, No),
        (No, Unknown, No, Unknown),
        (Unknown, Yes, Unknown, Yes),
        (Unknown, No, No, Unknown),
        (Unknown, Unknown, Unknown, Unknown),
    ] {
        assert_eq!(eval_tree(&Match::All(vec![leaf(a), leaf(b)])).0, and_w);
        assert_eq!(eval_tree(&Match::Any(vec![leaf(a), leaf(b)])).0, or_w);
    }
    for (a, want) in [(Yes, No), (No, Yes), (Unknown, Unknown)] {
        assert_eq!(eval_tree(&Match::Not(Box::new(leaf(a)))).0, want);
    }
    for (t, want, missing) in [
        (Match::All(vec![leaf(No), leaf(Unknown)]), No, false),
        (Match::Any(vec![leaf(Yes), leaf(Unknown)]), Yes, false),
        (Match::All(vec![leaf(Unknown), leaf(No)]), No, true),
    ] {
        let (res, notes) = eval_tree(&t);
        assert_eq!((res, notes.contains(Note::FactMissing)), (want, missing));
    }

    let (vars, ctx) = (PathVariables::new(), context());
    let unk = CompiledMatch::compile(&leaf(Unknown)).unwrap();
    for action in [ActionKind::Allow, ActionKind::Deny, ActionKind::Audit] {
        let e = unk.eval(
            &ObjectFacts::new(),
            &EvalContext {
                action,
                variables: &vars,
                context: &ctx,
            },
        );
        assert_eq!((e.result, e.matches()), (Unknown, false));
    }
    assert!(
        CompiledMatch::compile(&leaf(Yes))
            .unwrap()
            .eval(
                &ObjectFacts::new(),
                &EvalContext {
                    action: ActionKind::Allow,
                    variables: &vars,
                    context: &ctx
                }
            )
            .matches()
    );

    // Identity + context combined.
    let compiled = CompiledMatch::compile(&Match::All(vec![
        crit(
            Field::SignerPublisher,
            Operator::Equals,
            &["Example Tools Ltd"],
        ),
        crit(Field::UserGroups, Operator::MemberOf, &["S-1-5-32-544"]),
    ]))
    .unwrap();
    let facts = ObjectFacts::new().with_signers(vec![crate::facts::SignerFact {
        status: crate::facts::SignerStatus::Valid,
        source: crate::facts::SignatureSource::Embedded,
        publisher: Some("Example Tools Ltd".to_owned()),
        issuer: None,
        leaf_thumbprint_sha256: None,
        details: Default::default(),
    }]);
    let run = |g: Option<&str>| {
        let mut c = EvaluationContext::new();
        c.user.groups = g.map(|s| vec![s.to_owned()]);
        compiled
            .eval(
                &facts,
                &EvalContext {
                    action: ActionKind::Allow,
                    variables: &vars,
                    context: &c,
                },
            )
            .result
    };
    assert_eq!(
        (
            run(Some("S-1-5-32-544")),
            run(Some("S-1-5-32-545")),
            run(None),
            compiled.criteria().len()
        ),
        (Yes, No, Unknown, 2)
    );
}

#[test]
fn compile_checks_unparseable_and_safety_critical() {
    let wrap_not = |n| (0..n).fold(leaf(Yes), |acc, _| Match::Not(Box::new(acc)));
    assert_eq!(
        CompiledMatch::compile(&wrap_not(MAX_TREE_DEPTH)).unwrap_err(),
        [TreeError::TooDeep]
    );
    assert_eq!(
        CompiledMatch::compile(&wrap_not(100_000)).unwrap_err(),
        [TreeError::TooDeep]
    );
    assert_eq!(
        CompiledMatch::compile(&Match::Any(vec![leaf(Yes); MAX_CRITERIA_PER_RULE + 1]))
            .unwrap_err(),
        [TreeError::TooManyCriteria]
    );
    assert!(CompiledMatch::compile(&Match::Any(vec![leaf(Yes); MAX_CRITERIA_PER_RULE])).is_ok());

    assert!(
        CompiledMatch::compile(&crit(
            Field::DeviceTags,
            Operator::MemberOf,
            &[&"t".repeat(MAX_VALUE_BYTES)]
        ))
        .is_ok()
    );
    let errs = CompiledMatch::compile(&crit(
        Field::DeviceTags,
        Operator::MemberOf,
        &["ok", &"t".repeat(MAX_VALUE_BYTES + 1)],
    ))
    .unwrap_err();
    let [TreeError::Criterion { pointer, errors }] = errs.as_slice() else {
        panic!("{errs:?}")
    };
    assert_eq!(
        (pointer.as_str(), errors.len(), errors[0].value),
        ("/criterion", 1, Some(1))
    );
    assert!(
        matches!(&errors[0].kind, CompileErrorKind::InvalidValue(why) if why.contains("at most 2048"))
    );

    for case in [Some(false), Some(true)] {
        let t = Match::All(vec![
            leaf(Yes),
            Match::Criterion(Criterion {
                case_sensitive: case,
                ..Criterion::new(Field::UserIsAdmin, Operator::IsTrue, Vec::<String>::new())
            }),
        ]);
        assert_eq!(
            CompiledMatch::compile(&t).unwrap_err(),
            [TreeError::Criterion {
                pointer: "/all/1/criterion".to_owned(),
                errors: vec![CompileError {
                    value: None,
                    kind: CompileErrorKind::CaseSensitivityNotApplicable
                }]
            }]
        );
    }
    assert!(CompiledMatch::compile(&leaf(Yes)).is_ok());
    assert!(
        CompiledMatch::compile(&Match::Criterion(Criterion {
            case_sensitive: Some(true),
            ..Criterion::new(
                Field::DeviceTags,
                Operator::MemberOf,
                vec!["Finance".to_owned()]
            )
        }))
        .is_ok()
    );

    let errs = CompiledMatch::compile(&Match::All(vec![
        leaf(Yes),
        Match::Any(Vec::new()),
        Match::Not(Box::new(crit(Field::UserSid, Operator::Equals, &["alice"]))),
        crit(Field::HashSha256, Operator::Contains, &["ab"]),
    ]))
    .unwrap_err();
    let ptrs: Vec<&str> = errs
        .iter()
        .map(|e| match e {
            TreeError::EmptyGroup { pointer } | TreeError::Criterion { pointer, .. } => {
                pointer.as_str()
            }
            o => panic!("{o:?}"),
        })
        .collect();
    assert_eq!(
        ptrs,
        ["/all/1/any", "/all/2/not/criterion", "/all/3/criterion"]
    );

    // Unparseable versions favour match only when requested.
    use Unparseable::{FavourMatch, Unknown as Keep};
    let (vars, ctx) = (PathVariables::new(), context());
    let ec = EvalContext {
        action: ActionKind::Deny,
        variables: &vars,
        context: &ctx,
    };
    let facts = ObjectFacts::new()
        .with(Field::MetaFileVersion, "not a version")
        .with(Field::HashSha256, "a".repeat(64));
    let eval_u = |t: &Match, u| {
        CompiledMatch::compile(t)
            .unwrap()
            .eval_with(&facts, &ec, u)
            .result
    };
    let older = crit(Field::MetaFileVersion, Operator::VersionLt, &["2.0"]);
    let hash = crit(Field::HashSha256, Operator::Equals, &[&"a".repeat(64)]);
    let other_hash = crit(Field::HashSha256, Operator::Equals, &[&"b".repeat(64)]);
    let missing = crit(Field::MetaProductVersion, Operator::VersionLt, &["2.0"]);
    let not = |m: &Match| Match::Not(Box::new(m.clone()));
    for (t, def, fav) in [
        (older.clone(), Unknown, Yes),
        (not(&older), Unknown, Yes),
        (not(&not(&older)), Unknown, Yes),
        (Match::All(vec![hash.clone(), older.clone()]), Unknown, Yes),
        (Match::All(vec![other_hash.clone(), older.clone()]), No, No),
        (Match::Any(vec![other_hash, not(&older)]), Unknown, Yes),
        (missing.clone(), Unknown, Unknown),
        (Match::All(vec![hash, missing]), Unknown, Unknown),
    ] {
        assert_eq!((eval_u(&t, Keep), eval_u(&t, FavourMatch)), (def, fav));
    }

    // safety_critical fails closed only in eval_mandatory (including under `not`).
    let mut c = Criterion::new(
        Field::UserIsElevated,
        Operator::IsTrue,
        Vec::<String>::new(),
    );
    c.safety_critical = true;
    let empty = ObjectFacts::new();
    let single = CompiledMatch::compile(&Match::Criterion(c.clone())).unwrap();
    let negated =
        CompiledMatch::compile(&Match::Not(Box::new(Match::Criterion(c.clone())))).unwrap();
    let conj =
        CompiledMatch::compile(&Match::All(vec![Match::Criterion(c.clone()), leaf(No)])).unwrap();
    assert_eq!(
        (
            single.eval(&empty, &ec).result,
            single.eval_mandatory(&empty, &ec, Keep).result,
            negated.eval_mandatory(&empty, &ec, Keep).result,
            conj.eval_mandatory(&empty, &ec, Keep).result
        ),
        (Unknown, Yes, Yes, No)
    );
    let mut known = ctx.clone();
    known.user.is_elevated = Some(false);
    assert_eq!(
        single
            .eval_mandatory(
                &empty,
                &EvalContext {
                    context: &known,
                    ..ec
                },
                Keep
            )
            .result,
        No
    );
    c.safety_critical = false;
    assert_eq!(
        CompiledMatch::compile(&Match::Criterion(c))
            .unwrap()
            .eval_mandatory(&empty, &ec, Keep)
            .result,
        Unknown
    );
}
