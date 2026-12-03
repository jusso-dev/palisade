//! Tests for signer criteria (#31): each criterion and option gives
//! `Match`, `NoMatch` and `Unknown`, and an absent fact is never a match.

use proptest::prelude::*;

use crate::context::EvaluationContext;
use crate::facts::{
    DigestAlgorithm, KeyFact, KeyKind, ObjectFacts, PathVariables, SignatureSource, SignerDetails,
    SignerFact, SignerStatus,
};
use crate::model::{
    ActionKind, Criterion, Field, Operator, SignerOptions, SignerSource, Strength,
    SubjectComponent, TbsPosition,
};
use crate::ops::{CompileErrorKind, CompiledCriterion, EvalContext, Note, Tri};
use Tri::{Match, NoMatch, Unknown};

static NO_CONTEXT: EvaluationContext = EvaluationContext::EMPTY;

const LEAF_TBS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const MID_TBS: &str = "2222222222222222222222222222222222222222";
const ROOT_TBS: &str = "33333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333";
const LEAF_KEY: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const MID_KEY: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const ROOT_KEY: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const LEAF_SHA1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ROOT_SHA256: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ROOT_SHA1: &str = "cccccccccccccccccccccccccccccccccccccccc";
const CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
/// 2024-01-01T00:00:00Z.
const JAN_2024: i64 = 1_704_067_200;

fn key(kind: KeyKind, bits: u32) -> KeyFact {
    KeyFact { kind, bits }
}
fn opts() -> SignerOptions {
    SignerOptions::default()
}
fn bare() -> SignerFact {
    SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded)
}
fn with_status(status: SignerStatus) -> SignerFact {
    SignerFact { status, ..full() }
}

fn full() -> SignerFact {
    SignerFact {
        publisher: Some("Example Software Ltd".to_owned()),
        issuer: Some("Example Issuing CA".to_owned()),
        leaf_thumbprint_sha256: Some(LEAF_TBS.replace('1', "d")),
        details: SignerDetails {
            subject_organization: Some("Example Software".to_owned()),
            subject_dn: Some("CN=Example Software Ltd,O=Example Software,C=AU".to_owned()),
            leaf_thumbprint_sha1: Some(LEAF_SHA1.to_owned()),
            pca: Some("Example Code Signing PCA".to_owned()),
            root_thumbprint_sha256: Some(ROOT_SHA256.to_owned()),
            root_thumbprint_sha1: Some(ROOT_SHA1.to_owned()),
            leaf_tbs_hash: Some(LEAF_TBS.to_owned()),
            intermediate_tbs_hashes: Some(vec![MID_TBS.to_owned()]),
            root_tbs_hash: Some(ROOT_TBS.to_owned()),
            leaf_spki_sha256: Some(LEAF_KEY.to_owned()),
            intermediate_spki_sha256: Some(vec![MID_KEY.to_owned()]),
            root_spki_sha256: Some(ROOT_KEY.to_owned()),
            eku: Some(vec![CODE_SIGNING.to_owned()]),
            timestamp: Some(JAN_2024 + 86_400),
            countersigned: Some(true),
            keys: Some(vec![key(KeyKind::Rsa, 3072), key(KeyKind::Ec, 384)]),
            algorithms: Some(vec![DigestAlgorithm::Sha256, DigestAlgorithm::Sha384]),
        },
        ..bare()
    }
}

fn full_with(f: impl FnOnce(&mut SignerFact)) -> SignerFact {
    let mut s = full();
    f(&mut s);
    s
}
fn crit(f: Field, op: Operator, vals: &[&str], o: SignerOptions) -> Criterion {
    Criterion {
        signer: Some(Box::new(o)),
        ..Criterion::new(f, op, vals.iter().copied())
    }
}
fn c_eq(f: Field, v: &str) -> Criterion {
    crit(f, Operator::Equals, &[v], opts())
}
fn publisher(o: SignerOptions) -> Criterion {
    crit(
        Field::SignerPublisher,
        Operator::Equals,
        &["Example Software Ltd"],
        o,
    )
}
fn compile(c: &Criterion) -> CompiledCriterion {
    CompiledCriterion::compile(c).unwrap_or_else(|e| panic!("{c:?}: {e:?}"))
}

fn run(
    c: &CompiledCriterion,
    signers: Option<Vec<SignerFact>>,
    action: ActionKind,
) -> (Tri, bool, bool) {
    let mut facts = ObjectFacts::new();
    facts.signers = signers;
    let variables = PathVariables::new();
    let e = c.eval(
        &facts,
        &EvalContext {
            action,
            variables: &variables,
            context: &NO_CONTEXT,
        },
    );
    (
        e.result,
        e.notes.contains(Note::FactMissing),
        e.notes.contains(Note::SignerNotTrusted),
    )
}
fn eval(c: &Criterion, signers: Vec<SignerFact>) -> Tri {
    run(&compile(c), Some(signers), ActionKind::Allow).0
}
fn ev1(c: &Criterion, s: SignerFact) -> Tri {
    eval(c, vec![s])
}
fn ev_with(c: &Criterion, f: impl FnOnce(&mut SignerFact)) -> Tri {
    ev1(c, full_with(f))
}

fn three_ways(c: &Criterion, miss: impl Fn(&mut SignerFact), forget: impl Fn(&mut SignerFact)) {
    let (missed, forgotten) = (full_with(miss), full_with(forget));
    let neg_op = match c.operator {
        Operator::Equals => Operator::NotEquals,
        Operator::MemberOf => Operator::NotMemberOf,
        o => o,
    };
    let negated = Criterion {
        operator: neg_op,
        ..c.clone()
    };
    for action in [ActionKind::Allow, ActionKind::Deny] {
        for (signer, exp) in [
            (full(), Match),
            (missed.clone(), NoMatch),
            (forgotten.clone(), Unknown),
        ] {
            assert_eq!(
                run(&compile(c), Some(vec![signer.clone()]), action).0,
                exp,
                "{:?} {action:?}",
                c.field
            );
            if neg_op != c.operator {
                assert_eq!(
                    run(&compile(&negated), Some(vec![signer]), action).0,
                    exp.not(),
                    "not {:?}",
                    c.field
                );
            }
        }
    }
}

#[test]
fn publisher_pca_issuer_thumbprints_and_hashes() {
    use {Field as F, Operator as O, SubjectComponent as SC, TbsPosition as TP};
    three_ways(
        &c_eq(F::SignerPublisher, "example software ltd"),
        |s| s.publisher = Some("Other".into()),
        |s| s.publisher = None,
    );
    let org = crit(
        F::SignerPublisher,
        O::Equals,
        &["Example Software"],
        SignerOptions {
            component: Some(SC::O),
            ..opts()
        },
    );
    three_ways(
        &org,
        |s| s.details.subject_organization = Some("Other".into()),
        |s| s.details.subject_organization = None,
    );
    assert_eq!(
        ev_with(&org, |s| s.details.subject_organization = None),
        Unknown
    );
    three_ways(
        &crit(
            F::SignerPublisher,
            O::Wildcard,
            &["CN=Example Software Ltd,*"],
            SignerOptions {
                component: Some(SC::FullDn),
                ..opts()
            },
        ),
        |s| s.details.subject_dn = Some("CN=Other,O=Example Software".into()),
        |s| s.details.subject_dn = None,
    );
    three_ways(
        &c_eq(F::SignerPca, "Example Code Signing PCA"),
        |s| s.details.pca = Some("Other PCA".into()),
        |s| s.details.pca = None,
    );
    three_ways(
        &c_eq(F::SignerIssuer, "Example Issuing CA"),
        |s| s.issuer = Some("Other".into()),
        |s| s.issuer = None,
    );
    three_ways(
        &c_eq(F::SignerLeafThumbprintSha1, &LEAF_SHA1.to_ascii_uppercase()),
        |s| s.details.leaf_thumbprint_sha1 = Some(ROOT_SHA1.into()),
        |s| s.details.leaf_thumbprint_sha1 = None,
    );
    three_ways(
        &c_eq(F::SignerRootThumbprint, &format!("0x{ROOT_SHA256}")),
        |s| s.details.root_thumbprint_sha256 = Some(LEAF_TBS.into()),
        |s| s.details.root_thumbprint_sha256 = None,
    );
    let root1 = c_eq(F::SignerRootThumbprintSha1, ROOT_SHA1);
    three_ways(
        &root1,
        |s| s.details.root_thumbprint_sha1 = Some(LEAF_SHA1.into()),
        |s| s.details.root_thumbprint_sha1 = None,
    );
    assert_eq!(
        ev_with(&root1, |s| s.details.root_thumbprint_sha1 =
            Some("abc".into())),
        Unknown
    );
    assert!(CompiledCriterion::compile(&c_eq(F::SignerRootThumbprint, ROOT_SHA1)).is_err());

    // TBS hash positions.
    let at_tbs = |position, v: &str| {
        crit(
            F::SignerTbsHash,
            O::Equals,
            &[v],
            SignerOptions { position, ..opts() },
        )
    };
    three_ways(
        &at_tbs(Some(TP::Leaf), LEAF_TBS),
        |s| s.details.leaf_tbs_hash = Some(ROOT_TBS.into()),
        |s| s.details.leaf_tbs_hash = None,
    );
    three_ways(
        &at_tbs(Some(TP::Intermediate), &MID_TBS.to_ascii_uppercase()),
        |s| s.details.intermediate_tbs_hashes = Some(vec![]),
        |s| s.details.intermediate_tbs_hashes = None,
    );
    three_ways(
        &at_tbs(Some(TP::Root), ROOT_TBS),
        |s| s.details.root_tbs_hash = Some(LEAF_TBS.into()),
        |s| s.details.root_tbs_hash = None,
    );
    assert_eq!(
        (
            ev1(&at_tbs(Some(TP::Leaf), ROOT_TBS), full()),
            ev1(&at_tbs(Some(TP::Root), MID_TBS), full())
        ),
        (NoMatch, NoMatch)
    );
    for v in [LEAF_TBS, MID_TBS, ROOT_TBS] {
        assert_eq!(ev1(&at_tbs(None, v), full()), Match, "{v}");
    }
    let (p_tbs, miss4, len63) = (
        full_with(|s| s.details.root_tbs_hash = None),
        "4".repeat(64),
        "1".repeat(63),
    );
    assert_eq!(
        (
            ev1(&at_tbs(None, MID_TBS), p_tbs.clone()),
            ev1(&at_tbs(None, &miss4), p_tbs),
            ev1(&at_tbs(None, &miss4), full())
        ),
        (Match, Unknown, NoMatch)
    );
    for bad in [
        "abc",
        len63.as_str(),
        "xyz1111111111111111111111111111111111111",
    ] {
        assert!(matches!(
            CompiledCriterion::compile(&at_tbs(None, bad)).unwrap_err()[0].kind,
            CompileErrorKind::InvalidValue(_)
        ));
    }

    // SPKI hash positions and reissued certificate (#318).
    let at_key = |position, v: &str| {
        crit(
            F::SignerSpkiSha256,
            O::Equals,
            &[v],
            SignerOptions { position, ..opts() },
        )
    };
    three_ways(
        &at_key(Some(TP::Leaf), LEAF_KEY),
        |s| s.details.leaf_spki_sha256 = Some(ROOT_KEY.into()),
        |s| s.details.leaf_spki_sha256 = None,
    );
    three_ways(
        &at_key(Some(TP::Intermediate), &MID_KEY.to_ascii_uppercase()),
        |s| s.details.intermediate_spki_sha256 = Some(vec![]),
        |s| s.details.intermediate_spki_sha256 = None,
    );
    three_ways(
        &at_key(Some(TP::Root), ROOT_KEY),
        |s| s.details.root_spki_sha256 = Some(LEAF_KEY.into()),
        |s| s.details.root_spki_sha256 = None,
    );
    assert_eq!(ev1(&at_key(Some(TP::Leaf), ROOT_KEY), full()), NoMatch);
    for v in [LEAF_KEY, MID_KEY, ROOT_KEY] {
        assert_eq!(ev1(&at_key(None, v), full()), Match, "{v}");
    }
    let (p_key, miss7, z64, f40, h40, h96) = (
        full_with(|s| s.details.root_spki_sha256 = None),
        "7".repeat(64),
        "z".repeat(64),
        "4".repeat(40),
        "1".repeat(40),
        "1".repeat(96),
    );
    assert_eq!(
        (
            ev1(&at_key(None, MID_KEY), p_key.clone()),
            ev1(&at_key(None, &miss7), p_key),
            ev1(&at_key(None, &miss7), full())
        ),
        (Match, Unknown, NoMatch)
    );
    for bad in ["abc", z64.as_str(), f40.as_str()] {
        let mut odd = full_with(|s| s.details.leaf_spki_sha256 = Some(bad.to_owned()));
        assert_eq!(ev1(&at_key(Some(TP::Leaf), LEAF_KEY), odd.clone()), Unknown);
        odd.details.intermediate_spki_sha256 = Some(vec![bad.to_owned()]);
        assert_eq!(ev1(&at_key(Some(TP::Intermediate), MID_KEY), odd), Unknown);
    }
    assert_eq!(ev1(&at_key(None, &format!("0x{LEAF_KEY}")), full()), Match);
    for bad in ["abc", h40.as_str(), h96.as_str()] {
        assert!(matches!(
            CompiledCriterion::compile(&at_key(None, bad)).unwrap_err()[0].kind,
            CompileErrorKind::InvalidValue(_)
        ));
    }
    let reissued = full_with(|s| {
        s.details.leaf_tbs_hash = Some("9".repeat(64));
        s.leaf_thumbprint_sha256 = Some("8".repeat(64));
    });
    let (k, t) = (
        at_key(Some(TP::Leaf), LEAF_KEY),
        at_tbs(Some(TP::Leaf), LEAF_TBS),
    );
    assert_eq!(
        (
            ev1(&k, full()),
            ev1(&t, full()),
            ev1(&k, reissued.clone()),
            ev1(&t, reissued)
        ),
        (Match, Match, Match, NoMatch)
    );
}

#[test]
fn eku_timestamps_observations_and_constraints() {
    use {
        Field as F, Operator as O, SignerStatus as SS, SubjectComponent as SC, TbsPosition as TP,
    };
    // EKU sets.
    let eku = crit(F::SignerEku, O::MemberOf, &["1.3.6.1.5.5.7.3.03"], opts());
    three_ways(
        &eku,
        |s| s.details.eku = Some(vec![]),
        |s| s.details.eku = None,
    );
    let both = crit(
        F::SignerEku,
        O::AllOf,
        &[CODE_SIGNING, "1.3.6.1.4.1.311.10.3.5"],
        opts(),
    );
    assert_eq!(
        (
            ev1(&both, full()),
            ev_with(&both, |s| s.details.eku =
                Some(vec![CODE_SIGNING.into(), "1.3.6.1.4.1.311.10.3.5".into()]))
        ),
        (NoMatch, Match)
    );
    let odd = full_with(|s| s.details.eku = Some(vec!["garbage".into()]));
    assert_eq!(
        (
            ev1(&eku, odd.clone()),
            ev1(
                &Criterion {
                    operator: O::NotMemberOf,
                    ..eku
                },
                odd
            )
        ),
        (Unknown, Unknown)
    );
    assert!(
        CompiledCriterion::compile(&crit(F::SignerEku, O::MemberOf, &["code signing"], opts()))
            .is_err()
    );
    assert!(CompiledCriterion::compile(&c_eq(F::SignerEku, CODE_SIGNING)).is_err());

    // Timestamps & fractional rounding.
    let after = |s: &str| {
        publisher(SignerOptions {
            signed_after: Some(s.into()),
            ..opts()
        })
    };
    let ca = after("2024-01-01T00:00:00Z");
    three_ways(
        &ca,
        |s| s.details.timestamp = Some(JAN_2024 - 1),
        |s| s.details.timestamp = None,
    );
    assert_eq!(
        ev_with(&ca, |s| s.details.timestamp = Some(JAN_2024)),
        Match
    );
    assert_eq!(
        ev_with(&after("2024-01-01T10:00:00+10:00"), |s| s
            .details
            .timestamp =
            Some(JAN_2024)),
        Match
    );
    let frac = after("2024-01-01T00:00:00.500Z");
    for (at, exp) in [
        (JAN_2024 - 1, NoMatch),
        (JAN_2024, NoMatch),
        (JAN_2024 + 1, Match),
        (JAN_2024 + 2, Match),
    ] {
        assert_eq!(
            ev_with(&frac, |s| s.details.timestamp = Some(at)),
            exp,
            "{at}"
        );
    }
    assert_eq!(
        (
            super::instant("2024-01-01T00:00:00Z"),
            super::instant("2024-01-01T00:00:00.000000001Z"),
            super::instant("2023-12-31T23:59:59.999Z")
        ),
        (Some(JAN_2024), Some(JAN_2024 + 1), Some(JAN_2024))
    );

    // Observations follow selectors.
    let s = full();
    let sel = |f, o: SignerOptions| super::Selector::of(&crit(f, O::Equals, &["x"], o));
    let pos = |p| SignerOptions {
        position: Some(p),
        ..opts()
    };
    let comp = |c| SignerOptions {
        component: Some(c),
        ..opts()
    };
    let (all_tbs, all_keys) = (
        format!("{LEAF_TBS}, {MID_TBS}, {ROOT_TBS}"),
        format!("{LEAF_KEY}, {MID_KEY}, {ROOT_KEY}"),
    );
    for (f, o, want) in [
        (F::SignerTbsHash, pos(TP::Leaf), LEAF_TBS),
        (F::SignerTbsHash, pos(TP::Root), ROOT_TBS),
        (F::SignerTbsHash, pos(TP::Intermediate), MID_TBS),
        (F::SignerTbsHash, opts(), all_tbs.as_str()),
        (F::SignerSpkiSha256, pos(TP::Leaf), LEAF_KEY),
        (F::SignerSpkiSha256, pos(TP::Root), ROOT_KEY),
        (F::SignerSpkiSha256, pos(TP::Intermediate), MID_KEY),
        (F::SignerSpkiSha256, opts(), all_keys.as_str()),
        (F::SignerPublisher, comp(SC::Cn), "Example Software Ltd"),
        (F::SignerPublisher, comp(SC::O), "Example Software"),
        (
            F::SignerPublisher,
            comp(SC::FullDn),
            "CN=Example Software Ltd,O=Example Software,C=AU",
        ),
    ] {
        assert_eq!(super::observed(f, sel(f, o), &s).as_deref(), Some(want));
    }
    assert_eq!(
        super::observed(
            F::SignerTbsHash,
            sel(F::SignerTbsHash, pos(TP::Root)),
            &full_with(|s| s.details.root_tbs_hash = None)
        ),
        None
    );
    assert_eq!(
        sel(F::SignerIssuer, comp(SC::O)),
        super::Selector::default()
    );

    // Countersigned, key bits, algorithms, accept_status, digest_mismatch.
    three_ways(
        &publisher(SignerOptions {
            countersigned: true,
            ..opts()
        }),
        |s| s.details.countersigned = Some(false),
        |s| s.details.countersigned = None,
    );
    assert_eq!(
        ev_with(&publisher(opts()), |s| s.details.countersigned = None),
        Match
    );

    let bits = |b| {
        publisher(SignerOptions {
            min_key_bits: Some(b),
            ..opts()
        })
    };
    let c2048 = bits(2048);
    three_ways(
        &c2048,
        |s| {
            s.details
                .keys
                .as_mut()
                .unwrap()
                .push(key(KeyKind::Rsa, 1024))
        },
        |s| s.details.keys = None,
    );
    let ec = full_with(|s| s.details.keys = Some(vec![key(KeyKind::Ec, 256)]));
    assert_eq!(
        (ev1(&bits(3072), ec.clone()), ev1(&bits(4096), ec)),
        (Match, NoMatch)
    );
    let mut other = full_with(|s| s.details.keys = Some(vec![key(KeyKind::Other, 256)]));
    assert_eq!(ev1(&c2048, other.clone()), Unknown);
    other
        .details
        .keys
        .as_mut()
        .unwrap()
        .push(key(KeyKind::Rsa, 1024));
    assert_eq!(
        (
            ev1(&c2048, other),
            ev_with(&c2048, |s| s.details.keys = Some(vec![]))
        ),
        (NoMatch, Unknown)
    );
    assert_eq!(
        [192, 224, 256, 384, 521].map(|b| key(KeyKind::Ec, b).rsa_equivalent_bits()),
        [Some(1024), Some(2048), Some(3072), Some(7680), Some(15_360)]
    );
    assert_eq!(
        (
            key(KeyKind::Rsa, 4096).rsa_equivalent_bits(),
            key(KeyKind::Other, 4096).rsa_equivalent_bits()
        ),
        (Some(4096), None)
    );

    let alg = publisher(SignerOptions {
        disallowed_algorithms: vec![DigestAlgorithm::Sha1, DigestAlgorithm::Md5],
        ..opts()
    });
    three_ways(
        &alg,
        |s| {
            s.details
                .algorithms
                .as_mut()
                .unwrap()
                .push(DigestAlgorithm::Sha1)
        },
        |s| s.details.algorithms = None,
    );
    assert_eq!(
        ev_with(&alg, |s| s.details.algorithms = Some(vec![])),
        Unknown
    );

    let def = publisher(opts());
    for st in [
        SS::Revoked,
        SS::DigestMismatch,
        SS::Expired,
        SS::UntrustedRoot,
    ] {
        let (r, _, untrusted) = run(
            &compile(&def),
            Some(vec![with_status(st)]),
            ActionKind::Allow,
        );
        assert_eq!((r, untrusted), (NoMatch, true), "{st:?}");
    }
    assert_eq!(eval(&def, vec![]), NoMatch);
    let exp = publisher(SignerOptions {
        accept_status: Some(vec![SS::Expired]),
        ..opts()
    });
    assert_eq!(
        (
            ev1(&exp, with_status(SS::Expired)),
            ev1(&exp, with_status(SS::Valid)),
            ev1(&exp, with_status(SS::DigestMismatch))
        ),
        (Match, NoMatch, NoMatch)
    );
    let tamp = publisher(SignerOptions {
        allow_digest_mismatch: true,
        ..opts()
    });
    assert_eq!(
        (
            ev1(&tamp, with_status(SS::DigestMismatch)),
            ev1(&tamp, with_status(SS::Valid)),
            ev1(&tamp, with_status(SS::Revoked))
        ),
        (Match, Match, NoMatch)
    );
    assert!(
        CompiledCriterion::compile(&publisher(SignerOptions {
            accept_status: Some(vec![SS::DigestMismatch]),
            ..opts()
        }))
        .is_err()
    );
}

#[test]
fn source_index_binding_absent_and_validation() {
    use {Field as F, Operator as O, SignerSource as Src, Strength as St};
    let sigs = vec![
        full(),
        SignerFact {
            source: SignatureSource::Catalog,
            status: SignerStatus::CatalogSigned,
            publisher: Some("Catalog Signer".into()),
            ..full()
        },
        SignerFact {
            publisher: Some("Nested Signer".into()),
            ..full()
        },
    ];
    let on = |name: &str, source, signature_index| {
        crit(
            F::SignerPublisher,
            O::Equals,
            &[name],
            SignerOptions {
                source,
                signature_index,
                ..opts()
            },
        )
    };
    for (name, source, idx, exp) in [
        ("Catalog Signer", None, None, Match),
        ("Nested Signer", None, None, Match),
        ("Catalog Signer", Some(Src::Embedded), None, NoMatch),
        ("Catalog Signer", Some(Src::Catalog), None, Match),
        ("Example Software Ltd", Some(Src::Catalog), None, NoMatch),
        ("Example Software Ltd", Some(Src::Embedded), Some(0), Match),
        ("Nested Signer", Some(Src::Embedded), Some(0), NoMatch),
        ("Nested Signer", Some(Src::Embedded), Some(1), Match),
        ("Catalog Signer", Some(Src::Catalog), Some(0), Match),
        ("Nested Signer", None, Some(2), Match),
        ("Nested Signer", None, Some(3), NoMatch),
    ] {
        assert_eq!(
            eval(&on(name, source, idx), sigs.clone()),
            exp,
            "{name} {source:?} {idx:?}"
        );
    }
    let at0 = on("Example Software Ltd", None, Some(0));
    assert_eq!(
        (
            eval(&at0, vec![with_status(SignerStatus::Revoked), full()]),
            run(&compile(&at0), None, ActionKind::Allow).0
        ),
        (NoMatch, Unknown)
    );

    // Constraints bind to the matching signature.
    let c2048 = publisher(SignerOptions {
        min_key_bits: Some(2048),
        ..opts()
    });
    assert_eq!(
        eval(
            &c2048,
            vec![
                full_with(|s| s.details.keys = Some(vec![key(KeyKind::Rsa, 1024)])),
                full_with(|s| s.publisher = Some("Other".into()))
            ]
        ),
        NoMatch
    );
    let mut other_bare = bare();
    other_bare.publisher = Some("Other".into());
    assert_eq!(eval(&c2048, vec![other_bare, full()]), Match);

    // Absent facts never match across all 10 signer fields.
    let all = SignerOptions {
        signed_after: Some("2024-01-01T00:00:00Z".into()),
        countersigned: true,
        min_key_bits: Some(2048),
        disallowed_algorithms: vec![DigestAlgorithm::Sha1],
        ..opts()
    };
    for (f, op, v) in [
        (F::SignerPublisher, O::Equals, "x"),
        (F::SignerIssuer, O::Equals, "x"),
        (F::SignerPca, O::Equals, "x"),
        (F::SignerLeafThumbprint, O::Equals, ROOT_SHA256),
        (F::SignerLeafThumbprintSha1, O::Equals, LEAF_SHA1),
        (F::SignerRootThumbprint, O::Equals, ROOT_SHA256),
        (F::SignerRootThumbprintSha1, O::Equals, ROOT_SHA1),
        (F::SignerTbsHash, O::Equals, LEAF_TBS),
        (F::SignerEku, O::MemberOf, CODE_SIGNING),
        (F::SignerSpkiSha256, O::Equals, LEAF_KEY),
    ] {
        let compiled = compile(&crit(f, op, &[v], all.clone()));
        for action in [ActionKind::Allow, ActionKind::Deny] {
            let (r, missing, _) = run(&compiled, Some(vec![bare()]), action);
            assert_eq!(
                (r, missing, run(&compiled, None, action).0),
                (Unknown, true, Unknown),
                "{f:?}"
            );
        }
    }

    // Option validation, strength, and compatibility.
    let problems = |c: &Criterion| -> Vec<&'static str> {
        super::option_problems(c)
            .into_iter()
            .map(|(p, _)| p)
            .collect()
    };
    let mut bad_field = Criterion::new(F::MetaProductName, O::Equals, ["x"]);
    bad_field.signer = Some(Box::default());
    assert_eq!(problems(&bad_field), ["signer"]);
    let bad_opts = crit(
        F::SignerIssuer,
        O::Equals,
        &["x"],
        SignerOptions {
            component: Some(SubjectComponent::O),
            position: Some(TbsPosition::Root),
            accept_status: Some(vec![]),
            signature_index: Some(64),
            signed_after: Some("2024-01-01".into()),
            min_key_bits: Some(0),
            ..opts()
        },
    );
    assert_eq!(
        problems(&bad_opts),
        [
            "signer/component",
            "signer/position",
            "signer/accept_status",
            "signer/signature_index",
            "signer/signed_after",
            "signer/min_key_bits"
        ]
    );
    assert!(CompiledCriterion::compile(&bad_opts).is_err());

    for (f, strength) in [
        (F::SignerTbsHash, St::Strong),
        (F::SignerSpkiSha256, St::Strong),
        (F::SignerLeafThumbprint, St::Strong),
        (F::SignerPublisher, St::Medium),
        (F::SignerLeafThumbprintSha1, St::Weak),
        (F::SignerRootThumbprint, St::Weak),
        (F::SignerRootThumbprintSha1, St::Weak),
        (F::SignerPca, St::Weak),
        (F::SignerIssuer, St::Weak),
        (F::SignerEku, St::Weak),
    ] {
        assert_eq!(f.strength(), Some(strength), "{f:?}");
        assert!(f.is_signer());
    }
    assert!(
        F::SignerLeafThumbprintSha1.is_weak_hash() && F::SignerRootThumbprintSha1.is_weak_hash()
    );
    for op in O::ALL {
        assert_eq!(
            op.applies_to_field(F::SignerTbsHash),
            matches!(op, O::Equals | O::NotEquals),
            "{op:?}"
        );
        assert_eq!(op.applies_to_field(F::SignerEku), op.is_set(), "{op:?}");
        assert_eq!(op.applies_to_field(F::SignerPca), op.is_text(), "{op:?}");
    }
}

fn signer_strategy() -> impl Strategy<Value = SignerFact> {
    (
        proptest::sample::select(SignerStatus::ALL.to_vec()),
        any::<bool>(),
        proptest::option::of(proptest::sample::select(vec![
            "Example Software Ltd",
            "Other",
        ])),
        proptest::option::of(proptest::option::of(JAN_2024 - 10..JAN_2024 + 10)),
        proptest::option::of(any::<bool>()),
        proptest::option::of(proptest::collection::vec(
            (any::<bool>(), 512u32..5000),
            0..3,
        )),
    )
        .prop_map(
            |(status, catalog, publisher, timestamp, countersigned, keys)| {
                let mut s = full();
                s.status = status;
                if catalog {
                    s.source = SignatureSource::Catalog;
                }
                s.publisher = publisher.map(str::to_owned);
                if let Some(t) = timestamp {
                    s.details.timestamp = t;
                }
                s.details.countersigned = countersigned;
                s.details.keys = keys.map(|k| {
                    k.into_iter()
                        .map(|(rsa, bits)| key(if rsa { KeyKind::Rsa } else { KeyKind::Ec }, bits))
                        .collect()
                });
                s
            },
        )
}

fn options_strategy() -> impl Strategy<Value = SignerOptions> {
    (
        proptest::option::of(proptest::collection::vec(
            proptest::sample::select(
                SignerStatus::ALL
                    .into_iter()
                    .filter(|s| *s != SignerStatus::DigestMismatch)
                    .collect::<Vec<_>>(),
            ),
            1..3,
        )),
        any::<bool>(),
        proptest::sample::select(vec![
            SignerSource::Any,
            SignerSource::Embedded,
            SignerSource::Catalog,
        ]),
        proptest::option::of(0u8..3),
        any::<bool>(),
        any::<bool>(),
        proptest::option::of(1024u32..4096),
    )
        .prop_map(
            |(
                accept_status,
                allow_digest_mismatch,
                source,
                signature_index,
                after,
                countersigned,
                min_key_bits,
            )| {
                SignerOptions {
                    accept_status,
                    allow_digest_mismatch,
                    source: Some(source),
                    signature_index,
                    signed_after: after.then(|| "2024-01-01T00:00:00Z".to_owned()),
                    countersigned,
                    min_key_bits,
                    ..SignerOptions::default()
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_match_always_has_a_witness(
        signers in proptest::collection::vec(signer_strategy(), 0..4),
        o in options_strategy(),
    ) {
        let c = publisher(o.clone());
        let r = eval(&c, signers.clone());
        if r == Match {
            let compiled = super::compile_options(&c);
            let mut nth = 0usize;
            let witness = signers.iter().filter(|s| compiled.includes(s.source)).any(|s| {
                let index = nth;
                nth += 1;
                o.signature_index.is_none_or(|i| usize::from(i) == index)
                    && compiled.accepts(s.status)
                    && (s.status != SignerStatus::DigestMismatch || o.allow_digest_mismatch)
                    && s.publisher.as_deref() == Some("Example Software Ltd")
                    && (o.signed_after.is_none() || s.details.timestamp.is_some_and(|t| t >= JAN_2024))
                    && (!o.countersigned || s.details.countersigned == Some(true))
                    && o.min_key_bits.is_none_or(|min| {
                        s.details.keys.as_ref().is_some_and(|k| {
                            !k.is_empty() && k.iter().all(|k| k.rsa_equivalent_bits().is_some_and(|b| b >= min))
                        })
                    })
            });
            prop_assert!(witness, "{signers:#?} {o:#?}");
        }
    }

    #[test]
    fn negation_is_the_kleene_complement(
        signers in proptest::option::of(proptest::collection::vec(signer_strategy(), 0..4)),
        o in options_strategy(),
    ) {
        let pos = compile(&publisher(o.clone()));
        let neg = compile(&Criterion { operator: Operator::NotEquals, ..publisher(o) });
        let p = run(&pos, signers.clone(), ActionKind::Allow).0;
        let n = run(&neg, signers, ActionKind::Allow).0;
        prop_assert_eq!(n, p.not());
    }

    #[test]
    fn forgetting_a_fact_never_creates_a_match(
        signers in proptest::collection::vec(signer_strategy(), 1..4),
        o in options_strategy(),
        which in 0usize..4,
        at in 0usize..4,
    ) {
        let c = publisher(o);
        let before = eval(&c, signers.clone());
        let mut fewer = signers;
        let n = fewer.len();
        let s = &mut fewer[at % n];
        match which {
            0 => s.publisher = None,
            1 => s.details.timestamp = None,
            2 => s.details.countersigned = None,
            _ => s.details.keys = None,
        }
        let after = eval(&c, fewer);
        prop_assert!(after != Match || before == Match);
    }
}
