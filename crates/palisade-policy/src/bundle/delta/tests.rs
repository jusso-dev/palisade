use std::collections::BTreeSet;

use palisade_core::{SchemaVersion, Uuid7};
use proptest::prelude::*;

use super::*;
use crate::bundle::cbor::{self, Map, Value};
use crate::bundle::format::{BundleLimits, InlineLibrary, SetContent, Target, TargetScope};
use crate::hashset::{Digests, DigestsError};
use crate::library::LibraryId;
use crate::model::{Field, Mode, arbitrary};
use crate::test_util::{
    PolicyBuilder, RuleBuilder, RuleSetBuilder, hash, policy_id, publisher, rule_id, rule_set_id,
};

fn header(version: u64) -> Header {
    let id = |n: u8| {
        let mut b = [0u8; 16];
        (b[6], b[8], b[15]) = (0x70, 0x80, n);
        Uuid7::from_bytes(b).unwrap()
    };
    Header::new(
        Target {
            tenant: id(1),
            scope: TargetScope::Device(id(2)),
        },
        version,
        1_764_201_600_000_000 + i64::try_from(version).unwrap(),
    )
}

fn bundle(doc: PolicyDocument, version: u64) -> PolicyBundle {
    PolicyBundle::new(
        header(version),
        Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
    )
}

fn with_libraries(libraries: Vec<InlineLibrary>, version: u64) -> PolicyBundle {
    PolicyBundle::new(
        header(version),
        Body::new(base(), libraries, SourceRevisions::default()).unwrap(),
    )
}

fn base() -> PolicyDocument {
    PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(1, hash('a')))
                .rule(RuleBuilder::allow(2, publisher("CN=Example"))),
        )
        .rule_set(RuleSetBuilder::mandatory_blocklist(2).rule(RuleBuilder::deny(3, hash('b'))))
        .build()
}

fn round_trip(old: &PolicyBundle, new: &PolicyBundle) -> BundleDelta {
    let delta = diff(old, new).unwrap();
    let read = BundleDelta::from_bytes(&delta.to_bytes().unwrap(), &BundleLimits::DEFAULT).unwrap();
    assert_eq!(read, delta);
    let (result, result_bytes) =
        apply(&old.to_bytes().unwrap(), &read, &BundleLimits::DEFAULT).unwrap();
    assert_eq!((&result, result_bytes), (new, new.to_bytes().unwrap()));
    delta
}

fn hash_set(version: u32, digits: impl IntoIterator<Item = u8>) -> InlineLibrary {
    InlineLibrary {
        id: LibraryId(policy_id(68).0),
        resolved_version: version,
        content: SetContent::HashSet {
            field: Field::HashSha256,
            digests: Digests::from_digests(digits.into_iter().map(|n| [n; 32])),
        },
    }
}

#[test]
fn diff_and_apply_cover_header_rules_metadata_schema_and_libraries() {
    let old = bundle(base(), 1);
    assert!(round_trip(&old, &bundle(base(), 2)).ops.is_empty());

    let mut added = base();
    added.rule_sets[0]
        .rules
        .push(RuleBuilder::allow(9, hash('c')).build());
    assert!(
        matches!(round_trip(&old, &bundle(added, 2)).ops.as_slice(), [Op::PutRule(_, r)] if r.id == rule_id(9))
    );

    let mut edited = base();
    edited.policy.mode = Mode::Audit;
    edited.rule_sets[0].rules.remove(1);
    edited.rule_sets[0].name = "Renamed".into();
    edited.rule_sets.remove(1);
    edited.policy.rule_sets.remove(1);
    let ops = round_trip(&old, &bundle(edited, 2)).ops;
    assert!(
        ops.iter().any(|o| matches!(o, Op::RemoveRuleSet(_)))
            && ops.iter().any(|o| matches!(o, Op::RemoveRule(..)))
    );
    assert!(
        ops.iter().any(|o| matches!(o, Op::PutRuleSet(_)))
            && ops.iter().any(|o| matches!(o, Op::PutPolicy(_)))
    );

    let mut meta = base();
    meta.rule_sets[0].rules[0].metadata.ticket_ref = Some("CHG-9".into());
    let new_meta = bundle(meta, 2);
    let d = round_trip(&old, &new_meta);
    assert!(d.ops.is_empty() && &d.metadata_digest == new_meta.body.metadata_digest());

    let mut bumped = base();
    let newer = SchemaVersion::new(
        bumped.schema_version.major,
        bumped.schema_version.minor + 1,
        0,
    );
    bumped.schema_version = newer;
    let new_schema = PolicyBundle::new(
        Header {
            schema_version: newer,
            ..header(2)
        },
        Body::new(bumped, Vec::new(), SourceRevisions::default()).unwrap(),
    );
    let d = diff(&old, &new_schema).unwrap();
    assert_eq!(
        apply(&old.to_bytes().unwrap(), &d, &BundleLimits::DEFAULT)
            .unwrap()
            .1,
        new_schema.to_bytes().unwrap()
    );

    let make_lib = |v: u32, ver: u64| {
        let lib = InlineLibrary {
            id: LibraryId(policy_id(9).0),
            resolved_version: v,
            content: SetContent::NetworkSet(vec!["10.0.0.0/8".into()]),
        };
        let srcs = SourceRevisions {
            policies: vec![(policy_id(1), u64::from(v))],
            libraries: Vec::new(),
        };
        PolicyBundle::new(header(ver), Body::new(base(), vec![lib], srcs).unwrap())
    };
    let ops = round_trip(&make_lib(1, 1), &make_lib(2, 2)).ops;
    assert!(ops.iter().any(|o| matches!(o, Op::RemoveLibrary(_, 1))));
    assert!(
        ops.iter()
            .any(|o| matches!(o, Op::PutLibrary(l) if l.resolved_version == 2))
    );
    assert!(
        !ops.iter().any(|o| matches!(o, Op::PutLibraries(_)))
            && ops.iter().any(|o| matches!(o, Op::PutSources(_)))
    );
}

#[test]
fn apply_guards_limits_malformed_deltas_and_errors() {
    let (old, new) = (bundle(base(), 1), bundle(base(), 2));
    let (old_bytes, lim) = (old.to_bytes().unwrap(), BundleLimits::DEFAULT);
    let delta = diff(&old, &new).unwrap();
    assert_eq!(
        apply(&new.to_bytes().unwrap(), &delta, &lim).unwrap_err(),
        DeltaError::WrongBase
    );

    let len = delta.to_bytes().unwrap().len();
    let bh = old.bundle_hash().unwrap();
    assert!(
        worth_sending(&delta, len, 2 * len + 1, &bh) && !worth_sending(&delta, len, 2 * len, &bh)
    );
    assert!(!worth_sending(
        &delta,
        len,
        10 * len,
        &new.bundle_hash().unwrap()
    ));

    let mut added = base();
    added.rule_sets[0]
        .rules
        .push(RuleBuilder::allow(9, hash('c')).build());
    let mut tampered = diff(&old, &bundle(added, 2)).unwrap();
    if let Some(Op::PutRule(_, r)) = tampered.ops.first_mut() {
        r.match_ = hash('d');
    }
    assert_eq!(
        apply(&old_bytes, &tampered, &lim).unwrap_err(),
        DeltaError::ResultMismatch
    );

    let mut bad = diff(&old, &old).unwrap();
    let (ghost, missing_rule) = (rule_set_id(77), rule_id(77));
    bad.ops = vec![Op::RemoveRuleSet(ghost)];
    assert_eq!(
        apply(&old_bytes, &bad, &lim).unwrap_err(),
        DeltaError::MissingRuleSet(ghost)
    );
    bad.ops = vec![Op::RemoveRule(rule_set_id(1), missing_rule)];
    assert_eq!(
        apply(&old_bytes, &bad, &lim).unwrap_err(),
        DeltaError::MissingRule(missing_rule)
    );

    let bytes = delta.to_bytes().unwrap();
    let mut long = bytes.clone();
    long.push(0);
    assert!(
        BundleDelta::from_bytes(&bytes[..bytes.len() - 1], &lim).is_err()
            && BundleDelta::from_bytes(&long, &lim).is_err()
    );
    assert!(matches!(
        BundleDelta::from_bytes(
            &bytes,
            &BundleLimits {
                max_bytes: bytes.len() - 1,
                ..lim
            }
        ),
        Err(DeltaError::Decode(BundleError::TooLarge { .. }))
    ));

    let mut bigger = base();
    bigger.rule_sets[0]
        .rules
        .push(RuleBuilder::allow(4, hash('c')).build());
    let new_big = bundle(bigger, 2);
    let new_len = new_big.to_bytes().unwrap().len();
    assert!(new_len > old_bytes.len());
    let grow = diff(&old, &new_big).unwrap();
    assert!(matches!(
        apply(
            &old_bytes,
            &grow,
            &BundleLimits {
                max_bytes: new_len - 1,
                ..lim
            }
        ),
        Err(DeltaError::Decode(BundleError::TooLarge { .. }))
    ));
    apply(&old_bytes, &grow, &lim).unwrap();

    // Malformed delta field checks
    let Value::Map(m) = cbor::decode(&bytes).unwrap() else {
        panic!("a delta is a map")
    };
    let k = |n: &str| Value::int(crate::bundle::keys::id(n).unwrap());
    let with = |key: Value, v: Value| {
        let mut e: Vec<_> = m
            .entries()
            .iter()
            .filter(|(x, _)| *x != key)
            .cloned()
            .collect();
        e.push((key, v));
        cbor::encode(&Value::Map(Map::new(e).unwrap())).unwrap()
    };
    let read = |b: &[u8]| BundleDelta::from_bytes(b, &lim);
    let shape = |w: &'static str| Err(DeltaError::Decode(BundleError::Shape(w)));
    assert_eq!(
        read(&with(k("base_bundle_hash"), Value::Bytes(vec![0; 31]))),
        shape("a hash is not 32 bytes")
    );
    assert_eq!(
        read(&with(k("base_bundle_hash"), Value::Uint(1))),
        shape("a hash is not a byte string")
    );
    assert_eq!(
        read(&cbor::encode(&Value::Array(vec![])).unwrap()),
        shape("a delta is a map")
    );
    let crit = i64::try_from(crate::bundle::keys::KEYS.len()).unwrap() + 900;
    assert_eq!(
        read(&with(Value::int(crit), Value::Null)),
        Err(DeltaError::Decode(BundleError::UnknownCriticalKey(crit)))
    );
    assert!(read(&with(Value::int(-900), Value::Null)).is_ok());
    assert!(
        matches!(read(&with(k("tenant"), Value::Null)), Err(DeltaError::Decode(BundleError::Body(serial::Error::Message(s)))) if s.contains("tenant"))
    );
    let no_ops: Vec<_> = m
        .entries()
        .iter()
        .filter(|(x, _)| *x != k("ops"))
        .cloned()
        .collect();
    assert_eq!(
        read(&cbor::encode(&Value::Map(Map::new(no_ops).unwrap())).unwrap()),
        Err(DeltaError::Decode(BundleError::Missing("ops")))
    );
    let mut text_k = m.entries().to_vec();
    text_k.push((Value::Text("x".into()), Value::Null));
    assert!(matches!(
        read(&cbor::encode(&Value::Map(Map::new(text_k).unwrap())).unwrap()),
        Err(DeltaError::Decode(BundleError::Shape(_)))
    ));

    let errors = [
        DeltaError::WrongBase,
        DeltaError::MissingRuleSet(rule_set_id(1)),
        DeltaError::MissingRule(rule_id(1)),
        DeltaError::ResultMismatch,
        DeltaError::Encode(serial::Error::Float),
        DeltaError::Decode(BundleError::NonCanonical),
        DeltaError::MissingLibrary(LibraryId(policy_id(68).0), 1),
        DeltaError::Patch(DigestsError::AddPresent),
    ];
    let texts: BTreeSet<_> = errors.iter().map(ToString::to_string).collect();
    assert!(texts.len() == errors.len() && texts.iter().all(|t| !t.is_empty()));
}

#[test]
fn hash_set_patches_travel_compactly_and_validate_against_base() {
    let old = with_libraries(vec![hash_set(1, 0..100)], 1);
    let new = with_libraries(vec![hash_set(2, (2..100).chain([200, 201]))], 2);
    let delta = round_trip(&old, &new);
    let patch = delta
        .ops
        .iter()
        .find_map(|o| match o {
            Op::PatchHashSet(p) => Some(p),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        (
            patch.base_version,
            patch.resolved_version,
            patch.add.len(),
            patch.remove.len()
        ),
        (1, 2, 2, 2)
    );
    assert!(
        delta
            .ops
            .iter()
            .any(|o| matches!(o, Op::RemoveLibrary(_, 1)))
    );
    assert!(delta.to_bytes().unwrap().len() < new.to_bytes().unwrap().len() / 2);

    let whole = round_trip(
        &with_libraries(vec![hash_set(1, 0..10)], 1),
        &with_libraries(vec![hash_set(2, 100..105)], 2),
    );
    assert!(
        whole.ops.iter().any(|o| matches!(o, Op::PutLibrary(_)))
            && !whole.ops.iter().any(|o| matches!(o, Op::PatchHashSet(_)))
    );

    let good = diff(&old, &with_libraries(vec![hash_set(2, 1..100)], 2)).unwrap();
    let (old_bytes, lim) = (old.to_bytes().unwrap(), BundleLimits::DEFAULT);
    let digests = |ns: &[u8]| Digests::from_digests(ns.iter().map(|n| [*n; 32]));
    let edit = |f: &dyn Fn(&mut HashSetPatch)| {
        let mut d = good.clone();
        for op in &mut d.ops {
            if let Op::PatchHashSet(p) = op {
                f(p);
            }
        }
        apply(&old_bytes, &d, &lim).unwrap_err()
    };
    assert_eq!(
        edit(&|p| p.remove = digests(&[150])),
        DeltaError::Patch(DigestsError::RemoveMissing)
    );
    assert_eq!(
        edit(&|p| p.add = digests(&[5])),
        DeltaError::Patch(DigestsError::AddPresent)
    );
    assert!(matches!(
        edit(&|p| p.base_version = 9),
        DeltaError::MissingLibrary(_, 9)
    ));
    assert_eq!(
        edit(&|p| p.remove = digests(&[1])),
        DeltaError::ResultMismatch
    );

    let net = InlineLibrary {
        content: SetContent::NetworkSet(vec!["10.0.0.0/8".into()]),
        ..hash_set(1, [])
    };
    let net_old = with_libraries(vec![net], 1);
    let mut d = good.clone();
    d.base_bundle_hash = net_old.bundle_hash().unwrap();
    assert!(matches!(
        apply(&net_old.to_bytes().unwrap(), &d, &lim).unwrap_err(),
        DeltaError::MissingLibrary(_, 1)
    ));
    let mut d = good;
    d.ops = vec![Op::RemoveLibrary(net_old.body.libraries()[0].id, 7)];
    assert!(matches!(
        apply(&old_bytes, &d, &lim).unwrap_err(),
        DeltaError::MissingLibrary(_, 7)
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn apply_of_diff_reproduces_the_new_bytes(a in arbitrary::scoped_document(), b in arbitrary::scoped_document()) {
        let (old, new) = (bundle(a, 1), bundle(b, 2));
        let delta = diff(&old, &new).unwrap();
        let read = BundleDelta::from_bytes(&delta.to_bytes().unwrap(), &BundleLimits::DEFAULT).unwrap();
        let (_, bytes) = apply(&old.to_bytes().unwrap(), &read, &BundleLimits::DEFAULT).unwrap();
        prop_assert_eq!(bytes, new.to_bytes().unwrap());
    }

    #[test]
    fn apply_of_diff_reproduces_an_edit(a in arbitrary::document(), drop in 0usize..4) {
        let old = bundle(a.clone(), 1);
        let mut edited = a;
        if let Some(set) = edited.rule_sets.first_mut() && !set.rules.is_empty() {
            let i = drop % set.rules.len();
            set.rules.remove(i);
        }
        let new = bundle(edited, 2);
        let delta = diff(&old, &new).unwrap();
        let (_, bytes) = apply(&old.to_bytes().unwrap(), &delta, &BundleLimits::DEFAULT).unwrap();
        prop_assert_eq!(bytes, new.to_bytes().unwrap());
    }
}
