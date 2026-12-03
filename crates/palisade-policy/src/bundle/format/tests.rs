use std::collections::BTreeSet;

use proptest::prelude::*;
use serde_json::json;

use super::*;
use crate::bundle::cbor::{Map, Value};
use crate::model::{Mode, PrecedenceModel, RuleSetId, arbitrary};
use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, hash, publisher};

fn id(n: u8) -> Uuid7 {
    let mut b = [0u8; 16];
    (b[0], b[6], b[8]) = (n, 0x70, 0x80);
    Uuid7::from_bytes(b).unwrap()
}

fn header() -> Header {
    Header {
        min_agent_version: AgentVersion::new(0, 3, 1),
        expires_at: Some(1_900_000_000_000_000),
        ..Header::new(
            Target {
                tenant: id(1),
                scope: TargetScope::Group(id(2)),
            },
            7,
            1_800_000_000_000_000,
        )
    }
}

fn sample() -> PolicyDocument {
    PolicyBuilder::new()
        .rule_set(
            RuleSetBuilder::allowlist(1)
                .rule(RuleBuilder::allow(2, hash('a')))
                .rule(RuleBuilder::allow(1, publisher("O=Example Corp, C=AU"))),
        )
        .rule_set(RuleSetBuilder::mandatory_blocklist(2).rule(RuleBuilder::deny(3, hash('b'))))
        .build()
}

fn bundle_of(doc: PolicyDocument) -> PolicyBundle {
    let sources = SourceRevisions {
        policies: vec![(doc.policy.id, doc.policy.revision)],
        libraries: Vec::new(),
    };
    PolicyBundle::new(header(), Body::new(doc, Vec::new(), sources).unwrap())
}

fn bytes_of(doc: PolicyDocument) -> Vec<u8> {
    bundle_of(doc).to_bytes().unwrap()
}
fn decode(bytes: &[u8]) -> Result<PolicyBundle, BundleError> {
    PolicyBundle::decode(bytes, &BundleLimits::DEFAULT)
}
fn key(name: &str) -> i64 {
    keys::id(name).unwrap()
}

fn parts(bytes: &[u8]) -> (Map, Value) {
    let Value::Array(mut items) = cbor::decode(bytes).unwrap() else {
        panic!("not an array")
    };
    let body = items.pop().unwrap();
    let Value::Map(hdr) = items.pop().unwrap() else {
        panic!("no header map")
    };
    (hdr, body)
}

fn join(hdr: Map, body: Value) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![Value::Map(hdr), body])).unwrap()
}

fn without_key(m: &Map, k: i64) -> Map {
    Map::new(
        m.entries()
            .iter()
            .filter(|(x, _)| x.as_i64() != Some(k))
            .cloned()
            .collect(),
    )
    .unwrap()
}

fn with_entry(m: &Map, k: i64, value: Value) -> Map {
    let mut entries = without_key(m, k).into_entries();
    entries.push((Value::int(k), value));
    Map::new(entries).unwrap()
}

fn shuffle<T>(slice: &mut [T], s: &mut u64) {
    for i in (1..slice.len()).rev() {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        let j = usize::try_from(*s % u64::try_from(i + 1).unwrap()).unwrap();
        slice.swap(i, j);
    }
}

#[test]
fn keys_round_trip_header_checks_and_hashes() {
    for name in [
        "format_version",
        "schema_version",
        "tenant",
        "target",
        "group",
        "device",
        "policy_version",
        "min_agent_version",
        "generated_at",
        "expires_at",
        "document",
        "libraries",
        "source_revisions",
        "metadata_digest",
        "policies",
        "resolved_version",
        "content",
    ] {
        assert!(keys::id(name).is_some(), "`{name}` has no key");
    }

    let bundle = bundle_of(sample());
    let bytes = bundle.to_bytes().unwrap();
    let decoded = decode(&bytes).unwrap();
    assert_eq!(
        (&decoded, decoded.to_bytes().unwrap()),
        (&bundle, bytes.clone())
    );
    assert_eq!(
        decode_header(&bytes, &BundleLimits::DEFAULT).unwrap(),
        header()
    );
    let damaged = &bytes[..bytes.len() - 1];
    assert_eq!(
        decode_header(damaged, &BundleLimits::DEFAULT).unwrap(),
        header()
    );
    assert!(decode(damaged).is_err());

    let h = header();
    assert!(
        h.supports_agent(AgentVersion::new(0, 3, 1))
            && h.supports_agent(AgentVersion::new(1, 0, 0))
    );
    assert!(!h.supports_agent(AgentVersion::new(0, 3, 0)) && h.schema_supported());
    assert!(
        !Header {
            schema_version: SchemaVersion::new(2, 0, 0),
            ..h
        }
        .schema_supported()
    );

    // Order independence, device target, and hex(SHA-256)
    let doc = sample();
    let mut rev = doc.clone();
    rev.rule_sets.reverse();
    rev.policy.rule_sets.reverse();
    rev.rule_sets.iter_mut().for_each(|s| s.rules.reverse());
    assert_ne!(doc, rev);
    assert_eq!(bytes_of(doc), bytes_of(rev));

    let mut dev = bundle_of(sample());
    dev.header.target.scope = TargetScope::Device(id(3));
    dev.header.expires_at = None;
    assert_eq!(decode(&dev.to_bytes().unwrap()).unwrap(), dev);
    assert_eq!(
        hex(&bundle_hash(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // Governance metadata digest & decision hash invariance / sensitivity
    let mut ticketed_doc = sample();
    ticketed_doc.rule_sets[0].rules[0].metadata.ticket_ref = Some("CHG-42".into());
    let (plain, ticketed) = (bundle_of(sample()), bundle_of(ticketed_doc));
    assert_eq!(ticketed.body.document(), plain.body.document());
    assert_ne!(
        ticketed.body.metadata_digest(),
        plain.body.metadata_digest()
    );
    assert_ne!(
        ticketed.bundle_hash().unwrap(),
        plain.bundle_hash().unwrap()
    );
    let dh = plain.decision_hash().unwrap();
    assert_eq!(ticketed.decision_hash().unwrap(), dh);
    assert!(
        !ticketed
            .to_bytes()
            .unwrap()
            .windows(6)
            .any(|w| w == b"CHG-42")
    );

    let mut edited = sample();
    edited.policy.name = "Renamed".into();
    edited.policy.description = Some("New words".into());
    edited.policy.revision = 99;
    edited.rule_sets[0].name = "Other".into();
    edited.rule_sets[0].version = Some("2.0".into());
    edited.rule_sets[0].rules[0].name = "Rule".into();
    edited.rule_sets[0].rules[0].description = Some("x".into());
    let mut b = bundle_of(edited);
    (
        b.header.policy_version,
        b.header.generated_at,
        b.header.expires_at,
    ) = (8, b.header.generated_at + 1, None);
    b.body.source_revisions.policies = vec![(PolicyId(id(9)), 99)];
    assert_eq!(b.decision_hash().unwrap(), dh);
    assert_ne!(b.bundle_hash().unwrap(), plain.bundle_hash().unwrap());

    type Mutator = (&'static str, fn(&mut PolicyDocument));
    let mutators: [Mutator; 7] = [
        ("mode", |d| d.policy.mode = Mode::Audit),
        ("setting", |d| d.policy.settings.poll_interval_secs += 60),
        ("precedence", |d| {
            d.policy.precedence_model = PrecedenceModel::AllowWins
        }),
        ("rule enabled", |d| d.rule_sets[0].rules[0].enabled = false),
        ("rule match", |d| d.rule_sets[0].rules[0].match_ = hash('c')),
        ("rule removed", |d| d.rule_sets[1].rules.clear()),
        ("mode options", |d| {
            d.policy.mode_options.disconnected_after_secs = Some(3600)
        }),
    ];
    for (what, f) in mutators {
        let mut d = sample();
        f(&mut d);
        assert_ne!(bundle_of(d).decision_hash().unwrap(), dh, "{what}");
    }
}

#[test]
fn size_limit_unknown_keys_canonical_and_malformed_inputs() {
    use BundleError as E;
    use Value as V;
    let good = bytes_of(sample());
    let tight = BundleLimits {
        max_bytes: good.len() - 1,
        ..BundleLimits::DEFAULT
    };
    assert!(decode(&good).is_ok());
    let Err(e @ E::TooLarge { .. }) = PolicyBundle::decode(&good, &tight) else {
        panic!("expected TooLarge")
    };
    assert!(e.to_string().contains("split it"));
    assert!(matches!(
        decode_header(&good, &tight),
        Err(E::TooLarge { .. })
    ));

    let (hm, body) = parts(&good);
    let crit = i64::try_from(keys::KEYS.len()).unwrap() + 500;
    let bad_h = join(with_entry(&hm, crit, V::Null), body.clone());
    assert_eq!(decode(&bad_h), Err(E::UnknownCriticalKey(crit)));
    assert_eq!(
        decode_header(&bad_h, &BundleLimits::DEFAULT),
        Err(E::UnknownCriticalKey(crit))
    );
    let fine_h = join(with_entry(&hm, -500, V::Null), body.clone());
    let dec = decode(&fine_h).unwrap();
    assert_eq!(dec.header, header());
    assert_ne!(dec.to_bytes().unwrap(), fine_h);

    let Value::Map(bm) = body.clone() else {
        panic!()
    };
    assert_eq!(
        decode(&join(hm.clone(), V::Map(with_entry(&bm, crit, V::Null)))),
        Err(E::UnknownCriticalKey(crit))
    );
    assert!(decode(&join(hm.clone(), V::Map(with_entry(&bm, -500, V::Null)))).is_ok());
    let short_digest = with_entry(&bm, key("metadata_digest"), V::Bytes(vec![0; 31]));
    assert!(
        matches!(decode(&join(hm.clone(), V::Map(short_digest))), Err(E::Body(serial::Error::Message(m))) if m.contains("32 bytes"))
    );

    for v in [3, 1] {
        let other = join(
            with_entry(&hm, key("format_version"), V::Uint(v)),
            body.clone(),
        );
        assert_eq!(decode(&other), Err(E::UnsupportedFormat(v)));
        assert_eq!(
            decode_header(&other, &BundleLimits::DEFAULT),
            Err(E::UnsupportedFormat(v))
        );
    }
    let newer = join(
        with_entry(
            &hm,
            key("schema_version"),
            V::Array(vec![V::Uint(2), V::Uint(0), V::Uint(0)]),
        ),
        body.clone(),
    );
    assert_eq!(
        decode(&newer),
        Err(E::UnsupportedSchema(SchemaVersion::new(2, 0, 0)))
    );

    // Out-of-order body & explicit default (`band: 0`) refused
    let mut doc = sample();
    doc.rule_sets.reverse();
    let unsorted: BodyRepr<_, Vec<InlineLibrary>, _> = BodyRepr {
        document: doc,
        libraries: vec![],
        source_revisions: SourceRevisions::default(),
        metadata_digest: Bytes32([0; 32]),
    };
    let raw = cbor::encode(&V::Array(vec![
        header().to_value().unwrap(),
        serial::to_value(&unsorted).unwrap(),
    ]))
    .unwrap();
    assert_eq!(decode(&raw), Err(E::NonCanonical));

    let V::Map(doc_map) = bm.get(&V::int(key("document"))).unwrap().clone() else {
        panic!()
    };
    let V::Array(mut sets) = doc_map.get(&V::int(key("rule_sets"))).unwrap().clone() else {
        panic!()
    };
    let V::Map(first) = sets.remove(0) else {
        panic!()
    };
    sets.insert(0, V::Map(with_entry(&first, key("band"), V::Uint(0))));
    let bm2 = with_entry(
        &bm,
        key("document"),
        V::Map(with_entry(&doc_map, key("rule_sets"), V::Array(sets))),
    );
    assert_eq!(decode(&join(hm.clone(), V::Map(bm2))), Err(E::NonCanonical));

    // Malformed top-level bundles & missing header fields
    let (mut three_items, mut trailing) = (good.clone(), good.clone());
    three_items[0] = 0x83;
    three_items.push(0xf6);
    trailing.push(0);
    for (name, b) in [
        ("empty", vec![]),
        ("not array", vec![0xa0]),
        ("one item", vec![0x81, 0xa0]),
        ("three items", three_items),
        ("trailing", trailing),
        ("truncated", good[..good.len() / 2].to_vec()),
        ("float header", vec![0x82, 0xf9, 0x3c, 0x00, 0xa0]),
        ("indef body", vec![0x82, 0xa0, 0xbf, 0xff]),
    ] {
        assert!(decode(&b).is_err(), "{name}");
    }
    for field in [
        "tenant",
        "target",
        "policy_version",
        "generated_at",
        "format_version",
    ] {
        assert_eq!(
            decode(&join(without_key(&hm, key(field)), body.clone())),
            Err(E::Missing(field))
        );
    }

    let three = |a, b, c| V::Array(vec![V::Uint(a), V::Uint(b), V::Uint(c)]);
    let one = |k: i64, v: V| V::Map(Map::new(vec![(V::int(k), v)]).unwrap());
    let uuid = V::Bytes(id(5).as_bytes().to_vec());
    let c700 = i64::try_from(keys::KEYS.len()).unwrap() + 700;
    let two_scopes = V::Map(
        Map::new(vec![
            (V::int(key("group")), uuid.clone()),
            (V::int(key("device")), uuid.clone()),
        ])
        .unwrap(),
    );
    for (what, k, v, exp) in [
        (
            "text format",
            key("format_version"),
            V::Text("1".into()),
            E::Shape("`format_version` is not an integer"),
        ),
        (
            "text policy ver",
            key("policy_version"),
            V::Text("7".into()),
            E::Shape("an integer field holds something else"),
        ),
        (
            "neg policy ver",
            key("policy_version"),
            V::int(-1),
            E::Overflow("policy_version"),
        ),
        (
            "null gen_at",
            key("generated_at"),
            V::Null,
            E::Shape("an integer field holds something else"),
        ),
        (
            "max gen_at",
            key("generated_at"),
            V::Uint(u64::MAX),
            E::Overflow("generated_at"),
        ),
        (
            "text schema",
            key("schema_version"),
            V::Text("1.0.0".into()),
            E::Shape("a version is not an array"),
        ),
        (
            "2-part schema",
            key("schema_version"),
            V::Array(vec![V::Uint(1), V::Uint(0)]),
            E::Shape("a version is not three integers"),
        ),
        (
            "neg schema",
            key("schema_version"),
            V::Array(vec![V::Uint(1), V::int(-1), V::Uint(0)]),
            E::Overflow("schema_version"),
        ),
        (
            "text tenant",
            key("tenant"),
            V::Text("t".into()),
            E::Shape("an ID is not a byte string"),
        ),
        (
            "15b tenant",
            key("tenant"),
            V::Bytes(vec![0; 15]),
            E::InvalidId("tenant"),
        ),
        (
            "non-v7 tenant",
            key("tenant"),
            V::Bytes(vec![0; 16]),
            E::InvalidId("tenant"),
        ),
        (
            "array target",
            key("target"),
            V::Array(vec![]),
            E::Shape("the target is not a map"),
        ),
        (
            "two scopes",
            key("target"),
            two_scopes,
            E::Shape("the target names more than one scope"),
        ),
        (
            "unknown crit target",
            key("target"),
            one(c700, uuid.clone()),
            E::UnknownCriticalKey(c700),
        ),
        (
            "non-scope target",
            key("target"),
            one(key("tenant"), uuid.clone()),
            E::UnknownCriticalKey(key("tenant")),
        ),
        (
            "ignorable target",
            key("target"),
            one(-5, uuid),
            E::Shape("the target is neither a group nor a device"),
        ),
        (
            "agent u32 ovf",
            key("min_agent_version"),
            three(1 << 33, 0, 0),
            E::Overflow("min_agent_version"),
        ),
        (
            "agent big ovf",
            key("min_agent_version"),
            three(1 << 40, 0, 0),
            E::Overflow("min_agent_version"),
        ),
    ] {
        let raw = join(with_entry(&hm, k, v), body.clone());
        assert_eq!(decode(&raw), Err(exp.clone()), "{what}");
        assert_eq!(
            decode_header(&raw, &BundleLimits::DEFAULT),
            Err(exp),
            "{what} (header)"
        );
    }
    let mut entries = hm.into_entries();
    entries.push((V::Text("x".into()), V::Null));
    assert_eq!(
        decode(&join(Map::new(entries).unwrap(), body.clone())),
        Err(E::Shape("a header key is not an integer"))
    );
    assert_eq!(
        decode(&cbor::encode(&V::Array(vec![V::Uint(1), body])).unwrap()),
        Err(E::Shape("the header is not a map"))
    );
}

#[test]
fn validation_normalization_sets_sources_and_errors() {
    let mut bad = sample();
    bad.policy.rule_sets.push(RuleSetId(id(77)));
    assert!(
        decode(&bytes_of(bad))
            .unwrap()
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.path.starts_with("/policy/rule_sets"))
    );

    let lib = |n, v| InlineLibrary {
        id: LibraryId(id(n)),
        resolved_version: v,
        content: SetContent::NetworkSet(vec!["10.0.0.0/8".into()]),
    };
    let body = Body::new(
        sample(),
        vec![lib(5, 2), lib(4, 1), lib(5, 2), lib(5, 1)],
        SourceRevisions::default(),
    )
    .unwrap();
    let order: Vec<_> = body
        .libraries()
        .iter()
        .map(|l| (l.id.0.as_bytes()[0], l.resolved_version))
        .collect();
    assert_eq!(order, [(4, 1), (5, 1), (5, 2)]);
    let b = PolicyBundle::new(header(), body);
    assert_eq!(decode(&b.to_bytes().unwrap()).unwrap(), b);

    let mut nfc = sample();
    nfc.rule_sets[0].rules[0].name = "Cafe\u{301}".into();
    let rule = nfc.rule_sets[0].rules[0].id;
    let b = bundle_of(nfc);
    let names: Vec<_> = b
        .body
        .document()
        .rule_sets
        .iter()
        .flat_map(|s| &s.rules)
        .filter(|r| r.id == rule)
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(names, ["Caf\u{e9}"]);
    assert_eq!(decode(&b.to_bytes().unwrap()).unwrap(), b);

    let mut doc = sample();
    doc.policy.location_profiles = ["zeta", "alpha"]
        .iter()
        .map(|n| {
            serde_json::from_value(json!({"name": n, "all": [{"server_reachable": true}]})).unwrap()
        })
        .collect();
    let sources = SourceRevisions {
        policies: vec![
            (PolicyId(id(9)), 2),
            (PolicyId(id(3)), 1),
            (PolicyId(id(9)), 2),
        ],
        libraries: vec![(LibraryId(id(4)), 2), (LibraryId(id(4)), 1)],
    };
    let body = Body::new(doc, Vec::new(), sources).unwrap();
    let pnames: Vec<_> = body
        .document()
        .policy
        .location_profiles
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(pnames, ["alpha", "zeta"]);
    assert_eq!(
        body.source_revisions().policies,
        [(PolicyId(id(3)), 1), (PolicyId(id(9)), 2)]
    );
    assert_eq!(
        body.source_revisions().libraries,
        [(LibraryId(id(4)), 1), (LibraryId(id(4)), 2)]
    );

    for (v, expected) in [
        (
            json!({"kind": "principal_set", "principals": ["S-1-5-32-544"]}),
            Some(SetContent::PrincipalSet(vec!["S-1-5-32-544".into()])),
        ),
        (
            json!({"kind": "device_set", "devices": ["d"]}),
            Some(SetContent::DeviceSet(vec!["d".into()])),
        ),
        (
            json!({"kind": "network_set", "entries": ["10.0.0.0/8"]}),
            Some(SetContent::NetworkSet(vec!["10.0.0.0/8".into()])),
        ),
        (
            json!({"kind": "schedule_set", "entries": ["{}"]}),
            Some(SetContent::ScheduleSet(vec!["{}".into()])),
        ),
        (json!({"kind": "message_template", "text": "t"}), None),
    ] {
        assert_eq!(
            SetContent::of(&serde_json::from_value::<LibraryContent>(v).unwrap()),
            expected
        );
    }

    let errors = [
        BundleError::TooLarge { size: 2, limit: 1 },
        BundleError::Cbor(cbor::decode(&[0xff]).unwrap_err()),
        BundleError::Shape("s"),
        BundleError::Missing("tenant"),
        BundleError::Overflow("policy_version"),
        BundleError::InvalidId("tenant"),
        BundleError::UnknownCriticalKey(9),
        BundleError::UnsupportedFormat(2),
        BundleError::UnsupportedSchema(SchemaVersion::new(2, 0, 0)),
        BundleError::Body(serial::Error::Float),
        BundleError::NonCanonical,
    ];
    let texts: BTreeSet<_> = errors.iter().map(ToString::to_string).collect();
    assert!(texts.len() == errors.len() && texts.iter().all(|t| !t.is_empty()));
    assert_eq!(AgentVersion::new(1, 2, 3).to_string(), "1.2.3");
    assert_eq!(BundleLimits::default(), BundleLimits::DEFAULT);
}

fn cases(default: u32) -> ProptestConfig {
    ProptestConfig::with_cases(
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default),
    )
}

proptest! {
    #![proptest_config(cases(10_000))]

    #[test]
    fn every_policy_round_trips(doc in arbitrary::scoped_document()) {
        let bundle = bundle_of(doc);
        let bytes = bundle.to_bytes().unwrap();
        let decoded = decode(&bytes).unwrap();
        prop_assert_eq!(decoded.to_bytes().unwrap(), bytes);
        prop_assert_eq!(decoded, bundle);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn order_never_changes_the_bytes(doc in arbitrary::scoped_document(), seed in any::<u64>()) {
        let mut s = seed | 1;
        let mut shuffled = doc.clone();
        shuffle(&mut shuffled.rule_sets, &mut s);
        shuffle(&mut shuffled.policy.rule_sets, &mut s);
        for set in &mut shuffled.rule_sets { shuffle(&mut set.rules, &mut s); }
        prop_assert_eq!(bytes_of(doc), bytes_of(shuffled));
    }

    #[test]
    fn mutated_bundles_never_decode_to_other_bytes(doc in arbitrary::document(), at in any::<usize>(), x in 1u8..) {
        let mut bytes = bytes_of(doc);
        let i = at % bytes.len();
        bytes[i] ^= x;
        let _ = decode_header(&bytes, &BundleLimits::DEFAULT);
        if let Ok(b) = decode(&bytes) {
            let again = cbor::decode(&b.to_bytes().unwrap()).unwrap();
            prop_assert!(same_but_dropped(&cbor::decode(&bytes).unwrap(), &again));
        }
    }

    #[test]
    fn decoded_policies_validate_to_the_same_document(doc in arbitrary::document()) {
        let bundle = decode(&bytes_of(doc.clone())).unwrap();
        let validated = bundle.validate().unwrap();
        let expected = Body::new(doc.validate().unwrap().into_document(), Vec::new(), SourceRevisions::default()).unwrap();
        prop_assert_eq!(validated.document(), expected.document());
    }
}
