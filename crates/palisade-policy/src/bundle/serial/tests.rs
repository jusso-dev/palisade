use std::collections::{BTreeMap, BTreeSet};

use ::serde::{Deserialize, Serialize};
use proptest::prelude::*;

use super::*;
use crate::bundle::cbor::{self, Value};
use crate::model::{
    Action, Field, Metadata, Mode, Operator, PolicyDocument, PolicySettings, RuleMetadata,
    ScriptKind,
};
use crate::scope::NetworkRef;

const NOT_IN_BUNDLES: &[&str] = &[
    "metadata",
    "justification",
    "ticket_ref",
    "comment",
    "owner",
    "requested_by",
    "approved_by",
    "approved_at",
    "created_by",
    "created_at",
    "updated_by",
    "updated_at",
    "review_by",
    "last_reviewed_at",
    "last_reviewed_by",
    "risk_rating",
    "compensating_controls",
    "exception",
    "api",
    "approval_request",
    "catalogue",
    "import",
    "learned",
    "recommendation",
];
const WRITTEN_AS_TEXT: [&str; 1] = ["latest"];

pub(crate) fn without_metadata(mut doc: PolicyDocument) -> PolicyDocument {
    doc.policy.metadata = Metadata::default();
    let ex = &mut doc.policy.exclusions;
    for e in ex
        .inventory_exclusions
        .iter_mut()
        .chain(&mut ex.hash_skip_paths)
        .chain(&mut ex.monitoring_exclusions)
    {
        e.owner.clear();
        e.created_at = None;
    }
    for set in &mut doc.rule_sets {
        set.metadata = Metadata::default();
        set.rules
            .iter_mut()
            .for_each(|r| r.metadata = RuleMetadata::default());
    }
    doc
}

fn round_trip<T: Serialize + DeserializeOwned>(v: &T) -> T {
    from_value(cbor::decode(&cbor::encode(&to_value(v).unwrap()).unwrap()).unwrap()).unwrap()
}

fn one_map(k: Value, v: Value) -> Value {
    Value::Map(cbor::Map::new(vec![(k, v)]).unwrap())
}
fn unused_critical_id() -> i64 {
    i64::try_from(keys::KEYS.len()).unwrap() + 1000
}

fn with_extra(value: Value, key: i64) -> Value {
    let Value::Map(m) = value else {
        panic!("not a map")
    };
    let mut entries = m.into_entries();
    entries.push((Value::int(key), Value::Bool(true)));
    Value::Map(cbor::Map::new(entries).unwrap())
}

fn schema_names() -> BTreeSet<String> {
    fn walk(v: &serde_json::Value, data_map: bool, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(o) => {
                for (k, v) in o {
                    match k.as_str() {
                        "properties" => {
                            for (name, sub) in v.as_object().into_iter().flatten() {
                                if !data_map {
                                    out.insert(name.clone());
                                }
                                walk(
                                    sub,
                                    matches!(
                                        name.as_str(),
                                        "mode_by_type" | "script_control_by_kind" | "advanced"
                                    ),
                                    out,
                                );
                            }
                        }
                        "const" | "enum" => {
                            let items =
                                v.as_array().map_or_else(|| vec![v], |a| a.iter().collect());
                            out.extend(
                                items
                                    .into_iter()
                                    .filter_map(|s| s.as_str())
                                    .map(str::to_owned),
                            );
                        }
                        "description" | "pattern" | "$id" | "$schema" | "title" | "default" => {}
                        _ => walk(v, data_map, out),
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, data_map, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(&crate::schema::generate(), false, &mut out);
    out
}

#[test]
fn every_model_field_operator_and_variant_has_a_key() {
    let names = schema_names();
    assert!(names.len() > 300, "found only {} names", names.len());
    let missing: Vec<_> = names
        .iter()
        .filter(|n| {
            keys::id(n).is_none()
                && !NOT_IN_BUNDLES.contains(&n.as_str())
                && !WRITTEN_AS_TEXT.contains(&n.as_str())
        })
        .collect();
    for ex in NOT_IN_BUNDLES {
        assert!(names.contains(*ex) && keys::id(ex).is_none(), "`{ex}`");
    }
    assert!(missing.is_empty(), "unregistered model names: {missing:?}");

    let to_str = |v: serde_json::Value| v.as_str().unwrap().to_owned();
    let table_names = Field::ALL
        .iter()
        .map(|f| to_str(serde_json::to_value(f).unwrap()))
        .chain(
            Operator::ALL
                .iter()
                .map(|o| to_str(serde_json::to_value(o).unwrap())),
        )
        .chain(
            palisade_core::ObjectType::ALL
                .iter()
                .map(ToString::to_string),
        )
        .chain(ScriptKind::ALL.iter().map(|k| k.as_str().to_owned()));
    for name in table_names {
        assert!(keys::id(&name).is_some(), "`{name}` has no bundle key");
    }
}

#[test]
fn encoding_rules_metadata_guard_and_unknown_keys() {
    let mut doc = PolicyDocument {
        schema_version: crate::schema::CURRENT,
        policy: serde_json::from_value(serde_json::json!({
            "id": "01890a5d-ac96-774b-bcce-b302099a8057", "name": "p", "revision": 1, "mode": "enforce"
        })).unwrap(),
        rule_sets: Vec::new(),
    };
    assert!(to_value(&doc).is_ok());
    doc.policy.metadata.ticket_ref = Some("CHG-1".into());
    assert_eq!(
        to_value(&doc),
        Err(Error::UnregisteredKey("metadata".into()))
    );
    let tagged = Metadata {
        tags: vec!["finance".into()],
        ..Metadata::default()
    };
    assert_eq!(to_value(&tagged), Err(Error::ServerOnly("Metadata")));
    assert_eq!(to_value(&vec![tagged]), Err(Error::ServerOnly("Metadata")));

    let settings = PolicySettings::default();
    let val = to_value(&settings).unwrap();
    let Value::Map(m) = &val else {
        panic!("settings must be a map")
    };
    assert!(
        m.entries()
            .iter()
            .all(|(k, _)| keys::name(k.as_i64().unwrap()).is_some())
    );
    assert_eq!(
        m.get(&Value::int(keys::id("poll_interval_secs").unwrap())),
        Some(&Value::Uint(900))
    );

    assert_eq!(
        to_value(&Mode::Enforce).unwrap(),
        Value::int(keys::id("enforce").unwrap())
    );
    let Value::Map(nm) = to_value(&NetworkRef::ServerReachable(true)).unwrap() else {
        panic!()
    };
    assert_eq!(
        (
            nm.len(),
            nm.get(&Value::int(keys::id("server_reachable").unwrap()))
        ),
        (1, Some(&Value::Bool(true)))
    );
    for a in [
        Action::Allow {},
        Action::deny(),
        Action::Audit {},
        Action::Ignore {},
        Action::Defer {},
    ] {
        assert_eq!(round_trip(&a), a);
    }
    assert_eq!(
        to_value("Cafe\u{301}").unwrap(),
        Value::Text("Caf\u{e9}".into())
    );
    assert_eq!(
        (to_value(&1.5f64), from_value::<f64>(Value::Uint(1))),
        (Err(Error::Float), Err(Error::Float))
    );
    assert_eq!(
        (to_value(&1.5f32), from_value::<f32>(Value::Uint(1))),
        (Err(Error::Float), Err(Error::Float))
    );
    #[derive(Serialize)]
    struct Novel {
        brand_new_field: u8,
    }
    assert_eq!(
        to_value(&Novel { brand_new_field: 1 }),
        Err(Error::UnregisteredKey("brand_new_field".into()))
    );

    let crit = unused_critical_id();
    assert_eq!(
        from_value::<PolicySettings>(with_extra(val.clone(), crit)),
        Err(Error::UnknownCriticalKey(crit))
    );
    assert_eq!(
        from_value::<PolicySettings>(with_extra(val.clone(), -1000)).unwrap(),
        settings
    );
    assert_eq!(
        from_value::<PolicySettings>(with_extra(val.clone(), keys::id("description").unwrap()))
            .unwrap(),
        settings
    );
    let err =
        from_value::<PolicySettings>(with_extra(val, keys::id("rules").unwrap())).unwrap_err();
    assert!(
        matches!(&err, Error::Message(m) if m.contains("rules")),
        "{err}"
    );
    assert_eq!(
        from_value::<Action>(with_extra(to_value(&Action::deny()).unwrap(), crit)),
        Err(Error::UnknownCriticalKey(crit))
    );
    assert_eq!(
        from_value::<Mode>(Value::int(crit)),
        Err(Error::UnknownVariant(crit))
    );

    let errors = [
        Error::UnregisteredKey("x".into()),
        Error::UnknownCriticalKey(9),
        Error::UnknownVariant(9),
        Error::Float,
        Error::Encode(cbor::EncodeError::NotNfc),
        Error::Message("m".into()),
        Error::ServerOnly("Metadata"),
    ];
    assert_eq!(
        errors
            .iter()
            .map(ToString::to_string)
            .collect::<BTreeSet<_>>()
            .len(),
        errors.len()
    );
    assert_eq!(
        <Error as ::serde::ser::Error>::custom("from a serializer"),
        Error::Message("from a serializer".into())
    );
    assert_eq!(
        <Error as ::serde::de::Error>::custom("from a deserializer").to_string(),
        "from a deserializer"
    );
}

#[test]
fn scalars_containers_malformed_and_extra_serde_shapes() {
    macro_rules! rt { ($($e:expr),+ $(,)?) => { $(let v = $e; assert_eq!(round_trip(&v), v);)+ }; }
    rt!(
        -5i8,
        -300i16,
        -70_000i32,
        i64::MIN,
        7u8,
        300u16,
        u64::MAX,
        -1i128,
        5u128,
        u128::from(u64::MAX),
        'x',
        (),
        (1u8, "two".to_owned()),
        Some(3u8),
        None::<u8>
    );
    assert_eq!(
        from_value::<i128>(Value::Nint(u64::MAX)).unwrap(),
        -1 - i128::from(u64::MAX)
    );
    assert!(to_value(&u128::MAX).is_err() && to_value(&i128::MIN).is_err());

    struct Raw(Vec<u8>);
    impl Serialize for Raw {
        fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(&self.0)
        }
    }
    assert_eq!(
        to_value(&Raw(vec![1, 2])).unwrap(),
        Value::Bytes(vec![1, 2])
    );

    struct Buf(Vec<u8>);
    impl<'de> Deserialize<'de> for Buf {
        fn deserialize<D: ::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl ::serde::de::Visitor<'_> for V {
                type Value = Buf;
                fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str("bytes")
                }
                fn visit_byte_buf<E: ::serde::de::Error>(self, v: Vec<u8>) -> Result<Buf, E> {
                    Ok(Buf(v))
                }
            }
            d.deserialize_byte_buf(V)
        }
    }
    assert_eq!(
        from_value::<Buf>(Value::Bytes(vec![1, 2])).unwrap().0,
        [1, 2]
    );

    assert!(from_value::<PolicySettings>(one_map(Value::Text("k".into()), Value::Null)).is_err());
    assert!(from_value::<PolicySettings>(Value::Uint(1)).is_err());
    assert!(from_value::<BTreeMap<u8, u8>>(Value::Uint(1)).is_err());
    assert!(
        from_value::<Mode>(Value::Bool(true)).is_err()
            && from_value::<Mode>(Value::Text("enforce".into())).is_err()
    );
    assert!(from_value::<Mode>(one_map(to_value(&Mode::Audit).unwrap(), Value::Null)).is_err());
    let two = Value::Map(
        cbor::Map::new(vec![
            (Value::Uint(0), Value::Null),
            (Value::Uint(1), Value::Null),
        ])
        .unwrap(),
    );
    assert!(from_value::<NetworkRef>(two).is_err());
    assert!(from_value::<NetworkRef>(one_map(Value::Text("cidr".into()), Value::Null)).is_err());

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Shape {
        Allow(u8, String),
        Deny { id: u8, name: String },
        Block,
    }
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Unit;
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Newtype(u32);
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Pair(u8, u8);
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(untagged)]
    enum Loose {
        Pair { id: u8, order: u8 },
        Number(u64),
    }
    #[derive(Debug, PartialEq, Deserialize)]
    struct Partial {
        id: u8,
        #[serde(skip_deserializing, default)]
        order: u8,
    }
    #[derive(Serialize)]
    enum Novel {
        BrandNewTuple(u8, u8),
        BrandNewStruct { id: u8 },
    }

    rt!(
        Shape::Allow(1, "a".into()),
        Shape::Deny {
            id: 2,
            name: "b".into()
        },
        Shape::Block,
        Unit,
        Newtype(7),
        Pair(1, 2),
        Loose::Number(9)
    );
    let Value::Map(m) = to_value(&Shape::Allow(1, "a".into())).unwrap() else {
        panic!()
    };
    assert!(m.get(&Value::int(keys::id("allow").unwrap())).is_some());
    assert_eq!(
        (to_value(&Unit).unwrap(), to_value(&Newtype(7)).unwrap()),
        (Value::Null, Value::Uint(7))
    );
    assert_eq!(
        to_value(&Novel::BrandNewTuple(1, 2)),
        Err(Error::UnregisteredKey("BrandNewTuple".into()))
    );
    assert_eq!(
        to_value(&Novel::BrandNewStruct { id: 1 }),
        Err(Error::UnregisteredKey("BrandNewStruct".into()))
    );

    let key = |n| Value::int(keys::id(n).unwrap());
    assert!(from_value::<Shape>(one_map(key("deny"), Value::Uint(1))).is_err());
    assert!(from_value::<Shape>(one_map(key("block"), Value::Null)).is_err());
    assert!(from_value::<Shape>(key("allow")).is_err());

    let v = Loose::Pair { id: 1, order: 2 };
    assert_eq!(round_trip(&v), v);
    let Value::Map(lm) = to_value(&v).unwrap() else {
        panic!()
    };
    let mut entries = lm.into_entries();
    entries.push((Value::int(-900), Value::Null));
    assert_eq!(
        from_value::<Loose>(Value::Map(cbor::Map::new(entries.clone()).unwrap())).unwrap(),
        v
    );
    entries.push((Value::int(unused_critical_id()), Value::Null));
    assert!(from_value::<Loose>(Value::Map(cbor::Map::new(entries).unwrap())).is_err());
    let pv = Value::Map(
        cbor::Map::new(vec![
            (key("id"), Value::Uint(3)),
            (key("order"), Value::Text("x".into())),
        ])
        .unwrap(),
    );
    assert_eq!(
        from_value::<Partial>(pv).unwrap(),
        Partial { id: 3, order: 0 }
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn documents_round_trip(doc in crate::model::arbitrary::scoped_document()) {
        let doc = without_metadata(doc);
        prop_assert_eq!(round_trip(&doc), doc);
    }

    #[test]
    fn encoding_is_stable_across_a_round_trip(doc in crate::model::arbitrary::document()) {
        let doc = without_metadata(doc);
        let a = cbor::encode(&to_value(&doc).unwrap()).unwrap();
        let again: PolicyDocument = round_trip(&doc);
        let b = cbor::encode(&to_value(&again).unwrap()).unwrap();
        prop_assert_eq!(a, b);
    }
}
