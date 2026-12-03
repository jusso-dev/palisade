use std::collections::BTreeSet;

use proptest::prelude::*;

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}
fn map(entries: Vec<(Value, Value)>) -> Value {
    Value::Map(Map::new(entries).unwrap())
}

#[test]
fn rfc_8949_vectors_boundaries_maps_limits_and_errors() {
    use DecodeErrorKind as K;
    use Value::{Array as A, Bool, Bytes, Nint, Null, Uint as U};
    for (value, expected) in [
        (U(0), "00"),
        (U(1), "01"),
        (U(10), "0a"),
        (U(23), "17"),
        (U(24), "1818"),
        (U(25), "1819"),
        (U(100), "1864"),
        (U(1000), "1903e8"),
        (U(1_000_000), "1a000f4240"),
        (U(1_000_000_000_000), "1b000000e8d4a51000"),
        (U(u64::MAX), "1bffffffffffffffff"),
        (Nint(u64::MAX), "3bffffffffffffffff"),
        (Value::int(-1), "20"),
        (Value::int(-10), "29"),
        (Value::int(-100), "3863"),
        (Value::int(-1000), "3903e7"),
        (Bool(false), "f4"),
        (Bool(true), "f5"),
        (Null, "f6"),
        (Bytes(vec![]), "40"),
        (Bytes(vec![1, 2, 3, 4]), "4401020304"),
        (text(""), "60"),
        (text("a"), "6161"),
        (text("IETF"), "6449455446"),
        (text("\"\\"), "62225c"),
        (text("\u{fc}"), "62c3bc"),
        (text("\u{6c34}"), "63e6b0b4"),
        (text("\u{10151}"), "64f0908591"),
        (A(vec![]), "80"),
        (A(vec![U(1), U(2), U(3)]), "83010203"),
        (
            A(vec![U(1), A(vec![U(2), U(3)]), A(vec![U(4), U(5)])]),
            "8301820203820405",
        ),
        (
            A((1..=25).map(U).collect()),
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
        ),
        (map(vec![]), "a0"),
        (map(vec![(U(1), U(2)), (U(3), U(4))]), "a201020304"),
        (
            map(vec![(text("a"), U(1)), (text("b"), A(vec![U(2), U(3)]))]),
            "a26161016162820203",
        ),
        (
            A(vec![text("a"), map(vec![(text("b"), text("c"))])]),
            "826161a161626163",
        ),
    ] {
        let bytes = hex(expected);
        assert_eq!(encode(&value).unwrap(), bytes, "encode {value:?}");
        assert_eq!(decode(&bytes).unwrap(), value, "decode {expected}");
    }
    for (n, len) in [
        (23, 1),
        (24, 2),
        (0xff, 2),
        (0x100, 3),
        (0xffff, 3),
        (0x1_0000, 5),
        (0xffff_ffff, 5),
        (0x1_0000_0000, 9),
        (u64::MAX - 1, 9),
        (u64::MAX, 9),
    ] {
        assert_eq!(
            (
                encode(&U(n)).unwrap().len(),
                encode(&Nint(n)).unwrap().len()
            ),
            (len, len),
            "{n}"
        );
    }
    assert_eq!(
        (Value::int(i64::MIN).as_i64(), Value::int(i64::MAX).as_i64()),
        (Some(i64::MIN), Some(i64::MAX))
    );
    assert_eq!(
        (
            U(u64::MAX).as_i64(),
            Nint(u64::MAX).as_i64(),
            text("1").as_i64()
        ),
        (None, None, None)
    );

    // Map ordering, duplicates, NFC, accessors
    let keys = [
        U(10),
        U(100),
        Value::int(-1),
        text("z"),
        text("aa"),
        A(vec![U(100)]),
        A(vec![Value::int(-1)]),
        Bool(false),
    ];
    let mut shuffled: Vec<_> = keys.iter().rev().map(|k| (k.clone(), Null)).collect();
    shuffled.swap(1, 5);
    assert_eq!(
        Map::new(shuffled)
            .unwrap()
            .entries()
            .iter()
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>(),
        keys
    );
    assert_eq!(
        Map::new(vec![(U(1), Null), (U(1), Bool(true))]),
        Err(EncodeError::DuplicateKey)
    );
    assert_eq!(encode(&text("e\u{301}")), Err(EncodeError::NotNfc));
    assert!(encode(&text("\u{e9}")).is_ok());
    assert_eq!(
        Map::new(vec![(text("e\u{301}"), Null)]),
        Err(EncodeError::NotNfc)
    );

    let empty = Map::default();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    let m = Map::new(vec![(U(2), Null), (U(1), Null)]).unwrap();
    assert!(!m.is_empty() && m.get(&U(2)) == Some(&Null) && m.get(&U(3)).is_none());
    assert_eq!(
        m.into_entries()
            .into_iter()
            .map(|(k, _)| k)
            .collect::<Vec<_>>(),
        [U(1), U(2)]
    );
    assert_eq!(Limits::default(), Limits::DEFAULT);

    // Nesting, size/item limits, prefix, error Display
    let v = (0..MAX_DEPTH).fold(Null, |acc, _| A(vec![acc]));
    let mut bytes = encode(&v).unwrap();
    assert_eq!(decode(&bytes).unwrap(), v);
    assert_eq!(encode(&A(vec![v])), Err(EncodeError::TooDeep));
    bytes.insert(0, 0x81);
    assert_eq!(decode(&bytes).unwrap_err().kind, K::TooDeep);

    let arr = encode(&A(vec![U(0); 10])).unwrap();
    assert_eq!(
        decode_with_limits(
            &arr,
            &Limits {
                max_bytes: arr.len() - 1,
                ..Limits::DEFAULT
            }
        )
        .unwrap_err()
        .kind,
        K::TooLarge
    );
    assert_eq!(
        decode_with_limits(
            &arr,
            &Limits {
                max_items: 10,
                ..Limits::DEFAULT
            }
        )
        .unwrap_err()
        .kind,
        K::TooManyItems
    );
    assert!(
        decode_with_limits(
            &arr,
            &Limits {
                max_items: 11,
                ..Limits::DEFAULT
            }
        )
        .is_ok()
    );
    let mut prefixed = encode(&text("head")).unwrap();
    let len = prefixed.len();
    prefixed.extend_from_slice(&[0xff, 0xff]);
    assert_eq!(
        decode_prefix(&prefixed, &Limits::DEFAULT).unwrap(),
        (text("head"), len)
    );

    let err = decode(&hex("8201f93c00")).unwrap_err();
    assert_eq!(
        err,
        DecodeError {
            offset: 2,
            kind: K::Float
        }
    );
    assert_eq!(err.to_string(), "floating point is not allowed (at byte 2)");
    assert!(
        [
            EncodeError::NotNfc,
            EncodeError::TooDeep,
            EncodeError::DuplicateKey
        ]
        .iter()
        .all(|e| !e.to_string().is_empty())
    );
    let kinds = [
        K::TooLarge,
        K::Truncated,
        K::TrailingBytes,
        K::NonCanonical,
        K::Indefinite,
        K::Reserved,
        K::Float,
        K::Tag,
        K::Simple,
        K::InvalidUtf8,
        K::NotNfc,
        K::DuplicateKey,
        K::UnsortedKeys,
        K::TooDeep,
        K::TooManyItems,
    ];
    let mut seen = BTreeSet::new();
    for kind in kinds {
        let msg = DecodeError { offset: 9, kind }.to_string();
        assert!(msg.ends_with("(at byte 9)") && seen.insert(msg));
    }

    for (name, input, kind) in [
        ("empty", "", K::Truncated),
        ("trailing", "0000", K::TrailingBytes),
        ("long 0", "1800", K::NonCanonical),
        ("long 23", "1817", K::NonCanonical),
        ("long 255", "1900ff", K::NonCanonical),
        ("long 65535", "1a0000ffff", K::NonCanonical),
        ("long u32", "1b00000000ffffffff", K::NonCanonical),
        ("long neg", "3800", K::NonCanonical),
        ("long len", "580161", K::NonCanonical),
        ("long count", "980100", K::NonCanonical),
        ("indef bytes", "5f4101ff", K::Indefinite),
        ("indef text", "7f6161ff", K::Indefinite),
        ("indef array", "9f01ff", K::Indefinite),
        ("indef map", "bf0101ff", K::Indefinite),
        ("break", "ff", K::Indefinite),
        ("reserved info", "1c", K::Reserved),
        ("reserved simple", "fc", K::Reserved),
        ("half float", "f93c00", K::Float),
        ("single float", "fa47c35000", K::Float),
        ("double float", "fb3ff199999999999a", K::Float),
        ("tag", "c11a514b67b0", K::Tag),
        ("bignum tag", "c249010000000000000000", K::Tag),
        ("undefined", "f7", K::Simple),
        ("simple 16", "f0", K::Simple),
        ("simple byte", "f818", K::Simple),
        ("invalid UTF-8", "62c328", K::InvalidUtf8),
        ("not NFC", "6365cc81", K::NotNfc),
        ("dup key", "a201000100", K::DuplicateKey),
        ("unsorted keys", "a202000100", K::UnsortedKeys),
        ("shorter key after", "a218640017f6", K::UnsortedKeys),
        ("neg before pos", "a2200001f6", K::UnsortedKeys),
        ("trunc arg", "19ff", K::Truncated),
        ("trunc bytes", "4501", K::Truncated),
        ("trunc array", "8201", K::Truncated),
        ("trunc map val", "a101", K::Truncated),
        ("huge len", "5bffffffffffffffff", K::Truncated),
        ("huge count", "9bffffffffffffffff", K::Truncated),
        ("huge map", "bb7fffffffffffffff", K::Truncated),
    ] {
        assert_eq!(decode(&hex(input)).expect_err(name).kind, kind, "{name}");
    }
}

pub(crate) fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        any::<u64>().prop_map(Value::Nint),
        (0u64..30).prop_map(Value::Uint),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        ".{0,12}".prop_map(|s| {
            use unicode_normalization::UnicodeNormalization;
            Value::Text(s.nfc().collect())
        }),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    leaf.prop_recursive(5, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner), 0..8).prop_map(|entries| {
                let mut seen = Vec::new();
                let entries = entries
                    .into_iter()
                    .filter(|(k, _)| {
                        let e = encode(k).unwrap();
                        let fresh = !seen.contains(&e);
                        seen.push(e);
                        fresh
                    })
                    .collect();
                Value::Map(Map::new(entries).unwrap())
            }),
        ]
    })
}

#[derive(Clone, Debug)]
enum Mutation {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, u8),
    Remove(usize),
}

fn mutate(mut bytes: Vec<u8>, m: &Mutation) -> Vec<u8> {
    let len = bytes.len();
    match *m {
        Mutation::Flip(i, x) if len > 0 => bytes[i % len] ^= x | 1,
        Mutation::Truncate(i) => bytes.truncate(i % (len + 1)),
        Mutation::Insert(i, x) => bytes.insert(i % (len + 1), x),
        Mutation::Remove(i) if len > 0 => {
            bytes.remove(i % len);
        }
        _ => {}
    }
    bytes
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Mutation::Flip(i, x)),
        any::<usize>().prop_map(Mutation::Truncate),
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Mutation::Insert(i, x)),
        any::<usize>().prop_map(Mutation::Remove),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn every_value_round_trips(v in value()) {
        prop_assert_eq!(decode(&encode(&v).unwrap()).unwrap(), v);
    }

    #[test]
    fn map_bytes_do_not_depend_on_entry_order(v in value(), seed in any::<u64>()) {
        if let Value::Map(m) = &v {
            let mut entries = m.entries().to_vec();
            let mut s = seed | 1;
            for i in (1..entries.len()).rev() {
                s ^= s << 13; s ^= s >> 7; s ^= s << 17;
                let j = usize::try_from(s % u64::try_from(i + 1).unwrap()).unwrap();
                entries.swap(i, j);
            }
            prop_assert_eq!(encode(&Value::Map(Map::new(entries).unwrap())).unwrap(), encode(&v).unwrap());
        }
    }

    #[test]
    fn accepted_input_is_always_canonical(v in value(), m in mutation()) {
        let bytes = mutate(encode(&v).unwrap(), &m);
        if let Ok(decoded) = decode(&bytes) { prop_assert_eq!(encode(&decoded).unwrap(), bytes); }
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(decoded) = decode(&bytes) { prop_assert_eq!(encode(&decoded).unwrap(), bytes); }
    }
}
