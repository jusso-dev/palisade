use proptest::prelude::*;

use super::*;

fn d(n: u8) -> Digest {
    [n; DIGEST_LEN]
}
fn set(ns: &[u8]) -> Digests {
    Digests::from_digests(ns.iter().map(|n| d(*n)))
}

#[test]
fn digests_reader_hex_patches_and_fields() {
    let s = set(&[3, 1, 2, 1]);
    assert_eq!(
        (s.len(), s.is_empty(), format!("{s:?}")),
        (3, false, "Digests(3 entries)".to_owned())
    );
    assert_eq!(
        s.iter().collect::<Vec<_>>(),
        vec![&d(1)[..], &d(2)[..], &d(3)[..]]
    );
    assert!(
        s.contains(&d(2)) && !s.contains(&d(4)) && !s.contains(&d(0)) && !s.contains(&[1u8; 31])
    );
    assert!(Digests::default().is_empty() && !Digests::default().contains(&d(0)));

    let s2 = set(&[1, 2]);
    assert_eq!(Digests::from_sorted_bytes(s2.as_bytes()).unwrap(), s2);
    assert_eq!(Digests::from_sorted_bytes(&[]).unwrap(), Digests::default());
    assert_eq!(
        Digests::from_sorted_bytes(&[0; 33]),
        Err(DigestsError::Length(33))
    );
    for bad in [
        [&d(2)[..], &d(1)[..]].concat(),
        [&d(1)[..], &d(1)[..]].concat(),
    ] {
        assert_eq!(
            Digests::from_sorted_bytes(&bad),
            Err(DigestsError::NotAscending(1))
        );
    }

    let lower = "ab".repeat(32);
    let hex_set = Digests::from_hex([format!("0X{}", lower.to_uppercase())]).unwrap();
    assert_eq!(
        (
            hex_set.contains_hex(&lower),
            hex_set.contains_hex(&lower.to_uppercase()),
            hex_set.contains_hex(&"cd".repeat(32))
        ),
        (Some(true), Some(true), Some(false))
    );
    assert_eq!(
        (
            hex_set.contains_hex("ab"),
            hex_set.contains_hex(&"zz".repeat(32))
        ),
        (None, None)
    );
    assert_eq!(Digests::from_hex(["ab"]), Err(DigestsError::NotHex));

    let base = set(&[1, 3, 5]);
    assert_eq!(
        base.patch(&set(&[2, 6]), &set(&[3])).unwrap(),
        set(&[1, 2, 5, 6])
    );
    assert_eq!(
        base.patch(&set(&[0]), &set(&[])).unwrap(),
        set(&[0, 1, 3, 5])
    );
    assert_eq!(
        base.patch(&set(&[]), &set(&[1, 3, 5])).unwrap(),
        Digests::default()
    );
    assert_eq!(
        base.patch(&set(&[3]), &set(&[])),
        Err(DigestsError::AddPresent)
    );
    for missing in [2, 9, 0] {
        assert_eq!(
            base.patch(&set(&[]), &set(&[missing])),
            Err(DigestsError::RemoveMissing)
        );
    }
    for e in [
        DigestsError::Length(1),
        DigestsError::NotAscending(1),
        DigestsError::NotHex,
        DigestsError::RemoveMissing,
        DigestsError::AddPresent,
    ] {
        assert!(!e.to_string().is_empty());
    }
    for (field, ok) in [
        (Field::HashSha256, true),
        (Field::HashAuthenticodeSha256, true),
        (Field::HashSha1, false),
        (Field::HashSha512, false),
        (Field::SignerLeafThumbprint, false),
        (Field::PathFull, false),
    ] {
        assert_eq!(field_allowed(field), ok, "{field:?}");
    }
}

proptest! {
    #[test]
    fn diff_then_patch_gives_the_new_set(a in proptest::collection::vec(any::<u8>(), 0..40), b in proptest::collection::vec(any::<u8>(), 0..40)) {
        let (old, new) = (set(&a), set(&b));
        let (add, remove) = old.diff(&new);
        prop_assert_eq!(old.patch(&add, &remove).unwrap(), new.clone());
        prop_assert_eq!(Digests::from_sorted_bytes(new.as_bytes()).unwrap(), new);
    }
}
