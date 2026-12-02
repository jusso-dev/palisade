#![allow(clippy::indexing_slicing)]

use super::*;

#[test]
fn sources_round_trip_their_text() {
    for s in DiscoverySource::ALL {
        assert_eq!(DiscoverySource::parse(s.as_str()), Some(s));
    }
    assert_eq!(DiscoverySource::parse("agent"), None);
}

#[test]
fn the_key_is_never_a_sha1() {
    let mut it = DiscoveryItem::new(DiscoverySource::Csv, Action::Observed);
    it.sha1 = Some("1".repeat(40).parse().unwrap());
    assert_eq!(it.key(), None);
    let a: Sha256Hex = "a".repeat(64).parse().unwrap();
    it.authenticode_sha256 = Some(a);
    assert_eq!(it.key(), Some(a));
    let f: Sha256Hex = "f".repeat(64).parse().unwrap();
    it.sha256 = Some(f);
    assert_eq!(it.key(), Some(f));
}

#[test]
fn items_round_trip_through_json() {
    let mut it = DiscoveryItem::new(DiscoverySource::Evtx, Action::Blocked);
    it.path = Some("C:\\a.exe".into());
    it.signer.publisher = Some("P".into());
    let v = serde_json::to_value(&it).unwrap();
    assert!(v.get("sha256").is_none());
    assert_eq!(serde_json::from_value::<DiscoveryItem>(v).unwrap(), it);
}

#[test]
fn helpers_check_their_input() {
    assert_eq!(bounded("f", "  ", 3), Ok(None));
    assert_eq!(bounded("f", " ab ", 3), Ok(Some("ab".into())));
    assert!(bounded("f", "abcd", 3).unwrap_err().contains("longer"));
    assert!(tbs("t", &"A".repeat(96)).unwrap().is_some());
    assert!(tbs("t", "abc").is_err());
    assert!(digest::<20>("s", "zz").is_err());
    assert_eq!(
        join_path(Some("C:\\x\\"), Some("a.exe")).as_deref(),
        Some("C:\\x\\a.exe")
    );
    assert_eq!(
        join_path(Some("C:\\x\\a.exe"), Some("A.EXE")).as_deref(),
        Some("C:\\x\\a.exe")
    );
    assert_eq!(
        join_path(Some("C:\\xa.exe"), Some("a.exe")).as_deref(),
        Some("C:\\xa.exe\\a.exe")
    );
    assert_eq!(join_path(None, Some("a")).as_deref(), Some("a"));
    assert_eq!(join_path(Some("d"), None).as_deref(), Some("d"));
    assert_eq!(join_path(None, None), None);
    for e in [ImportError::TooLarge(1), ImportError::Format("x".into())] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn read_bounded_enforces_size_cap_fail_closed() {
    let limits = Limits {
        max_bytes: 5,
        ..Limits::DEFAULT
    };
    assert_eq!(read_bounded(&b"12345"[..], &limits), Ok(b"12345".to_vec()));
    assert_eq!(
        read_bounded(&b"123456"[..], &limits),
        Err(ImportError::TooLarge(6))
    );
}
