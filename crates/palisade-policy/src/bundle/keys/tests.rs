use std::collections::BTreeSet;
use std::path::Path;

use super::*;

const GOLDEN: &str = "tests/golden/bundle-keys.txt";

fn registry_text() -> String {
    let mut out = String::from(
        "# Every bundle key ever published (#43): `id name since`. A line is\n\
         # never changed or removed; new keys are appended. Regenerate with\n\
         # PALISADE_BLESS=1 cargo test -p palisade-policy bundle::keys\n",
    );
    for k in KEYS {
        out.push_str(&format!("{} {} {}\n", k.id, k.name, k.since));
    }
    out
}

#[test]
fn table_invariants_and_golden_registry() {
    let (mut ids, mut names) = (BTreeSet::new(), BTreeSet::new());
    for k in KEYS {
        assert!(ids.insert(k.id), "ID {} is used twice", k.id);
        assert!(names.insert(k.name), "`{}` is registered twice", k.name);
        assert!(k.since >= 1, "`{}` has no format version", k.name);
        assert_eq!((id(k.name), name(k.id)), (Some(k.id), Some(k.name)));
    }
    assert_eq!((id("no_such_field"), name(i64::MAX)), (None, None));

    let critical: Vec<i64> = KEYS.iter().filter(|k| k.critical()).map(|k| k.id).collect();
    let ignorable: Vec<&Key> = KEYS.iter().filter(|k| !k.critical()).collect();
    assert!(
        critical
            .iter()
            .copied()
            .eq(0..i64::try_from(critical.len()).unwrap()),
        "critical IDs must be 0, 1, 2, ..."
    );
    assert!(
        ignorable
            .iter()
            .map(|k| k.id)
            .eq((1..=i64::try_from(ignorable.len()).unwrap()).map(|n| -n)),
        "ignorable IDs must be -1, -2, ..."
    );
    assert_eq!(
        ignorable.iter().map(|k| k.name).collect::<Vec<_>>(),
        [
            "description",
            "hidden",
            "category_path",
            "version",
            "allow_child_suppress"
        ]
    );
    assert!(KEYS.iter().all(
        |key| matches!(key.since, 1 | 2) && key.since <= crate::bundle::format::FORMAT_VERSION
    ));
    assert!(
        KEYS.iter()
            .filter(|key| key.critical())
            .map(|key| key.since)
            .is_sorted()
    );
    assert_eq!(
        (k2(1, "x").since, k(7, "x")),
        (
            2,
            Key {
                id: 7,
                name: "x",
                since: 1
            }
        )
    );
    assert!(k(0, "x").critical() && !k(-1, "x").critical());

    let (path, generated) = (
        Path::new(env!("CARGO_MANIFEST_DIR")).join(GOLDEN),
        registry_text(),
    );
    let check_preserved = |old: &str, suffix: &str| {
        for line in old
            .replace("\r\n", "\n")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            assert!(
                generated.lines().any(|g| g == line),
                "published key `{line}` was changed or removed{suffix}"
            );
        }
    };
    if std::env::var_os("PALISADE_BLESS").is_some() {
        if let Ok(old) = std::fs::read_to_string(&path) {
            check_preserved(&old, "");
        }
        std::fs::write(&path, &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    check_preserved(&committed, ": IDs are never reused");
    assert_eq!(
        committed, generated,
        "{GOLDEN} is stale. Regenerate it with:\n  PALISADE_BLESS=1 cargo test -p palisade-policy bundle::keys"
    );
}
