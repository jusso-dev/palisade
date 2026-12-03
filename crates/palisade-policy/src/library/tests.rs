//! Tests of libraries: references, pins, expansion, cycles, limits and ownership (#37).

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::*;
use crate::hierarchy::tests::id;

fn lib_id(n: u32) -> LibraryId {
    LibraryId(id(n).parse().unwrap())
}
fn tenant(n: u32) -> NodeId {
    NodeId(id(n).parse().unwrap())
}
fn tree(v: Value) -> Match {
    serde_json::from_value(v).unwrap()
}
fn r(n: u32) -> Value {
    json!({"ref": {"id": id(n)}})
}

fn library(n: u32, version: u32, realm: Value, content: Value) -> Library {
    serde_json::from_value(json!({"id": id(n), "version": version, "name": format!("Lib {n}"), "realm": realm, "content": content})).unwrap()
}
fn glib(n: u32, version: u32, content: Value) -> Library {
    library(n, version, json!("global"), content)
}
fn tlib(n: u32, version: u32, t: u32, content: Value) -> Library {
    library(n, version, json!({"tenant": id(t)}), content)
}
fn fragment(n: u32, version: u32, t: Value) -> Library {
    glib(n, version, json!({"kind": "match_fragment", "tree": t}))
}

fn hash(c: char) -> Value {
    json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": [std::iter::repeat_n(c, 64).collect::<String>()]}})
}

fn assert_codes(e: &[LibraryError], want: &[(LibraryCode, &str)]) {
    assert_eq!(
        e.iter()
            .map(|e| (e.code, e.path.as_str()))
            .collect::<Vec<_>>(),
        want
    );
}

fn exp_err(c: &Catalogue, v: Value, vis: Visibility) -> LibraryError {
    c.expand(&tree(v), vis, &mut BTreeSet::new()).unwrap_err()
}

#[test]
fn pins_resolution_and_expansion() {
    for (j, pin) in [
        (json!({"id": id(1)}), Pin::Latest),
        (json!({"id": id(1), "pin": 3}), Pin::Version(3)),
    ] {
        let lr: LibraryRef = serde_json::from_value(j.clone()).unwrap();
        assert_eq!((lr.pin, serde_json::to_value(lr).unwrap()), (pin, j));
    }
    for bad in [
        json!(0),
        json!(-1),
        json!("newest"),
        json!(4_294_967_296u64),
    ] {
        assert!(serde_json::from_value::<LibraryRef>(json!({"id": id(1), "pin": bad})).is_err());
    }

    let c = Catalogue::new(vec![fragment(1, 2, hash('b')), fragment(1, 1, hash('a'))]).unwrap();
    let res = |n, pin| c.resolve(&LibraryRef { id: lib_id(n), pin }, Visibility::Global);
    assert_eq!(
        (
            res(1, Pin::Latest).unwrap().version,
            res(1, Pin::Version(1)).unwrap().version
        ),
        (2, 1)
    );
    assert_eq!(
        res(1, Pin::Version(3)).unwrap_err().code,
        LibraryCode::UnknownLibrary
    );
    assert_eq!(
        res(2, Pin::Latest).unwrap_err().code,
        LibraryCode::UnknownLibrary
    );

    let app = glib(
        3,
        1,
        json!({"kind": "application_definition", "source": "catalogue", "vendor": "Example", "matches": [hash('c'), r(1)]}),
    );
    let c = Catalogue::new(vec![
        fragment(1, 1, hash('a')),
        fragment(2, 1, json!({"not": r(1)})),
        app,
    ])
    .unwrap();
    let mut used = BTreeSet::new();
    let out = c
        .expand(
            &tree(json!({"all": [r(2), r(3)]})),
            Visibility::Global,
            &mut used,
        )
        .unwrap();
    assert_eq!(
        out,
        tree(json!({"all": [{"not": hash('a')}, {"any": [hash('c'), hash('a')]}]}))
    );
    assert_eq!(
        used,
        BTreeSet::from([(lib_id(1), 1), (lib_id(2), 1), (lib_id(3), 1)])
    );
}

#[test]
fn sets_inlining_limits_and_performance() {
    let hashes: Vec<String> = (0..30).map(|i| format!("{i:064x}")).collect();
    let mut upper = hashes.clone();
    upper[0] = format!("0X{}", hashes[0].to_uppercase());
    let set = glib(
        1,
        1,
        json!({"kind": "hash_set", "field": "hash.sha256", "hashes": upper}),
    );
    let c = Catalogue::new(vec![set.clone()]).unwrap();
    let Match::Any(ref children) = c
        .expand(&tree(r(1)), Visibility::Global, &mut BTreeSet::new())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(children.len(), 2);
    let Match::Criterion(first) = &children[0] else {
        panic!()
    };
    assert_eq!(
        (first.values.len(), first.values[0].as_str()),
        (25, hashes[0].as_str())
    );
    let idx = set.hash_index().unwrap();
    assert!(
        idx.len() == 30
            && idx.contains(&hashes[5].to_uppercase())
            && !idx.contains(&format!("{:064x}", 99))
    );

    // Large SHA-1 set is rejected when inlined (#368).
    let sha1: Vec<String> = (0..801).map(|i| format!("{i:040x}")).collect();
    let c = Catalogue::new(vec![glib(
        1,
        1,
        json!({"kind": "hash_set", "field": "hash.sha1", "hashes": sha1}),
    )])
    .unwrap();
    let e = exp_err(&c, r(1), Visibility::Global);
    assert_eq!(
        (e.code, e.path.as_str()),
        (LibraryCode::SetTooLarge, "/ref")
    );

    // Large publisher set reached through a doubling chain stays O(1) per ref.
    let pubs: Vec<String> = (0..100_000)
        .map(|i| format!("Publisher {}", i % 900))
        .collect();
    let mut libs = vec![glib(
        1,
        1,
        json!({"kind": "publisher_set", "publishers": pubs}),
    )];
    libs.extend((2..=8).map(|n| fragment(n, 1, json!({"any": [r(n - 1), r(n - 1)]}))));
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let start = std::time::Instant::now();
    let c = Catalogue::new(libs).unwrap();
    for _ in 0..1_000 {
        assert_eq!(
            exp_err(&c, r(8), Visibility::Global).code,
            LibraryCode::SetTooLarge
        );
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn cycles_pinned_versions_depth_and_visibility() {
    let e = Catalogue::new(vec![
        fragment(1, 1, json!({"all": [r(2), hash('a')]})),
        fragment(2, 1, json!({"any": [r(3), hash('a')]})),
        fragment(3, 1, json!({"not": r(1)})),
        fragment(4, 1, r(2)),
        fragment(5, 1, json!({"all": [r(5), hash('a')]})),
    ])
    .unwrap_err();
    let cycles: Vec<&str> = e
        .iter()
        .filter(|e| e.code == LibraryCode::LibraryCycle)
        .map(|e| e.message.as_str())
        .collect();
    assert_eq!(
        cycles,
        [
            "references form a cycle: `Lib 1` v1 -> `Lib 2` v1 -> `Lib 3` v1 -> `Lib 1` v1",
            "references form a cycle: `Lib 5` v1 -> `Lib 5` v1",
        ]
    );

    let c = Catalogue::new(vec![
        fragment(1, 1, hash('a')),
        fragment(1, 2, json!({"all": [{"ref": {"id": id(2)}}, hash('b')]})),
        fragment(2, 1, json!({"ref": {"id": id(1), "pin": 1}})),
    ])
    .unwrap();
    assert_eq!(
        c.expand(&tree(r(1)), Visibility::Global, &mut BTreeSet::new())
            .unwrap(),
        tree(json!({"all": [hash('a'), hash('b')]}))
    );

    let mut chain: Vec<Library> = (1..=9).map(|n| fragment(n, 1, r(n + 1))).collect();
    chain.push(fragment(10, 1, hash('a')));
    assert_codes(
        &Catalogue::new(chain).unwrap_err(),
        &[(LibraryCode::RefTooDeep, "/libraries/0")],
    );

    let mut exp: Vec<Library> = (1..=7)
        .map(|n| fragment(n, 1, json!({"any": [r(n + 1), r(n + 1)]})))
        .collect();
    exp.push(fragment(8, 1, json!({"all": [hash('a'), hash('b')]})));
    let c = Catalogue::new(exp).unwrap();
    assert_eq!(
        exp_err(
            &c,
            json!({"any": [r(1), r(1), r(1), r(1)]}),
            Visibility::Global
        )
        .code,
        LibraryCode::RefTooDeep
    );
}

#[test]
fn references_must_be_visible_and_of_a_tree_kind() {
    let tf = || {
        tlib(
            1,
            1,
            50,
            json!({"kind": "match_fragment", "tree": hash('a')}),
        )
    };
    assert_codes(
        &Catalogue::new(vec![
            tf(),
            fragment(2, 1, r(1)),
            glib(
                3,
                1,
                json!({"kind": "principal_set", "principals": ["S-1-5-32-544"]}),
            ),
            fragment(4, 1, r(3)),
            fragment(5, 1, r(99)),
        ])
        .unwrap_err(),
        &[
            (LibraryCode::NotVisible, "/libraries/1/content/tree/ref"),
            (
                LibraryCode::RefKindNotAllowed,
                "/libraries/3/content/tree/ref",
            ),
            (LibraryCode::UnknownLibrary, "/libraries/4/content/tree/ref"),
        ],
    );
    let c = Catalogue::new(vec![tf()]).unwrap();
    assert!(
        c.expand(
            &tree(r(1)),
            Visibility::Tenant(tenant(50)),
            &mut BTreeSet::new()
        )
        .is_ok()
    );
    assert_eq!(
        exp_err(&c, r(1), Visibility::Tenant(tenant(51))).code,
        LibraryCode::NotVisible
    );
}

#[test]
fn content_metadata_principals_and_categories() {
    assert_codes(
        &Catalogue::new(vec![
            glib(1, 0, json!({"kind": "message_template", "text": "Blocked."})),
            glib(2, 1, json!({"kind": "hash_set", "field": "hash.sha256", "hashes": ["xyz"]})),
            glib(3, 1, json!({"kind": "hash_set", "field": "path.full", "hashes": ["a"]})),
            glib(4, 1, json!({"kind": "publisher_set", "publishers": []})),
            glib(5, 1, json!({"kind": "path_set", "field": "path.full", "operator": "regex", "paths": ["x"]})),
            glib(6, 1, json!({"kind": "principal_set", "principals": ["Administrators"]})),
            glib(7, 1, json!({"kind": "application_definition", "source": "manual", "matches": []})),
            glib(8, 1, json!({"kind": "rule_set", "rule_set": {"id": id(9), "name": "x", "kind": "blocklist"}})),
            glib(10, 1, json!({"kind": "message_template", "text": "a"})),
            glib(10, 1, json!({"kind": "message_template", "text": "b"})),
            glib(10, 2, json!({"kind": "device_set", "devices": ["d1"]})),
        ])
        .unwrap_err(),
        &[
            (LibraryCode::InvalidVersion, "/libraries/0/version"),
            (LibraryCode::InvalidEntry, "/libraries/1/content/hashes/0"),
            (LibraryCode::InvalidEntry, "/libraries/2/content/field"),
            (LibraryCode::InvalidEntry, "/libraries/3/content/publishers"),
            (LibraryCode::InvalidEntry, "/libraries/4/content"),
            (LibraryCode::InvalidEntry, "/libraries/5/content/principals/0"),
            (LibraryCode::InvalidTree, "/libraries/6/content/matches"),
            (LibraryCode::IdMismatch, "/libraries/7/content/rule_set/id"),
            (LibraryCode::InvalidVersion, "/libraries/9/version"),
            (LibraryCode::KindChanged, "/libraries/10/content"),
        ],
    );

    let mut a = glib(
        1,
        1,
        json!({"kind": "message_template", "text": "Blocked \u{202e}here"}),
    );
    a.owner = Some(String::new());
    a.description = Some("bad\u{0}".to_owned());
    a.derived_from = Some(Derivation {
        id: lib_id(9),
        version: 0,
    });
    a.metadata.tags = vec![" spaced".to_owned()];
    let mut b = glib(
        2,
        1,
        json!({"kind": "rule_set", "rule_set": {"id": id(2), "name": "x", "kind": "blocklist", "read_only": true}}),
    );
    b.read_only = false;
    assert_codes(
        &Catalogue::new(vec![a, b]).unwrap_err(),
        &[
            (LibraryCode::InvalidText, "/libraries/0/description"),
            (LibraryCode::InvalidOwner, "/libraries/0/owner"),
            (
                LibraryCode::InvalidVersion,
                "/libraries/0/derived_from/version",
            ),
            (LibraryCode::InvalidText, "/libraries/0/metadata/tags/0"),
            (LibraryCode::InvalidText, "/libraries/0/content/text"),
            (
                LibraryCode::ReadOnlyMismatch,
                "/libraries/1/content/rule_set/read_only",
            ),
        ],
    );

    let p = glib(
        1,
        1,
        json!({"kind": "principal_set", "principals": ["s-1-5-32-544", "S-1-5-32-544", "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0"]}),
    );
    assert_eq!(
        p.content.canonical_entries(),
        ["0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "S-1-5-32-544"]
    );
    let rs = |n, cat: &str| {
        glib(
            n,
            1,
            json!({"kind": "rule_set", "rule_set": {"id": id(n), "name": "x", "kind": "blocklist", "category_path": cat}}),
        )
    };
    let c = Catalogue::new(vec![
        rs(1, "Tools"),
        rs(2, "Tools/Build"),
        rs(3, "Toolsmith"),
    ])
    .unwrap();
    let ids = |cat| {
        c.in_category(cat, Visibility::Global)
            .iter()
            .map(|l| l.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        (ids("Tools"), ids("Tools/Build")),
        (vec![lib_id(1), lib_id(2)], vec![lib_id(2)])
    );
}

#[test]
fn ownership_duplication_unresolved_refs_and_pinned_sets() {
    let act = |p: &str, t: Option<u32>, ta, ia| Actor {
        principal: p.to_owned(),
        tenant: t.map(tenant),
        tenant_admin: ta,
        installation_admin: ia,
    };
    let mut lib = tlib(1, 1, 50, json!({"kind": "message_template", "text": "x"}));
    lib.owner = Some(String::new());
    assert!(!lib.can_edit(&act("", Some(50), false, false)));
    lib.owner = Some("S-1-5-21-1-2-3-1001".to_owned());
    for (p, t, ta, ia, edit, can_use) in [
        ("s-1-5-21-1-2-3-001001", Some(50), false, false, true, true),
        ("not a sid", Some(50), false, false, false, true),
        ("S-1-5-21-1-2-3-1001", Some(50), false, false, true, true),
        ("someone", Some(50), true, false, true, true),
        ("someone", Some(50), false, false, false, true),
        ("S-1-5-21-1-2-3-1001", Some(51), true, false, false, false),
        ("someone", Some(51), false, false, false, false),
    ] {
        let a = act(p, t, ta, ia);
        assert_eq!(
            (lib.can_edit(&a), lib.can_use(&a)),
            (edit, can_use),
            "{p} {t:?}"
        );
    }
    lib.read_only = true;
    assert!(!lib.can_edit(&act("someone", Some(50), true, false)));
    let global = glib(2, 1, json!({"kind": "message_template", "text": "x"}));
    assert!(global.can_use(&act("someone", Some(51), false, false)));
    assert!(!global.can_edit(&act("someone", Some(51), true, false)));
    assert!(global.can_edit(&act("someone", None, false, true)));

    // Duplicating makes an editable copy recording its source.
    let rs = glib(
        1,
        4,
        json!({"kind": "rule_set", "rule_set": {"id": id(1), "name": "Curated", "kind": "blocklist", "read_only": true, "rules": [
            {"id": id(10), "name": "r", "match": hash('a'), "action": {"type": "deny"}}
        ]}}),
    );
    let mut next = 100;
    let copy = rs.duplicate(lib_id(2), tenant(50), "owner".to_owned(), || {
        next += 1;
        RuleId(id(next).parse().unwrap())
    });
    assert_eq!(
        (copy.version, copy.derived_from, copy.realm, copy.read_only),
        (
            1,
            Some(Derivation {
                id: lib_id(1),
                version: 4
            }),
            Realm::Tenant(tenant(50)),
            false
        )
    );
    let LibraryContent::RuleSet { rule_set } = &copy.content else {
        panic!()
    };
    assert_eq!(
        (rule_set.id.0, rule_set.read_only, rule_set.rules[0].id),
        (lib_id(2).0, false, RuleId(id(101).parse().unwrap()))
    );

    // Unresolved ref rejected by policy validation and match compilation.
    let doc = crate::model::PolicyDocument::from_json(&json!({
        "schema_version": "1.0.0",
        "policy": {"id": id(1), "name": "P", "revision": 1, "mode": "enforce", "rule_sets": [id(2)]},
        "rule_sets": [{"id": id(2), "name": "S", "kind": "allowlist", "rules": [
            {"id": id(3), "name": "R", "match": {"all": [hash('a'), r(9)]}, "action": {"type": "allow"}}
        ]}],
    }).to_string()).unwrap();
    let e = doc.validate().unwrap_err();
    assert!(
        e.iter()
            .any(|f| f.code == crate::validate::ErrorCode::UnresolvedRef
                && f.path == "/rule_sets/0/rules/0/match/all/1/ref"),
        "{e:#?}"
    );
    assert_eq!(
        crate::condition::CompiledMatch::compile(&tree(json!({"all": [hash('a'), r(9)]})))
            .unwrap_err(),
        [crate::condition::TreeError::UnresolvedRef {
            pointer: "/all/1/ref".to_owned()
        }]
    );

    // Large SHA-256 set becomes a pinned set criterion (#368); set criteria are pinned & checked.
    let hashes: Vec<String> = (0..801).map(|i| format!("{i:064x}")).collect();
    let set = |v| {
        glib(
            1,
            v,
            json!({"kind": "hash_set", "field": "hash.sha256", "hashes": hashes}),
        )
    };
    let c = Catalogue::new(vec![set(1), set(2)]).unwrap();
    let mut used = BTreeSet::new();
    let Match::Criterion(ref crit) = c
        .expand(&tree(r(1)), Visibility::Global, &mut used)
        .unwrap()
    else {
        panic!()
    };
    let pinned = crit.set.unwrap();
    assert_eq!(
        (
            crit.field,
            crit.operator,
            crit.values.is_empty(),
            pinned.pin
        ),
        (Field::HashSha256, Operator::MemberOf, true, Pin::Version(2))
    );
    assert!(used.contains(&(pinned.id, 2)));
    assert_eq!(
        c.get(pinned.id, 2)
            .unwrap()
            .hash_digests(Field::HashSha256)
            .unwrap()
            .len(),
        801
    );
    assert!(
        c.get(pinned.id, 2)
            .unwrap()
            .hash_digests(Field::HashAuthenticodeSha256)
            .is_none()
    );

    let small: Vec<String> = (0..3).map(|i| format!("{i:064x}")).collect();
    let c = Catalogue::new(vec![
        glib(
            1,
            4,
            json!({"kind": "hash_set", "field": "hash.sha256", "hashes": small}),
        ),
        glib(
            2,
            1,
            json!({"kind": "publisher_set", "publishers": ["Example"]}),
        ),
    ])
    .unwrap();
    let crit_on = |field, n| {
        Match::Criterion(Criterion::in_hash_set(
            field,
            LibraryRef {
                id: lib_id(n),
                pin: Pin::Latest,
            },
            true,
        ))
    };
    let mut used = BTreeSet::new();
    let Match::Criterion(ref crit) = c
        .expand(
            &crit_on(Field::HashSha256, 1),
            Visibility::Global,
            &mut used,
        )
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (
            crit.set.unwrap().pin,
            crit.operator,
            used.len(),
            refs_in(&crit_on(Field::HashSha256, 1)).len()
        ),
        (Pin::Version(4), Operator::NotMemberOf, 1, 1)
    );
    for (m, code) in [
        (
            crit_on(Field::HashAuthenticodeSha256, 1),
            LibraryCode::RefKindNotAllowed,
        ),
        (
            crit_on(Field::HashSha256, 2),
            LibraryCode::RefKindNotAllowed,
        ),
        (crit_on(Field::HashSha256, 3), LibraryCode::UnknownLibrary),
    ] {
        let e = c
            .expand(&m, Visibility::Global, &mut BTreeSet::new())
            .unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (code, "/criterion/set"), "{m:?}");
    }
}
