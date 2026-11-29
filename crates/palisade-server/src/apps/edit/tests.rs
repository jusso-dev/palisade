use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha, uuid};
use crate::apps::grouping::group;

const PF: &str = r"C:\Program Files";

/// Alpha: program 1 and library 2 (version 1.0), program 5 and library 6
/// (version 2.0, under a `v2` folder); Beta: program 3 and library 4.
fn setup() -> (Evidence, Vec<Application>) {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .product("O", "Alpha", "1.0.0.0")
                .name("alpha.exe"),
            &format!(r"{PF}\Alpha\alpha.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "dll")
                .product("O", "Alpha", "1.0.0.0")
                .name("core.dll"),
            &format!(r"{PF}\Alpha\core.dll"),
            &[1],
        )
        .file(
            &Rec::pe(sha(5), "exe")
                .product("O", "Alpha", "2.0.0.0")
                .name("alpha.exe"),
            &format!(r"{PF}\Alpha\v2\alpha.exe"),
            &[2],
        )
        .file(
            &Rec::pe(sha(6), "dll")
                .product("O", "Alpha", "2.0.0.0")
                .name("new.dll"),
            &format!(r"{PF}\Alpha\v2\new.dll"),
            &[2],
        )
        .file(
            &Rec::pe(sha(3), "exe")
                .product("O", "Beta", "1.0")
                .name("beta.exe"),
            &format!(r"{PF}\Beta\beta.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(4), "dll").name("beta.dll"),
            &format!(r"{PF}\Beta\beta.dll"),
            &[1],
        )
        .runs(sha(1), 1, 10)
        .runs(sha(3), 1, 10)
        .loads(sha(7), sha(1), 1, 9)
        .loads(sha(8), sha(1), 1, 2)
        .build();
    let apps = group(&ev, &[], &mut ids()).applications;
    (ev, apps)
}

fn take(apps: &[Application], s: Sha256Hex) -> Application {
    apps.iter()
        .find(|a| a.member(&s).is_some())
        .unwrap()
        .clone()
}

#[test]
fn merge_dedupes_pins_and_keeps_both_keys() {
    let (ev, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    let mut beta = take(&apps, sha(3));
    // Both claim file 4, at different confidences.
    alpha.members.push(Member {
        sha256: sha(4),
        role: Role::Dll,
        confidence: 10,
        version: None,
        pinned: false,
    });
    beta.excluded.push(sha(9));
    let rec = merge(&mut alpha, &beta, &ev, "admin", at(1)).unwrap();
    assert_eq!(alpha.members.len(), 6, "four plus two, file 4 once");
    assert!(
        alpha
            .members
            .iter()
            .all(|m| m.pinned && m.confidence == 100)
    );
    assert!(alpha.keys.iter().any(|k| k.contains("beta")));
    assert!(alpha.keys.iter().any(|k| k.contains("alpha")));
    assert_eq!(alpha.excluded, [sha(9)]);
    assert_eq!(alpha.source, Source::Manual);
    assert_eq!((rec.action, rec.actor.as_str()), ("merge", "admin"));
    assert_eq!(rec.applications, [alpha.id, beta.id]);
    assert_eq!(
        merge(&mut alpha.clone(), &alpha, &ev, "admin", at(1)),
        Err(EditError::SameApplication)
    );
}

#[test]
fn split_by_version_and_by_folder() {
    let (ev, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    let (v2, rec) = split(
        &mut alpha,
        &SplitBy::VersionPrefix("2.".into()),
        uuid(77),
        "Alpha 2",
        &ev,
        "admin",
        at(1),
    )
    .unwrap();
    let ids = |a: &Application| a.members.iter().map(|m| m.sha256).collect::<BTreeSet<_>>();
    assert_eq!(ids(&v2), [sha(5), sha(6)].into());
    assert_eq!(ids(&alpha), [sha(1), sha(2)].into());
    assert!(v2.custom_name && v2.keys.is_empty() && v2.source == Source::Manual);
    assert!(v2.members.iter().chain(&alpha.members).all(|m| m.pinned));
    assert_eq!(rec.files.len(), 2);

    let (_, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    let (v2, _) = split(
        &mut alpha,
        &SplitBy::Folder(r"C:\Program Files\Alpha\V2\".into()),
        uuid(78),
        "Alpha 2",
        &ev,
        "admin",
        at(1),
    )
    .unwrap();
    assert_eq!(
        ids(&v2),
        [sha(5), sha(6)].into(),
        "case and trailing separator ignored"
    );
}

#[test]
fn split_refuses_all_none_strangers_and_bad_names() {
    let (ev, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    let mut go = |by: SplitBy, name: &str| {
        split(&mut alpha, &by, uuid(79), name, &ev, "admin", at(1)).map(|_| ())
    };
    assert_eq!(
        go(SplitBy::VersionPrefix("9.".into()), "X"),
        Err(EditError::WouldEmpty(take(&apps, sha(1)).id))
    );
    assert!(matches!(
        go(SplitBy::VersionPrefix(String::new()), "X"),
        Err(EditError::WouldEmpty(_))
    ));
    assert_eq!(
        go(SplitBy::Files(vec![sha(3)]), "X"),
        Err(EditError::NotAMember(sha(3)))
    );
    assert!(matches!(
        go(SplitBy::Files(vec![sha(2)]), " "),
        Err(EditError::Name(_))
    ));
    assert!(matches!(
        go(SplitBy::Files(vec![sha(2)]), &"x".repeat(201)),
        Err(EditError::Name(_))
    ));
    assert!(matches!(
        go(SplitBy::Files(vec![sha(2)]), "a\nb"),
        Err(EditError::Name(_))
    ));
}

#[test]
fn moved_files_stay_moved_after_regrouping() {
    let (ev, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    let mut beta = take(&apps, sha(3));
    let rec = move_members(&mut alpha, &mut beta, &[sha(2)], &ev, "admin", at(1)).unwrap();
    assert_eq!(rec.files, [sha(2)]);
    assert!(beta.member(&sha(2)).is_some_and(|m| m.pinned));
    assert!(alpha.member(&sha(2)).is_none() && alpha.excluded.contains(&sha(2)));
    let again = group(&ev, &[alpha.clone(), beta.clone()], &mut ids());
    assert_eq!(take(&again.applications, sha(2)).id, beta.id);
    assert_eq!(
        move_members(&mut alpha, &mut beta, &[sha(4)], &ev, "admin", at(1)),
        Err(EditError::NotAMember(sha(4)))
    );
    let mut same = alpha.clone();
    assert_eq!(
        move_members(&mut alpha, &mut same, &[sha(1)], &ev, "admin", at(1)),
        Err(EditError::SameApplication)
    );
}

#[test]
fn confirm_remove_and_rename() {
    let (ev, apps) = setup();
    let mut beta = take(&apps, sha(3));
    beta.excluded.push(sha(6));
    let rec = confirm(&mut beta, sha(6), &ev, "admin", at(1));
    assert_eq!(rec.action, "confirm");
    let m = beta.member(&sha(6)).unwrap();
    assert!(m.pinned && m.confidence == 100 && m.role == Role::Dll);
    assert_eq!(m.version.as_deref(), Some("2.0.0.0"));
    assert!(beta.excluded.is_empty());

    remove_member(&mut beta, sha(6), &ev, "admin", at(1)).unwrap();
    assert!(beta.member(&sha(6)).is_none() && beta.excluded == [sha(6)]);
    assert_eq!(
        remove_member(&mut beta, sha(6), &ev, "admin", at(1)),
        Err(EditError::NotAMember(sha(6)))
    );
    remove_member(&mut beta, sha(4), &ev, "admin", at(1)).unwrap();
    assert_eq!(
        remove_member(&mut beta, sha(3), &ev, "admin", at(1)),
        Err(EditError::WouldEmpty(beta.id))
    );

    let rec = rename(&mut beta, "  Beta Tool  ", "admin", at(1)).unwrap();
    assert_eq!(beta.name, "Beta Tool");
    assert!(beta.custom_name && rec.detail.contains("Beta Tool"));
    assert!(rename(&mut beta, "", "admin", at(1)).is_err());
    let again = group(&ev, &[beta.clone()], &mut ids());
    assert_eq!(take(&again.applications, sha(3)).name, "Beta Tool");
}

#[test]
fn versions_show_what_each_adds_and_removes() {
    let (ev, apps) = setup();
    let alpha = take(&apps, sha(1));
    let v = versions(&alpha, &ev);
    assert_eq!(v.len(), 2);
    assert_eq!(v[0].version.as_deref(), Some("1.0.0.0"));
    assert!(v[0].added.is_empty(), "the first version is the baseline");
    assert_eq!(v[1].version.as_deref(), Some("2.0.0.0"));
    assert_eq!(v[1].added, ["new.dll"]);
    assert_eq!(v[1].removed, ["core.dll"]);
    assert_eq!(v[1].members, [sha(5), sha(6)]);
}

#[test]
fn versions_with_the_same_number_are_one_and_unversioned_files_are_apart() {
    let (ev, apps) = setup();
    let mut alpha = take(&apps, sha(1));
    alpha.members[0].version = Some("1.0".into());
    alpha.members.push(Member {
        sha256: sha(9),
        role: Role::Dll,
        confidence: 100,
        version: None,
        pinned: true,
    });
    let v = versions(&alpha, &ev);
    assert_eq!(v.len(), 3);
    assert_eq!(v[0].version, None);
    assert_eq!(v[0].members, [sha(9)]);
    assert_eq!(v[1].members.len(), 2, "1.0 and 1.0.0.0 are one version");
}

#[test]
fn missing_dependencies_are_found_and_shared_ones_named() {
    let (ev, apps) = setup();
    let alpha = take(&apps, sha(1));
    let shared = Application {
        id: uuid(500),
        shared_component: true,
        members: vec![Member {
            sha256: sha(8),
            role: Role::Dll,
            confidence: 100,
            version: None,
            pinned: false,
        }],
        ..alpha.clone()
    };
    let all = [alpha.clone(), shared];
    let d = missing_dependencies(&alpha, &all, &ev);
    assert_eq!(d.len(), 2);
    assert_eq!(
        (d[0].sha256, d[0].loads, d[0].ratio_percent),
        (sha(7), 9, 90)
    );
    assert!(is_consistent(&d[0]));
    assert_eq!(d[0].shared_component, None);
    assert_eq!(
        (d[1].sha256, d[1].shared_component),
        (sha(8), Some(uuid(500)))
    );
    assert!(!is_consistent(&d[1]));
    // A dependency added is no longer missing.
    let mut alpha = alpha;
    confirm(&mut alpha, sha(7), &ev, "admin", at(1));
    assert!(
        missing_dependencies(&alpha, &all, &ev)
            .iter()
            .all(|x| x.sha256 != sha(7))
    );
    // Beta's program loads nothing.
    assert!(missing_dependencies(&take(&apps, sha(3)), &all, &ev).is_empty());
}

#[test]
fn edit_errors_read_well() {
    for (e, want) in [
        (EditError::UnknownApplication(uuid(1)), "no application"),
        (EditError::NotAMember(sha(1)), "not a member"),
        (EditError::WouldEmpty(uuid(1)), "empty"),
        (EditError::SameApplication, "itself"),
        (EditError::Name("bad".into()), "bad"),
    ] {
        assert!(e.to_string().contains(want), "{e}");
    }
}
