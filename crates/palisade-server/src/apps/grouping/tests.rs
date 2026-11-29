use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha};

const PF: &str = r"C:\Program Files";

fn app_of(g: &Grouping, s: Sha256Hex) -> Option<&Application> {
    g.applications.iter().find(|a| a.member(&s).is_some())
}

fn same_app(g: &Grouping, a: Sha256Hex, b: Sha256Hex) -> bool {
    match (app_of(g, a), app_of(g, b)) {
        (Some(x), Some(y)) => x.id == y.id,
        _ => false,
    }
}

/// Two unrelated unsigned products, each a program and a library under
/// its own install root, with no events.
fn two_products() -> Evidence {
    Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .product("Org A", "Alpha", "1.0.0.0")
                .name("alpha.exe"),
            &format!(r"{PF}\Alpha\alpha.exe"),
            &[1, 2],
        )
        .file(
            &Rec::pe(sha(2), "dll").name("alpha.dll"),
            &format!(r"{PF}\Alpha\bin\alpha.dll"),
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "exe")
                .product("Org B", "Beta", "2.0.0.0")
                .name("beta.exe"),
            r"C:\Program Files (x86)\Beta\beta.exe",
            &[1],
        )
        .file(
            &Rec::pe(sha(4), "dll").name("beta.dll"),
            r"D:\Program Files\Beta\beta.dll",
            &[2],
        )
        .build()
}

#[test]
fn files_under_one_install_root_form_one_application() {
    let g = group(&two_products(), &[], &mut ids());
    assert_eq!(g.applications.len(), 2);
    assert!(same_app(&g, sha(1), sha(2)));
    assert!(
        same_app(&g, sha(3), sha(4)),
        "drive and (x86) do not matter"
    );
    assert!(!same_app(&g, sha(1), sha(3)));
    let alpha = app_of(&g, sha(1)).unwrap();
    assert_eq!(alpha.name, "Alpha");
    assert_eq!(alpha.vendor.as_deref(), Some("Org A"), "company, unsigned");
    assert_eq!(alpha.main_exe().map(|m| m.sha256), Some(sha(1)));
    assert_eq!(alpha.member(&sha(2)).unwrap().role, Role::Dll);
    assert_eq!(alpha.confidence, 90, "an install root scores 0.9");
    assert_eq!(alpha.source, Source::Heuristic);
    assert_eq!(alpha.device_count, 2);
    assert_eq!(alpha.install_locations, [r"c:\program files\alpha"]);
    assert_eq!(
        alpha.version_range,
        Some(("1.0.0.0".into(), "1.0.0.0".into()))
    );
    assert!(alpha.keys.contains(&r"root:programfiles\alpha".to_owned()));
    assert!(g.suggestions.is_empty() && g.ungrouped.is_empty() && g.held.is_empty());
}

#[test]
fn a_vendor_folder_is_split_by_product() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").product("V", "One", "1.0"),
            &format!(r"{PF}\Vendor\One\one.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "exe").product("V", "Two", "1.0"),
            &format!(r"{PF}\Vendor\Two\two.exe"),
            &[1],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(!same_app(&g, sha(1), sha(2)));
    assert_eq!(g.applications.len(), 2);
}

#[test]
fn per_user_installs_group_across_users() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe"),
            r"C:\Users\alice\AppData\Local\Programs\Tool\tool.exe",
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "dll"),
            r"C:\Users\bob\AppData\Local\Programs\Tool\lib\x.dll",
            &[2],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(same_app(&g, sha(1), sha(2)));
    assert_eq!(
        app_of(&g, sha(1)).unwrap().name,
        "tool",
        "named after the folder"
    );
}

#[test]
fn signer_and_product_join_files_wherever_they_are() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "3.1"),
            r"C:\Tools\suite.exe",
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "exe").signed("Vendor", "Suite"),
            r"C:\Other\helper.exe",
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "exe").signed("Vendor", "Different"),
            r"C:\Other\other.exe",
            &[1],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(same_app(&g, sha(1), sha(2)));
    assert!(
        !same_app(&g, sha(1), sha(3)),
        "another product, another application"
    );
    let a = app_of(&g, sha(1)).unwrap();
    assert_eq!(a.publishers, ["Vendor"]);
    assert_eq!(a.vendor.as_deref(), Some("Vendor"));
    assert_eq!(a.confidence, 80);
}

#[test]
fn installer_codes_and_package_names_are_the_strongest_signals() {
    let ev = Ev::default()
        .file(
            &Rec::kind(sha(1), "msi").msi("{P1}", "{U1}"),
            r"C:\Installers\a-1.msi",
            &[1],
        )
        .file(
            &Rec::kind(sha(2), "msi").msi("{P2}", "{u1}"),
            r"C:\Installers\a-2.msi",
            &[1],
        )
        .file(
            &Rec::kind(sha(3), "msix").pfn("App_abc", false),
            r"C:\x\a.msix",
            &[1],
        )
        .file(
            &Rec::kind(sha(4), "msix").pfn("app_ABC", false),
            r"C:\y\b.msix",
            &[1],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(
        same_app(&g, sha(1), sha(2)),
        "the same UpgradeCode, any case"
    );
    assert!(
        same_app(&g, sha(3), sha(4)),
        "the same family name, any case"
    );
    assert!(!same_app(&g, sha(1), sha(3)));
    let msi = app_of(&g, sha(1)).unwrap();
    assert_eq!(msi.confidence, 100);
    assert_eq!(msi.product_codes, ["{P1}", "{P2}", "{U1}", "{u1}"]);
    assert_eq!(msi.member(&sha(1)).unwrap().role, Role::Installer);
    assert_eq!(app_of(&g, sha(3)).unwrap().pfns, ["App_abc", "app_ABC"]);
}

#[test]
fn a_library_joins_the_program_that_consistently_loads_it() {
    let host = Rec::pe(sha(1), "exe").product("Org", "Host", "1.0");
    let ev = Ev::default()
        .file(&host, &format!(r"{PF}\Host\host.exe"), &[1])
        .file(
            &Rec::pe(sha(2), "dll"),
            r"C:\ProgramData\Host\plugin.dll",
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "dll"),
            r"C:\ProgramData\Other\rare.dll",
            &[1],
        )
        .runs(sha(1), 1, 10)
        .loads(sha(2), sha(1), 1, 8)
        .loads(sha(3), sha(1), 1, 7)
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(same_app(&g, sha(1), sha(2)), "80% of runs");
    let a = app_of(&g, sha(1)).unwrap();
    assert_eq!(a.member(&sha(2)).unwrap().confidence, 80);
    assert!(app_of(&g, sha(3)).is_none(), "70% is not consistent");
    assert!(g.ungrouped.contains(&sha(3)));
    assert_eq!(a.last_active, Some(at(9)));
    assert_eq!(a.user_count, 1);
}

#[test]
fn a_library_many_applications_load_is_a_shared_component() {
    let mut ev = Ev::default().file(
        &Rec::pe(sha(9), "dll").signed("Runtime Vendor", "Runtime"),
        r"C:\Windows\System32\rt.dll",
        &[1],
    );
    for (n, name) in [(1u8, "A"), (2, "B"), (3, "C")] {
        ev = ev
            .file(
                &Rec::pe(sha(n), "exe").product("Org", name, "1.0"),
                &format!(r"{PF}\{name}\{name}.exe"),
                &[1],
            )
            .runs(sha(n), 1, 5)
            .loads(sha(9), sha(n), 1, 5);
    }
    // Another library of the same runtime, loaded by one program only.
    ev = ev
        .file(
            &Rec::pe(sha(8), "dll").signed("Runtime Vendor", "Runtime"),
            r"C:\Windows\System32\rt2.dll",
            &[1],
        )
        .loads(sha(8), sha(1), 1, 5);
    let g = group(&ev.build(), &[], &mut ids());
    assert!(
        !same_app(&g, sha(1), sha(2)),
        "the runtime does not glue apps together"
    );
    assert!(!same_app(&g, sha(1), sha(9)));
    let rt = app_of(&g, sha(9)).unwrap();
    assert!(rt.shared_component);
    assert_eq!(rt.name, "Runtime");
    // Another file of the same signer and product belongs to the same
    // shared component, even though only one program loads it.
    assert!(same_app(&g, sha(8), sha(9)));
    assert!(!same_app(&g, sha(8), sha(1)));
}

#[test]
fn a_file_installed_under_two_roots_is_shared() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").product("O", "A", "1"),
            &format!(r"{PF}\A\a.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "exe").product("O", "B", "1"),
            &format!(r"{PF}\B\b.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "dll"),
            &format!(r"{PF}\A\common.dll"),
            &[1],
        )
        .file(
            &Rec::pe(sha(3), "dll"),
            &format!(r"{PF}\B\common.dll"),
            &[2],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(!same_app(&g, sha(1), sha(2)));
    assert!(
        app_of(&g, sha(3)).is_none(),
        "an unsigned shared file has no group key"
    );
    assert!(g.ungrouped.contains(&sha(3)));
}

#[test]
fn framework_packages_are_shared_components() {
    let ev = Ev::default()
        .file(
            &Rec::kind(sha(1), "msix").pfn("Runtime_x", true),
            r"C:\a\rt.msix",
            &[1],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert!(app_of(&g, sha(1)).unwrap().shared_component);
}

#[test]
fn a_masquerading_file_is_held_not_grouped() {
    let ev = Ev::default()
        .file(&Rec::pe(sha(1), "exe"), &format!(r"{PF}\A\a.exe"), &[1])
        .file(
            &Rec::pe(sha(2), "exe").masquerade(60),
            &format!(r"{PF}\A\b.exe"),
            &[1],
        )
        .build();
    let g = group(&ev, &[], &mut ids());
    assert_eq!(g.held, [sha(2)]);
    assert!(app_of(&g, sha(2)).is_none());
    assert!(app_of(&g, sha(1)).is_some());
}

#[test]
fn non_executable_and_empty_files_are_ignored() {
    let mut empty = Rec::pe(sha(2), "exe").map().clone();
    empty["hashes"]["value"]["empty"] = serde_json::json!(true);
    let mut ev = Ev::default()
        .file(
            &Rec::kind(sha(1), "text"),
            &format!(r"{PF}\A\readme.txt"),
            &[1],
        )
        .build();
    ev.files.insert(sha(2), FileFacts::from_map(&empty));
    let g = group(&ev, &[], &mut ids());
    assert!(g.applications.is_empty() && g.ungrouped.is_empty());
}

#[test]
fn weak_signals_only_suggest() {
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe").product("Org", "Tool", "1.0"),
            &format!(r"{PF}\Tool\tool.exe"),
            &[1],
        )
        .file(
            &Rec::pe(sha(2), "exe").product("Org", "Tool", "1.0"),
            r"C:\Scratch\tool-copy.exe",
            &[1],
        )
        .file(&Rec::pe(sha(3), "exe"), r"C:\Windows\Temp\x.exe", &[1])
        .build();
    let g = group(&ev, &[], &mut ids());
    let tool = app_of(&g, sha(1)).unwrap();
    assert!(
        app_of(&g, sha(2)).is_none(),
        "a company name alone never groups"
    );
    assert_eq!(g.suggestions.len(), 1);
    let s = &g.suggestions[0];
    assert_eq!(
        (s.sha256, s.application, s.confidence),
        (sha(2), tool.id, 40)
    );
    assert!(s.reason.contains("unsigned"));
    assert!(s.confidence < MEMBERSHIP_THRESHOLD);
    assert_eq!(g.ungrouped, [sha(2), sha(3)]);
}

#[test]
fn regrouping_keeps_ids_names_and_manual_edits() {
    let ev = two_products();
    let first = group(&ev, &[], &mut ids());
    let mut existing = first.applications.clone();
    let alpha_id = app_of(&first, sha(1)).unwrap().id;
    // An administrator renames Alpha, pins a file from Beta into it and
    // excludes Alpha's library.
    let alpha = existing.iter_mut().find(|a| a.id == alpha_id).unwrap();
    alpha.name = "Alpha (renamed)".into();
    alpha.custom_name = true;
    alpha.members.retain(|m| m.sha256 != sha(2));
    alpha.excluded.push(sha(2));
    alpha.members.push(Member {
        sha256: sha(4),
        role: Role::Dll,
        confidence: 100,
        version: None,
        pinned: true,
    });
    let beta = existing.iter_mut().find(|a| a.id != alpha_id).unwrap();
    beta.members.retain(|m| m.sha256 != sha(4));

    let again = group(&ev, &existing, &mut ids());
    let alpha = again
        .applications
        .iter()
        .find(|a| a.id == alpha_id)
        .unwrap();
    assert_eq!(alpha.name, "Alpha (renamed)");
    assert!(
        alpha.member(&sha(4)).is_some_and(|m| m.pinned),
        "the pin holds"
    );
    assert!(alpha.member(&sha(2)).is_none(), "the exclusion holds");
    assert!(again.ungrouped.contains(&sha(2)));
    let beta = app_of(&again, sha(3)).unwrap();
    assert!(beta.member(&sha(4)).is_none());
    assert_eq!(again.applications.len(), 2, "no new application");
    assert!(again.removed.is_empty());
    // Grouping is deterministic.
    assert_eq!(again, group(&ev, &existing, &mut ids()));
}

#[test]
fn an_application_whose_files_are_gone_is_removed_unless_manual() {
    let first = group(&two_products(), &[], &mut ids());
    let only_alpha = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe"),
            &format!(r"{PF}\Alpha\alpha.exe"),
            &[1],
        )
        .build();
    let mut existing = first.applications.clone();
    let beta_id = app_of(&first, sha(3)).unwrap().id;
    let g = group(&only_alpha, &existing, &mut ids());
    assert_eq!(g.removed, [beta_id]);
    // A manual application is kept even when the heuristics find nothing.
    for a in &mut existing {
        if a.id == beta_id {
            a.source = Source::Manual;
            a.members.clear();
        }
    }
    let g = group(&only_alpha, &existing, &mut ids());
    assert!(g.removed.is_empty());
    assert!(g.applications.iter().any(|a| a.id == beta_id));
}

#[test]
fn install_roots_are_recognised() {
    assert_eq!(
        install_root(r"C:\Program Files\A\B\c.exe"),
        Some((r"programfiles\a".into(), Some(r"programfiles\a\b".into())))
    );
    assert_eq!(
        install_root(r"\\?\C:\Program Files (x86)\A\c.exe"),
        Some((r"programfiles\a".into(), None))
    );
    assert_eq!(
        install_root(r"C:\Program Files\c.exe"),
        None,
        "no product folder"
    );
    assert_eq!(install_root(r"C:\Tools\c.exe"), None);
    assert_eq!(weak_folder(r"C:\Windows\System32\a.dll"), None);
    assert_eq!(weak_folder(r"C:\Tools\a.dll").as_deref(), Some(r"\tools"));
}

#[test]
fn status_flags_follow_activity() {
    let mut a = group(&two_products(), &[], &mut ids()).applications[0].clone();
    let day = 86_400;
    a.first_seen = Some(at(0));
    a.last_seen = Some(at(0));
    a.last_active = None;
    let s = a.status(at(2 * day));
    assert!(s.new_this_week && !s.active_30d && !s.historical_only);
    a.last_active = Some(at(day));
    assert!(a.status(at(2 * day)).active_30d);
    let s = a.status(at(40 * day));
    assert!(!s.new_this_week && !s.active_30d && s.historical_only);
}

/// A labelled synthetic dataset (#72 test plan): every executable's true
/// application, with the signals real installs leave. Grouping must put at
/// least 90% of executables in their true application (the acceptance
/// bar), and never join two true applications.
#[test]
fn a_labelled_dataset_is_grouped_correctly() {
    type Make = fn(Sha256Hex) -> Rec;
    let spec: Vec<(&str, Make, String)> = vec![
        // Signed suite under one root.
        (
            "office",
            |s| Rec::pe(s, "exe").signed("Vendor One", "Suite One"),
            format!(r"{PF}\Office Suite\main.exe"),
        ),
        (
            "office",
            |s| Rec::pe(s, "dll").signed("Vendor One", "Suite One"),
            format!(r"{PF}\Office Suite\core.dll"),
        ),
        // Signed reader with helpers outside its root.
        (
            "pdf",
            |s| Rec::pe(s, "exe").signed("Vendor Two", "Reader"),
            format!(r"{PF}\Reader\reader.exe"),
        ),
        (
            "pdf",
            |s| Rec::pe(s, "dll").signed("Vendor Two", "Reader"),
            r"C:\ProgramData\Reader\plugin.dll".into(),
        ),
        (
            "pdf",
            |s| Rec::pe(s, "exe").signed("Vendor Two", "Reader"),
            r"C:\ProgramData\Reader\updater.exe".into(),
        ),
        // Unsigned line-of-business tool under one root.
        (
            "lob",
            |s| Rec::pe(s, "exe").product("Org", "Lob", "1.0"),
            format!(r"{PF}\Lob\lob.exe"),
        ),
        ("lob", |s| Rec::pe(s, "dll"), format!(r"{PF}\Lob\lib\a.dll")),
        ("lob", |s| Rec::pe(s, "dll"), format!(r"{PF}\Lob\lib\b.dll")),
        // Per-user tool.
        (
            "dev",
            |s| Rec::pe(s, "exe"),
            r"C:\Users\ann\AppData\Local\Programs\Dev\dev.exe".into(),
        ),
        (
            "dev",
            |s| Rec::pe(s, "dll"),
            r"C:\Users\ann\AppData\Local\Programs\Dev\dev.dll".into(),
        ),
        // Installer packages of one product.
        (
            "msi",
            |s| Rec::kind(s, "msi").msi("{A1}", "{UP}"),
            r"C:\Setup\x-1.msi".into(),
        ),
        (
            "msi",
            |s| Rec::kind(s, "msi").msi("{A2}", "{UP}"),
            r"C:\Setup\x-2.msi".into(),
        ),
        // A vendor folder with two products.
        (
            "v1",
            |s| Rec::pe(s, "exe").product("V", "One", "1"),
            format!(r"{PF}\Vendor\One\one.exe"),
        ),
        (
            "v1",
            |s| Rec::pe(s, "dll").product("V", "One", "1"),
            format!(r"{PF}\Vendor\One\one.dll"),
        ),
        (
            "v2",
            |s| Rec::pe(s, "exe").product("V", "Two", "1"),
            format!(r"{PF}\Vendor\Two\two.exe"),
        ),
    ];
    let rows: Vec<(u8, &str, Rec, String)> = spec
        .into_iter()
        .enumerate()
        .map(|(i, (label, make, path))| {
            let n = u8::try_from(i + 1).unwrap();
            (n, label, make(sha(n)), path)
        })
        .collect();

    let mut ev = Ev::default();
    for (_, _, rec, path) in &rows {
        ev = ev.file(rec, path, &[1, 2]);
    }
    let g = group(&ev.build(), &[], &mut ids());

    // For each true application, the grouped application most of its
    // files landed in; an executable is correct if it is there.
    let labels: BTreeSet<&str> = rows.iter().map(|r| r.1).collect();
    let mut correct = 0;
    let mut claimed: BTreeMap<Uuid7, &str> = BTreeMap::new();
    for label in &labels {
        let files: Vec<Sha256Hex> = rows
            .iter()
            .filter(|r| r.1 == *label)
            .map(|r| sha(r.0))
            .collect();
        let mut votes: BTreeMap<Uuid7, usize> = BTreeMap::new();
        for f in &files {
            if let Some(a) = app_of(&g, *f) {
                *votes.entry(a.id).or_default() += 1;
            }
        }
        let Some((&best, &hits)) = votes.iter().max_by_key(|(_, v)| **v) else {
            continue;
        };
        assert!(
            claimed.insert(best, label).is_none(),
            "two true applications were joined: {label} and {}",
            claimed[&best]
        );
        correct += hits;
    }
    let recall = correct * 100 / rows.len();
    assert!(
        recall >= 90,
        "grouped {correct} of {} correctly ({recall}%)",
        rows.len()
    );
}
