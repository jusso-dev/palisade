#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use palisade_core::path::VolumeMap;
use serde_json::json;

use super::*;
use crate::facts::{SignatureSource, SignerFact};
use crate::model::LearningScope;
use crate::unknown::VolumeKind;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const USER: &str = "S-1-5-21-1-2-3-1001";
const FIXED: Option<VolumeKind> = Some(VolumeKind::Fixed);

fn vars() -> PathVariables {
    [
        (PathVariable::Windir, &["C:\\Windows"][..]),
        (PathVariable::System32, &["C:\\Windows\\System32"]),
        (
            PathVariable::ProgramFiles,
            &["C:\\Program Files", "C:\\Program Files (x86)"],
        ),
        (PathVariable::ProgramData, &["C:\\ProgramData"]),
        (PathVariable::UserProfile, &["C:\\Users\\u"]),
        (PathVariable::AppData, &["C:\\Users\\u\\AppData\\Roaming"]),
        (
            PathVariable::LocalAppData,
            &["C:\\Users\\u\\AppData\\Local"],
        ),
        (PathVariable::Temp, &["C:\\Users\\u\\AppData\\Local\\Temp"]),
        (PathVariable::Public, &["C:\\Users\\Public"]),
    ]
    .into_iter()
    .fold(PathVariables::new(), |v, (k, vals)| v.with(k, vals))
}

fn fact(path: &str, volume: Option<VolumeKind>, writable: Option<bool>) -> ObjectFacts {
    let mut f = ObjectFacts::new();
    let mut p = PathFact::new(path, &VolumeMap::new());
    p.volume = volume;
    p.user_writable = writable;
    f.path = Some(p);
    f.set(Field::HashSha256, SHA);
    f
}

fn fx(path: &str, writable: Option<bool>) -> ObjectFacts {
    fact(path, FIXED, writable)
}

fn cand<'a>(
    facts: &'a ObjectFacts,
    variables: &'a PathVariables,
    ancestors: Option<&'a [String]>,
) -> Candidate<'a> {
    Candidate {
        object_type: ObjectType::Executable,
        facts,
        variables,
        user_sid: Some(USER),
        ancestors,
        written_by_window_process: false,
        catalogue_match: false,
    }
}

fn scope(v: serde_json::Value) -> CompiledScope {
    CompiledScope::compile(&serde_json::from_value::<LearningScope>(v).unwrap()).unwrap()
}

#[test]
fn locations_variables_and_location_classes() {
    use crate::model::LocationClass as C;
    use Denied as D;
    use Location as L;
    let (s, v) = (CompiledScope::default(), vars());
    for (path, volume, writable, want) in [
        (
            "C:\\Program Files\\Vendor\\app.exe",
            FIXED,
            Some(false),
            L::Protected,
        ),
        (
            "C:\\Program Files (x86)\\V\\a.dll",
            FIXED,
            Some(false),
            L::Protected,
        ),
        (
            "C:\\Windows\\System32\\x.exe",
            FIXED,
            Some(false),
            L::Protected,
        ),
        (
            "C:\\Windows\\Tasks\\x.exe",
            FIXED,
            Some(true),
            L::ProtectedWritable,
        ),
        (
            "C:\\Program Files\\V\\a.exe",
            FIXED,
            None,
            L::ProtectedWritable,
        ),
        (
            "C:\\Windows\\Temp\\x.exe",
            FIXED,
            Some(false),
            L::Denied(D::Temp),
        ),
        (
            "C:\\Users\\u\\AppData\\Local\\Temp\\s.exe",
            FIXED,
            Some(true),
            L::Denied(D::Temp),
        ),
        (
            "C:\\Users\\u\\AppData\\Local\\Browser\\INetCache\\x.exe",
            FIXED,
            Some(true),
            L::Denied(D::Temp),
        ),
        (
            "C:\\Users\\u\\Downloads\\tool.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\Desktop\\a.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\Documents\\a.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\a.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\AppData\\Roaming\\X\\a.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\Public\\a.exe",
            FIXED,
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\AppData\\Local\\Programs\\App\\app.exe",
            FIXED,
            Some(true),
            L::PerUserPrograms,
        ),
        ("C:\\setup.exe", FIXED, Some(false), L::Denied(D::Root)),
        (
            "E:\\setup.exe",
            Some(VolumeKind::Removable),
            None,
            L::Denied(D::Volume),
        ),
        (
            "D:\\setup.exe",
            Some(VolumeKind::Optical),
            None,
            L::Denied(D::Volume),
        ),
        (
            "\\\\srv\\share\\app\\a.exe",
            None,
            None,
            L::Denied(D::Volume),
        ),
        (
            "C:\\Tools\\a.exe:hidden",
            FIXED,
            Some(false),
            L::Denied(D::Stream),
        ),
        ("C:\\Tools\\a.exe", FIXED, Some(true), L::Other),
        (
            "C:\\ProgramData\\Vendor\\a.exe",
            FIXED,
            Some(false),
            L::Other,
        ),
        ("C:\\Program Files\\V\\a.exe", None, Some(false), L::Unknown),
        ("C:\\Tools\\a.exe", None, Some(false), L::Unknown),
    ] {
        assert_eq!(
            s.location(&fact(path, volume, writable), &v),
            want,
            "{path}"
        );
    }
    assert_eq!(s.location(&ObjectFacts::new(), &v), L::Unknown);

    let none = PathVariables::new();
    for (path, w, want) in [
        ("C:\\Program Files\\V\\a.exe", Some(false), L::Unknown),
        (
            "C:\\Users\\u\\Downloads\\a.exe",
            Some(true),
            L::Denied(D::UserProfile),
        ),
        (
            "C:\\Users\\u\\AppData\\Local\\Programs\\A\\a.exe",
            Some(true),
            L::PerUserPrograms,
        ),
    ] {
        assert_eq!(s.location(&fx(path, w), &none), want, "{path}");
    }
    let no_temp = PathVariables::new()
        .with(PathVariable::Windir, &["C:\\Windows"])
        .with(PathVariable::ProgramFiles, &["C:\\Program Files"]);
    assert_eq!(
        s.location(&fx("C:\\Program Files\\V\\a.exe", Some(false)), &no_temp),
        L::ProtectedWritable
    );

    let mut f = fx("C:\\Program Files\\V\\a.exe", Some(false));
    for (classes, want) in [
        (&[C::ProgramFiles, C::Temp][..], L::Denied(D::Temp)),
        (
            &[C::ProgramFiles, C::UserWritableOther][..],
            L::ProtectedWritable,
        ),
        (&[C::Removable][..], L::Denied(D::Volume)),
        (&[][..], L::Protected),
    ] {
        f.location_class = Some(classes.iter().copied().collect());
        assert_eq!(s.location(&f, &v), want);
    }
}

#[test]
fn assessment_identity_and_process_and_attribute_filters() {
    let (v, s) = (vars(), CompiledScope::default());
    assert_eq!(
        s.assess(&cand(
            &fx("C:\\Users\\u\\Downloads\\tool.exe", Some(true)),
            &v,
            None
        )),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::UserProfile)
        }
    );
    assert!(matches!(
        s.assess(&cand(
            &fx("C:\\Program Files\\V\\a.exe", Some(false)),
            &v,
            None
        )),
        Assessment::Learn {
            how: LearnAs::PathPublisherOrHash,
            ..
        }
    ));
    for f in [
        fx("C:\\Program Files\\V\\a.exe", Some(true)),
        fx("C:\\Tools\\a.exe", Some(false)),
        fx(
            "C:\\Users\\u\\AppData\\Local\\Programs\\A\\a.exe",
            Some(true),
        ),
    ] {
        assert!(matches!(
            s.assess(&cand(&f, &v, None)),
            Assessment::Learn {
                how: LearnAs::HashOrPublisher,
                ..
            }
        ));
    }
    let mut bare = ObjectFacts::new();
    bare.path = fx("C:\\Tools\\a.exe", Some(true)).path;
    assert_eq!(
        s.assess(&cand(&bare, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            location: Location::Other
        }
    );
    let mut revoked = SignerFact::new(SignerStatus::Revoked, SignatureSource::Embedded);
    revoked.publisher = Some("Vendor".to_owned());
    bare.signers = Some(vec![
        SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded),
        revoked,
    ]);
    assert!(matches!(
        s.assess(&cand(&bare, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            ..
        }
    ));
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Vendor".to_owned());
    bare.signers = Some(vec![signer]);
    assert!(matches!(
        s.assess(&cand(&bare, &v, None)),
        Assessment::Learn { .. }
    ));
    assert!(matches!(
        s.assess(&cand(&fact("C:\\Tools\\a.exe", None, None), &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::UnknownLocation,
            ..
        }
    ));

    // Process tree + written_by_window_process + matches_process_tree.
    let ps = scope(json!({"processes": [{"path": "**\\setup.exe"}]}));
    let f = fx("C:\\Program Files\\V\\helper.exe", Some(false));
    let tree = [
        "C:\\Program Files\\V\\child.exe".to_owned(),
        "C:\\Users\\u\\Downloads\\setup.exe".to_owned(),
        "C:\\Windows\\explorer.exe".to_owned(),
    ];
    let other = ["C:\\Windows\\explorer.exe".to_owned()];
    assert!(
        ps.in_scope(&cand(&f, &v, Some(&tree)))
            && !ps.in_scope(&cand(&f, &v, Some(&other)))
            && !ps.in_scope(&cand(&f, &v, None))
    );
    assert!(ps.in_scope(&cand(
        &fx("C:\\Users\\u\\Downloads\\setup.exe", Some(true)),
        &v,
        Some(&other)
    )));
    let direct = scope(json!({"processes": [{"path": "**\\setup.exe", "descendants": false}]}));
    assert!(
        !direct.in_scope(&cand(&f, &v, Some(&tree)))
            && direct.in_scope(&cand(&f, &v, Some(&["C:\\x\\setup.exe".to_owned()])))
    );

    let written = fx("C:\\Program Files\\Vendor\\setup.exe", Some(false));
    let notepad = ["C:\\Windows\\notepad.exe".to_owned()];
    let mut wc = cand(&written, &v, Some(&notepad));
    wc.written_by_window_process = true;
    assert_eq!(ps.assess(&wc), Assessment::OutOfScope);
    let inst = [
        "C:\\Windows\\Temp\\custom_action.exe".to_owned(),
        "C:\\Install\\setup.exe".to_owned(),
    ];
    wc.ancestors = Some(&inst);
    assert_eq!(
        ps.assess(&wc),
        Assessment::Learn {
            how: LearnAs::PathPublisherOrHash,
            location: Location::Protected,
            exception: None
        }
    );

    let (root, child) = (r"C:\Install\setup.exe", r"C:\Tools\helper.exe");
    let ancestors = [root.to_owned()];
    assert!(!s.matches_process_tree(root, None, &v));
    for desc in [false, true] {
        let p = scope(json!({"processes": [{"path": "**\\setup.exe", "descendants": desc}]}));
        assert!(
            p.matches_process_tree(root, None, &v)
                && !p.matches_process_tree(child, None, &v)
                && p.matches_process_tree(child, Some(&ancestors), &v) == desc
        );
    }

    // Combined path/user/type/signature filters + extra_denied.
    let af = scope(
        json!({"paths": ["%PROGRAMFILES%\\Vendor\\*"], "users": ["s-1-5-21-1-2-3-1001"], "object_types": ["executable"], "signed_only": true}),
    );
    let mut f = fx("C:\\Program Files\\Vendor\\a.exe", Some(false));
    assert!(!af.in_scope(&cand(&f, &v, None)));
    f.signers = Some(vec![SignerFact::new(
        SignerStatus::Valid,
        SignatureSource::Embedded,
    )]);
    assert!(af.in_scope(&cand(&f, &v, None)));
    let mut c = cand(&f, &v, None);
    c.object_type = ObjectType::Library;
    assert!(!af.in_scope(&c));
    c.object_type = ObjectType::Executable;
    for sid in [Some("S-1-5-21-1-2-3-1002"), None] {
        c.user_sid = sid;
        assert!(!af.in_scope(&c));
    }
    let mut elsewhere = fx("C:\\Program Files\\Other\\a.exe", Some(false));
    elsewhere.signers = f.signers.clone();
    assert!(
        !af.in_scope(&cand(&elsewhere, &v, None))
            && af.assess(&cand(&elsewhere, &v, None)) == Assessment::OutOfScope
    );
    let mut no_path = f.clone();
    no_path.path = None;
    assert!(!af.in_scope(&cand(&no_path, &v, None)));

    let ex = scope(json!({"extra_denied": ["C:\\Program Files\\Sandbox\\*"]}));
    assert_eq!(
        ex.location(&fx("C:\\Program Files\\Sandbox\\a.exe", Some(false)), &v),
        Location::Denied(Denied::Policy)
    );
    assert_eq!(
        ex.location(&fx("C:\\Program Files\\V\\a.exe", Some(false)), &v),
        Location::Protected
    );
}

#[test]
fn triggers_errors_names_round_trip_and_denied_exceptions() {
    let s = scope(
        json!({"triggers": [{"process_start": "**\\setup.exe"}, "install_detected"], "post_trigger_secs": 600}),
    );
    let v = vars().with(
        PathVariable::System32,
        &["C:\\Windows\\System32", "C:\\Windows\\SysWOW64"],
    );
    let mut t = TriggerState::default();
    assert!(!t.open(&s, Some(1_000)));
    for (ev, vr, want) in [
        (
            TriggerEvent::ProcessStart("C:\\Windows\\notepad.exe"),
            &v,
            false,
        ),
        (TriggerEvent::PathWrite("C:\\x\\setup.exe"), &v, false),
        (
            TriggerEvent::ProcessStart("C:\\Users\\u\\setup.exe"),
            &v,
            true,
        ),
        (
            TriggerEvent::ProcessStart("C:\\Windows\\System32\\MSIEXEC.EXE"),
            &v,
            true,
        ),
        (
            TriggerEvent::ProcessStart("C:\\Windows\\SysWOW64\\msiexec.exe"),
            &v,
            true,
        ),
        (
            TriggerEvent::ProcessStart("C:\\Users\\u\\Downloads\\msiexec.exe"),
            &v,
            false,
        ),
        (
            TriggerEvent::ProcessStart("C:\\Windows\\System32\\msiexec.exe"),
            &PathVariables::new(),
            false,
        ),
    ] {
        assert_eq!(s.fires(ev, vr), want);
    }
    t.fire(None);
    assert!(!t.open(&s, Some(1_000)));
    t.fire(Some(1_000));
    for (now, want) in [
        (Some(1_000), true),
        (Some(1_599), true),
        (Some(1_600), false),
        (Some(999), false),
        (None, false),
    ] {
        assert_eq!(t.open(&s, now), want, "{now:?}");
    }
    let w = scope(json!({"triggers": [{"path_write": "%PROGRAMFILES%\\V\\*"}]}));
    assert!(
        w.fires(TriggerEvent::PathWrite("C:\\Program Files\\V\\a.dll"), &v)
            && w.post_trigger_secs() == 3_600
    );
    assert!(
        TriggerState::default().open(&CompiledScope::default(), None)
            && CompiledScope::default().capture_modules()
            && !CompiledScope::default().has_triggers()
    );

    // Compile error paths, stable names, JSON round-trip.
    let errs = |j| {
        CompiledScope::compile(&serde_json::from_value::<LearningScope>(j).unwrap())
            .unwrap_err()
            .into_iter()
            .map(|e| e.path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        errs(
            json!({"processes": [{"path": "%NOPE%\\x"}], "triggers": [{"process_start": "%NOPE%\\y"}, {"path_write": "%NOPE%\\z"}], "extra_denied": ["%NOPE%\\w"], "users": ["S-1-5-21-1-2-3-1001"]})
        ),
        [
            "/extra_denied/0",
            "/processes/0/path",
            "/triggers/0",
            "/triggers/1"
        ]
    );
    assert_eq!(
        errs(json!({"paths": [" "], "triggers": [{"process_start": ""}, {"path_write": ""}]})),
        ["/paths/0", "/triggers/0", "/triggers/1"]
    );
    assert_eq!(
        (
            LearnAs::HashOrPublisher.as_str(),
            LearnAs::PathPublisherOrHash.as_str()
        ),
        ("hash_or_publisher", "path_publisher_or_hash")
    );
    assert_eq!(
        (
            NotLearnedReason::DeniedLocation.as_str(),
            NotLearnedReason::UnknownLocation.as_str(),
            NotLearnedReason::NoIdentity.as_str()
        ),
        ("denied_location", "unknown_location", "no_identity")
    );
    for (l, n) in [
        (Location::Protected, "protected"),
        (Location::ProtectedWritable, "protected_writable"),
        (Location::PerUserPrograms, "per_user_programs"),
        (Location::Other, "other"),
        (Location::Denied(Denied::Volume), "denied_volume"),
        (Location::Denied(Denied::Stream), "denied_stream"),
        (Location::Denied(Denied::Temp), "denied_temp"),
        (Location::Denied(Denied::UserProfile), "denied_user_profile"),
        (Location::Denied(Denied::Root), "denied_root"),
        (Location::Denied(Denied::Policy), "denied_policy"),
        (Location::Unknown, "unknown"),
    ] {
        assert_eq!(l.as_str(), n);
    }
    let j = json!({"processes": [{"path": "**\\setup.exe"}], "generation_style": "hashes_only"});
    let l: LearningScope = serde_json::from_value(j.clone()).unwrap();
    assert!(
        l.capture_modules && l.processes[0].descendants && serde_json::to_value(&l).unwrap() == j
    );

    // Denied-location exceptions require opt-in, valid signer, identity, and never exempt streams/extra_denied.
    let sc = scope(json!({"extra_denied": ["C:\\Program Files\\Quarantine\\*"]}));
    let mut dl = fx("C:\\Users\\u\\Downloads\\tool.exe", Some(true));
    let mut sig = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    sig.publisher = Some("Acme Corp".to_owned());
    sig.details.leaf_tbs_hash = Some("b".repeat(64));
    dl.signers = Some(vec![sig]);
    let denied_dl = Assessment::NotLearned {
        reason: NotLearnedReason::DeniedLocation,
        location: Location::Denied(Denied::UserProfile),
    };
    let learn_ex = |ex| Assessment::Learn {
        how: LearnAs::HashOrPublisher,
        location: Location::Denied(Denied::UserProfile),
        exception: Some(ex),
    };
    let (by_pub, by_tbs, by_cat) = (
        DeniedLocationExceptions::default().with_trusted_publisher("acme corp"),
        DeniedLocationExceptions::default().with_trusted_signer_tbs("B".repeat(64)),
        DeniedLocationExceptions::default().with_catalogue_entries(true),
    );
    assert_eq!(sc.assess(&cand(&dl, &v, None)), denied_dl);
    assert_eq!(
        sc.assess_with_exceptions(&cand(&dl, &v, None), &by_pub),
        learn_ex(DeniedLocationException::TrustedPublisher)
    );
    assert_eq!(
        sc.assess_with_exceptions(&cand(&dl, &v, None), &by_tbs),
        learn_ex(DeniedLocationException::TrustedPublisher)
    );
    let mut rev = dl.clone();
    rev.signers.as_mut().unwrap()[0].status = SignerStatus::Revoked;
    assert_eq!(
        sc.assess_with_exceptions(&cand(&rev, &v, None), &by_pub),
        denied_dl
    );
    let mut cat_c = cand(&dl, &v, None);
    cat_c.catalogue_match = true;
    assert_eq!(
        sc.assess_with_exceptions(&cat_c, &by_cat),
        learn_ex(DeniedLocationException::CatalogueEntry)
    );
    let mut no_id = ObjectFacts::new();
    no_id.path = dl.path.clone();
    let mut no_id_c = cand(&no_id, &v, None);
    no_id_c.catalogue_match = true;
    assert_eq!(
        sc.assess_with_exceptions(&no_id_c, &by_cat),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            location: Location::Denied(Denied::UserProfile)
        }
    );
    for (path, ex, kind) in [
        ("C:\\Tools\\a.exe:ads", &by_cat, Denied::Stream),
        (
            "C:\\Program Files\\Quarantine\\a.exe",
            &by_pub,
            Denied::Policy,
        ),
    ] {
        let mut f = fx(path, Some(false));
        f.signers = dl.signers.clone();
        let mut c = cand(&f, &v, None);
        c.catalogue_match = true;
        assert_eq!(
            sc.assess_with_exceptions(&c, ex),
            Assessment::NotLearned {
                reason: NotLearnedReason::DeniedLocation,
                location: Location::Denied(kind)
            }
        );
    }
    let (mut s2, mut f2) = (
        SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded),
        ObjectFacts::new(),
    );
    for bad in [
        String::new(),
        "b".repeat(63),
        "b".repeat(65),
        "z".repeat(64),
    ] {
        assert!(
            DeniedLocationExceptions::default()
                .with_trusted_signer_tbs(&bad)
                .is_empty()
        );
        let ex = DeniedLocationExceptions {
            trusted_signer_tbs: BTreeSet::from([bad.clone()]),
            ..DeniedLocationExceptions::default()
        };
        s2.details.leaf_tbs_hash = Some(bad);
        f2.signers = Some(vec![s2.clone()]);
        assert_eq!(ex.matches(&f2, false), None);
    }
}
