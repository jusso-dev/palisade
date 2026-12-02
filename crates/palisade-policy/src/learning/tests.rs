#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use palisade_core::path::VolumeMap;
use serde_json::json;

use super::*;
use crate::facts::{SignatureSource, SignerFact};
use crate::model::LearningScope;
use crate::unknown::VolumeKind;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const USER: &str = "S-1-5-21-1-2-3-1001";

/// The variables of a typical device, for user `u`.
fn vars() -> PathVariables {
    PathVariables::new()
        .with(PathVariable::Windir, &["C:\\Windows"])
        .with(PathVariable::System32, &["C:\\Windows\\System32"])
        .with(
            PathVariable::ProgramFiles,
            &["C:\\Program Files", "C:\\Program Files (x86)"],
        )
        .with(PathVariable::ProgramData, &["C:\\ProgramData"])
        .with(PathVariable::UserProfile, &["C:\\Users\\u"])
        .with(PathVariable::AppData, &["C:\\Users\\u\\AppData\\Roaming"])
        .with(
            PathVariable::LocalAppData,
            &["C:\\Users\\u\\AppData\\Local"],
        )
        .with(PathVariable::Temp, &["C:\\Users\\u\\AppData\\Local\\Temp"])
        .with(PathVariable::Public, &["C:\\Users\\Public"])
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

fn loc(path: &str, volume: Option<VolumeKind>, writable: Option<bool>) -> Location {
    CompiledScope::default().location(&fact(path, volume, writable), &vars())
}

const FIXED: Option<VolumeKind> = Some(VolumeKind::Fixed);

/// The location fixture table (#70 test plan).
#[test]
fn locations_follow_the_fixture_table() {
    use Denied as D;
    use Location as L;
    let table: &[(&str, Option<VolumeKind>, Option<bool>, Location)] = &[
        // Admin-only system folders: a path rule is allowed.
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
        // A user-writable subfolder, or one whose ACL is unknown, is hash
        // or publisher only (ADR 0018).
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
        // Temporary folders, the system's included.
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
        // A user's profile: downloads, desktop, documents, roaming data,
        // the profile root.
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
        // Per-user program folders: hash or publisher only.
        (
            "C:\\Users\\u\\AppData\\Local\\Programs\\App\\app.exe",
            FIXED,
            Some(true),
            L::PerUserPrograms,
        ),
        // The drive root.
        ("C:\\setup.exe", FIXED, Some(false), L::Denied(D::Root)),
        // Removable, optical and network volumes, and shares.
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
        // A stream.
        (
            "C:\\Tools\\a.exe:hidden",
            FIXED,
            Some(false),
            L::Denied(D::Stream),
        ),
        // Elsewhere on a fixed disk.
        ("C:\\Tools\\a.exe", FIXED, Some(true), L::Other),
        (
            "C:\\ProgramData\\Vendor\\a.exe",
            FIXED,
            Some(false),
            L::Other,
        ),
        // A missing volume kind leaves everything open.
        ("C:\\Program Files\\V\\a.exe", None, Some(false), L::Unknown),
        ("C:\\Tools\\a.exe", None, Some(false), L::Unknown),
    ];
    for (path, volume, writable, want) in table {
        assert_eq!(loc(path, *volume, *writable), *want, "{path}");
    }
    assert_eq!(
        CompiledScope::default().location(&ObjectFacts::new(), &vars()),
        Location::Unknown
    );
}

#[test]
fn without_variables_nothing_is_called_protected() {
    let f = fact("C:\\Program Files\\V\\a.exe", FIXED, Some(false));
    let none = PathVariables::new();
    assert_eq!(
        CompiledScope::default().location(&f, &none),
        Location::Unknown
    );
    // A profile path is still recognised by its shape.
    let f = fact("C:\\Users\\u\\Downloads\\a.exe", FIXED, Some(true));
    assert_eq!(
        CompiledScope::default().location(&f, &none),
        Location::Denied(Denied::UserProfile)
    );
    let f = fact(
        "C:\\Users\\u\\AppData\\Local\\Programs\\A\\a.exe",
        FIXED,
        Some(true),
    );
    assert_eq!(
        CompiledScope::default().location(&f, &none),
        Location::PerUserPrograms
    );
}

fn candidate<'a>(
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

#[test]
fn a_download_goes_to_the_not_learned_queue() {
    // Acceptance: a binary run from Downloads during learning is not
    // learned, with the reason `denied_location`.
    let v = vars();
    let f = fact("C:\\Users\\u\\Downloads\\tool.exe", FIXED, Some(true));
    assert_eq!(
        CompiledScope::default().assess(&candidate(&f, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::UserProfile),
        }
    );
}

#[test]
fn a_path_rule_is_learned_only_where_users_cannot_write() {
    let v = vars();
    let s = CompiledScope::default();
    let protected = fact("C:\\Program Files\\V\\a.exe", FIXED, Some(false));
    assert!(matches!(
        s.assess(&candidate(&protected, &v, None)),
        Assessment::Learn {
            how: LearnAs::PathPublisherOrHash,
            ..
        }
    ));
    for f in [
        fact("C:\\Program Files\\V\\a.exe", FIXED, Some(true)),
        fact("C:\\Tools\\a.exe", FIXED, Some(false)),
        fact(
            "C:\\Users\\u\\AppData\\Local\\Programs\\A\\a.exe",
            FIXED,
            Some(true),
        ),
    ] {
        assert!(matches!(
            s.assess(&candidate(&f, &v, None)),
            Assessment::Learn {
                how: LearnAs::HashOrPublisher,
                ..
            }
        ));
    }
    // Hash or publisher only, and neither: not learned.
    let mut bare = ObjectFacts::new();
    bare.path = fact("C:\\Tools\\a.exe", FIXED, Some(true)).path;
    assert_eq!(
        s.assess(&candidate(&bare, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            location: Location::Other,
        }
    );
    // A verified publisher is an identity.
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Vendor".to_owned());
    bare.signers = Some(vec![signer]);
    assert!(matches!(
        s.assess(&candidate(&bare, &v, None)),
        Assessment::Learn { .. }
    ));
    // An unknown location is not learned.
    let unknown = fact("C:\\Tools\\a.exe", None, None);
    assert!(matches!(
        s.assess(&candidate(&unknown, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::UnknownLocation,
            ..
        }
    ));
}

fn scope(v: serde_json::Value) -> CompiledScope {
    let l: LearningScope = serde_json::from_value(v).unwrap();
    CompiledScope::compile(&l).unwrap()
}

#[test]
fn a_process_tree_scope_learns_only_that_tree() {
    // Acceptance: `processes=[setup.exe]` with descendants learns only
    // files run by that tree.
    let s = scope(json!({"processes": [{"path": "**\\setup.exe"}]}));
    let v = vars();
    let f = fact("C:\\Program Files\\V\\helper.exe", FIXED, Some(false));
    let tree: Vec<String> = vec![
        "C:\\Program Files\\V\\child.exe".to_owned(),
        "C:\\Users\\u\\Downloads\\setup.exe".to_owned(),
        "C:\\Windows\\explorer.exe".to_owned(),
    ];
    let other: Vec<String> = vec!["C:\\Windows\\explorer.exe".to_owned()];
    assert!(s.in_scope(&candidate(&f, &v, Some(&tree))));
    assert!(!s.in_scope(&candidate(&f, &v, Some(&other))));
    // An unknown chain never widens the scope.
    assert!(!s.in_scope(&candidate(&f, &v, None)));
    // The root process itself.
    let root = fact("C:\\Users\\u\\Downloads\\setup.exe", FIXED, Some(true));
    assert!(s.in_scope(&candidate(&root, &v, Some(&other))));
    // Without descendants, only its own children.
    let s = scope(json!({"processes": [{"path": "**\\setup.exe", "descendants": false}]}));
    assert!(!s.in_scope(&candidate(&f, &v, Some(&tree))));
    let direct: Vec<String> = vec!["C:\\x\\setup.exe".to_owned()];
    assert!(s.in_scope(&candidate(&f, &v, Some(&direct))));
}

#[test]
fn path_user_type_and_signature_filters_are_anded() {
    let v = vars();
    let s = scope(json!({
        "paths": ["%PROGRAMFILES%\\Vendor\\*"],
        "users": ["s-1-5-21-1-2-3-1001"],
        "object_types": ["executable"],
        "signed_only": true,
    }));
    let mut f = fact("C:\\Program Files\\Vendor\\a.exe", FIXED, Some(false));
    let c = candidate(&f, &v, None);
    assert!(!s.in_scope(&c), "not signed");
    f.signers = Some(vec![SignerFact::new(
        SignerStatus::Valid,
        SignatureSource::Embedded,
    )]);
    assert!(s.in_scope(&candidate(&f, &v, None)));
    let mut lib = candidate(&f, &v, None);
    lib.object_type = ObjectType::Library;
    assert!(!s.in_scope(&lib));
    let mut someone = candidate(&f, &v, None);
    someone.user_sid = Some("S-1-5-21-1-2-3-1002");
    assert!(!s.in_scope(&someone));
    someone.user_sid = None;
    assert!(!s.in_scope(&someone));
    let elsewhere = {
        let mut g = fact("C:\\Program Files\\Other\\a.exe", FIXED, Some(false));
        g.signers = f.signers.clone();
        g
    };
    assert!(!s.in_scope(&candidate(&elsewhere, &v, None)));
    let mut no_path = f.clone();
    no_path.path = None;
    assert!(!s.in_scope(&candidate(&no_path, &v, None)));
    assert_eq!(
        s.assess(&candidate(&elsewhere, &v, None)),
        Assessment::OutOfScope
    );
}

#[test]
fn extra_denied_locations_only_add() {
    let s = scope(json!({"extra_denied": ["C:\\Program Files\\Sandbox\\*"]}));
    let v = vars();
    let f = fact("C:\\Program Files\\Sandbox\\a.exe", FIXED, Some(false));
    assert_eq!(s.location(&f, &v), Location::Denied(Denied::Policy));
    let g = fact("C:\\Program Files\\V\\a.exe", FIXED, Some(false));
    assert_eq!(s.location(&g, &v), Location::Protected);
}

#[test]
fn triggers_open_learning_for_a_while_on_trusted_time() {
    // Acceptance: a trigger-armed window learns nothing until the trigger
    // process runs, then learns for `post_trigger_secs`.
    let s = scope(json!({
        "triggers": [{"process_start": "**\\setup.exe"}, "install_detected"],
        "post_trigger_secs": 600,
    }));
    let v = vars();
    let mut t = TriggerState::default();
    assert!(!t.open(&s, Some(1_000)));
    assert!(!s.fires(TriggerEvent::ProcessStart("C:\\Windows\\notepad.exe"), &v));
    assert!(!s.fires(TriggerEvent::PathWrite("C:\\x\\setup.exe"), &v));
    assert!(s.fires(TriggerEvent::ProcessStart("C:\\Users\\u\\setup.exe"), &v));
    // Only the system's own Windows Installer is an installer.
    let v = v.with(
        PathVariable::System32,
        &["C:\\Windows\\System32", "C:\\Windows\\SysWOW64"],
    );
    assert!(s.fires(
        TriggerEvent::ProcessStart("C:\\Windows\\System32\\MSIEXEC.EXE"),
        &v
    ));
    assert!(s.fires(
        TriggerEvent::ProcessStart("C:\\Windows\\SysWOW64\\msiexec.exe"),
        &v
    ));
    assert!(!s.fires(
        TriggerEvent::ProcessStart("C:\\Users\\u\\Downloads\\msiexec.exe"),
        &v
    ));
    assert!(!s.fires(
        TriggerEvent::ProcessStart("C:\\Windows\\System32\\msiexec.exe"),
        &PathVariables::new()
    ));
    // Without trusted time a trigger records nothing.
    t.fire(None);
    assert!(!t.open(&s, Some(1_000)));
    t.fire(Some(1_000));
    assert!(t.open(&s, Some(1_000)));
    assert!(t.open(&s, Some(1_599)));
    assert!(!t.open(&s, Some(1_600)));
    assert!(!t.open(&s, Some(999)), "a clock before the trigger");
    assert!(!t.open(&s, None));
    // A path-write trigger.
    let w = scope(json!({"triggers": [{"path_write": "%PROGRAMFILES%\\V\\*"}]}));
    assert!(w.fires(TriggerEvent::PathWrite("C:\\Program Files\\V\\a.dll"), &v));
    assert_eq!(w.post_trigger_secs(), 3_600);
    // No triggers: always open.
    assert!(TriggerState::default().open(&CompiledScope::default(), None));
    assert!(CompiledScope::default().capture_modules());
    assert!(!CompiledScope::default().has_triggers());
}

#[test]
fn bad_patterns_and_users_are_reported_with_their_paths() {
    let l: LearningScope = serde_json::from_value(json!({
        "processes": [{"path": "%NOPE%\\x"}],
        "triggers": [{"process_start": "%NOPE%\\y"}, {"path_write": "%NOPE%\\z"}],
        "extra_denied": ["%NOPE%\\w"],
        "users": ["S-1-5-21-1-2-3-1001"],
    }))
    .unwrap();
    let paths: Vec<String> = CompiledScope::compile(&l)
        .unwrap_err()
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(
        paths,
        [
            "/extra_denied/0",
            "/processes/0/path",
            "/triggers/0",
            "/triggers/1"
        ]
    );
}

#[test]
fn names_are_stable() {
    assert_eq!(LearnAs::HashOrPublisher.as_str(), "hash_or_publisher");
    assert_eq!(
        LearnAs::PathPublisherOrHash.as_str(),
        "path_publisher_or_hash"
    );
    assert_eq!(NotLearnedReason::DeniedLocation.as_str(), "denied_location");
    assert_eq!(
        NotLearnedReason::UnknownLocation.as_str(),
        "unknown_location"
    );
    assert_eq!(NotLearnedReason::NoIdentity.as_str(), "no_identity");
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
}

#[test]
fn a_scope_round_trips_through_json_with_defaults_left_out() {
    let l: LearningScope = serde_json::from_value(json!({
        "processes": [{"path": "**\\setup.exe"}],
        "generation_style": "hashes_only",
    }))
    .unwrap();
    assert!(l.capture_modules);
    assert!(l.processes[0].descendants);
    let v = serde_json::to_value(&l).unwrap();
    assert_eq!(
        v,
        json!({"processes": [{"path": "**\\setup.exe"}], "generation_style": "hashes_only"})
    );
}

#[test]
fn the_agents_location_classes_win_over_the_path() {
    use crate::model::LocationClass as C;
    let v = vars();
    let s = CompiledScope::default();
    // The path says admin-only Program Files; the agent knows the folder
    // is a cache (temp) or writable.
    let mut f = fact("C:\\Program Files\\V\\a.exe", FIXED, Some(false));
    f.location_class = Some([C::ProgramFiles, C::Temp].into_iter().collect());
    assert_eq!(s.location(&f, &v), Location::Denied(Denied::Temp));
    f.location_class = Some(
        [C::ProgramFiles, C::UserWritableOther]
            .into_iter()
            .collect(),
    );
    assert_eq!(s.location(&f, &v), Location::ProtectedWritable);
    f.location_class = Some([C::Removable].into_iter().collect());
    assert_eq!(s.location(&f, &v), Location::Denied(Denied::Volume));
    // An empty set means the agent did not classify: the path decides.
    f.location_class = Some(std::collections::BTreeSet::new());
    assert_eq!(s.location(&f, &v), Location::Protected);
}

#[test]
fn an_unknown_temp_class_keeps_system_folders_to_hash_or_publisher() {
    // Without %TEMP%, a temporary folder below Program Files cannot be
    // ruled out, so no path rule.
    let v = PathVariables::new()
        .with(PathVariable::Windir, &["C:\\Windows"])
        .with(PathVariable::ProgramFiles, &["C:\\Program Files"]);
    let f = fact("C:\\Program Files\\V\\a.exe", FIXED, Some(false));
    assert_eq!(
        CompiledScope::default().location(&f, &v),
        Location::ProtectedWritable
    );
}

#[test]
fn a_publisher_identity_needs_one_verified_signer_with_a_name() {
    let v = vars();
    let s = CompiledScope::default();
    let mut f = ObjectFacts::new();
    f.path = fact("C:\\Tools\\a.exe", FIXED, Some(true)).path;
    let valid_no_name = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    let mut revoked_named = SignerFact::new(SignerStatus::Revoked, SignatureSource::Embedded);
    revoked_named.publisher = Some("Vendor".to_owned());
    f.signers = Some(vec![valid_no_name, revoked_named]);
    assert!(matches!(
        s.assess(&candidate(&f, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            ..
        }
    ));
}

#[test]
fn empty_patterns_are_refused() {
    let l: LearningScope = serde_json::from_value(json!({
        "paths": [" "],
        "triggers": [{"process_start": ""}, {"path_write": ""}],
    }))
    .unwrap();
    let paths: Vec<String> = CompiledScope::compile(&l)
        .unwrap_err()
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(paths, ["/paths/0", "/triggers/0", "/triggers/1"]);
}

#[test]
fn written_file_never_matches_process_filter_by_its_own_path() {
    let v = vars();
    let s = scope(json!({"processes": [{"path": "**\\setup.exe"}]}));
    let written = fact("C:\\Program Files\\Vendor\\setup.exe", FIXED, Some(false));
    let unrelated_writer = vec!["C:\\Windows\\notepad.exe".to_owned()];
    let mut c = candidate(&written, &v, Some(&unrelated_writer));
    c.written_by_window_process = true;
    assert_eq!(s.assess(&c), Assessment::OutOfScope);

    let installer_descendant = vec![
        "C:\\Windows\\Temp\\custom_action.exe".to_owned(),
        "C:\\Install\\setup.exe".to_owned(),
    ];
    c.ancestors = Some(&installer_descendant);
    assert_eq!(
        s.assess(&c),
        Assessment::Learn {
            how: LearnAs::PathPublisherOrHash,
            location: Location::Protected,
            exception: None,
        }
    );
}

#[test]
fn denied_location_exceptions_require_explicit_opt_in_and_never_allow_path() {
    let v = vars();
    let s = scope(json!({"extra_denied": ["C:\\Program Files\\Quarantine\\*"]}));
    let mut download = fact("C:\\Users\\u\\Downloads\\tool.exe", FIXED, Some(true));
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Acme Corp".to_owned());
    signer.details.leaf_tbs_hash = Some("b".repeat(64));
    download.signers = Some(vec![signer]);

    // Default (no exceptions): still NotLearned(DeniedLocation).
    assert_eq!(
        s.assess(&candidate(&download, &v, None)),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::UserProfile),
        }
    );

    // Trusted publisher opt-in: learned strictly as HashOrPublisher with flag.
    let by_pub = DeniedLocationExceptions::default().with_trusted_publisher("acme corp");
    assert_eq!(
        s.assess_with_exceptions(&candidate(&download, &v, None), &by_pub),
        Assessment::Learn {
            how: LearnAs::HashOrPublisher,
            location: Location::Denied(Denied::UserProfile),
            exception: Some(DeniedLocationException::TrustedPublisher),
        }
    );

    // Trusted TBS opt-in works too.
    let by_tbs = DeniedLocationExceptions::default().with_trusted_signer_tbs("B".repeat(64));
    assert_eq!(
        s.assess_with_exceptions(&candidate(&download, &v, None), &by_tbs),
        Assessment::Learn {
            how: LearnAs::HashOrPublisher,
            location: Location::Denied(Denied::UserProfile),
            exception: Some(DeniedLocationException::TrustedPublisher),
        }
    );

    // Revoked signer never qualifies for trusted publisher exception.
    let mut revoked = download.clone();
    revoked.signers.as_mut().unwrap()[0].status = SignerStatus::Revoked;
    assert_eq!(
        s.assess_with_exceptions(&candidate(&revoked, &v, None), &by_pub),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::UserProfile),
        }
    );

    // Curated catalogue opt-in: strictly HashOrPublisher with CatalogueEntry flag.
    let by_cat = DeniedLocationExceptions::default().with_catalogue_entries(true);
    let mut cat_candidate = candidate(&download, &v, None);
    cat_candidate.catalogue_match = true;
    assert_eq!(
        s.assess_with_exceptions(&cat_candidate, &by_cat),
        Assessment::Learn {
            how: LearnAs::HashOrPublisher,
            location: Location::Denied(Denied::UserProfile),
            exception: Some(DeniedLocationException::CatalogueEntry),
        }
    );

    // Missing identity is still NoIdentity even with a catalogue match.
    let mut no_id = ObjectFacts::new();
    no_id.path = download.path.clone();
    let mut no_id_cand = candidate(&no_id, &v, None);
    no_id_cand.catalogue_match = true;
    assert_eq!(
        s.assess_with_exceptions(&no_id_cand, &by_cat),
        Assessment::NotLearned {
            reason: NotLearnedReason::NoIdentity,
            location: Location::Denied(Denied::UserProfile),
        }
    );

    // Alternate data streams and admin `extra_denied` are NEVER exempted.
    let mut stream = fact("C:\\Tools\\a.exe:ads", FIXED, Some(false));
    stream.signers = download.signers.clone();
    let mut stream_cand = candidate(&stream, &v, None);
    stream_cand.catalogue_match = true;
    assert_eq!(
        s.assess_with_exceptions(&stream_cand, &by_cat),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::Stream),
        }
    );

    let mut extra = fact("C:\\Program Files\\Quarantine\\a.exe", FIXED, Some(false));
    extra.signers = download.signers.clone();
    let mut extra_cand = candidate(&extra, &v, None);
    extra_cand.catalogue_match = true;
    assert_eq!(
        s.assess_with_exceptions(&extra_cand, &by_pub),
        Assessment::NotLearned {
            reason: NotLearnedReason::DeniedLocation,
            location: Location::Denied(Denied::Policy),
        }
    );
}

#[test]
fn denied_location_exception_requires_a_complete_signer_digest() {
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    let mut facts = ObjectFacts::new();
    for malformed in [
        String::new(),
        "b".repeat(63),
        "b".repeat(65),
        "z".repeat(64),
    ] {
        assert!(
            DeniedLocationExceptions::default()
                .with_trusted_signer_tbs(&malformed)
                .is_empty()
        );
        // A caller can also supply the public exception set directly.
        let exceptions = DeniedLocationExceptions {
            trusted_signer_tbs: BTreeSet::from([malformed.clone()]),
            ..DeniedLocationExceptions::default()
        };
        signer.details.leaf_tbs_hash = Some(malformed);
        facts.signers = Some(vec![signer.clone()]);
        assert_eq!(exceptions.matches(&facts, false), None);
    }
}

#[test]
fn learning_process_filter_requires_a_verified_root_or_an_enabled_ancestor() {
    let v = vars();
    let root = r"C:\Install\setup.exe";
    let child = r"C:\Tools\helper.exe";
    let ancestors = [root.to_owned()];
    assert!(!CompiledScope::default().matches_process_tree(root, None, &v));
    for descendants in [false, true] {
        let scope =
            scope(json!({"processes": [{"path": "**\\setup.exe", "descendants": descendants}]}));
        assert!(scope.matches_process_tree(root, None, &v));
        assert!(!scope.matches_process_tree(child, None, &v));
        assert_eq!(
            scope.matches_process_tree(child, Some(&ancestors), &v),
            descendants
        );
    }
}
