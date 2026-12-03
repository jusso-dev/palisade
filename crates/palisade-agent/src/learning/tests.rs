#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Mutex;

use palisade_core::path::VolumeMap;
use palisade_policy::engine::Snapshot;
use palisade_policy::facts::{PathFact, PathVariable};
use palisade_policy::mode::Connectivity;
use palisade_policy::model::PolicyDocument;
use palisade_policy::unknown::VolumeKind;
use serde_json::json;

use super::*;

const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const USER: &str = "S-1-5-21-1-2-3-1001";
const ALLOWED: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DENIED: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn sha(n: u32) -> String {
    format!("{n:064x}")
}

/// An allow of `ALLOWED`, a deny of `DENIED`, the implicit deny for the
/// rest, and `learning` as given.
fn snapshot(learning: Option<serde_json::Value>) -> Snapshot {
    let mut policy = json!({
        "id": POLICY, "name": "Learn", "revision": 4, "mode": "enforce",
        "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"],
    });
    if let Some(l) = learning {
        policy["mode_options"] = json!({"learning": l});
    }
    let doc = json!({
        "schema_version": "1.0.0",
        "policy": policy,
        "rule_sets": [
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow", "kind": "allowlist", "rules": [
                {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001", "name": "known",
                 "object_types": ["executable", "library"],
                 "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [ALLOWED]}},
                 "action": {"type": "allow"}}]},
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002", "name": "Deny", "kind": "blocklist", "rules": [
                {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0002", "name": "bad",
                 "object_types": ["executable"],
                 "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [DENIED]}},
                 "action": {"type": "deny"}}]},
        ],
    });
    let validated = PolicyDocument::from_json(&doc.to_string())
        .unwrap()
        .validate()
        .unwrap();
    Snapshot::new(validated, 1).unwrap()
}

fn state(mode: Mode) -> DeviceState {
    DeviceState {
        mode,
        connectivity: Connectivity::Connected,
        session: None,
        lockdown: false,
    }
}

#[derive(Default)]
struct Sink {
    events: Mutex<Vec<Event>>,
    refuse: bool,
}

impl LearningSink for Sink {
    fn offer(&self, event: Event) -> bool {
        if self.refuse {
            return false;
        }
        self.events.lock().unwrap().push(event);
        true
    }
}

fn vars() -> PathVariables {
    PathVariables::new()
        .with(PathVariable::Windir, &["C:\\Windows"])
        .with(PathVariable::ProgramFiles, &["C:\\Program Files"])
        .with(PathVariable::UserProfile, &["C:\\Users\\u"])
        .with(
            PathVariable::LocalAppData,
            &["C:\\Users\\u\\AppData\\Local"],
        )
        .with(PathVariable::Temp, &["C:\\Users\\u\\AppData\\Local\\Temp"])
}

fn obs(path: &str, hash: &str, writable: bool) -> Observation {
    let mut facts = ObjectFacts::new();
    let mut p = PathFact::new(path, &VolumeMap::new());
    p.volume = Some(VolumeKind::Fixed);
    p.user_writable = Some(writable);
    facts.path = Some(p);
    facts.set(Field::HashSha256, hash);
    Observation {
        object_type: ObjectType::Executable,
        facts,
        variables: vars(),
        user_sid: Some(USER.to_owned()),
        ancestors: Some(vec!["C:\\Windows\\explorer.exe".to_owned()]),
        loaded_by_learned: false,
        written_by_window_process: false,
        catalogue_match: false,
        masquerade_score: None,
        at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
    }
}

fn view<'a>(s: &'a Snapshot, st: &'a DeviceState, now: Option<i64>) -> PolicyView<'a> {
    PolicyView {
        snapshot: s,
        state: st,
        revision: 4,
        bundle_hash: None,
        activation: None,
        trusted_now: now,
    }
}

fn recorder(limits: Limits) -> (Arc<Sink>, LearningRecorder) {
    let sink = Arc::new(Sink::default());
    let r = LearningRecorder::new(sink.clone(), limits);
    (sink, r)
}

#[test]
fn only_learning_candidates_in_learning_mode_are_recorded() {
    let s = snapshot(None);
    let (sink, r) = recorder(Limits::default());
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));
    // Not in learning mode: nothing.
    let enforce = state(Mode::Enforce);
    assert_eq!(
        r.observe(
            &view(&s, &enforce, Some(1_000)),
            &obs("C:\\Program Files\\V\\a.exe", &sha(1), false)
        ),
        Observed::Skipped
    );
    // Allowed by a rule, or blocked by a deny: not candidates.
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", ALLOWED, false)),
        Observed::Skipped
    );
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", DENIED, false)),
        Observed::Skipped
    );
    // Unknown in an admin-only folder: learned, path allowed.
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(1), false)),
        Observed::Learned
    );
    // Seen again: counted, not reported again.
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(1), false)),
        Observed::Seen
    );
    assert_eq!(r.items()[&format!("sha256:{}", sha(1))], 2);
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.event_type, EventType::LearningItem);
    assert_eq!(e.validate(), Ok(()));
    let l = e.learning.as_ref().unwrap();
    assert_eq!(l.status, LearningStatus::Learned);
    assert_eq!(
        l.learn_as.as_ref().unwrap().as_str(),
        "path_publisher_or_hash"
    );
    assert_eq!(l.location.as_str(), "protected");
    assert_eq!(l.window_revision, Some(4));
    assert_eq!(l.ancestry.as_slice().len(), 1);
    assert_eq!(
        e.user.as_ref().unwrap().sid.as_ref().unwrap().as_str(),
        USER
    );
    assert!(r.learned("c:\\program files\\v\\a.exe"));
}

#[test]
fn a_download_goes_to_the_not_learned_queue() {
    // Acceptance: a binary run from Downloads during learning is reported
    // as not learned, `denied_location`, and never learned.
    let s = snapshot(None);
    let (sink, r) = recorder(Limits::default());
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));
    assert_eq!(
        r.observe(&v, &obs("C:\\Users\\u\\Downloads\\tool.exe", &sha(2), true)),
        Observed::NotLearned(NotLearnedReason::DeniedLocation)
    );
    let e = &sink.events.lock().unwrap()[0];
    let l = e.learning.as_ref().unwrap();
    assert_eq!(l.status, LearningStatus::NotLearned);
    assert_eq!(l.reason.as_ref().unwrap().as_str(), "denied_location");
    assert_eq!(l.location.as_str(), "denied_user_profile");
    assert!(l.learn_as.is_none());
    assert_eq!(e.file.as_ref().unwrap().user_writable_location, Some(true));
    assert!(!r.learned("c:\\users\\u\\downloads\\tool.exe"));
}

#[test]
fn a_trigger_armed_window_learns_only_after_the_trigger() {
    // Acceptance: nothing is learned until the trigger process runs, then
    // learning lasts `post_trigger_secs`.
    let s = snapshot(Some(json!({
        "triggers": [{"process_start": "**\\setup.exe"}],
        "post_trigger_secs": 600,
    })));
    let (_, r) = recorder(Limits::default());
    let learning = state(Mode::Learning);
    let file = obs("C:\\Program Files\\V\\a.exe", &sha(3), false);
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1_000)), &file),
        Observed::Skipped
    );
    r.process_started(
        &view(&s, &learning, Some(1_000)),
        "C:\\Windows\\notepad.exe",
        &vars(),
    );
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1_001)), &file),
        Observed::Skipped
    );
    // No trusted time: the trigger does not count.
    r.process_started(&view(&s, &learning, None), "C:\\x\\setup.exe", &vars());
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1_002)), &file),
        Observed::Skipped
    );
    // Not in learning mode: the trigger does not count either.
    let enforce = state(Mode::Enforce);
    r.process_started(
        &view(&s, &enforce, Some(1_002)),
        "C:\\x\\setup.exe",
        &vars(),
    );
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1_003)), &file),
        Observed::Skipped
    );
    r.process_started(
        &view(&s, &learning, Some(2_000)),
        "C:\\x\\setup.exe",
        &vars(),
    );
    assert_eq!(
        r.observe(&view(&s, &learning, Some(2_100)), &file),
        Observed::Learned
    );
    let later = obs("C:\\Program Files\\V\\b.exe", &sha(4), false);
    assert_eq!(
        r.observe(&view(&s, &learning, Some(2_600)), &later),
        Observed::Skipped
    );
    // A path-write trigger.
    let w = snapshot(Some(
        json!({"triggers": [{"path_write": "%PROGRAMFILES%\\V\\*"}]}),
    ));
    let (_, r) = recorder(Limits::default());
    r.path_written(
        &view(&w, &learning, Some(5_000)),
        "C:\\Program Files\\V\\x.dll",
        &vars(),
    );
    assert_eq!(
        r.observe(&view(&w, &learning, Some(5_001)), &later),
        Observed::Learned
    );
}

#[test]
fn a_process_tree_scope_learns_that_tree_and_its_libraries() {
    // Acceptance: `processes=[setup.exe]` learns only that tree; libraries
    // loaded by a learned process are captured.
    let s = snapshot(Some(json!({
        "processes": [{"path": "**\\setup.exe"}],
        "object_types": ["executable"],
    })));
    let (_, r) = recorder(Limits::default());
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));
    let mut child = obs("C:\\Program Files\\V\\helper.exe", &sha(5), false);
    child.ancestors = Some(vec!["C:\\Users\\u\\Downloads\\setup.exe".to_owned()]);
    assert_eq!(r.observe(&v, &child), Observed::Learned);
    let outsider = obs("C:\\Program Files\\W\\other.exe", &sha(6), false);
    assert_eq!(r.observe(&v, &outsider), Observed::OutOfScope);
    // A library the learned helper loads: out of the type filter, but
    // captured as a module of a learned process.
    let mut lib = obs("C:\\Program Files\\V\\helper.dll", &sha(7), false);
    lib.object_type = ObjectType::Library;
    assert_eq!(r.observe(&v, &lib), Observed::OutOfScope);
    lib.loaded_by_learned = r.learned("C:\\Program Files\\V\\helper.exe");
    assert!(lib.loaded_by_learned);
    assert_eq!(r.observe(&v, &lib), Observed::Learned);
    // A captured library still obeys the location rules.
    let mut temp_lib = obs("C:\\Users\\u\\AppData\\Local\\Temp\\x.dll", &sha(8), true);
    temp_lib.object_type = ObjectType::Library;
    temp_lib.loaded_by_learned = true;
    assert_eq!(
        r.observe(&v, &temp_lib),
        Observed::NotLearned(NotLearnedReason::DeniedLocation)
    );
    // With capture_modules off, libraries are not captured.
    let off = snapshot(Some(json!({
        "processes": [{"path": "**\\setup.exe"}],
        "object_types": ["executable"],
        "capture_modules": false,
    })));
    let (_, r) = recorder(Limits::default());
    let mut lib = obs("C:\\Program Files\\V\\helper2.dll", &sha(9), false);
    lib.object_type = ObjectType::Library;
    lib.loaded_by_learned = true;
    assert_eq!(
        r.observe(&view(&off, &learning, Some(1)), &lib),
        Observed::OutOfScope
    );
}

#[test]
fn learning_pauses_at_its_limits() {
    let s = snapshot(None);
    let learning = state(Mode::Learning);
    let (sink, r) = recorder(Limits {
        max_items_per_window: 2,
        max_items_per_device_per_hour: 100,
    });
    let v = view(&s, &learning, Some(1_000));
    for n in 0..2 {
        assert_eq!(
            r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(10 + n), false)),
            Observed::Learned
        );
    }
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(20), false)),
        Observed::OverLimit
    );
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(21), false)),
        Observed::OverLimit
    );
    // Known items are still counted.
    assert_eq!(
        r.observe(&v, &obs("C:\\Program Files\\V\\a.exe", &sha(10), false)),
        Observed::Seen
    );
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 3, "two items and one over_limit");
    let paused = events[2].learning.as_ref().unwrap();
    assert_eq!(paused.status, LearningStatus::NotLearned);
    assert_eq!(paused.reason.as_ref().unwrap().as_str(), "over_limit");
    assert_eq!(paused.location.as_str(), "protected");
    assert!(paused.learn_as.is_none());
    drop(events);
    assert!(matches!(r.health(), Health::Degraded(m) if m.contains("paused")));

    // The hourly limit, and its reset an hour later.
    let (_, r) = recorder(Limits {
        max_items_per_window: 100,
        max_items_per_device_per_hour: 1,
    });
    assert_eq!(
        r.observe(
            &view(&s, &learning, Some(3_600)),
            &obs("C:\\Program Files\\V\\a.exe", &sha(30), false)
        ),
        Observed::Learned
    );
    assert_eq!(
        r.observe(
            &view(&s, &learning, Some(3_700)),
            &obs("C:\\Program Files\\V\\a.exe", &sha(31), false)
        ),
        Observed::OverLimit
    );
}

#[test]
fn a_new_policy_revision_starts_a_new_window() {
    let s = snapshot(None);
    let learning = state(Mode::Learning);
    let (_, r) = recorder(Limits::default());
    let f = obs("C:\\Program Files\\V\\a.exe", &sha(40), false);
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1)), &f),
        Observed::Learned
    );
    let mut next = view(&s, &learning, Some(2));
    next.revision = 5;
    assert_eq!(
        r.observe(&next, &f),
        Observed::Learned,
        "reported again in the new window"
    );
    assert_eq!(r.health(), Health::Healthy);
}

#[test]
fn same_version_distinct_bundles_keep_separate_learning_evidence() {
    let snapshot = snapshot(None);
    let learning = state(Mode::Learning);
    let (sink, recorder) = recorder(Limits::default());
    let obs = obs(r"C:\Program Files\V\a.exe", &sha(40), false);
    let mut policy = view(&snapshot, &learning, Some(1));
    for hash in [
        None,
        Some(sha(1).parse().unwrap()),
        Some(sha(2).parse().unwrap()),
    ] {
        policy.bundle_hash = hash;
        assert_eq!(recorder.observe(&policy, &obs), Observed::Learned);
        assert_eq!(recorder.observe(&policy, &obs), Observed::Seen);
        let events = sink.events.lock().unwrap();
        let actual = events.last().unwrap().policy.as_ref();
        assert_eq!(actual.and_then(|p| p.hash), hash);
        assert_eq!(
            actual.and_then(|p| p.version),
            hash.map(|_| policy.revision)
        );
    }
}

#[test]
fn a_refused_event_is_counted_and_not_remembered() {
    let s = snapshot(None);
    let learning = state(Mode::Learning);
    let sink = Arc::new(Sink {
        refuse: true,
        ..Sink::default()
    });
    let r = LearningRecorder::new(sink, Limits::default());
    let f = obs("C:\\Program Files\\V\\a.exe", &sha(50), false);
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1)), &f),
        Observed::Dropped
    );
    assert!(r.items().is_empty());
    assert!(matches!(r.health(), Health::Degraded(m) if m.contains("could not be queued")));
}

#[test]
fn a_file_with_no_hash_is_keyed_by_path_and_needs_an_identity() {
    let s = snapshot(None);
    let learning = state(Mode::Learning);
    let (_, r) = recorder(Limits::default());
    // Users can write there, so only a hash or publisher could allow it.
    let mut f = obs("C:\\Program Files\\Open\\a.exe", &sha(60), true);
    f.facts = {
        let mut facts = ObjectFacts::new();
        facts.path = f.facts.path.clone();
        facts
    };
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1)), &f),
        Observed::NotLearned(NotLearnedReason::NoIdentity)
    );
    assert!(
        r.items()
            .contains_key("path:c:\\program files\\open\\a.exe")
    );
    // Elsewhere, with a profile variable missing, the location is open.
    let mut g = obs("C:\\Tools\\b.exe", &sha(61), true);
    g.variables = PathVariables::new();
    assert_eq!(
        r.observe(&view(&s, &learning, Some(1)), &g),
        Observed::NotLearned(NotLearnedReason::UnknownLocation)
    );
}

#[test]
fn installer_file_writes_capture_window_tree_and_exclude_unrelated_writers() {
    use palisade_core::platform::UtcTime;

    let s = snapshot(Some(json!({
        "processes": [{"path": "%SYSTEM32%\\msiexec.exe", "descendants": true}],
    })));
    let (sink, r) = recorder(Limits::default());
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));
    let vars_with_sys = vars().with(PathVariable::System32, &[r"C:\Windows\System32"]);

    let msi_key = ProcessKey {
        pid: 400,
        created: UtcTime(1_000),
    };
    let child_key = ProcessKey {
        pid: 401,
        created: UtcTime(1_010),
    };
    let unrelated_key = ProcessKey {
        pid: 900,
        created: UtcTime(1_020),
    };

    assert!(r.register_window_process(
        &v,
        msi_key,
        r"C:\Windows\System32\msiexec.exe",
        Some(&[r"C:\Windows\explorer.exe".to_owned()]),
        &[],
        &vars_with_sys,
    ));
    assert!(r.register_window_process(
        &v,
        child_key,
        r"C:\Windows\Temp\custom_action.exe",
        Some(&[r"C:\Windows\System32\msiexec.exe".to_owned()]),
        &[msi_key],
        &vars_with_sys,
    ));
    assert!(!r.register_window_process(
        &v,
        unrelated_key,
        r"C:\Windows\System32\notepad.exe",
        Some(&[r"C:\Windows\explorer.exe".to_owned()]),
        &[],
        &vars_with_sys,
    ));

    let make_write =
        |path: &str, hash: &str, writable: bool, obj: ObjectType, key, ancestor_keys, ancestor| {
            let mut facts = ObjectFacts::new();
            let mut p = PathFact::new(path, &VolumeMap::new());
            p.volume = Some(VolumeKind::Fixed);
            p.user_writable = Some(writable);
            facts.path = Some(p);
            facts.set(Field::HashSha256, hash);
            FileWriteObservation {
                object_type: obj,
                facts,
                variables: vars_with_sys.clone(),
                user_sid: Some(USER.to_owned()),
                writer_key: Some(key),
                writer_ancestry_keys: ancestor_keys,
                writer_ancestry: ancestor,
                catalogue_match: false,
                at: Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap(),
            }
        };

    // File written by verified installer descendant -> captured with written_by_window_process = true.
    let app_write = make_write(
        r"C:\Program Files\Acme\app.exe",
        &sha(70),
        false,
        ObjectType::Executable,
        child_key,
        vec![msi_key],
        vec![
            r"C:\Windows\Temp\custom_action.exe".to_owned(),
            r"C:\Windows\System32\msiexec.exe".to_owned(),
        ],
    );
    assert_eq!(r.observe_file_write(&v, &app_write), Observed::Learned);

    // Concurrent unrelated writer writing to Program Files -> excluded (OutOfScope).
    let unrelated_write = make_write(
        r"C:\Program Files\Other\noise.exe",
        &sha(71),
        false,
        ObjectType::Executable,
        unrelated_key,
        vec![],
        vec![
            r"C:\Windows\System32\notepad.exe".to_owned(),
            r"C:\Windows\explorer.exe".to_owned(),
        ],
    );
    assert_eq!(
        r.observe_file_write(&v, &unrelated_write),
        Observed::OutOfScope
    );

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.validate(), Ok(()));
    let l = ev.learning.as_ref().unwrap();
    assert!(l.written_by_window_process);
    assert_eq!(l.status, LearningStatus::Learned);
    assert_eq!(
        l.learn_as.as_ref().unwrap().as_str(),
        "path_publisher_or_hash"
    );
    assert_eq!(l.location.as_str(), "protected");
}

#[test]
fn per_user_folder_resolver_isolates_users_during_live_learning() {
    use palisade_core::test_util::MockUserFolders;

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const BOB: &str = "S-1-5-21-1-2-3-1002";

    let folders = Arc::new(
        MockUserFolders::new()
            .with_standard_windows_user(ALICE, r"C:\Users\alice")
            .with_standard_windows_user(BOB, r"C:\Users\bob"),
    );
    let s = snapshot(None);
    let sink = Arc::new(Sink::default());
    let r = LearningRecorder::new(sink.clone(), Limits::default()).with_user_folders(folders);
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));

    let machine_vars = PathVariables::new()
        .with(PathVariable::Windir, &[r"C:\Windows"])
        .with(PathVariable::ProgramFiles, &[r"C:\Program Files"]);

    // Alice's per-user app under %LOCALAPPDATA%\Programs -> Learned as hash_or_publisher.
    let mut alice_app = obs(
        r"C:\Users\alice\AppData\Local\Programs\Acme\tool.exe",
        &sha(80),
        true,
    );
    alice_app.variables = machine_vars.clone();
    alice_app.user_sid = Some(ALICE.to_owned());
    assert_eq!(r.observe(&v, &alice_app), Observed::Learned);

    // Bob's Downloads -> DeniedLocation via Bob's resolved profile.
    let mut bob_dl = obs(r"C:\Users\bob\Downloads\drop.exe", &sha(81), true);
    bob_dl.variables = machine_vars.clone();
    bob_dl.user_sid = Some(BOB.to_owned());
    assert_eq!(
        r.observe(&v, &bob_dl),
        Observed::NotLearned(NotLearnedReason::DeniedLocation)
    );

    // Unknown SID -> per-user vars cleared, fails closed to UnknownLocation.
    let mut unknown_user = obs(r"C:\Tools\mystery.exe", &sha(82), true);
    unknown_user.variables = machine_vars;
    unknown_user.user_sid = Some("S-1-5-21-1-2-3-9999".to_owned());
    assert_eq!(
        r.observe(&v, &unknown_user),
        Observed::NotLearned(NotLearnedReason::UnknownLocation)
    );

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(
        events[0]
            .learning
            .as_ref()
            .unwrap()
            .learn_as
            .as_ref()
            .unwrap()
            .as_str(),
        "hash_or_publisher"
    );
    assert_eq!(
        events[0].learning.as_ref().unwrap().location.as_str(),
        "per_user_programs"
    );
}

#[test]
fn denied_location_exception_flags_event_and_forbids_path_rule() {
    use palisade_policy::facts::{SignatureSource, SignerFact, SignerStatus};

    let s = snapshot(None);
    let sink = Arc::new(Sink::default());
    let exceptions = DeniedLocationExceptions::default()
        .with_catalogue_entries(true)
        .with_trusted_publisher("Acme Corp");
    let r = LearningRecorder::new(sink.clone(), Limits::default())
        .with_denied_location_exceptions(exceptions);
    let learning = state(Mode::Learning);
    let v = view(&s, &learning, Some(1_000));

    let mut dl = obs(r"C:\Users\u\Downloads\acme_installer.exe", &sha(90), true);
    let mut signer = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
    signer.publisher = Some("Acme Corp".to_owned());
    dl.facts.signers = Some(vec![signer]);

    assert_eq!(r.observe(&v, &dl), Observed::Learned);
    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].validate(), Ok(()));
    let l = events[0].learning.as_ref().unwrap();
    assert_eq!(l.status, LearningStatus::Learned);
    assert_eq!(l.learn_as.as_ref().unwrap().as_str(), "hash_or_publisher");
    assert_eq!(
        l.denied_location_exception.as_ref().unwrap().as_str(),
        "trusted_publisher"
    );
}

#[test]
fn safety_rules_refuse_blocklists_admin_denies_and_masquerades() {
    use palisade_fileid::identity::MASQUERADE_THRESHOLD;

    let mandatory_hash = sha(10);
    let non_mandatory_hash = sha(11);
    let admin_deny_hash = sha(12);
    let masq_hash = sha(13);
    let clean_hash = sha(14);

    let doc_json = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": POLICY,
            "name": "Safety",
            "revision": 4,
            "mode": "learning",
            "rule_sets": [
                "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0011",
                "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0012",
                "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0013"
            ]
        },
        "rule_sets": [
            {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0011",
                "name": "Mandatory Blocklist",
                "kind": "blocklist",
                "mandatory": true,
                "rules": [{
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0011",
                    "name": "mandatory deny",
                    "object_types": ["executable"],
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [mandatory_hash]}},
                    "action": {"type": "deny"}
                }]
            },
            {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0012",
                "name": "Blocklist",
                "kind": "blocklist",
                "rules": [{
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0012",
                    "name": "blocklist deny",
                    "object_types": ["executable"],
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [non_mandatory_hash]}},
                    "action": {"type": "deny"}
                }]
            },
            {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0013",
                "name": "Admin Mixed",
                "kind": "mixed",
                "rules": [{
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0013",
                    "name": "admin deny",
                    "object_types": ["executable"],
                    "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [admin_deny_hash]}},
                    "action": {"type": "deny"}
                }]
            }
        ]
    });
    let validated = PolicyDocument::from_json(&doc_json.to_string())
        .unwrap()
        .validate()
        .unwrap();
    let snap = Snapshot::new(validated, 1).unwrap();
    let st = state(Mode::Learning);
    let v = view(&snap, &st, Some(100));
    let (sink, r) = recorder(Limits::default());

    // 1. Mandatory blocklist, non-mandatory blocklist, and admin deny rule are NEVER learned.
    for denied in [&mandatory_hash, &non_mandatory_hash, &admin_deny_hash] {
        let o = obs(r"C:\Program Files\App\denied.exe", denied, false);
        assert_eq!(r.observe(&v, &o), Observed::Skipped, "{denied}");
    }
    assert!(sink.events.lock().unwrap().is_empty());

    // 2. Masquerade score at or above threshold (50) is refused and never learned.
    let mut masq = obs(r"C:\Program Files\App\svchost.exe", &masq_hash, false);
    masq.masquerade_score = Some(MASQUERADE_THRESHOLD);
    assert_eq!(
        r.observe(&v, &masq),
        Observed::NotLearned(NotLearnedReason::Masquerade)
    );
    assert!(!r.learned(r"C:\Program Files\App\svchost.exe"));
    assert!(r.learned_candidates().is_empty());
    let events: Vec<_> = std::mem::take(&mut *sink.events.lock().unwrap());
    assert_eq!(events.len(), 1);
    let l = events[0].learning.as_ref().unwrap();
    assert_eq!(l.status, LearningStatus::NotLearned);
    assert_eq!(l.reason.as_ref().unwrap().as_str(), "masquerade");

    // 3. Score below threshold (49) is learned normally and enters learned_candidates.
    let mut clean = obs(r"C:\Program Files\App\tool.exe", &clean_hash, false);
    clean.masquerade_score = Some(MASQUERADE_THRESHOLD - 1);
    assert_eq!(r.observe(&v, &clean), Observed::Learned);
    assert!(r.learned(r"C:\Program Files\App\tool.exe"));
    assert_eq!(r.learned_candidates().len(), 1);
    assert_eq!(r.learned_candidates()[0].sha256, clean_hash);
}

#[test]
fn capture_station_session_requires_flag_and_builds_device_learning_scope() {
    use palisade_policy::learning::CompiledScope;
    use palisade_policy::model::LearningTrigger;

    use super::{CaptureScope, CaptureStationSession, CaptureTarget};
    use crate::config::AgentConfig;

    let mut cfg = AgentConfig::default();
    assert!(!cfg.capture_station);
    assert!(
        CaptureStationSession::new(&cfg, "Billing App", vec![], true).is_err(),
        "must refuse capture session when capture_station is false"
    );

    cfg.capture_station = true;
    let session = CaptureStationSession::new(
        &cfg,
        "Billing App",
        vec![r"%PROGRAMFILES%\Billing\*".to_owned()],
        true,
    )
    .expect("capture station enabled");
    assert_eq!(session.application_name, "Billing App");
    assert_eq!(session.target, CaptureTarget::NewApplication);
    assert_eq!(session.scope, CaptureScope::Device);
    assert!(session.learning_scope.capture_modules);
    assert_eq!(
        session.learning_scope.triggers,
        [LearningTrigger::InstallDetected]
    );
    assert!(CompiledScope::compile(&session.learning_scope).is_ok());
}
