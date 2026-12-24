use palisade_core::codeintegrity::VersionEx;
use palisade_policy::bundle::BundleSets;
use palisade_policy::hashset::Digests;
use palisade_policy::mode::Connectivity;
use palisade_policy::native::simulate::NativeVerdict;
use palisade_policy::native::simulate::simulate_plan;
use palisade_policy::scope::{Schedule, SetRef};
use serde_json::{Value, json};

use super::*;

const AGENT: &str = "aa";
const TOOL: &str = "bb";
const SIGNED: &str = "cc";

fn sha(byte: &str) -> String {
    byte.repeat(32)
}

/// A program with content hash `n`, and image hash `n` with its digits
/// swapped for `1`.
fn program(path: &str, n: &str) -> FileIdentityRecord {
    FileIdentityRecord {
        path: Some(path.to_owned()),
        flat_sha256: Some(sha(n)),
        authenticode_sha256: Some(image(n)),
        is_user_mode: true,
        ..FileIdentityRecord::default()
    }
}

fn image(n: &str) -> String {
    format!("{n}11").repeat(16)
}

/// A device with an unsigned tool, and a program signed by Example Ltd.
struct Device;

impl FileResolver for Device {
    fn by_content(&self, sha256: &str) -> Option<FileIdentityRecord> {
        (sha256 == sha(TOOL)).then(|| program(r"C:\Tools\tool.exe", TOOL))
    }
    fn matching(&self, _: ActionKind, tree: &Match) -> Matches {
        let named = |field, value: &str| {
            criteria(tree)
                .iter()
                .any(|c| c.field == field && c.values.iter().any(|v| v == value))
        };
        let file = |path, signer_roots| MatchedFile {
            record: program(path, SIGNED),
            signer_roots,
        };
        let files = if named(Field::SignerPublisher, "Example Ltd") {
            vec![file(r"C:\Apps\signed.exe", vec!["5a".repeat(32)])]
        } else if named(Field::SignerPublisher, "Curve Ltd")
            || named(Field::SignerPublisher, "Huge Ltd")
        {
            vec![file(r"C:\Apps\curve.exe", Vec::new())]
        } else {
            Vec::new()
        };
        Matches {
            files,
            capped: named(Field::SignerPublisher, "Huge Ltd"),
        }
    }
}

fn state(mode: Mode) -> DeviceState {
    DeviceState {
        mode,
        connectivity: Connectivity::Connected,
        session: None,
        lockdown: false,
    }
}

fn uuid(n: u32) -> String {
    format!("019ac000-0000-7000-8000-{n:012}")
}

fn rule(n: u32, action: &str, tree: Value) -> Value {
    json!({
        "id": uuid(100 + n), "name": format!("Rule {n}"), "match": tree,
        "action": {"type": action},
    })
}

fn is(field: &str, value: &str) -> Value {
    json!({"criterion": {"field": field, "operator": "equals", "values": [value]}})
}

fn policy(rules: Vec<Value>, extra: Value) -> PolicyDocument {
    let mut policy = json!({
        "id": uuid(1), "name": "Standard", "revision": 1, "mode": "enforce",
        "rule_sets": [uuid(2)],
    });
    policy
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::from_value(json!({
        "schema_version": palisade_policy::schema::CURRENT.to_string(),
        "policy": policy,
        "rule_sets": [{"id": uuid(2), "name": "Rules", "kind": "mixed", "rules": rules}],
    }))
    .unwrap()
}

fn build(document: &PolicyDocument, mode: Mode) -> NativePolicy {
    build_with(
        document,
        mode,
        &BundleSets::default(),
        &PathVariables::new(),
    )
}

fn build_with(
    document: &PolicyDocument,
    mode: Mode,
    sets: &dyn ScopeLibrary,
    variables: &PathVariables,
) -> NativePolicy {
    build_on(document, mode, sets, variables, &Device)
}

fn build_on(
    document: &PolicyDocument,
    mode: Mode,
    sets: &dyn ScopeLibrary,
    variables: &PathVariables,
    files: &dyn FileResolver,
) -> NativePolicy {
    let own = OwnFiles {
        files: vec![program(
            r"C:\Program Files\Palisade\palisade-agent.exe",
            AGENT,
        )],
        dirs: vec![r"C:\Program Files\Palisade".to_owned()],
    };
    let services = SimulatedFile {
        path: r"C:\Windows\System32\services.exe".to_owned(),
        original_filename: Some("services.exe".to_owned()),
        publisher_cn: Some("Example OS".to_owned()),
        signer_tbs_hashes: vec!["77".repeat(32)],
        wellknown_roots: vec![6],
        eku_hex_values: vec!["010A2B0601040182370A0306".to_owned()],
        file_version: Some(VersionEx::new(10, 0, 0, 1)),
        on_os_volume: true,
        ..SimulatedFile::default()
    };
    compile(&Inputs {
        document,
        sets,
        state: &state(mode),
        target: TargetProfile::server_2025(),
        tenant: "tenant".to_owned(),
        own: &own,
        essential: &[services],
        files,
        variables,
    })
    .unwrap()
}

fn verdict(native: &NativePolicy, file: &FileIdentityRecord) -> NativeVerdict {
    simulate_plan(&native.plan, &simulated(file)).verdict
}

#[test]
fn an_approved_content_hash_becomes_the_hash_the_kernel_checks() {
    let tool = program(r"C:\Users\Public\copy.exe", TOOL);
    let document = policy(
        vec![rule(1, "allow", is("hash.sha256", &sha(TOOL)))],
        json!({}),
    );
    let native = build(&document, Mode::Enforce);
    assert!(
        native.enforcing && native.unenforced.is_empty(),
        "{:?}",
        native.unenforced
    );
    // Without the content hash, as the kernel sees it.
    let seen = FileIdentityRecord {
        flat_sha256: None,
        ..tool
    };
    assert_eq!(verdict(&native, &seen), NativeVerdict::Allowed);
    let other = program(r"C:\Users\Public\other.exe", "dd");
    assert_eq!(verdict(&native, &other), NativeVerdict::Blocked);
    // The same policy only audits when the mode says so.
    let audit = build(&document, Mode::Learning);
    assert_eq!(verdict(&audit, &other), NativeVerdict::AuditedWouldBlock);
    assert_ne!(
        audit.plan.units[0].policy.policy_id,
        native.plan.units[0].policy.policy_id
    );
}

#[test]
fn the_os_and_palisade_run_under_a_policy_with_no_rules() {
    let native = build(&policy(vec![], json!({})), Mode::Enforce);
    let p = &native.plan.units[0].policy;
    assert!(is_marked(p) && p.friendly_name == "Palisade: Standard");
    for option in [
        RuleOption::EnabledUmci,
        RuleOption::EnabledUnsignedPolicy,
        RuleOption::EnabledUpdatePolicyNoReboot,
        RuleOption::EnabledBootAuditOnFailure,
        RuleOption::EnabledAdvancedBootOptionsMenu,
    ] {
        assert!(p.options.contains(&option), "{option:?}");
    }
    assert!(!p.options.contains(&RuleOption::DisabledScriptEnforcement));
    let agent = program(r"C:\elsewhere\palisade-agent.exe", AGENT);
    assert_eq!(verdict(&native, &agent), NativeVerdict::Allowed);
    // An upgraded agent, whose hash is not known yet.
    let upgraded = program(r"C:\Program Files\Palisade\palisade-agent.exe", "ee");
    assert_eq!(verdict(&native, &upgraded), NativeVerdict::Allowed);
    // Drivers the policy only audits at boot start.
    let driver = SimulatedFile {
        path: r"C:\Windows\System32\drivers\vendor.sys".to_owned(),
        is_kernel_mode: true,
        ..SimulatedFile::default()
    };
    let runs = |n: &NativePolicy| simulate_plan(&n.plan, &driver).verdict;
    assert_eq!(runs(&native), NativeVerdict::Allowed);
    let strict = json!({"unknown": {"driver_boot_policy": "enforce"}});
    assert_eq!(
        runs(&build(&policy(vec![], strict), Mode::Enforce)),
        NativeVerdict::Blocked
    );
}

#[test]
fn a_publisher_becomes_its_certificate_or_the_files_hash() {
    let named = |publisher| {
        policy(
            vec![rule(1, "allow", is("signer.publisher", publisher))],
            json!({}),
        )
    };
    let native = build(&named("Example Ltd"), Mode::Enforce);
    assert!(native.unenforced.is_empty(), "{:?}", native.unenforced);
    // Another file by the same publisher, signed under the same authority.
    let mut next = program(r"C:\Apps\next.exe", "dd");
    next.leaf_cn = Some("Example Ltd".to_owned());
    next.pca_tbs_hash = Some("5a".repeat(32));
    assert_eq!(verdict(&native, &next), NativeVerdict::Allowed);
    // The name alone is not enough.
    next.pca_tbs_hash = Some("66".repeat(32));
    assert_eq!(verdict(&native, &next), NativeVerdict::Blocked);

    // A signature the OS has no signer rule for: only the files seen.
    let native = build(&named("Curve Ltd"), Mode::Enforce);
    let curve = program(r"C:\Apps\curve.exe", SIGNED);
    assert_eq!(verdict(&native, &curve), NativeVerdict::Allowed);

    let native = build(&named("Absent Ltd"), Mode::Enforce);
    let [out] = &native.unenforced[..] else {
        panic!("{:?}", native.unenforced)
    };
    assert!(out.waiting && out.name == "Rule 1");
}

#[test]
fn rules_the_kernel_cannot_check_are_reported_with_their_reason() {
    let document = policy(
        vec![
            rule(
                1,
                "deny",
                json!({"all": [
                    is("hash.sha256", &sha(TOOL)),
                    {"criterion": {"field": "process.command_line", "operator": "contains", "values": ["-enc"]}},
                ]}),
            ),
            rule(
                2,
                "allow",
                json!({"all": [
                    is("hash.sha256", &sha(TOOL)),
                    is("parent.file_name", "setup.exe"),
                ]}),
            ),
            rule(
                3,
                "allow",
                json!({"all": [
                    is("hash.sha256", &sha(TOOL)),
                    is("user.sid", "S-1-5-21-1-2-3-1001"),
                ]}),
            ),
            // By publisher in one folder: a hash would allow it anywhere.
            rule(
                4,
                "allow",
                json!({"all": [
                    is("signer.publisher", "Example Ltd"),
                    is("path.full", r"C:\Apps\signed.exe"),
                ]}),
            ),
        ],
        json!({}),
    );
    let native = build(&document, Mode::Enforce);
    let names: Vec<_> = native.unenforced.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["Rule 1", "Rule 2", "Rule 3", "Rule 4"]);
    assert!(native.unenforced[0].reason.contains("command-line"));
    assert!(native.unenforced[1].reason.contains("parent-process"));
    assert!(native.unenforced[2].reason.contains("user/group"));
    assert!(native.unenforced.iter().all(|u| !u.waiting));
    let tool = program(r"C:\Tools\tool.exe", TOOL);
    assert_eq!(verdict(&native, &tool), NativeVerdict::Blocked);
}

#[test]
fn a_deny_that_would_stop_the_machine_or_palisade_is_left_out() {
    let agent = sha(AGENT);
    let document = policy(
        vec![
            rule(1, "deny", is("signer.tbs_hash", &"77".repeat(32))),
            rule(2, "deny", is("hash.authenticode_sha256", &image(AGENT))),
            rule(
                3,
                "deny",
                json!({"criterion": {
                "field": "path.full", "operator": "wildcard", "values": [r"C:\Windows\**"]}}),
            ),
            rule(4, "deny", is("hash.authenticode_sha256", &image("dd"))),
        ],
        json!({}),
    );
    let native = build(&document, Mode::Enforce);
    let names: Vec<_> = native.unenforced.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(names, ["Rule 1", "Rule 2", "Rule 3"], "{agent}");
    assert!(native.unenforced[0].reason.contains("services.exe"));
    assert!(native.unenforced[1].reason.contains("palisade-agent.exe"));
    let denied = &native.plan.units[0].policy.file_rules;
    assert!(denied.iter().any(|r| r.kind == FileRuleKind::Deny));
}

#[test]
fn alternatives_become_a_rule_each() {
    let document = policy(
        vec![rule(
            1,
            "allow",
            json!({"any": [
                is("hash.sha256", &sha(TOOL)),
                is("hash.authenticode_sha256", &image("dd")),
            ]}),
        )],
        json!({}),
    );
    let native = build(&document, Mode::Enforce);
    assert!(native.unenforced.is_empty(), "{:?}", native.unenforced);
    for n in [TOOL, "dd"] {
        let file = program(r"C:\a.exe", n);
        assert_eq!(verdict(&native, &file), NativeVerdict::Allowed, "{n}");
    }
}

#[test]
fn unknown_files_follow_the_policy() {
    let file = |writable| SimulatedFile {
        path: r"C:\Apps\unknown.exe".to_owned(),
        user_writable_path: writable,
        ..SimulatedFile::default()
    };
    let run = |extra, writable| {
        let native = build(&policy(vec![], extra), Mode::Enforce);
        simulate_plan(&native.plan, &file(writable)).verdict
    };
    assert_eq!(run(json!({}), false), NativeVerdict::Blocked);
    let detect = json!({"unknown": {"default": "detect"}});
    assert_eq!(run(detect, true), NativeVerdict::Allowed);
    // Essential Eight level 1: only folders users can write are closed.
    let level1 = json!({"unknown": {"default": "detect", "by_location": {
        "user_profile": "block", "temp": "block", "user_writable_other": "block"}}});
    assert_eq!(run(level1.clone(), true), NativeVerdict::Blocked);
    assert_eq!(run(level1, false), NativeVerdict::Allowed);

    // A blocklist still blocks what it names.
    let document = policy(
        vec![rule(1, "deny", is("hash.sha256", &sha(TOOL)))],
        json!({"unknown": {"default": "allow"}}),
    );
    let native = build(&document, Mode::Enforce);
    let tool = program(r"C:\Tools\tool.exe", TOOL);
    assert_eq!(verdict(&native, &tool), NativeVerdict::Blocked);
}

#[test]
fn modes_by_type_are_approximated_and_said() {
    let scripts = json!({"mode_options": {"mode_by_type": {"script.powershell": "audit"}}});
    let native = build(&policy(vec![], scripts), Mode::Enforce);
    let p = &native.plan.units[0].policy;
    assert!(p.options.contains(&RuleOption::DisabledScriptEnforcement));
    assert!(native.notes.iter().any(|n| n.contains("one switch")));
    let all = build(&policy(vec![], json!({})), Mode::Enforce);
    assert!(
        all.notes
            .iter()
            .any(|n| n.contains("Constrained Language Mode"))
    );
}

#[test]
fn the_digest_follows_the_content_and_not_the_deployment() {
    let one = policy(
        vec![rule(1, "allow", is("hash.sha256", &sha(TOOL)))],
        json!({}),
    );
    let a = build(&one, Mode::Enforce);
    let mut later = one.clone();
    later.policy.revision = 9;
    assert_eq!(a.digest, build(&later, Mode::Enforce).digest);
    assert_ne!(
        a.digest,
        build(&policy(vec![], json!({})), Mode::Enforce).digest
    );
    let numbered = a.numbered(70_000);
    assert_eq!(
        numbered.units[0].policy.version,
        VersionEx::new(10, NATIVE_MAJOR, 1, 4_464)
    );
    assert!(compile_cip(&numbered.units[0].policy).is_ok());
}

fn default_rule(n: u32, action: &str, extra: Value) -> Value {
    let mut rule = rule(n, action, json!({"all": []}));
    let more = json!({"name": format!("Default {n}"), "catch_all": true});
    for fields in [&more, &extra] {
        let fields = fields.as_object().unwrap().clone();
        rule.as_object_mut().unwrap().extend(fields);
    }
    rule
}

/// What a policy with these default rules does with an unknown program, and
/// the rules it does not hold.
fn defaults(rules: Vec<Value>, extra: Value) -> (NativeVerdict, Vec<String>) {
    let native = build(&policy(rules, extra), Mode::Enforce);
    let unknown = SimulatedFile {
        path: r"C:\Apps\unknown.exe".to_owned(),
        ..SimulatedFile::default()
    };
    let blocks = simulate_plan(&native.plan, &unknown).verdict;
    assert_eq!(
        native.default_deny.contains(&ObjectType::Executable),
        blocks == NativeVerdict::Blocked
    );
    let unheld = native.unenforced.into_iter().map(|u| u.name).collect();
    (blocks, unheld)
}

#[test]
fn only_a_default_for_every_file_becomes_the_native_one() {
    use NativeVerdict::{Allowed, Blocked};
    let detect = || json!({"unknown": {"default": "detect"}});
    let everything = json!({});
    let one = |action, rule, extra| defaults(vec![default_rule(1, action, rule)], extra);

    assert_eq!(
        one("allow", everything.clone(), json!({})),
        (Allowed, vec![])
    );
    // It blocks although unknown files would otherwise run.
    assert_eq!(one("deny", everything.clone(), detect()), (Blocked, vec![]));

    let partial = [
        json!({"object_types": ["script.powershell"]}),
        json!({"object_types": ["executable"]}),
        json!({"match": is("path.file_name", "a.exe")}),
        json!({"scope": {}}),
        json!({"expires_at": "2090-01-01T00:00:00Z"}),
    ];
    for rule in partial {
        let said = vec!["Default 1".to_owned()];
        assert_eq!(
            one("allow", rule.clone(), json!({})),
            (Blocked, said.clone()),
            "{rule}"
        );
        assert_eq!(
            one("deny", rule.clone(), detect()),
            (Allowed, said),
            "{rule}"
        );
        // What the native default does anyway needs no saying.
        assert_eq!(one("allow", rule.clone(), detect()), (Allowed, vec![]));
        assert_eq!(one("deny", rule, json!({})), (Blocked, vec![]));
    }
    let reports = json!({"enforcement_override": "never_enforce"});
    assert_eq!(one("deny", reports, json!({})).1, ["Default 1"]);
    // A rule for every kind of file the native policy decides on is for all.
    let every: Vec<_> = ObjectType::ALL.iter().map(ToString::to_string).collect();
    let every = json!({"object_types": every});
    assert_eq!(one("allow", every, json!({})), (Allowed, vec![]));
}

#[test]
fn of_two_defaults_the_engines_choice_counts() {
    let pick = |model: &str| {
        let mut document = policy(
            vec![default_rule(1, "allow", json!({}))],
            json!({"precedence_model": model, "rule_sets": [uuid(2), uuid(3)]}),
        );
        let mut second = document.rule_sets[0].clone();
        let more = policy(vec![default_rule(2, "deny", json!({}))], json!({}));
        second.id = serde_json::from_value(json!(uuid(3))).unwrap();
        second.rules.clone_from(&more.rule_sets[0].rules);
        document.rule_sets.push(second);
        build(&document, Mode::Enforce).default_deny.is_empty()
    };
    assert!(!pick("deny_wins"));
    assert!(pick("allow_wins"));
}

#[test]
fn types_the_native_default_cannot_tell_apart_are_named() {
    let library = json!({"unknown": {"default": "detect", "by_type": {"library": "block"}}});
    let native = build(&policy(vec![], library), Mode::Enforce);
    assert!(native.default_deny.is_empty(), "an unknown library runs");
    assert!(native.notes.iter().any(|n| n.contains("unknown.by_type")));
}

/// One set with the content hash of the tool.
#[derive(Debug)]
struct Approved;

impl ScopeLibrary for Approved {
    fn principal_set(&self, _: &SetRef) -> Option<Vec<String>> {
        None
    }
    fn network_set(&self, _: &SetRef) -> Option<Vec<String>> {
        None
    }
    fn schedule_set(&self, _: &SetRef) -> Option<Schedule> {
        None
    }
    fn hash_set(&self, _: &SetRef, field: Field) -> Option<Digests> {
        (field == Field::HashSha256).then(|| Digests::from_digests([[0xbb; 32]]))
    }
}

#[test]
fn a_library_hash_set_approves_the_files_in_it() {
    let member = json!({"criterion": {
        "field": "hash.sha256", "operator": "member_of",
        "set": {"id": uuid(9), "pin": 1}}});
    let document = policy(vec![rule(1, "allow", member)], json!({}));
    let native = build_with(&document, Mode::Enforce, &Approved, &PathVariables::new());
    assert_eq!(native.unenforced, []);
    let tool = program(r"C:\Tools\tool.exe", TOOL);
    assert_eq!(verdict(&native, &tool), NativeVerdict::Allowed);
    let other = program(r"C:\Tools\other.exe", SIGNED);
    assert_eq!(verdict(&native, &other), NativeVerdict::Blocked);
}

#[test]
fn a_rule_with_more_files_than_fit_says_so() {
    let document = policy(
        vec![rule(1, "allow", is("signer.publisher", "Huge Ltd"))],
        json!({}),
    );
    let native = build(&document, Mode::Enforce);
    let curve = program(r"C:\Apps\curve.exe", SIGNED);
    assert_eq!(verdict(&native, &curve), NativeVerdict::Allowed);
    assert!(native.unenforced[0].reason.contains("more files"));
    assert!(!native.unenforced[0].waiting);
}

#[test]
fn folder_variables_become_this_devices_folders() {
    let folders = PathVariables::new()
        .with(PathVariable::OsDrive, &["C:\\"])
        .with(
            PathVariable::ProgramFiles,
            &[
                r"C:\Program Files",
                r"C:\Program Files",
                r"D:\Program Files (x86)",
            ],
        )
        .with(PathVariable::ProgramData, &[r"C:\ProgramData"])
        .with(PathVariable::UserProfile, &[r"C:\Users\a"]);
    let under = |operator: &str, value: &str| json!({"criterion": {"field": "path.full", "operator": operator, "values": [value]}});
    let document = policy(
        vec![
            rule(1, "allow", under("wildcard", r"%PROGRAMFILES%\**")),
            rule(2, "allow", under("starts_with", r"%ProgramData%\Vendor")),
            rule(3, "allow", under("equals", r"%PROGRAMDATA%\one.exe")),
            rule(4, "allow", under("starts_with", r"%USERPROFILE%\Tools")),
            rule(5, "allow", under("starts_with", r"%PUBLIC%\Tools")),
        ],
        json!({}),
    );
    let native = build_with(&document, Mode::Enforce, &BundleSets::default(), &folders);
    let mut paths: Vec<_> = native.plan.units[0]
        .policy
        .file_rules
        .iter()
        .filter(|r| !r.id.starts_with("ID_ALLOW_PALISADE"))
        .filter_map(|r| r.file_path.as_deref())
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [
            r"%OSDRIVE%\Program Files\*",
            r"%OSDRIVE%\ProgramData\Vendor",
            r"%OSDRIVE%\ProgramData\Vendor\*",
            r"%OSDRIVE%\ProgramData\one.exe",
            r"D:\Program Files (x86)\*",
        ]
    );
    // One that differs by user, and one this device has no folder for.
    let unheld: Vec<_> = native.unenforced.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(unheld, ["Rule 4", "Rule 5"]);
    assert!(native.unenforced[0].reason.contains("%USERPROFILE%"));

    // The OS ignores an allow by path for what a user could have put there.
    let run = |path: &str, writable| {
        let file = SimulatedFile {
            path: path.to_owned(),
            user_writable_path: writable,
            on_os_volume: true,
            ..SimulatedFile::default()
        };
        simulate_plan(&native.plan, &file).verdict
    };
    let app = r"C:\Program Files\App\app.exe";
    assert_eq!(run(app, false), NativeVerdict::Allowed);
    assert_eq!(run(app, true), NativeVerdict::Blocked);
    let drop = r"C:\ProgramData\Vendor\drop.exe";
    assert_eq!(run(drop, false), NativeVerdict::Allowed);
    assert_eq!(run(drop, true), NativeVerdict::Blocked);
    assert_eq!(run(r"C:\Apps\app.exe", false), NativeVerdict::Blocked);
}

#[test]
fn a_file_seen_for_the_first_time_only_relaxes_the_policy() {
    let relaxes = |action: &str, tree: Value| {
        let document = policy(vec![rule(1, action, tree)], json!({}));
        let on = |files: &dyn FileResolver| {
            let (sets, folders) = (BundleSets::default(), PathVariables::new());
            build_on(&document, Mode::Enforce, &sets, &folders, files)
        };
        let (before, after) = (on(&NoFiles), on(&Device));
        assert_ne!(before.digest, after.digest);
        let units = |n: &NativePolicy| -> Vec<_> {
            n.plan.units.iter().map(|u| u.policy.clone()).collect()
        };
        crate::native::relax::only_relaxes(&units(&before), &units(&after), &after.as_images)
    };
    let hash = || is("hash.sha256", &sha(TOOL));
    let publisher = |name| is("signer.publisher", name);
    assert!(relaxes("allow", hash()));
    assert!(relaxes("allow", publisher("Example Ltd")));
    assert!(relaxes("allow", publisher("Curve Ltd")));
    // Now a program is stopped that ran before.
    assert!(!relaxes("deny", hash()));
    assert!(!relaxes("deny", publisher("Example Ltd")));
}
