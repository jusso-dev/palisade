use palisade_core::codeintegrity::VersionEx;
use palisade_policy::bundle::BundleSets;
use palisade_policy::mode::Connectivity;
use palisade_policy::native::simulate::NativeVerdict;
use palisade_policy::native::simulate::simulate_plan;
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
    fn matching(&self, _: ActionKind, tree: &Match) -> Vec<MatchedFile> {
        let named = |field, value: &str| {
            criteria(tree)
                .iter()
                .any(|c| c.field == field && c.values.iter().any(|v| v == value))
        };
        if named(Field::SignerPublisher, "Example Ltd") {
            vec![MatchedFile {
                record: program(r"C:\Apps\signed.exe", SIGNED),
                signer_root: Some("5a".repeat(32)),
            }]
        } else if named(Field::SignerPublisher, "Curve Ltd") {
            vec![MatchedFile {
                record: program(r"C:\Apps\curve.exe", SIGNED),
                signer_root: None,
            }]
        } else {
            Vec::new()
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
        sets: &BundleSets::default(),
        state: &state(mode),
        target: TargetProfile::server_2025(),
        tenant: "tenant".to_owned(),
        own: &own,
        essential: &[services],
        files: &Device,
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
