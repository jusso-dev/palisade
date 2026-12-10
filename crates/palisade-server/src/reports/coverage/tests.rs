use serde_json::{Value, json};

use super::*;
use crate::apps::fixture::{at, device, sha, uuid};

const D: i64 = 86_400;
const SET_ALLOW: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
const SET_BLOCK: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002";

fn rid(n: u32) -> String {
    format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3e{n:04}")
}

fn crit(field: &str, op: &str, value: &str) -> Value {
    json!({"criterion": {"field": field, "operator": op, "values": [value]}})
}

fn rule(n: u32, m: Value, action: &str, extra: Value) -> Value {
    let mut r = json!({"id": rid(n), "name": format!("rule {n}"), "object_types": ["executable"],
                       "match": m, "action": {"type": action}});
    if let (Some(o), Value::Object(x)) = (r.as_object_mut(), extra) {
        o.extend(x);
    }
    r
}

fn policy(rules: Vec<Value>, block: Vec<Value>, extra: Value) -> PolicyDocument {
    let mut p = json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Desktop", "revision": 3,
                       "mode": "enforce", "rule_sets": [SET_ALLOW]});
    if let (Some(o), Value::Object(x)) = (p.as_object_mut(), extra) {
        o.extend(x);
    }
    let mut sets =
        vec![json!({"id": SET_ALLOW, "name": "Allow", "kind": "allowlist", "rules": rules})];
    if !block.is_empty() {
        if let Some(a) = p["rule_sets"].as_array_mut() {
            a.push(json!(SET_BLOCK));
        }
        sets.push(
            json!({"id": SET_BLOCK, "name": "Block", "kind": "blocklist", "mandatory": true,
                         "rules": block}),
        );
    }
    PolicyDocument::from_json(
        &json!({"schema_version": "1.0.0", "policy": p, "rule_sets": sets}).to_string(),
    )
    .unwrap()
}

fn standard() -> PolicyDocument {
    policy(
        vec![
            rule(
                1,
                crit("hash.sha256", "equals", &sha(1).to_string()),
                "allow",
                json!({}),
            ),
            rule(
                2,
                json!({"all": [crit("signer.publisher", "equals", "Vendor"),
                               crit("meta.product_name", "equals", "Suite")]}),
                "allow",
                json!({}),
            ),
            rule(
                3,
                crit("signer.publisher", "equals", "Other"),
                "allow",
                json!({}),
            ),
            rule(
                4,
                crit("path.full", "wildcard", r"C:\Tools\*"),
                "allow",
                json!({}),
            ),
            rule(
                5,
                crit("path.file_name", "equals", "x.exe"),
                "allow",
                json!({}),
            ),
            rule(
                6,
                crit(
                    "msi.product_code",
                    "equals",
                    "{00000000-0000-0000-0000-000000000001}",
                ),
                "allow",
                json!({}),
            ),
            rule(
                7,
                crit("signer.leaf_thumbprint", "equals", &"ab".repeat(32)),
                "allow",
                json!({}),
            ),
            rule(
                8,
                crit("hash.sha256", "equals", &sha(9).to_string()),
                "allow",
                json!({"enabled": false}),
            ),
        ],
        vec![rule(
            20,
            crit("hash.sha256", "equals", &sha(20).to_string()),
            "deny",
            json!({"object_types": ["driver"]}),
        )],
        json!({}),
    )
}

fn host(n: u32, group: u32, revision: Option<u64>) -> HostAssignment {
    HostAssignment {
        host: device(n),
        name: Some(format!("H{n}")),
        group: Some(uuid(group)),
        revision,
    }
}

fn exec(
    n: u32,
    secs: i64,
    file: u8,
    publisher: Option<&str>,
    product: Option<&str>,
    rule: Option<u32>,
    outcome: Outcome,
) -> ExecutionRecord {
    ExecutionRecord {
        host: device(n),
        at: at(secs),
        sha256: sha(file),
        object_type: ObjectType::Executable,
        publisher: publisher.map(str::to_owned),
        product: product.map(str::to_owned),
        file_name: Some(format!("f{file}.exe")),
        rule_id: rule.map(|r| rid(r).parse().unwrap()),
        outcome,
    }
}

fn now() -> Timestamp {
    at(40 * D)
}

#[test]
fn rule_methods_classify_each_identity() {
    let d = standard();
    let m: BTreeMap<String, RuleMethod> = d.rule_sets[0]
        .rules
        .iter()
        .map(|r| (r.name.clone(), method_of(r)))
        .collect();
    assert_eq!(m["rule 1"], RuleMethod::Hash);
    assert_eq!(m["rule 2"], RuleMethod::PublisherProduct);
    assert_eq!(m["rule 3"], RuleMethod::PublisherOnly);
    assert_eq!(m["rule 4"], RuleMethod::Path);
    assert_eq!(m["rule 5"], RuleMethod::FileNameOnly);
    assert_eq!(m["rule 6"], RuleMethod::Installer);
    assert_eq!(m["rule 7"], RuleMethod::Certificate);
    // The issuing CA and policy CA identify a certificate, not a name.
    for field in ["signer.issuer", "signer.pca"] {
        let d = policy(
            vec![rule(1, crit(field, "equals", "CN=CA"), "allow", json!({}))],
            vec![],
            json!({}),
        );
        assert_eq!(
            method_of(&d.rule_sets[0].rules[0]),
            RuleMethod::Certificate,
            "{field}"
        );
    }
}

#[test]
fn coverage_counts_rules_shares_tops_and_gaps() {
    let d = standard();
    let hosts = vec![
        host(1, 0xa, Some(3)),
        host(2, 0xa, Some(2)),
        host(3, 0xb, None),
    ];
    let execs = vec![
        exec(
            1,
            39 * D,
            1,
            Some("Vendor"),
            Some("Suite"),
            Some(1),
            Outcome::Allowed,
        ),
        exec(
            2,
            39 * D,
            1,
            Some("Vendor"),
            Some("Suite"),
            Some(1),
            Outcome::Allowed,
        ),
        exec(
            1,
            38 * D,
            2,
            Some("Vendor"),
            Some("Suite"),
            Some(2),
            Outcome::Allowed,
        ),
        exec(3, 38 * D, 4, None, None, Some(4), Outcome::Allowed),
        // Audit would-block: an uncovered application.
        exec(
            3,
            37 * D,
            5,
            Some("Unlisted"),
            Some("Thing"),
            None,
            Outcome::AuditWouldBlock,
        ),
        exec(
            3,
            37 * D,
            6,
            Some("Unlisted"),
            Some("Thing"),
            None,
            Outcome::AuditWouldBlock,
        ),
        // Blocked: no gap (the policy decided).
        exec(2, 37 * D, 7, None, None, None, Outcome::Blocked),
        // Outside the window: ignored.
        exec(1, D, 8, Some("Old"), None, None, Outcome::AuditWouldBlock),
        // Unassigned host: ignored.
        exec(
            9,
            39 * D,
            1,
            Some("Vendor"),
            Some("Suite"),
            Some(1),
            Outcome::Allowed,
        ),
    ];
    let history = [
        ModeChange {
            at: at(0),
            mode: Mode::Audit,
        },
        ModeChange {
            at: at(10 * D),
            mode: Mode::Enforce,
        },
    ];
    let input = Input {
        doc: &d,
        owner_trust: None,
        hosts: &hosts,
        executions: &execs,
        mode_history: &history,
    };
    let r = coverage(&input, None, &Params::default(), now());
    assert_eq!(r.hosts, 3);
    assert_eq!(r.revision, 3);
    assert_eq!(
        r.methods[&RuleMethod::Hash].allow_rules,
        1,
        "disabled rule left out"
    );
    assert_eq!(r.methods[&RuleMethod::Hash].deny_rules, 1);
    assert_eq!(r.methods[&RuleMethod::Path].allow_rules, 1);
    assert_eq!(r.allowed_executions, 4);
    assert_eq!(r.methods[&RuleMethod::Hash].allowed_executions, 2);
    assert_eq!(r.methods[&RuleMethod::Hash].allowed_share_bp, 5_000);
    assert_eq!(
        r.methods[&RuleMethod::PublisherProduct].allowed_share_bp,
        2_500
    );
    assert_eq!(r.methods[&RuleMethod::Path].allowed_share_bp, 2_500);
    assert_eq!(r.top_publishers[0].key, "Vendor");
    assert_eq!(r.top_publishers[0].executions, 3);
    assert_eq!(r.top_publishers[0].hosts, 2);
    assert_eq!(r.top_products[0].key, "Vendor / Suite");
    assert!(r.blocklist && r.mandatory_blocklist && r.driver_blocklist);
    assert_eq!(r.locations.len(), 1);
    assert_eq!(r.locations[0].path, r"C:\Tools");
    assert!(r.allow_all.is_empty());
    assert_eq!(r.audit_mode.current, Some(Mode::Enforce));
    assert_eq!(r.audit_mode.days, 0);

    assert_eq!(r.gaps.uncovered.len(), 1);
    let u = &r.gaps.uncovered[0];
    assert_eq!(u.publisher.as_deref(), Some("Unlisted"));
    assert_eq!((u.files, u.executions, u.hosts), (2, 2, 1));
    assert_eq!(
        r.gaps
            .hosts_behind
            .iter()
            .map(|b| (b.host, b.revision))
            .collect::<Vec<_>>(),
        [(device(2), Some(2)), (device(3), None)]
    );
    // Every type is enforced and the unknown default is block.
    assert!(r.gaps.ungoverned_types.is_empty());
    assert!(r.file_types.iter().all(|f| f.governed));
    let exe = r
        .file_types
        .iter()
        .find(|f| f.object_type == ObjectType::Executable)
        .unwrap();
    assert_eq!(exe.rules, 7);
}

#[test]
fn per_group_reports_split_hosts() {
    let d = standard();
    let hosts = vec![host(1, 0xa, Some(3)), host(2, 0xb, Some(3))];
    let execs = vec![
        exec(
            1,
            39 * D,
            1,
            Some("Vendor"),
            None,
            Some(1),
            Outcome::Allowed,
        ),
        exec(2, 39 * D, 4, None, None, Some(4), Outcome::Allowed),
    ];
    let input = Input {
        doc: &d,
        owner_trust: None,
        hosts: &hosts,
        executions: &execs,
        mode_history: &[],
    };
    let rs = coverage_by_group(&input, &Params::default(), now());
    assert_eq!(rs.len(), 2);
    assert_eq!(rs[0].group, Some(uuid(0xa)));
    assert_eq!(rs[0].hosts, 1);
    assert_eq!(rs[0].methods[&RuleMethod::Hash].allowed_executions, 1);
    assert_eq!(rs[0].methods[&RuleMethod::Path].allowed_executions, 0);
    assert_eq!(rs[1].methods[&RuleMethod::Path].allowed_executions, 1);
}

#[test]
fn allow_everything_and_ungoverned_types_are_detected() {
    let d = policy(
        vec![
            rule(
                1,
                json!({"all": []}),
                "allow",
                json!({"name": "Default allow", "catch_all": true}),
            ),
            rule(
                2,
                crit("path.full", "wildcard", r"C:\*"),
                "allow",
                json!({}),
            ),
            rule(
                3,
                crit("signer.publisher", "wildcard", "*"),
                "allow",
                json!({}),
            ),
        ],
        Vec::new(),
        json!({"mode": "audit", "precedence_model": "allow_wins",
               "confirm_permit_all": "I UNDERSTAND",
               "unknown": {"default": "allow"},
               "mode_options": {"mode_by_type": {"script.powershell": "enforce"}}}),
    );
    let input = Input {
        doc: &d,
        owner_trust: None,
        hosts: &[],
        executions: &[],
        mode_history: &[
            ModeChange {
                at: at(0),
                mode: Mode::Enforce,
            },
            ModeChange {
                at: at(5 * D),
                mode: Mode::Learning,
            },
            ModeChange {
                at: at(10 * D),
                mode: Mode::Audit,
            },
        ],
    };
    let r = coverage(&input, None, &Params::default(), now());
    let kinds: Vec<&str> = r
        .allow_all
        .iter()
        .map(|a| match a {
            AllowAll::CatchAll { .. } => "catch_all",
            AllowAll::RootPath { .. } => "root_path",
            AllowAll::AnyPublisher { .. } => "any_publisher",
            AllowAll::UnknownAllowed => "unknown_allowed",
            AllowAll::AllowWins => "allow_wins",
        })
        .collect();
    for k in [
        "catch_all",
        "root_path",
        "any_publisher",
        "unknown_allowed",
        "allow_wins",
    ] {
        assert!(kinds.contains(&k), "{k}: {kinds:?}");
    }
    assert!(!r.blocklist && !r.driver_blocklist);
    assert_eq!(r.audit_mode.current, Some(Mode::Audit));
    assert_eq!(r.audit_mode.since, Some(at(5 * D)));
    assert_eq!(r.audit_mode.days, 35);
    assert!(r.gaps.ungoverned_types.contains(&ObjectType::Executable));
    assert!(r.gaps.ungoverned_types.contains(&ObjectType::Driver));
    // Enforced, but unknown PowerShell is still allowed silently.
    assert!(r.gaps.ungoverned_types.contains(&ObjectType::Script(
        palisade_policy::model::ScriptKind::Powershell
    )));
}

#[test]
fn owner_trust_counts_as_owner_based_rules() {
    let d = standard();
    let owner: OwnerTrustPolicy = serde_json::from_value(json!({
        "enabled": true,
        "trusted_owners": [{"sid": "S-1-5-32-544", "display_name": "Administrators"},
                           {"sid": "S-1-5-18", "display_name": "SYSTEM"}],
    }))
    .unwrap();
    let input = Input {
        doc: &d,
        owner_trust: Some(&owner),
        hosts: &[],
        executions: &[],
        mode_history: &[],
    };
    let r = coverage(&input, None, &Params::default(), now());
    assert_eq!(r.methods[&RuleMethod::OwnerBased].allow_rules, 2);
    assert_eq!(r.allowed_executions, 0);
    assert!(r.methods.values().all(|m| m.allowed_share_bp == 0));
}

#[test]
fn report_is_deterministic_and_exports_csv() {
    let d = standard();
    let hosts = vec![host(2, 0xa, Some(3)), host(1, 0xa, Some(1))];
    let execs = vec![
        exec(
            1,
            39 * D,
            1,
            Some("B"),
            Some("P"),
            Some(1),
            Outcome::Allowed,
        ),
        exec(
            2,
            39 * D,
            1,
            Some("A"),
            Some("P"),
            Some(1),
            Outcome::Allowed,
        ),
        exec(
            2,
            39 * D,
            3,
            Some("=cmd"),
            None,
            None,
            Outcome::AuditWouldBlock,
        ),
    ];
    let mut input = Input {
        doc: &d,
        owner_trust: None,
        hosts: &hosts,
        executions: &execs,
        mode_history: &[],
    };
    let a = coverage(&input, None, &Params::default(), now());
    let mut rev_hosts = hosts.clone();
    rev_hosts.reverse();
    let mut rev_execs = execs.clone();
    rev_execs.reverse();
    input.hosts = &rev_hosts;
    input.executions = &rev_execs;
    let b = coverage(&input, None, &Params::default(), now());
    assert_eq!(
        super::super::to_json(&a).unwrap(),
        super::super::to_json(&b).unwrap()
    );
    // Ties broken by key.
    assert_eq!(a.top_publishers[0].key, "A");
    let csv = a.csv();
    assert!(csv.starts_with("\"section\",\"key\",\"metric\",\"value\"\n"));
    assert!(csv.contains("\"method\",\"hash\",\"allowed_share_bp\",\"10000\""));
    assert!(csv.contains("\"gap_host_behind\""));
    assert!(
        csv.contains("\"'=cmd / f3.exe\""),
        "formula neutralised: {csv}"
    );
    assert_eq!(csv, b.csv());
}

fn kinds(r: &CoverageReport) -> Vec<&'static str> {
    r.allow_all
        .iter()
        .map(|a| match a {
            AllowAll::CatchAll { .. } => "catch_all",
            AllowAll::RootPath { .. } => "root_path",
            AllowAll::AnyPublisher { .. } => "any_publisher",
            AllowAll::UnknownAllowed => "unknown_allowed",
            AllowAll::AllowWins => "allow_wins",
        })
        .collect()
}

fn report_of(d: &PolicyDocument) -> CoverageReport {
    let input = Input {
        doc: d,
        owner_trust: None,
        hosts: &[],
        executions: &[],
        mode_history: &[],
    };
    coverage(&input, None, &Params::default(), now())
}

#[test]
fn a_constrained_root_path_is_not_allow_everything() {
    let hash_and_root = policy(
        vec![rule(
            1,
            json!({"all": [crit("hash.sha256", "equals", &sha(1).to_string()),
                           crit("path.full", "wildcard", r"C:\*")]}),
            "allow",
            json!({}),
        )],
        vec![],
        json!({}),
    );
    assert!(!kinds(&report_of(&hash_and_root)).contains(&"root_path"));
    let either = policy(
        vec![rule(
            1,
            json!({"any": [crit("hash.sha256", "equals", &sha(1).to_string()),
                           crit("path.full", "wildcard", r"C:\*")]}),
            "allow",
            json!({}),
        )],
        vec![],
        json!({}),
    );
    assert!(kinds(&report_of(&either)).contains(&"root_path"));
}

#[test]
fn a_question_mark_is_one_character_not_the_whole_drive() {
    assert!(!is_root_path(r"C:\?"));
    assert!(is_root_path(r"C:\*"));
    assert!(is_root_path(r"C:\**"));
    assert!(is_root_path("C:/*"));
    assert!(is_root_path(r"%OSDRIVE%\*"));
}

#[test]
fn presence_flags_count_only_rules_in_force_now() {
    let stamp = |secs: i64| serde_json::to_value(palisade_policy::model::Timestamp(secs)).unwrap();
    let future = stamp(now().unix_micros() / 1_000_000 + 86_400);
    let past = stamp(now().unix_micros() / 1_000_000 - 86_400);
    let block = |extra: Value| {
        policy(
            vec![rule(
                1,
                crit("hash.sha256", "equals", &sha(1).to_string()),
                "allow",
                json!({}),
            )],
            vec![rule(
                20,
                crit("hash.sha256", "equals", &sha(20).to_string()),
                "deny",
                extra,
            )],
            json!({}),
        )
    };
    let d = block(json!({"object_types": ["driver"], "activates_at": future}));
    let r = report_of(&d);
    assert!(!r.blocklist && !r.driver_blocklist);
    assert_eq!(
        r.methods[&RuleMethod::Hash].deny_rules,
        1,
        "counts keep every enabled rule"
    );
    let d = block(json!({"object_types": ["driver"], "expires_at": past}));
    assert!(!report_of(&d).blocklist);
    let d = block(json!({"object_types": ["driver"]}));
    assert!(report_of(&d).driver_blocklist);
    // No object types means every type, drivers included.
    let d = block(json!({"object_types": []}));
    assert!(report_of(&d).driver_blocklist);
}

#[test]
fn unreferenced_rule_sets_do_not_affect_the_report() {
    let mut d = policy(
        vec![rule(
            1,
            crit("path.full", "wildcard", r"C:\*"),
            "allow",
            json!({}),
        )],
        vec![rule(
            20,
            crit("hash.sha256", "equals", &sha(20).to_string()),
            "deny",
            json!({}),
        )],
        json!({}),
    );
    d.policy.rule_sets.clear();
    let r = report_of(&d);
    assert!(!r.blocklist);
    assert!(r.locations.is_empty());
    assert!(!kinds(&r).contains(&"root_path"));
    assert!(
        r.methods
            .values()
            .all(|m| m.allow_rules + m.deny_rules + m.other_rules == 0)
    );
}

#[test]
fn uncovered_gap_file_name_is_independent_of_input_order() {
    let d = standard();
    let hosts = vec![host(1, 0xa, Some(3))];
    let mut a = exec(
        1,
        39 * D,
        30,
        Some("Z"),
        Some("Q"),
        None,
        Outcome::AuditWouldBlock,
    );
    a.file_name = Some("zeta.exe".into());
    let mut b = exec(
        1,
        39 * D,
        31,
        Some("Z"),
        Some("Q"),
        None,
        Outcome::AuditWouldBlock,
    );
    b.file_name = Some("alpha.exe".into());
    let run = |execs: &[ExecutionRecord]| {
        let input = Input {
            doc: &d,
            owner_trust: None,
            hosts: &hosts,
            executions: execs,
            mode_history: &[],
        };
        coverage(&input, None, &Params::default(), now())
    };
    let x = run(&[a.clone(), b.clone()]);
    let y = run(&[b, a]);
    assert_eq!(x.gaps.uncovered[0].file_name.as_deref(), Some("alpha.exe"));
    assert_eq!(
        super::super::to_json(&x).unwrap(),
        super::super::to_json(&y).unwrap()
    );
    assert_eq!(x.csv(), y.csv());
}
