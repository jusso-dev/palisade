//! Tests of the policy assistant (#40): fixtures, publish gate, snapshot, and property tests.

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::context::EvaluationContext;
use crate::decision::TraceId;
use crate::evaluate::{Evaluator, Subject};
use crate::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use crate::model::ObjectType;
use crate::unknown::baseline::{SystemBaseline, system_baseline};
use crate::validate::ErrorCode;

const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
const SET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
const MANDATORY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002";
const CURATED: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0003";
/// 2026-11-25T00:00:00Z.
const NOW: Timestamp = Timestamp(1_795_564_800);

fn t(days: i64) -> Timestamp {
    Timestamp(NOW.0 + days * 86_400)
}
fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn rule_id(n: u32) -> String {
    format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
}
fn crit(field: &str, op: &str, values: &[&str]) -> Value {
    json!({"criterion": {"field": field, "operator": op, "values": values}})
}
fn hash(c: char) -> Value {
    crit("hash.sha256", "equals", &[&sha(c)])
}
fn pub_eq(v: &[&str]) -> Value {
    crit("signer.publisher", "equals", v)
}
fn ex_pub() -> Value {
    pub_eq(&["Example Ltd"])
}
fn prod_eq(v: &[&str]) -> Value {
    crit("meta.product_name", "equals", v)
}
fn dir_sw(v: &str) -> Value {
    crit("path.directory", "starts_with", &[v])
}
fn fname(v: &str) -> Value {
    crit("path.file_name", "equals", &[v])
}
fn ver(op: &str, v: &[&str]) -> Value {
    crit("meta.file_version", op, v)
}
fn all(v: &[Value]) -> Value {
    json!({"all": v})
}
fn any_of(v: &[Value]) -> Value {
    json!({"any": v})
}
fn not(v: Value) -> Value {
    json!({"not": v})
}
fn exp_at(days: i64) -> Value {
    json!({"expires_at": t(days).to_string()})
}

fn rule(n: u32, tree: Value, action: &str) -> Value {
    json!({"id": rule_id(n), "name": format!("R{n}"), "match": tree, "action": {"type": action}})
}
fn with(mut r: Value, extra: Value) -> Value {
    for (k, v) in extra.as_object().unwrap() {
        r.as_object_mut().unwrap().insert(k.clone(), v.clone());
    }
    r
}
fn rule_w(n: u32, tree: Value, action: &str, extra: Value) -> Value {
    with(rule(n, tree, action), extra)
}

/// `(id, kind, mandatory, read_only, rules)`.
type Set = (&'static str, &'static str, bool, bool, Vec<Value>);

fn doc(policy: Value, sets: Vec<Set>) -> PolicyDocument {
    let mut p = json!({"id": POLICY, "name": "Lint", "revision": 1, "mode": "enforce", "rule_sets": sets.iter().map(|s| s.0).collect::<Vec<_>>()});
    for (k, v) in policy.as_object().unwrap() {
        p.as_object_mut().unwrap().insert(k.clone(), v.clone());
    }
    let rule_sets: Vec<Value> = sets.iter().map(|(id, kind, m, ro, rules)| json!({"id": id, "name": "S", "kind": kind, "mandatory": m, "read_only": ro, "rules": rules})).collect();
    let d = PolicyDocument::from_json(
        &json!({"schema_version": "1.0.0", "policy": p, "rule_sets": rule_sets}).to_string(),
    )
    .unwrap();
    d.clone().validate().unwrap_or_else(|e| panic!("{e:#?}"));
    d
}
fn doc0(sets: Vec<Set>) -> PolicyDocument {
    doc(json!({}), sets)
}
fn mixed(rules: Vec<Value>) -> PolicyDocument {
    doc0(vec![(SET, "mixed", false, false, rules)])
}
fn vuln_doc(deny: Value, allow: Value) -> PolicyDocument {
    doc0(vec![
        (
            CURATED,
            "blocklist",
            false,
            true,
            vec![rule(1, deny, "deny")],
        ),
        (SET, "mixed", false, false, vec![rule(2, allow, "allow")]),
    ])
}

fn analyse0(d: &PolicyDocument) -> Vec<Finding> {
    analyse(d, &Facts::default(), NOW)
}
fn lint(d: &PolicyDocument, facts: &Facts) -> Vec<(FindingCode, Vec<String>)> {
    analyse(d, facts, NOW)
        .into_iter()
        .map(|f| {
            (
                f.code,
                f.rule_refs.iter().map(|r| r.rule_id.to_string()).collect(),
            )
        })
        .collect()
}
fn lint0(d: &PolicyDocument) -> Vec<(FindingCode, Vec<String>)> {
    lint(d, &Facts::default())
}
fn lint_m(rules: Vec<Value>) -> Vec<(FindingCode, Vec<String>)> {
    lint0(&mixed(rules))
}
fn has(found: &[(FindingCode, Vec<String>)], code: FindingCode, first: u32) -> bool {
    found
        .iter()
        .any(|(c, r)| *c == code && r.first() == Some(&rule_id(first)))
}
fn none_of(found: &[(FindingCode, Vec<String>)], code: FindingCode) -> bool {
    !found.iter().any(|(c, _)| *c == code)
}

fn assert_flagged(
    found: &[(FindingCode, Vec<String>)],
    code: FindingCode,
    yes: &[u32],
    no: &[u32],
) {
    for &n in yes {
        assert!(has(found, code, n), "expected {code:?} on {n}: {found:?}");
    }
    for &n in no {
        assert!(
            !has(found, code, n),
            "unexpected {code:?} on {n}: {found:?}"
        );
    }
}

fn within_secs<T>(secs: u64, f: impl FnOnce() -> T) -> T {
    #[expect(
        clippy::disallowed_methods,
        reason = "times the operation to check its performance bound"
    )]
    let start = std::time::Instant::now();
    let out = f();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(secs),
        "{:?}",
        start.elapsed()
    );
    out
}

// ----------------------------------------------------------- identity

#[test]
fn identity_path_publisher_wildcard_regex_and_signer_checks() {
    let found = lint_m(vec![
        rule(1, all(&[fname("a.exe"), prod_eq(&["A"])]), "allow"),
        rule(2, dir_sw("C:\\Tools"), "allow"),
        rule(3, hash('a'), "allow"),
    ]);
    assert_flagged(&found, FindingCode::WeakIdentity, &[1, 2], &[3]);

    // User-writable paths (direct, root, wildcard, `any`).
    let wfacts = Facts {
        writable_dirs: vec!["C:\\Tools\\Drop".into()],
        ..Facts::default()
    };
    let found = lint(
        &mixed(vec![
            rule(1, dir_sw("C:\\Tools"), "allow"),
            rule(2, dir_sw("C:\\Other"), "allow"),
            rule(3, dir_sw("c:\\tools\\drop\\x"), "allow"),
        ]),
        &wfacts,
    );
    assert_flagged(&found, FindingCode::UserWritablePathAllow, &[1, 3], &[2]);
    assert!(has(&found, FindingCode::WeakIdentity, 2));
    let found = lint(
        &mixed(vec![
            rule(1, dir_sw("C:\\"), "allow"),
            rule(
                2,
                crit("path.full", "wildcard", &["C:\\Tools\\**\\*.exe"]),
                "allow",
            ),
            rule(
                3,
                any_of(&[dir_sw("C:\\Safe"), dir_sw("C:\\Tools\\Drop")]),
                "allow",
            ),
            rule(4, dir_sw("C:\\Safe"), "allow"),
        ]),
        &wfacts,
    );
    assert_flagged(&found, FindingCode::UserWritablePathAllow, &[1, 2, 3], &[4]);

    // Restricted publishers (broad vs narrowed vs deny, and via any operator).
    let broad = pub_eq(&["os publisher"]);
    let found = lint(
        &mixed(vec![
            rule(1, broad.clone(), "allow"),
            rule(
                2,
                all(&[pub_eq(&["OS Publisher"]), prod_eq(&["Calculator"])]),
                "allow",
            ),
            rule(3, ex_pub(), "allow"),
            rule(4, broad, "deny"),
        ]),
        &Facts {
            restricted_publishers: vec!["OS Publisher".into()],
            ..Facts::default()
        },
    );
    assert_flagged(
        &found,
        FindingCode::RestrictedPublisherBroad,
        &[1],
        &[2, 3, 4],
    );
    let found = lint(
        &mixed(vec![
            rule(
                1,
                crit("signer.publisher", "starts_with", &["Example"]),
                "allow",
            ),
            rule(
                2,
                crit("signer.publisher", "wildcard", &["*ample*"]),
                "allow",
            ),
            rule(
                3,
                crit("signer.publisher", "starts_with", &["Other"]),
                "allow",
            ),
            rule(4, pub_eq(&["example ltd"]), "allow"),
        ]),
        &Facts {
            restricted_publishers: vec!["Example Ltd".into()],
            ..Facts::default()
        },
    );
    assert_flagged(
        &found,
        FindingCode::RestrictedPublisherBroad,
        &[1, 2, 4],
        &[3],
    );

    // Broad wildcards, corpus regexes, and `is_broad_path_wildcard`.
    let with_pub = |op: &str, w: &str| all(&[ex_pub(), crit("path.full", op, &[w])]);
    let found = lint_m(vec![
        rule(1, with_pub("wildcard", "C:\\*"), "allow"),
        rule(2, with_pub("wildcard", "*\\*.exe"), "allow"),
        rule(3, with_pub("wildcard", "**"), "allow"),
        rule(
            4,
            with_pub("wildcard", "C:\\Program Files\\Example\\**"),
            "allow",
        ),
        rule(5, with_pub("wildcard", "C:\\**\\*.exe"), "allow"),
    ]);
    assert_flagged(&found, FindingCode::BroadWildcard, &[1, 2, 3, 5], &[4]);
    let corpus: Vec<String> = (0..10).map(|i| format!("C:\\App{i}\\a.exe")).collect();
    let found = lint(
        &mixed(vec![
            rule(1, with_pub("regex", "C:\\\\App[0-4]\\\\.*"), "allow"),
            rule(2, with_pub("regex", "C:\\\\App1\\\\.*"), "allow"),
        ]),
        &Facts {
            path_corpus: corpus,
            ..Facts::default()
        },
    );
    assert_flagged(&found, FindingCode::BroadWildcard, &[1], &[2]);
    for (v, is_broad) in [
        ("C:\\.\\*", true),
        ("C:\\a\\..\\*", true),
        ("C:\\Windows\\**.exe", true),
        ("%WINDIR%\\**", true),
        ("\\\\server\\share\\**", true),
        ("%TEMP%\\**", false),
        ("%PROGRAMFILES%\\Example\\**", false),
        ("C:\\Program Files\\Example\\*.exe", false),
    ] {
        assert_eq!(is_broad_path_wildcard(v), is_broad, "{v}");
    }

    // Regex cost.
    let found = lint_m(vec![
        rule(
            1,
            all(&[
                hash('a'),
                crit("meta.product_name", "regex", &["(\\w{20}){1}"]),
            ]),
            "deny",
        ),
        rule(
            2,
            all(&[hash('b'), crit("meta.product_name", "regex", &["ab+c"])]),
            "deny",
        ),
    ]);
    assert_flagged(&found, FindingCode::RegexCost, &[1], &[2]);
    assert!(
        regex_near_limit("(\\w{20}){1}", false)
            && !regex_near_limit("ab+c", false)
            && !regex_near_limit("(\\w{20}){10}", false)
    );

    // Revoked/expired signers and negated-test handling.
    let cfacts = Facts {
        certificates: BTreeMap::from([
            ("Gone Ltd".into(), CertificateState::Revoked),
            (sha('C'), CertificateState::Expired),
        ]),
        restricted_publishers: vec!["OS Publisher".into()],
        ..Facts::default()
    };
    let found = lint(
        &mixed(vec![
            rule(1, pub_eq(&["gone ltd"]), "allow"),
            rule(
                2,
                crit("signer.leaf_thumbprint", "equals", &[&sha('c')]),
                "allow",
            ),
            rule(3, ex_pub(), "allow"),
            rule(4, pub_eq(&["Gone Ltd"]), "deny"),
        ]),
        &cfacts,
    );
    assert_flagged(
        &found,
        FindingCode::RevokedOrExpiredSigner,
        &[1, 2],
        &[3, 4],
    );
    let found = lint(
        &mixed(vec![
            rule(1, all(&[hash('a'), not(pub_eq(&["Gone Ltd"]))]), "allow"),
            rule(
                2,
                all(&[
                    ex_pub(),
                    not(crit("path.directory", "wildcard", &["C:\\*"])),
                ]),
                "allow",
            ),
            rule(
                3,
                all(&[pub_eq(&["OS Publisher"]), not(fname("cmd.exe"))]),
                "allow",
            ),
            rule(
                4,
                any_of(&[
                    all(&[pub_eq(&["OS Publisher"]), prod_eq(&["Calc"])]),
                    pub_eq(&["OS Publisher"]),
                ]),
                "allow",
            ),
            rule(5, all(&[hash('b'), pub_eq(&["Gone Ltd"])]), "allow"),
        ]),
        &cfacts,
    );
    assert_flagged(&found, FindingCode::RevokedOrExpiredSigner, &[5], &[1]);
    assert!(!has(&found, FindingCode::BroadWildcard, 2));
    assert_flagged(&found, FindingCode::RestrictedPublisherBroad, &[3, 4], &[]);
}

// -------------------------------------------------- duplicates & conflicts

#[test]
fn duplicate_rules_and_principals() {
    let (a, b) = (
        all(&[hash('A'), pub_eq(&["X", "y"])]),
        all(&[pub_eq(&["Y", "x"]), hash('a')]),
    );
    let found = lint_m(vec![
        rule(1, a, "allow"),
        rule(2, b.clone(), "allow"),
        rule(3, b.clone(), "deny"),
        rule_w(4, b, "allow", json!({"object_types": ["installer"]})),
    ]);
    assert!(
        found
            .iter()
            .any(|(c, r)| *c == FindingCode::DuplicateRule && r == &vec![rule_id(2), rule_id(1)]),
        "{found:?}"
    );
    assert_flagged(&found, FindingCode::DuplicateRule, &[], &[3, 4]);

    let re = |p: &str| all(&[hash('a'), crit("meta.product_name", "regex", &[p])]);
    assert!(none_of(
        &lint_m(vec![
            rule(1, re("\\w+"), "deny"),
            rule(2, re("\\W+"), "deny")
        ]),
        FindingCode::DuplicateRule
    ));
    assert!(none_of(
        &lint_m(vec![
            rule(3, hash('c'), "allow"),
            rule_w(4, hash('c'), "allow", exp_at(30))
        ]),
        FindingCode::DuplicateRule
    ));

    let found = lint_m(vec![
        rule(7, hash('d'), "allow"),
        rule(5, hash('d'), "allow"),
        rule(6, hash('d'), "allow"),
    ]);
    let dups: Vec<&Vec<String>> = found
        .iter()
        .filter(|(c, _)| *c == FindingCode::DuplicateRule)
        .map(|(_, r)| r)
        .collect();
    assert_eq!(
        dups,
        vec![&vec![rule_id(6), rule_id(5)], &vec![rule_id(7), rule_id(5)]]
    );

    let fm = doc(
        json!({"precedence_model": "first_match"}),
        vec![(
            SET,
            "mixed",
            false,
            false,
            vec![
                rule_w(1, hash('e'), "allow", json!({"order": 100_100})),
                rule_w(2, hash('e'), "allow", json!({"order": 100_200})),
            ],
        )],
    );
    assert!(none_of(&lint0(&fm), FindingCode::DuplicateRule));
    let at = |s: &str, e: &str| all(&[hash('a'), crit("time.local_time", "time_between", &[s, e])]);
    assert!(none_of(
        &lint_m(vec![
            rule(1, at("22:00", "06:00"), "allow"),
            rule(2, at("06:00", "22:00"), "allow")
        ]),
        FindingCode::DuplicateRule
    ));
    assert!(has(
        &lint_m(vec![
            rule(1, at("22:00", "06:00"), "allow"),
            rule(2, at("22:00", "06:00"), "allow")
        ]),
        FindingCode::DuplicateRule,
        2
    ));

    let g = |op: &str, v: &[&str]| crit("user.groups", op, v);
    let found = lint_m(vec![
        rule(
            1,
            all(&[
                hash('a'),
                g("member_of", &["S-1-5-32-544"]),
                g("not_member_of", &["s-1-5-32-0544"]),
            ]),
            "deny",
        ),
        rule(
            2,
            all(&[hash('b'), g("member_of", &["S-1-5-32-545", "S-1-5-32-545"])]),
            "deny",
        ),
        rule(
            3,
            all(&[
                hash('c'),
                g("member_of", &["S-1-5-32-545"]),
                g("not_member_of", &["S-1-5-32-544"]),
            ]),
            "deny",
        ),
        rule(
            4,
            all(&[
                hash('d'),
                g("member_of", &["S-1-5-32-544"]),
                not(g("member_of", &["S-1-5-32-544"])),
            ]),
            "deny",
        ),
        rule(
            5,
            all(&[
                hash('e'),
                g("member_of", &["S-1-5-32-545"]),
                g("member_of", &["S-1-5-32-545"]),
            ]),
            "deny",
        ),
    ]);
    assert_flagged(&found, FindingCode::DuplicatePrincipal, &[1, 2, 4, 5], &[3]);
}

#[test]
fn conflicts_shadowing_scoping_and_signer_options() {
    let d = doc0(vec![
        (
            MANDATORY,
            "blocklist",
            true,
            false,
            vec![rule(1, pub_eq(&["Bad Ltd"]), "deny")],
        ),
        (
            SET,
            "mixed",
            false,
            false,
            vec![
                rule(2, all(&[pub_eq(&["Bad Ltd"]), hash('a')]), "allow"),
                rule(3, pub_eq(&["Good Ltd"]), "allow"),
            ],
        ),
    ]);
    assert_flagged(&lint0(&d), FindingCode::IneffectiveVsMandatory, &[2], &[3]);

    let admins = json!({"scope": {"principals": {"include": [{"well_known": "administrators"}]}}});
    let found = lint_m(vec![
        rule_w(1, hash('a'), "deny", admins.clone()),
        rule(2, hash('a'), "allow"),
        rule_w(3, hash('b'), "allow", admins.clone()),
        rule(4, hash('b'), "allow"),
        rule_w(5, hash('c'), "allow", admins.clone()),
        rule_w(6, hash('c'), "allow", admins),
    ]);
    assert!(!has(&found, FindingCode::Shadowed, 2));
    assert_flagged(&found, FindingCode::DuplicateRule, &[6], &[4]);

    let found = lint_m(vec![
        rule(1, pub_eq(&["Example Ltd", "Other Ltd"]), "deny"),
        rule(2, all(&[ex_pub(), hash('a')]), "allow"),
        rule(3, pub_eq(&["Third Ltd"]), "allow"),
        rule(4, all(&[ex_pub(), hash('b')]), "deny"),
    ]);
    assert_flagged(&found, FindingCode::Shadowed, &[2], &[3, 4]);
    assert!(
        !found
            .iter()
            .any(|(c, r)| *c == FindingCode::Contradiction && r.contains(&rule_id(2)))
    );

    let fm = doc(
        json!({"precedence_model": "first_match"}),
        vec![(
            SET,
            "mixed",
            false,
            false,
            vec![
                rule_w(1, ex_pub(), "allow", json!({"order": 100_100})),
                rule_w(
                    2,
                    all(&[ex_pub(), hash('a')]),
                    "deny",
                    json!({"order": 100_200}),
                ),
                rule_w(
                    3,
                    all(&[ex_pub(), hash('b')]),
                    "deny",
                    json!({"order": 100_050}),
                ),
            ],
        )],
    );
    let found = lint0(&fm);
    assert_flagged(&found, FindingCode::Shadowed, &[2], &[3]);
    assert!(found.iter().any(|(c, r)| *c == FindingCode::Contradiction
        && r.contains(&rule_id(1))
        && r.contains(&rule_id(3))));

    let allow = rule(2, all(&[ex_pub(), hash('a')]), "allow");
    for cover in [
        rule_w(1, ex_pub(), "deny", exp_at(10)),
        rule_w(1, ex_pub(), "deny", json!({"object_types": ["installer"]})),
        rule(
            1,
            json!({"criterion": {"field": "signer.publisher", "operator": "equals", "values": ["Example Ltd"], "signer": {"min_key_bits": 4096}}}),
            "deny",
        ),
    ] {
        assert!(none_of(
            &lint_m(vec![cover, allow.clone()]),
            FindingCode::Shadowed
        ));
    }
    let victim = json!({"id": rule_id(2), "name": "V", "match": all(&[ex_pub(), hash('a')]), "action": {"type": "deny", "unknown_as": "match"}});
    assert!(none_of(
        &lint_m(vec![rule(1, ex_pub(), "deny"), victim]),
        FindingCode::Shadowed
    ));
}

// --------------------------------------------------- lifecycle & governance

#[test]
fn lifecycle_staleness_and_governance_checks() {
    let found = lint_m(vec![
        rule_w(1, hash('a'), "allow", exp_at(-1)),
        rule_w(2, hash('b'), "allow", exp_at(5)),
        rule_w(3, hash('c'), "allow", exp_at(60)),
        rule_w(
            4,
            hash('d'),
            "allow",
            json!({"metadata": {"review_by": "2026-01-01"}}),
        ),
        rule_w(
            5,
            hash('e'),
            "allow",
            json!({"metadata": {"review_by": "2027-01-01"}}),
        ),
    ]);
    assert!(has(&found, FindingCode::ExpiredRulePresent, 1));
    assert_flagged(&found, FindingCode::ExpiringSoon, &[2], &[3]);
    assert_flagged(&found, FindingCode::ReviewOverdue, &[4], &[5]);

    let exp = analyse0(&mixed(vec![
        rule_w(
            1,
            hash('a'),
            "deny",
            json!({"expires_at": t(-1).to_string(), "on_expire": "convert_to_audit"}),
        ),
        rule_w(2, hash('b'), "deny", exp_at(-1)),
    ]));
    let find_exp = |n: u32| {
        exp.iter()
            .find(|f| {
                f.code == FindingCode::ExpiredRulePresent
                    && f.rule_refs[0].rule_id.to_string() == rule_id(n)
            })
            .unwrap()
    };
    assert!(
        find_exp(1).fix.is_none()
            && find_exp(1).message.contains("still audits")
            && find_exp(2).fix == Some(Fix::RemoveRule)
    );

    // Stale rules & trust_source exemption.
    let old = json!({"metadata": {"created_at": t(-365).to_string()}});
    let d = mixed(vec![
        rule_w(1, hash('a'), "allow", old.clone()),
        rule_w(2, hash('b'), "allow", old.clone()),
        rule_w(3, hash('c'), "allow", old),
        rule_w(
            4,
            hash('d'),
            "allow",
            json!({"metadata": {"created_at": t(-10).to_string()}}),
        ),
    ]);
    let rid = |n| rule_id(n).parse().unwrap();
    let ufacts = Facts {
        usage: BTreeMap::from([
            (
                rid(1),
                Usage {
                    last_matched_at: Some(t(-200)),
                    devices_online: true,
                },
            ),
            (
                rid(2),
                Usage {
                    last_matched_at: Some(t(-5)),
                    devices_online: true,
                },
            ),
            (
                rid(3),
                Usage {
                    last_matched_at: None,
                    devices_online: false,
                },
            ),
            (
                rid(4),
                Usage {
                    last_matched_at: None,
                    devices_online: true,
                },
            ),
        ]),
        ..Facts::default()
    };
    assert_flagged(&lint(&d, &ufacts), FindingCode::StaleRule, &[1], &[2, 3, 4]);
    assert_eq!(
        analyse(&d, &ufacts, NOW)
            .into_iter()
            .find(|f| f.code == FindingCode::StaleRule)
            .unwrap()
            .fix,
        Some(Fix::ConvertToAudit)
    );
    let trust = json!({"id": rule_id(1), "name": "T", "object_types": ["installer"], "match": hash('a'),
        "action": {"type": "trust_source", "mode": "direct", "scope_paths": ["C:\\Apps"]}, "metadata": {"created_at": t(-365).to_string()}});
    assert!(none_of(
        &lint(
            &mixed(vec![trust]),
            &Facts {
                usage: BTreeMap::from([(
                    rid(1),
                    Usage {
                        last_matched_at: None,
                        devices_online: true
                    }
                )]),
                ..Facts::default()
            }
        ),
        FindingCode::StaleRule
    ));

    // Governance: missing justification, exception expiry/start, future-dated metadata.
    let mut gd = mixed(vec![
        rule(1, hash('a'), "allow"),
        rule_w(
            2,
            hash('b'),
            "allow",
            json!({"metadata": {"justification": "needed", "created_at": NOW.to_string()}}),
        ),
        rule_w(
            3,
            hash('c'),
            "allow",
            json!({"metadata": {"exception": true, "justification": "x", "created_at": NOW.to_string()}}),
        ),
    ]);
    gd.policy.governance.require_justification = Some(true);
    let found = lint0(&gd);
    assert_flagged(&found, FindingCode::MissingJustification, &[1], &[2]);
    assert_flagged(&found, FindingCode::ExceptionWithoutExpiry, &[3], &[2]);

    let mut ex = mixed(vec![rule_w(
        1,
        hash('a'),
        "allow",
        json!({"expires_at": t(30).to_string(), "metadata": {"exception": true, "justification": "x", "approved_by": "ciso", "risk_rating": "low", "review_by": "2027-01-01"}}),
    )]);
    ex.policy.governance.require_justification = Some(true);
    assert!(
        has(&lint0(&ex), FindingCode::ExceptionWithoutExpiry, 1)
            && ex
                .validate()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::ExceptionIncomplete)
    );

    let future: Vec<(String, String)> = analyse0(&mixed(vec![
        rule_w(1, hash('a'), "allow", json!({"metadata": {"created_at": t(10).to_string()}})),
        rule_w(2, hash('b'), "allow", json!({"metadata": {"approved_at": t(1).to_string(), "last_reviewed_at": t(2).to_string()}})),
        rule_w(3, hash('c'), "allow", json!({"metadata": {"created_at": NOW.to_string(), "approved_at": t(-1).to_string()}})),
    ])).into_iter().filter(|f| f.code == FindingCode::FutureDatedMetadata).map(|f| (f.rule_refs[0].rule_id.to_string(), f.message)).collect();
    assert!(
        future.len() == 3
            && future.iter().all(|(r, _)| *r != rule_id(3))
            && future[0].1.contains("created_at")
    );

    // F1: read_only is governed; only engine-built system baseline is exempt.
    let ro = PolicyDocument::from_json(&json!({
        "schema_version": "1.0.0",
        "policy": {"id": POLICY, "name": "Lint", "revision": 1, "mode": "enforce", "unknown": {"preset": "e8_ml2"}, "rule_sets": [CURATED]},
        "rule_sets": [{"id": CURATED, "name": "S", "kind": "baseline", "read_only": true, "rules": [rule(1, pub_eq(&["OS Publisher"]), "allow")]}],
    }).to_string()).unwrap();
    assert!(
        ro.clone()
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code == ErrorCode::JustificationRequired)
    );
    let rof = analyse0(&ro);
    assert!(
        rof.iter()
            .any(|f| f.code == FindingCode::MissingJustification)
            && matches!(publish_gate(&rof, None), Gate::Blocked(_))
            && crate::lifecycle::review_due(&ro, NOW.date()).len() == 1
    );

    let base = || {
        PolicyDocument::from_json(&json!({"schema_version": "1.0.0", "policy": {"id": POLICY, "name": "Lint", "revision": 1, "mode": "enforce", "unknown": {"preset": "e8_ml2"}, "rule_sets": []}}).to_string()).unwrap()
    };
    let real = base()
        .validate()
        .unwrap()
        .with_system_baseline(&SystemBaseline {
            publishers: vec!["OS Publisher".into()],
            writable_dirs: vec!["C:\\Windows\\Flagged".into()],
        })
        .unwrap();
    let rf = analyse0(real.document());
    assert!(!rf.iter().any(|f| matches!(
        f.code,
        FindingCode::MissingJustification
            | FindingCode::ExceptionWithoutExpiry
            | FindingCode::ReviewOverdue
    )));
    assert!(
        publish_gate(&rf, None) == Gate::Pass
            && crate::lifecycle::review_due(real.document(), NOW.date()).is_empty()
    );

    let mut forged = base();
    let bset = system_baseline(
        &SystemBaseline {
            publishers: vec!["Any Vendor Ltd".into()],
            writable_dirs: vec![],
        },
        forged.policy.precedence_model,
        forged.policy.precedence_options.priority_direction,
    )
    .unwrap();
    forged.policy.rule_sets.push(bset.id);
    forged.rule_sets.push(bset);
    assert!(
        forged
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code == ErrorCode::ReservedRuleSetId && e.path == "/rule_sets/0/id")
    );
    assert!(
        real.document()
            .clone()
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code == ErrorCode::ReservedRuleSetId)
    );
}

// ---------------------------------------------------- vulnerable versions

#[test]
fn vulnerable_versions_bounds_indexing_and_edge_cases() {
    let d = doc0(vec![
        (
            CURATED,
            "blocklist",
            false,
            true,
            vec![rule(
                1,
                all(&[ex_pub(), ver("version_lt", &["2.0"])]),
                "deny",
            )],
        ),
        (
            SET,
            "mixed",
            false,
            false,
            vec![
                rule(
                    2,
                    all(&[ex_pub(), prod_eq(&["Tool"]), ver("version_ge", &["1.0"])]),
                    "allow",
                ),
                rule(
                    3,
                    all(&[ex_pub(), prod_eq(&["Tool"]), ver("version_ge", &["2.0"])]),
                    "allow",
                ),
            ],
        ),
    ]);
    assert_flagged(
        &lint0(&d),
        FindingCode::VulnerableVersionAllowed,
        &[2],
        &[3],
    );

    let tool = |n: u32, extra: &[Value]| {
        let mut items = vec![ex_pub(), prod_eq(&["Tool"])];
        items.extend_from_slice(extra);
        rule(n, all(&items), "allow")
    };
    let d = doc0(vec![
        (
            CURATED,
            "blocklist",
            false,
            true,
            vec![rule(
                1,
                all(&[
                    ex_pub(),
                    prod_eq(&["Tool"]),
                    ver("version_ge", &["1.2"]),
                    ver("version_lt", &["2.0"]),
                ]),
                "deny",
            )],
        ),
        (
            SET,
            "mixed",
            false,
            false,
            vec![
                tool(2, &[ver("version_ge", &["2.0"])]),
                tool(
                    3,
                    &[ver("version_le", &["3.0"]), ver("version_ge", &["2.0"])],
                ),
                tool(4, &[ver("version_eq", &["2.0", "2.1"])]),
                tool(5, &[ver("version_ge", &["1.0"])]),
                tool(6, &[ver("version_eq", &["1.0", "1.5"])]),
                rule(7, all(&[ex_pub(), prod_eq(&["Other"])]), "allow"),
                with(tool(8, &[ver("version_ge", &["1.0"])]), exp_at(-1)),
            ],
        ),
    ]);
    assert_flagged(
        &lint0(&d),
        FindingCode::VulnerableVersionAllowed,
        &[5, 6],
        &[2, 3, 4, 7, 8],
    );

    let allow_ge1 = all(&[ex_pub(), ver("version_ge", &["1.0"])]);
    let vd = vuln_doc(
        all(&[ex_pub(), ver("version_lt", &["2.0"])]),
        allow_ge1.clone(),
    );
    assert!(has(&lint0(&vd), FindingCode::VulnerableVersionAllowed, 2));
    assert!(
        !analyse_with(
            &vd,
            &Facts::default(),
            NOW,
            &Options {
                max_pair_checks: 0,
                ..Options::default()
            }
        )
        .iter()
        .any(|f| f.code == FindingCode::VulnerableVersionAllowed)
    );
    let other_keys = identity_name_keys(&serde_json::from_value(pub_eq(&["Other Ltd"])).unwrap());
    assert!(
        identity_name_keys(&vd.rule_sets[0].rules[0].match_)
            .iter()
            .all(|k| !other_keys.contains(k))
    );

    assert!(!has(
        &lint0(&vuln_doc(ex_pub(), allow_ge1.clone())),
        FindingCode::VulnerableVersionAllowed,
        2
    ));
    let disj_d = all(&[
        ex_pub(),
        ver("version_lt", &["2.0"]),
        crit("meta.product_version", "version_lt", &["5.0"]),
    ]);
    let disj_a = all(&[
        ex_pub(),
        ver("version_ge", &["1.0"]),
        crit("meta.product_version", "version_ge", &["5.0"]),
    ]);
    assert!(!has(
        &lint0(&vuln_doc(disj_d, disj_a)),
        FindingCode::VulnerableVersionAllowed,
        2
    ));

    let vc = |op: &str, v: &[&str]| -> Criterion {
        serde_json::from_value(json!({"field": "meta.file_version", "operator": op, "values": v}))
            .unwrap()
    };
    assert_eq!(
        (
            version_ranges(&vc("version_lt", &["0.0.0.0"])),
            version_ranges(&vc("version_gt", &["65535.65535.65535.65535"]))
        ),
        (Some(vec![]), Some(vec![]))
    );
    assert!(!has(
        &lint0(&vuln_doc(
            all(&[ex_pub(), ver("version_lt", &["0.0.0.0"])]),
            allow_ge1
        )),
        FindingCode::VulnerableVersionAllowed,
        2
    ));
}

// ------------------------------------------- hashes, gate, codes & budget

#[test]
fn hash_rules_severities_gate_stability_and_budget() {
    let found = lint_m(vec![
        rule(1, hash('a'), "allow"),
        rule(
            2,
            all(&[
                hash('a'),
                crit("user.groups", "member_of", &["S-1-5-32-544"]),
            ]),
            "allow",
        ),
        rule(3, all(&[hash('a'), dir_sw("C:\\Tools")]), "allow"),
        rule(4, all(&[hash('a'), pub_eq(&["Example"])]), "deny"),
        rule(5, all(&[prod_eq(&["A"]), any_of(&[hash('b')])]), "allow"),
        rule(6, any_of(&[hash('c'), fname("a.exe")]), "deny"),
        rule(7, all(&[fname("a.exe"), not(hash('d'))]), "deny"),
        rule(
            8,
            all(&[
                crit("hash.sha1", "equals", &[&"e".repeat(40)]),
                fname("a.exe"),
            ]),
            "deny",
        ),
    ]);
    assert_eq!(
        (1..=8)
            .filter(|n| has(&found, FindingCode::HashWithOtherCriteria, *n))
            .collect::<Vec<_>>(),
        [3, 4, 5]
    );
    assert_eq!(
        (
            FindingCode::HashWithOtherCriteria.default_severity(),
            FindingCode::from_name("hash_with_other_criteria")
        ),
        (
            FindingSeverity::Info,
            Some(FindingCode::HashWithOtherCriteria)
        )
    );

    let hd = mixed(
        (0..12u32)
            .map(|n| {
                rule(
                    n + 1,
                    crit("hash.sha256", "equals", &[&format!("{n:064x}")]),
                    "allow",
                )
            })
            .collect(),
    );
    assert!(
        analyse_with(
            &hd,
            &Facts::default(),
            NOW,
            &Options {
                max_inline_hashes: 10,
                ..Options::default()
            }
        )
        .iter()
        .any(|f| f.code == FindingCode::TooManyHashRules)
    );
    assert!(
        !analyse0(&hd)
            .iter()
            .any(|f| f.code == FindingCode::TooManyHashRules)
    );

    // Severities, publish gate, and F6 floor on default severity.
    let mut d = mixed(vec![rule(1, fname("a.exe"), "allow")]);
    let f = analyse0(&d);
    assert_eq!(
        (f[0].severity, publish_gate(&f, None)),
        (FindingSeverity::Warning, Gate::Pass)
    );
    d.policy
        .governance
        .severity
        .insert("weak_identity".into(), FindingSeverity::Error);
    let f = analyse0(&d);
    assert!(
        f[0].severity == FindingSeverity::Error
            && matches!(publish_gate(&f, None), Gate::Blocked(ref e) if e.len() == 1)
    );
    assert!(matches!(
        publish_gate(
            &f,
            Some(&Override {
                actor: "admin".into(),
                reason: " ".into()
            })
        ),
        Gate::Blocked(_)
    ));
    let ok = Override {
        actor: "admin".into(),
        reason: "accepted risk, ticket CHG-1".into(),
    };
    assert!(
        matches!(publish_gate(&f, Some(&ok)), Gate::Overridden { ref reason, .. } if reason == "accepted risk, ticket CHG-1")
    );

    let mut d = mixed(vec![rule(1, fname("a.exe"), "allow")]);
    d.policy.governance.require_justification = Some(true);
    d.policy
        .governance
        .severity
        .insert("missing_justification".into(), FindingSeverity::Info);
    assert!(
        d.clone()
            .validate()
            .unwrap_err()
            .iter()
            .any(|e| e.code == ErrorCode::InvalidGovernance
                && e.path == "/policy/governance/severity/missing_justification"
                && e.message.contains("missing_justification"))
    );
    let f = analyse0(&d);
    assert!(
        f.iter()
            .find(|x| x.code == FindingCode::MissingJustification)
            .unwrap()
            .severity
            == FindingSeverity::Error
            && matches!(publish_gate(&f, None), Gate::Blocked(_))
    );
    d.policy.governance.require_justification = None;
    d.policy.governance.severity.clear();
    d.policy
        .governance
        .severity
        .insert("weak_identity".into(), FindingSeverity::Error);
    d.policy
        .governance
        .severity
        .insert("expiring_soon".into(), FindingSeverity::Info);
    d.clone().validate().unwrap();
    assert_eq!(
        analyse0(&d)
            .iter()
            .find(|x| x.code == FindingCode::WeakIdentity)
            .unwrap()
            .severity,
        FindingSeverity::Error
    );

    // Unique stable names, order independence, and candidate cap/budget.
    assert_eq!(
        FindingCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect::<BTreeSet<_>>()
            .len(),
        FindingCode::ALL.len()
    );
    for c in FindingCode::ALL {
        assert_eq!(
            (
                FindingCode::from_name(c.as_str()),
                serde_json::to_value(c).unwrap()
            ),
            (Some(c), json!(c.as_str()))
        );
    }

    let rules = vec![
        rule(1, ex_pub(), "deny"),
        rule(2, all(&[ex_pub(), hash('a')]), "allow"),
        rule(3, fname("a.exe"), "allow"),
        rule(4, fname("a.exe"), "allow"),
    ];
    let mut rev = rules.clone();
    rev.reverse();
    let norm = |fs: &[Finding]| {
        let mut v: Vec<_> = fs
            .iter()
            .map(|f| {
                let mut r = f.rule_refs.clone();
                if matches!(
                    f.code,
                    FindingCode::DuplicateRule | FindingCode::Contradiction
                ) {
                    r.sort();
                }
                (f.code, r)
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(norm(&analyse0(&mixed(rules))), norm(&analyse0(&mixed(rev))));

    let index = BTreeMap::from([(
        key(Field::SignerPublisher, "Example Ltd"),
        (0..100_000).collect::<Vec<_>>(),
    )]);
    let tree: Match = serde_json::from_value(ex_pub()).unwrap();
    let (mut budget, mut small) = (1_000_000, 10);
    let got = candidates(&tree, &index, &[], &mut budget).unwrap();
    assert_eq!(
        (got.len(), got.iter().next_back(), 1_000_000 - budget),
        (MAX_CANDIDATES, Some(&(MAX_CANDIDATES - 1)), MAX_CANDIDATES)
    );
    assert_eq!(candidates(&tree, &index, &[], &mut small), None);
}

// -------------------------------------------------- scale & snapshot

#[test]
fn analyse_scales_to_large_and_shared_scope_policies() {
    let mut rules: Vec<Value> = (0..20_000u32)
        .map(|n| json!({"id": format!("01936b2e-{:04x}-7{:03x}-9f21-0a1b2c3d4e61", n >> 12, n & 0xfff), "name": "H", "match": crit("hash.sha256", "equals", &[&format!("{n:064x}")]), "action": {"type": "allow"}}))
        .collect();
    rules.extend((0..2_000u32).map(|n| json!({"id": format!("01936b2e-ffff-7{:03x}-9f21-0a1b2c3d{:04x}", n & 0xfff, n), "name": "P", "match": pub_eq(&[&format!("Publisher {n}")]), "action": {"type": "allow"}})));
    let big = PolicyDocument::from_json(&json!({"schema_version": "1.0.0", "policy": {"id": POLICY, "name": "Big", "revision": 1, "mode": "enforce", "rule_sets": [SET]}, "rule_sets": [{"id": SET, "name": "S", "kind": "allowlist", "rules": rules}]}).to_string()).unwrap();
    assert!(
        within_secs(30, || analyse0(&big))
            .iter()
            .all(|f| f.code != FindingCode::Shadowed)
    );

    let scoped_rules: Vec<Value> = (0..5_000u32)
        .map(|n| json!({"id": format!("01936b2e-{:04x}-7{:03x}-9f21-0a1b2c3d4e61", n >> 12, n & 0xfff), "name": "R",
            "match": {"all": [{"criterion": {"field": "user.is_admin", "operator": "is_false"}}, crit("hash.sha256", "equals", &[&format!("{n:064x}")])]}, "action": {"type": "deny"}}))
        .collect();
    let scoped = PolicyDocument::from_json(&json!({"schema_version": "1.0.0", "policy": {"id": POLICY, "name": "Scoped", "revision": 1, "mode": "enforce", "rule_sets": [SET]}, "rule_sets": [{"id": SET, "name": "S", "kind": "blocklist", "rules": scoped_rules}]}).to_string()).unwrap();
    within_secs(30, || analyse0(&scoped));
    assert!(
        analyse_with(
            &scoped,
            &Facts::default(),
            NOW,
            &Options {
                max_pair_checks: 10,
                ..Options::default()
            }
        )
        .iter()
        .all(|f| f.code != FindingCode::Shadowed)
    );
}

/// Regenerate with `PALISADE_BLESS=1 cargo test -p palisade-policy analysis::`.
#[test]
fn lint_snapshot_of_the_example_policies() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<_> = std::fs::read_dir(root.join("../../docs/examples/policies"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    names.sort();
    let mut text = String::new();
    for path in names {
        let d = PolicyDocument::from_yaml(
            &std::fs::read_to_string(&path)
                .unwrap()
                .replace("\r\n", "\n"),
        )
        .unwrap();
        text.push_str(&format!(
            "# {}\n",
            path.file_name().unwrap().to_string_lossy()
        ));
        for f in analyse0(&d) {
            let rules: Vec<String> = f.rule_refs.iter().map(|r| r.rule_id.to_string()).collect();
            text.push_str(&format!(
                "{} {:?} {}\n",
                f.code,
                f.severity,
                rules.join(" ")
            ));
        }
    }
    let snap = root.join("tests/snapshots/lint/examples.txt");
    if std::env::var_os("PALISADE_BLESS").is_some() {
        std::fs::create_dir_all(snap.parent().unwrap()).unwrap();
        std::fs::write(&snap, &text).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&snap)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(committed == text, "{} differs:\n{text}", snap.display());
}

// ------------------------------------------- shadowed rules never decide

fn objects() -> Vec<ObjectFacts> {
    let mut out = Vec::new();
    for h in ['a', 'b', 'c'] {
        for p in ["P1", "P2", "P3"] {
            for prod in ["X", "Y"] {
                out.push(
                    ObjectFacts::new()
                        .with(Field::HashSha256, sha(h))
                        .with(Field::MetaProductName, prod)
                        .with_path(
                            PathFact::new(
                                "C:\\Tools\\a.exe",
                                &palisade_core::path::VolumeMap::new(),
                            )
                            .with_user_writable(false)
                            .with_volume(crate::unknown::VolumeKind::Fixed),
                        )
                        .with_signers(vec![SignerFact {
                            status: SignerStatus::Valid,
                            source: SignatureSource::Embedded,
                            publisher: Some(p.into()),
                            issuer: None,
                            leaf_thumbprint_sha256: None,
                            details: Default::default(),
                        }]),
                );
            }
        }
    }
    out
}

fn arb_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        prop::sample::subsequence(vec!['a', 'b', 'c'], 1..=3).prop_map(|v| json!({"criterion": {"field": "hash.sha256", "operator": "equals", "values": v.into_iter().map(sha).collect::<Vec<_>>()}})),
        prop::sample::subsequence(vec!["P1", "P2", "P3"], 1..=3).prop_map(|v| pub_eq(&v)),
    ]
}

fn arb_tree() -> impl Strategy<Value = Value> {
    let extra = prop::sample::subsequence(vec!["X", "Y"], 1..=2).prop_map(|v| prod_eq(&v));
    prop_oneof![
        arb_leaf(),
        (arb_leaf(), arb_leaf()).prop_map(|(a, b)| all(&[a, b])),
        (arb_leaf(), arb_leaf()).prop_map(|(a, b)| any_of(&[a, b])),
        (arb_leaf(), extra).prop_map(|(a, b)| all(&[a, b])),
    ]
}

fn arb_rules() -> impl Strategy<Value = Vec<(Value, bool, bool, u32)>> {
    prop::collection::vec(
        (
            arb_tree(),
            any::<bool>(),
            any::<bool>(),
            100_001u32..100_100,
        ),
        2..7,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn shadowed_and_ineffective_rules_never_decide(rules in arb_rules(), first_match in any::<bool>()) {
        let model = if first_match { "first_match" } else { "deny_wins" };
        let (mut mandatory, mut ordinary) = (Vec::new(), Vec::new());
        for (i, (tree, deny, mand, order)) in rules.iter().enumerate() {
            let r = rule_w(u32::try_from(i).unwrap() + 1, tree.clone(), if *deny || *mand { "deny" } else { "allow" }, json!({"order": order}));
            if *mand { mandatory.push(r) } else { ordinary.push(r) }
        }
        let mut sets: Vec<Set> = vec![(SET, "mixed", false, false, ordinary)];
        if !mandatory.is_empty() { sets.push((MANDATORY, "blocklist", true, false, mandatory)); }
        let d = doc(json!({"precedence_model": model}), sets);
        let never: BTreeSet<RuleId> = analyse0(&d).iter().filter(|f| matches!(f.code, FindingCode::Shadowed | FindingCode::IneffectiveVsMandatory)).map(|f| f.rule_refs[0].rule_id).collect();
        let v = d.validate().unwrap();
        let e = Evaluator::new(&v).unwrap();
        let (variables, context) = (PathVariables::new(), EvaluationContext::new());
        for facts in objects() {
            let decision = e.evaluate(&Subject { object_type: ObjectType::Executable, facts: &facts, variables: &variables, context: &context }, TraceId([0; 16]));
            if let Some(r) = decision.matched_rule() {
                prop_assert!(!never.contains(&r.rule_id), "rule {} decided but was reported as never deciding", r.rule_id);
            }
        }
    }

    #[test]
    fn covers_is_sound(a in arb_tree(), b in arb_tree()) {
        let (a, b): (Match, Match) = (serde_json::from_value(a).unwrap(), serde_json::from_value(b).unwrap());
        if covers(&a, &b) {
            let (ca, cb) = (crate::condition::CompiledMatch::compile(&a).unwrap(), crate::condition::CompiledMatch::compile(&b).unwrap());
            let (variables, context) = (PathVariables::new(), EvaluationContext::new());
            let ctx = crate::ops::EvalContext { action: ActionKind::Deny, variables: &variables, context: &context };
            for facts in objects() {
                if cb.eval(&facts, &ctx).matches() { prop_assert!(ca.eval(&facts, &ctx).matches()); }
            }
        }
    }
}
