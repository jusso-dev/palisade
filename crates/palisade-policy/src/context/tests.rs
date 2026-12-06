//! Tests for context criteria (#33), with a mock context.

use proptest::prelude::*;

use super::{
    Date, DeviceContext, EvaluationContext, IntegrityLevel, NetworkContext, Probe, Probes,
    ProcessAncestor, ProcessContext, SessionContext, SessionType, TimeContext, UserContext,
    Weekday, normalize_object_id, normalize_principal, normalize_sid, parse_time_of_day,
};
use crate::facts::{ObjectFacts, PathVariables};
use crate::model::{ActionKind, Cadence, CostClass, Criterion, Field, FieldClass, Operator};
use crate::ops::{CompileErrorKind, CompiledCriterion, EvalContext, Note, Tri};
use Tri::{Match, NoMatch, Unknown};

const ADMINS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const GROUP_ID: &str = "6F1C2A3B-4D5E-4F60-8A9B-0C1D2E3F4A5B";

fn s(v: &str) -> Option<String> {
    Some(v.to_owned())
}
fn sv(vs: &[&str]) -> Option<Vec<String>> {
    Some(vs.iter().map(|v| (*v).to_owned()).collect())
}
fn crit(f: Field, op: Operator, vals: &[&str]) -> Criterion {
    Criterion::new(f, op, vals.iter().copied())
}
fn compile(f: Field, op: Operator, vals: &[&str]) -> CompiledCriterion {
    CompiledCriterion::compile(&crit(f, op, vals))
        .unwrap_or_else(|e| panic!("{f:?} {op:?} {vals:?}: {e:?}"))
}
fn compile_err(f: Field, op: Operator, vals: &[&str]) -> CompileErrorKind {
    match CompiledCriterion::compile(&crit(f, op, vals)) {
        Ok(_) => panic!("{f:?} {op:?} {vals:?} compiled"),
        Err(mut e) => e.remove(0).kind,
    }
}
fn assert_invalid(f: Field, op: Operator, vals: &[&str]) {
    assert!(
        matches!(compile_err(f, op, vals), CompileErrorKind::InvalidValue(_)),
        "{f:?} {op:?} {vals:?}"
    );
}
fn eval_in(c: &CompiledCriterion, context: &EvaluationContext, action: ActionKind) -> (Tri, bool) {
    let variables = PathVariables::new();
    let e = c.eval(
        &ObjectFacts::new(),
        &EvalContext {
            action,
            variables: &variables,
            context,
        },
    );
    (e.result, e.notes.contains(Note::FactMissing))
}
fn eval(c: &CompiledCriterion, ctx: &EvaluationContext) -> Tri {
    eval_in(c, ctx, ActionKind::Deny).0
}
fn check(f: Field, op: Operator, vals: &[&str], ctx: &EvaluationContext) -> Tri {
    eval(&compile(f, op, vals), ctx)
}
fn with_full(f: impl FnOnce(&mut EvaluationContext)) -> EvaluationContext {
    let mut ctx = full();
    f(&mut ctx);
    ctx
}
fn ancestor(path: &str, name: &str, ch: &str, publisher: &str) -> ProcessAncestor {
    ProcessAncestor {
        path: s(path),
        file_name: s(name),
        sha256: Some(ch.repeat(32)),
        publisher: s(publisher),
    }
}

/// A context with every fact collected.
fn full() -> EvaluationContext {
    EvaluationContext {
        user: UserContext {
            sid: s("S-1-5-21-1004336348-1177238915-682003330-1001"),
            account_name: s("EXAMPLE\\alice"),
            upn: s("alice@example.org"),
            groups: sv(&[USERS, "s-1-5-32-0544", &GROUP_ID.to_ascii_lowercase()]),
            primary_group: s("S-1-5-21-1004336348-1177238915-682003330-513"),
            is_admin: Some(true),
            is_elevated: Some(false),
            is_service_account: Some(false),
            is_system: Some(false),
            integrity_level: Some(IntegrityLevel::Medium),
            dn: s("CN=alice,OU=Accounts,OU=Finance,DC=corp,DC=example,DC=org"),
        },
        device: DeviceContext {
            hostname: s("WS-0042"),
            fqdn: s("ws-0042.corp.example.org"),
            domain: s("corp.example.org"),
            netbios: s("WS-0042"),
            ad_site: s("Sydney"),
            groups: sv(&["S-1-5-21-1-2-3-4001"]),
            tags: sv(&["Finance", "env.prod"]),
            os_version: s("10.0.22631.4460"),
            os_edition: s("Enterprise"),
            arch: s("x64"),
            is_server: Some(false),
            is_domain_controller: Some(false),
            is_laptop: Some(true),
            is_vdi: Some(false),
            is_terminal_server: Some(false),
            os_build: Some(22631),
            dn: s("CN=WS-0042,OU=Workstations,DC=corp,DC=example,DC=org"),
            boot_phase: None,
            containment_available: None,
        },
        session: SessionContext {
            session_type: Some(SessionType::Rdp),
            client_hostname: s("THIN-07"),
            is_remote: Some(true),
            id: Some(3),
            client_ip: Some("192.168.10.25".parse().unwrap()),
        },
        network: NetworkContext {
            addresses: Some(vec![
                "10.20.30.40".parse().unwrap(),
                "fe80::1".parse().unwrap(),
            ]),
            macs: Some(vec![[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]]),
            dns_suffixes: sv(&["corp.example.org"]),
            gateway_macs: Some(vec![[0xaa, 0xbb, 0xcc, 0xff, 0xff, 0x01]]),
            server_reachable: Some(true),
            locations: sv(&["corporate"]),
        },
        time: TimeContext {
            weekday: Some(Weekday::Wed),
            minute_of_day: Some(9 * 60 + 30),
            date: Date::new(2026, 11, 25),
        },
        probes: Probes::default()
            .with(Field::EnvVar, "BUILD", None, Probe::Text("x".to_owned()))
            .with(Field::RegKey, "HKLM\\Software\\X", None, Probe::Present)
            .with(Field::RegValue, "HKLM\\Software\\X", None, Probe::Number(1))
            .with(Field::FsFile, "C:\\x", None, Probe::Absent)
            .with(Field::FsFolder, "C:\\x", None, Probe::Present),
        process: ProcessContext {
            parent: ancestor(
                r"C:\Program Files\Acme\updater.exe",
                "updater.exe",
                "aa",
                "Acme Corp",
            ),
            grandparent: ancestor(
                r"C:\Program Files\Acme\launcher.exe",
                "launcher.exe",
                "bb",
                "Acme Corp",
            ),
            creator: ancestor(
                r"C:\Program Files\Acme\creator.exe",
                "creator.exe",
                "cc",
                "Acme Corp",
            ),
            logical_parent: ancestor(
                r"C:\Program Files\Acme\logical.exe",
                "logical.exe",
                "dd",
                "Acme Corp",
            ),
            ancestors: vec![ancestor(
                r"C:\Program Files\Acme\root.exe",
                "root.exe",
                "ee",
                "Acme Corp",
            )],
            ..ProcessContext::with_command_line("powershell.exe -enc SQBFAFgA")
        },
        ..EvaluationContext::default()
    }
}

fn sample(field: Field) -> Criterion {
    use {FieldClass as C, Operator as O};
    if field.is_probe() {
        let target = match field {
            Field::EnvVar => "BUILD",
            Field::RegKey | Field::RegValue => "HKLM\\Software\\X",
            _ => "C:\\x",
        };
        let (op, vals): (O, &[&str]) = if field.class() == C::Presence {
            (O::Exists, &[])
        } else {
            (O::Equals, &["x"])
        };
        return Criterion {
            target: Some(target.to_owned()),
            evaluate: (field.cost_class() == CostClass::Cold).then_some(Cadence::OncePerBoot),
            ..crit(field, op, vals)
        };
    }
    let (op, vals): (O, &[&str]) = match field.class() {
        C::Sid => (O::Equals, &[ADMINS]),
        C::PrincipalSet => (O::MemberOf, &[ADMINS]),
        C::TagSet => (O::MemberOf, &["finance"]),
        C::Bool => (O::IsTrue, &[]),
        C::SessionType => (O::Equals, &["console"]),
        C::Version => (O::VersionGe, &["10.0"]),
        C::Number => (O::Ge, &["1"]),
        C::IntegrityLevel => (O::Ge, &["medium"]),
        C::Date => (O::Ge, &["2026-01-01"]),
        C::DistinguishedName => (O::Equals, &["DC=example,DC=org"]),
        C::Ip => (O::IpInCidr, &["192.168.0.0/16"]),
        C::IpSet => (O::IpInCidr, &["10.0.0.0/8"]),
        C::MacSet => (O::MemberOf, &["aa:bb:cc:01:02:03"]),
        C::NameSet => (O::MemberOf, &["x"]),
        C::Weekday => (O::WeekdayIn, &["mon"]),
        C::TimeOfDay => (O::TimeBetween, &["08:00", "17:00"]),
        _ => (O::Equals, &["x"]),
    };
    crit(field, op, vals)
}

fn negated(c: &Criterion) -> Option<Criterion> {
    let operator = match c.operator {
        Operator::Equals => Operator::NotEquals,
        Operator::MemberOf => Operator::NotMemberOf,
        Operator::IsTrue => Operator::IsFalse,
        Operator::Ge => Operator::Ne,
        Operator::Exists => Operator::NotExists,
        _ => return None,
    };
    Some(Criterion {
        operator,
        ..c.clone()
    })
}

#[test]
fn every_context_field_is_unknown_and_ignores_object_facts() {
    let (empty, collected) = (EvaluationContext::new(), full());
    let fields: Vec<Field> = Field::ALL.into_iter().filter(|f| f.is_context()).collect();
    assert_eq!(fields.len(), 70);
    for field in fields {
        let base = sample(field);
        for c in std::iter::once(base.clone()).chain(negated(&base)) {
            let compiled = CompiledCriterion::compile(&c).unwrap();
            for action in [ActionKind::Allow, ActionKind::Deny, ActionKind::Audit] {
                assert_eq!(
                    eval_in(&compiled, &empty, action),
                    (Unknown, true),
                    "{field:?} {:?}",
                    c.operator
                );
            }
            assert_ne!(
                eval(&compiled, &collected),
                Unknown,
                "{field:?} {:?}",
                c.operator
            );
        }
    }
    assert_eq!(
        ObjectFacts::new()
            .with(Field::DeviceHostname, "WS-0042")
            .get(Field::DeviceHostname),
        None
    );
    for field in Field::ALL {
        assert_eq!(field.is_context(), field.strength().is_none(), "{field:?}");
        let expected_cost = match field {
            Field::EnvVar | Field::RegKey | Field::RegValue => CostClass::Warm,
            Field::FsFile | Field::FsFolder => CostClass::Cold,
            _ => CostClass::Hot,
        };
        assert_eq!(field.cost_class(), expected_cost, "{field:?}");
    }
    assert!(CostClass::Hot < CostClass::Warm && CostClass::Warm < CostClass::Cold);
}

#[test]
fn sids_and_object_ids_canonicalise() {
    for (raw, canonical) in [
        ("S-1-5-32-544", Some("S-1-5-32-544")),
        ("s-1-5-32-544", Some("S-1-5-32-544")),
        ("S-1-5-032-0544", Some("S-1-5-32-544")),
        ("S-1-0x000000000005-32-544", Some("S-1-5-32-544")),
        ("S-1-0X00000000000A-1", Some("S-1-10-1")),
        ("S-1-5-18", Some("S-1-5-18")),
        ("S-1-4294967295-1", Some("S-1-4294967295-1")),
        ("S-1-4294967296-1", None),
        ("S-1-5-4294967295", Some("S-1-5-4294967295")),
        ("S-1-5-4294967296", None),
        ("S-1-5", None),
        ("S-2-5-32", None),
        ("S-1-5--32", None),
        ("S-1-5-+32", None),
        ("S-1-0x5-32", None),
        (
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15",
            Some("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15"),
        ),
        ("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16", None),
        (
            "S-1-5-21-01004336348-1177238915-682003330-513",
            Some("S-1-5-21-1004336348-1177238915-682003330-513"),
        ),
        ("S-1-00000000005-32-0000000544", Some("S-1-5-32-544")),
        ("S-1-5-0", Some("S-1-5-0")),
        ("S-1-5-000", Some("S-1-5-0")),
        ("S-1-5-04294967295", Some("S-1-5-4294967295")),
        ("S-1-5-14294967295", None),
        ("S-1-0x000100000000-1", Some("S-1-0x000100000000-1")),
        ("s-1-0XFFFFFFFFFFFF-7", Some("S-1-0xffffffffffff-7")),
        ("S-1-0x0000FFFFFFFF-1", Some("S-1-4294967295-1")),
        ("S-1-0x00010000000-1", None),
        ("Administrators", None),
        ("", None),
    ] {
        assert_eq!(normalize_sid(raw).as_deref(), canonical, "{raw}");
        if let Some(c) = canonical {
            assert_eq!(normalize_sid(c).as_deref(), Some(c), "{c}");
        }
    }
    let ctx = full();
    assert_eq!(
        check(
            Field::UserPrimaryGroup,
            Operator::Equals,
            &["s-1-5-21-1004336348-1177238915-682003330-0513"],
            &ctx
        ),
        Match
    );
    assert_eq!(
        check(Field::UserSid, Operator::NotEquals, &["S-1-5-18"], &ctx),
        Match
    );
    let odd = with_full(|c| c.user.sid = s("alice"));
    let vars = PathVariables::new();
    let e = compile(Field::UserSid, Operator::NotEquals, &["S-1-5-18"]).eval(
        &ObjectFacts::new(),
        &EvalContext {
            action: ActionKind::Deny,
            variables: &vars,
            context: &odd,
        },
    );
    assert_eq!(e.result, Unknown);
    assert!(e.notes.contains(Note::FactMalformed));
    assert_invalid(
        Field::UserSid,
        Operator::Equals,
        &["BUILTIN\\Administrators"],
    );

    assert_eq!(
        normalize_object_id(GROUP_ID).as_deref(),
        Some("6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b")
    );
    for bad in [
        "6f1c2a3b4d5e4f608a9b0c1d2e3f4a5b",
        "{6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b}",
        "6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5",
        "6f1c2a3g-4d5e-4f60-8a9b-0c1d2e3f4a5b",
    ] {
        assert_eq!(normalize_object_id(bad), None, "{bad}");
    }
    assert_eq!(normalize_principal(ADMINS).as_deref(), Some(ADMINS));
}

#[test]
fn group_membership_and_set_operators() {
    use {Field as F, Operator as O};
    let ctx = full();
    let cases: &[(F, O, &[&str], Tri)] = &[
        (F::UserGroups, O::MemberOf, &[ADMINS], Match),
        (F::UserGroups, O::MemberOf, &["S-1-5-32-551", USERS], Match),
        (F::UserGroups, O::MemberOf, &["S-1-5-32-551"], NoMatch),
        (F::UserGroups, O::MemberOf, &[GROUP_ID], Match),
        (F::UserGroups, O::NotMemberOf, &[ADMINS], NoMatch),
        (
            F::UserGroups,
            O::NotMemberOf,
            &["S-1-5-32-551", "S-1-5-32-552"],
            Match,
        ),
        (
            F::UserGroups,
            O::NotMemberOf,
            &["S-1-5-32-551", USERS],
            NoMatch,
        ),
        (F::UserGroups, O::AnyOf, &["S-1-5-32-551", USERS], Match),
        (F::UserGroups, O::AnyOf, &["S-1-5-32-551"], NoMatch),
        (F::UserGroups, O::AllOf, &[ADMINS, USERS], Match),
        (F::UserGroups, O::AllOf, &[ADMINS, "S-1-5-32-551"], NoMatch),
        (F::UserGroups, O::AllOf, &[GROUP_ID, USERS], Match),
        (
            F::DeviceGroups,
            O::MemberOf,
            &["S-1-5-21-1-2-3-4001"],
            Match,
        ),
        (F::DeviceTags, O::MemberOf, &["FINANCE"], Match),
        (F::DeviceTags, O::MemberOf, &["lab"], NoMatch),
        (F::DeviceTags, O::NotMemberOf, &["lab"], Match),
        (F::DeviceTags, O::AllOf, &["finance", "ENV.PROD"], Match),
        (F::DeviceTags, O::AllOf, &["finance", "lab"], NoMatch),
        (F::NetDnsSuffix, O::AnyOf, &["CORP.example.org"], Match),
        (F::NetLocation, O::MemberOf, &["corporate"], Match),
        (
            F::NetLocation,
            O::NotMemberOf,
            &["offline", "remote"],
            Match,
        ),
    ];
    for &(f, op, vals, exp) in cases {
        assert_eq!(check(f, op, vals, &ctx), exp, "{f:?} {op:?} {vals:?}");
    }
    let mut cs = crit(F::DeviceTags, O::MemberOf, &["FINANCE"]);
    cs.case_sensitive = Some(true);
    assert_eq!(
        eval(&CompiledCriterion::compile(&cs).unwrap(), &ctx),
        NoMatch
    );
    let none = with_full(|c| c.user.groups = Some(Vec::new()));
    assert_eq!(
        (
            check(F::UserGroups, O::MemberOf, &[ADMINS], &none),
            check(F::UserGroups, O::NotMemberOf, &[ADMINS], &none)
        ),
        (NoMatch, Match)
    );
    let (member, not_member) = (
        compile(F::UserGroups, O::MemberOf, &[ADMINS]),
        compile(F::UserGroups, O::NotMemberOf, &[ADMINS]),
    );
    let mut junk = with_full(|c| c.user.groups = sv(&["Administrators"]));
    assert_eq!(
        (eval(&member, &junk), eval(&not_member, &junk)),
        (Unknown, Unknown)
    );
    junk.user.groups = sv(&["Administrators", ADMINS]);
    assert_eq!(
        (eval(&member, &junk), eval(&not_member, &junk)),
        (Match, NoMatch)
    );
    assert_eq!(
        (
            check(F::UserGroups, O::AllOf, &[ADMINS], &junk),
            check(F::UserGroups, O::AllOf, &[ADMINS, USERS], &junk)
        ),
        (Match, Unknown)
    );
    assert_invalid(F::UserGroups, O::MemberOf, &["Domain Admins"]);
}

#[test]
fn principal_bool_session_and_device_facts() {
    use {Field as F, Operator as O};
    let ctx = full();
    let cases: &[(F, O, &[&str], Tri)] = &[
        (F::UserName, O::Equals, &["example\\ALICE"], Match),
        (F::UserName, O::Equals, &["Alice@Example.org"], Match),
        (F::UserName, O::Equals, &["EXAMPLE\\bob"], NoMatch),
        (F::UserName, O::EndsWith, &["@example.org"], Match),
        (F::UserName, O::Wildcard, &["EXAMPLE\\*"], Match),
        (F::UserName, O::NotEquals, &["EXAMPLE\\alice"], NoMatch),
        (F::UserName, O::NotEquals, &["EXAMPLE\\bob"], Match),
        (F::UserIsAdmin, O::IsTrue, &[], Match),
        (F::UserIsAdmin, O::IsFalse, &[], NoMatch),
        (F::UserIsElevated, O::IsTrue, &[], NoMatch),
        (F::UserIsElevated, O::IsFalse, &[], Match),
        (F::DeviceIsLaptop, O::IsTrue, &[], Match),
        (F::SessionIsRemote, O::IsFalse, &[], NoMatch),
        (F::SessionType, O::Equals, &["console", "rdp"], Match),
        (F::SessionType, O::NotEquals, &["rdp"], NoMatch),
        (F::SessionType, O::NotEquals, &["console"], Match),
        (F::DeviceHostname, O::Wildcard, &["ws-*"], Match),
        (F::DeviceHostname, O::Regex, &["WS-[0-9]{4}"], Match),
        (F::DeviceFqdn, O::EndsWith, &[".corp.example.org"], Match),
        (F::DeviceDomain, O::Equals, &["CORP.EXAMPLE.ORG"], Match),
        (F::DeviceNetbios, O::NotEquals, &["WS-0042"], NoMatch),
        (F::DeviceAdSite, O::Equals, &["Melbourne"], NoMatch),
        (F::DeviceOsEdition, O::Contains, &["enter"], Match),
        (F::DeviceArch, O::Equals, &["arm64"], NoMatch),
        (F::DeviceOsVersion, O::VersionGe, &["10.0.22000"], Match),
        (
            F::DeviceOsVersion,
            O::VersionBetween,
            &["10.0", "10.0.19045.9999"],
            NoMatch,
        ),
        (F::DeviceOsVersion, O::Equals, &["10.0.22631.4460"], Match),
        (F::SessionClientHostname, O::StartsWith, &["thin-"], Match),
        (F::NetConnectedToServer, O::IsTrue, &[], Match),
    ];
    for &(f, op, vals, exp) in cases {
        assert_eq!(check(f, op, vals, &ctx), exp, "{f:?} {op:?} {vals:?}");
    }
    let acct_only = with_full(|c| c.user.upn = None);
    assert_eq!(
        eval_in(
            &compile(F::UserName, O::NotEquals, &["bob@example.org"]),
            &acct_only,
            ActionKind::Deny
        ),
        (Unknown, true)
    );
    assert_eq!(
        eval_in(
            &compile(F::UserName, O::Equals, &["EXAMPLE\\alice"]),
            &acct_only,
            ActionKind::Deny
        ),
        (Match, false)
    );
    assert_eq!(
        compile_err(F::UserName, O::Regex, &["EXAMPLE\\\\.*"]),
        CompileErrorKind::OperatorFieldMismatch
    );
    assert_eq!(
        compile_err(F::UserName, O::NotRegex, &["x"]),
        CompileErrorKind::OperatorFieldMismatch
    );
    assert_eq!(
        compile_err(F::UserIsAdmin, O::IsTrue, &["true"]),
        CompileErrorKind::ValueCount
    );
    assert_eq!(
        compile_err(F::UserIsAdmin, O::Equals, &["true"]),
        CompileErrorKind::OperatorFieldMismatch
    );
    assert_invalid(F::SessionType, O::Equals, &["RDP"]);
    assert_eq!(
        check(
            F::DeviceOsVersion,
            O::VersionGe,
            &["10.0"],
            &with_full(|c| c.device.os_version = s("unknown"))
        ),
        Unknown
    );
    assert_eq!(
        check(
            F::NetConnectedToServer,
            O::IsTrue,
            &[],
            &with_full(|c| c.network.server_reachable = Some(false))
        ),
        NoMatch
    );
    for t in SessionType::ALL {
        assert_eq!(SessionType::from_name(t.as_str()), Some(t));
    }
    for l in IntegrityLevel::ALL {
        assert_eq!(IntegrityLevel::from_name(l.as_str()), Some(l));
    }
    for d in Weekday::ALL {
        assert_eq!(Weekday::from_name(d.as_str()), Some(d));
    }
    assert_eq!(EvaluationContext::EMPTY, EvaluationContext::new());
}

#[test]
fn context_compatibility_table() {
    use {FieldClass as C, Operator as O};
    for field in Field::ALL.into_iter().filter(|f| f.is_context()) {
        let class = field.class();
        for op in O::ALL {
            let expected = match class {
                C::Sid | C::SessionType | C::DistinguishedName => {
                    matches!(op, O::Equals | O::NotEquals)
                }
                C::PrincipalSet | C::TagSet | C::NameSet | C::MacSet => {
                    matches!(op, O::MemberOf | O::NotMemberOf | O::AnyOf | O::AllOf)
                }
                C::Number | C::IntegrityLevel => op.is_ordered(),
                C::Date => op.is_ordered() || op == O::DateBetween,
                C::Ip => op.is_network() || matches!(op, O::Equals | O::NotEquals),
                C::IpSet => op.is_network() || op.is_set(),
                C::Weekday => op == O::WeekdayIn,
                C::TimeOfDay => op == O::TimeBetween,
                C::Bool => matches!(op, O::IsTrue | O::IsFalse),
                C::PrincipalName => op.is_text() && !op.is_regex(),
                C::Text => op.is_text(),
                C::Version => op.is_version() || matches!(op, O::Equals | O::NotEquals),
                C::Presence => matches!(op, O::Exists | O::NotExists),
                C::ProbeValue => {
                    op.is_text() || op.is_ordered() || matches!(op, O::Exists | O::NotExists)
                }
                other => panic!("{field:?} has identity class {other:?}"),
            };
            assert_eq!(op.applies_to(class), expected, "{field:?} {op:?}");
        }
    }
    for field in Field::ALL
        .into_iter()
        .filter(|f| !f.is_context() && *f != Field::SignerEku)
    {
        for op in O::ALL.into_iter().filter(|op| {
            op.is_set()
                || op.is_ordered()
                || op.is_network()
                || matches!(
                    op,
                    O::IsTrue
                        | O::IsFalse
                        | O::Exists
                        | O::NotExists
                        | O::WeekdayIn
                        | O::TimeBetween
                        | O::DateBetween
                )
        }) {
            let expected = match field {
                Field::MetaFileSize => op.is_ordered(),
                Field::MetaIsDotnet
                | Field::PathIsUnc
                | Field::PathIsAds
                | Field::PathUserCanChangeAcl => matches!(op, O::IsTrue | O::IsFalse),
                _ => false,
            };
            assert_eq!(op.applies_to(field.class()), expected, "{field:?} {op:?}");
        }
    }
}

proptest! {
    #[test]
    fn sid_normalisation_is_idempotent(
        lower in any::<bool>(),
        authority in prop_oneof![0u64..64, 0u64..(1 << 32), 0u64..(1 << 48)],
        hex in any::<bool>(),
        zeros in 0usize..4,
        subs in proptest::collection::vec(any::<u32>(), 1..=15),
    ) {
        let pad = "0".repeat(zeros);
        let authority = if hex {
            format!("0x{authority:012X}")
        } else if authority < 1 << 32 {
            format!("{pad}{authority}")
        } else {
            format!("0x{authority:012x}")
        };
        let mut raw = format!("{}-1-{authority}", if lower { "s" } else { "S" });
        for sub in &subs { raw.push_str(&format!("-{pad}{sub}")); }
        let once = normalize_sid(&raw);
        prop_assert!(once.is_some(), "{}", raw);
        let once = once.unwrap();
        prop_assert_eq!(normalize_sid(&once), Some(once.clone()));
        let tail: Vec<String> = subs.iter().map(u32::to_string).collect();
        prop_assert!(once.ends_with(&format!("-{}", tail.join("-"))), "{}", once);
    }

    #[test]
    fn sid_normalisation_never_panics(s in "\\PC{0,80}") {
        if let Some(once) = normalize_sid(&s) {
            prop_assert_eq!(normalize_sid(&once), Some(once.clone()));
        }
    }
}

#[test]
fn numeric_level_date_network_and_ordered_operators() {
    use {Field as F, Operator as O};
    let (ctx, empty) = (full(), EvaluationContext::new());
    let cases: &[(F, O, &[&str], Tri)] = &[
        (F::DeviceOsBuild, O::Eq, &["19045", "22631"], Match),
        (F::DeviceOsBuild, O::Ne, &["19045", "22631"], NoMatch),
        (F::DeviceOsBuild, O::Ne, &["19045", "22000"], Match),
        (F::DeviceOsBuild, O::Gt, &["22631"], NoMatch),
        (F::DeviceOsBuild, O::Ge, &["22631"], Match),
        (F::DeviceOsBuild, O::Lt, &["22632"], Match),
        (F::DeviceOsBuild, O::Le, &["22630"], NoMatch),
        (F::DeviceOsBuild, O::Between, &["22000", "22631"], Match),
        (F::DeviceOsBuild, O::Between, &["22632", "30000"], NoMatch),
        (F::SessionId, O::Eq, &["0", "3"], Match),
        (F::UserIntegrityLevel, O::Ge, &["medium"], Match),
        (F::UserIntegrityLevel, O::Ge, &["high"], NoMatch),
        (F::UserIntegrityLevel, O::Lt, &["high"], Match),
        (
            F::UserIntegrityLevel,
            O::Between,
            &["low", "medium_plus"],
            Match,
        ),
        (F::TimeDate, O::Ge, &["2026-11-25"], Match),
        (F::TimeDate, O::Gt, &["2026-11-25"], NoMatch),
        (
            F::TimeDate,
            O::DateBetween,
            &["2026-11-01", "2026-11-30"],
            Match,
        ),
        (
            F::TimeDate,
            O::DateBetween,
            &["2026-12-01", "2026-12-31"],
            NoMatch,
        ),
        (
            F::SessionClientIp,
            O::IpInCidr,
            &["10.0.0.0/8", "192.168.0.0/16"],
            Match,
        ),
        (F::SessionClientIp, O::IpInCidr, &["10.0.0.0/8"], NoMatch),
        (
            F::SessionClientIp,
            O::IpBetween,
            &["192.168.10.20-30"],
            Match,
        ),
        (
            F::SessionClientIp,
            O::IpBetween,
            &["192.168.10.26-30"],
            NoMatch,
        ),
        (F::SessionClientIp, O::IpWildcard, &["192.168.*.*"], Match),
        (F::SessionClientIp, O::IpWildcard, &["10.*.*.*"], NoMatch),
        (
            F::SessionClientIp,
            O::Equals,
            &["::ffff:192.168.10.25"],
            Match,
        ),
        (
            F::SessionClientIp,
            O::NotEquals,
            &["192.168.10.25"],
            NoMatch,
        ),
        (F::NetIp, O::IpInCidr, &["10.20.0.0/16"], Match),
        (F::NetIp, O::IpInCidr, &["fe80::/10"], Match),
        (F::NetIp, O::IpInCidr, &["172.16.0.0/12"], NoMatch),
        (F::NetIp, O::MemberOf, &["10.20.30.40"], Match),
        (F::NetIp, O::AllOf, &["10.20.30.40", "fe80::1"], Match),
        (F::NetIp, O::AllOf, &["10.20.30.40", "fe80::2"], NoMatch),
        (F::NetMac, O::AnyOf, &["AA-BB-CC-01-02-03"], Match),
        (F::NetMac, O::NotMemberOf, &["aabbcc010203"], NoMatch),
    ];
    for &(f, op, vals, exp) in cases {
        let c = compile(f, op, vals);
        assert_eq!(
            (eval(&c, &ctx), eval(&c, &empty)),
            (exp, Unknown),
            "{f:?} {op:?} {vals:?}"
        );
    }
    let bad: &[(F, O, &[&str])] = &[
        (F::DeviceOsBuild, O::Eq, &["-1"]),
        (F::DeviceOsBuild, O::Eq, &["+1"]),
        (F::DeviceOsBuild, O::Eq, &["1.5"]),
        (F::DeviceOsBuild, O::Eq, &["99999999999999999999999"]),
        (F::DeviceOsBuild, O::Between, &["9", "1"]),
        (F::UserIntegrityLevel, O::Eq, &["Medium"]),
        (F::TimeDate, O::Ge, &["2026-02-30"]),
        (F::TimeDate, O::Ge, &["26-1-1"]),
        (F::TimeDate, O::DateBetween, &["2026-12-01", "2026-01-01"]),
        (F::NetIp, O::IpInCidr, &["10.1.2.3/8"]),
        (F::NetIp, O::IpBetween, &["10.0.0.9-1"]),
        (F::NetIp, O::IpWildcard, &["10.*"]),
        (F::SessionClientIp, O::Equals, &["server01"]),
        (F::NetMac, O::MemberOf, &["aa:bb:cc"]),
    ];
    for &(f, op, vals) in bad {
        assert_invalid(f, op, vals);
    }
    assert_eq!(
        compile_err(F::DeviceOsBuild, O::Gt, &["1", "2"]),
        CompileErrorKind::ValueCount
    );
    assert_eq!(
        compile_err(F::DeviceOsBuild, O::VersionGe, &["1"]),
        CompileErrorKind::OperatorFieldMismatch
    );
    assert!(Date::parse("2024-02-29").is_some() && Date::parse("2100-02-29").is_none());
    assert!(Date::parse("2000-02-29").is_some() && Date::parse("0000-01-01").is_none());
    assert_eq!(Date::parse("2026-11-25").unwrap().to_string(), "2026-11-25");
    assert_eq!(
        check(
            F::NetIp,
            O::IpInCidr,
            &["0.0.0.0/0"],
            &with_full(|c| c.network.addresses = Some(Vec::new()))
        ),
        NoMatch
    );

    // Every ordered operator in both directions across number, integrity level, and date.
    for (f, below, at, above) in [
        (F::DeviceOsBuild, "22630", "22631", "22632"),
        (F::UserIntegrityLevel, "low", "medium", "medium_plus"),
        (F::TimeDate, "2026-11-24", "2026-11-25", "2026-11-26"),
    ] {
        for (op, expect) in [
            (O::Eq, [NoMatch, Match, NoMatch]),
            (O::Ne, [Match, NoMatch, Match]),
            (O::Gt, [Match, NoMatch, NoMatch]),
            (O::Ge, [Match, Match, NoMatch]),
            (O::Lt, [NoMatch, NoMatch, Match]),
            (O::Le, [NoMatch, Match, Match]),
        ] {
            for (v, exp) in [below, at, above].into_iter().zip(expect) {
                assert_eq!(check(f, op, &[v], &ctx), exp, "{f:?} {op:?} {v}");
            }
        }
        for (range, exp) in [
            ([below, at], Match),
            ([at, above], Match),
            ([at, at], Match),
            ([below, below], NoMatch),
            ([above, above], NoMatch),
        ] {
            assert_eq!(
                check(f, O::Between, &range, &ctx),
                exp,
                "{f:?} between {range:?}"
            );
        }
    }
}

#[test]
fn time_ou_dn_escapes_and_ancestors() {
    let mut ctx = full();
    assert_eq!(
        check(
            Field::TimeWeekday,
            Operator::WeekdayIn,
            &["mon", "wed"],
            &ctx
        ),
        Match
    );
    assert_eq!(
        check(
            Field::TimeWeekday,
            Operator::WeekdayIn,
            &["sat", "sun"],
            &ctx
        ),
        NoMatch
    );
    assert_invalid(Field::TimeWeekday, Operator::WeekdayIn, &["Monday"]);
    let window = |a: &str, b: &str| compile(Field::TimeLocalTime, Operator::TimeBetween, &[a, b]);
    for (a, b, exp) in [
        ("08:00", "17:00", Match),
        ("22:00", "06:00", NoMatch),
        ("09:30", "10:00", Match),
        ("08:00", "09:30", NoMatch),
    ] {
        assert_eq!(eval(&window(a, b), &ctx), exp, "{a}-{b}");
    }
    for (minute, exp) in [
        (23 * 60, Match),
        (0, Match),
        (5 * 60 + 59, Match),
        (6 * 60, NoMatch),
    ] {
        ctx.time.minute_of_day = Some(minute);
        assert_eq!(eval(&window("22:00", "06:00"), &ctx), exp, "{minute}");
    }
    ctx.time.minute_of_day = Some(24 * 60);
    assert_eq!(eval(&window("00:00", "23:59"), &ctx), Unknown);
    for bad in [
        ["24:00", "01:00"],
        ["9:00", "10:00"],
        ["09:60", "10:00"],
        ["10:00", "10:00"],
    ] {
        assert_invalid(Field::TimeLocalTime, Operator::TimeBetween, &bad);
    }
    assert_eq!(
        (
            parse_time_of_day("23:59"),
            parse_time_of_day("00:00"),
            parse_time_of_day("0:00")
        ),
        (Some(1439), Some(0), None)
    );

    // OUs and RFC 4514 DN escapes.
    let ou = |f, v: &str, sub: Option<bool>| {
        let mut c = crit(f, Operator::Equals, &[v]);
        c.include_sub_ous = sub;
        CompiledCriterion::compile(&c).unwrap()
    };
    let fin = "OU=Finance,DC=corp,DC=example,DC=org";
    for (f, v, sub, exp) in [
        (
            Field::UserOu,
            "ou=accounts, OU=Finance,dc=CORP,DC=example,DC=org",
            None,
            Match,
        ),
        (Field::UserOu, fin, None, NoMatch),
        (Field::UserOu, fin, Some(true), Match),
        (
            Field::UserOu,
            "OU=Fin,DC=example,DC=org",
            Some(true),
            NoMatch,
        ),
        (
            Field::DeviceOu,
            "OU=Workstations,DC=corp,DC=example,DC=org",
            None,
            Match,
        ),
    ] {
        assert_eq!(eval(&ou(f, v, sub), &ctx), exp, "{f:?} {v}");
    }
    assert_eq!(
        eval(
            &ou(Field::UserOu, fin, Some(true)),
            &with_full(|c| c.user.dn = s("not a dn"))
        ),
        Unknown
    );
    let mut bad_opt = crit(Field::DeviceHostname, Operator::Equals, &["x"]);
    bad_opt.include_sub_ous = Some(true);
    assert!(matches!(
        CompiledCriterion::compile(&bad_opt).unwrap_err()[0].kind,
        CompileErrorKind::OptionNotApplicable("include_sub_ous", _)
    ));
    assert_invalid(Field::UserOu, Operator::Equals, &["Finance"]);

    let in_dn = |dn: &str| with_full(|c| c.user.dn = s(dn));
    for (rv, dn, exp) in [
        (
            r"OU=Sales\, West,DC=corp",
            r"CN=Alice,OU=Sales\2C West,DC=corp",
            Match,
        ),
        (
            r"OU=Sales\, West,DC=corp",
            r"CN=Alice,OU=Sales\, West,DC=corp",
            Match,
        ),
        (
            r"OU=Sales\2c West,DC=corp",
            r"CN=Alice,OU=Sales\, West,DC=corp",
            Match,
        ),
        (
            r"OU=Sales\, West,DC=corp",
            "CN=Alice,OU=Sales,OU= West,DC=corp",
            NoMatch,
        ),
        ("OU=Caf\\C3\\A9,DC=corp", "CN=x,OU=café,DC=corp", Match),
        (r"OU=a\+b\=c,DC=corp", "CN=x,OU=a\\2Bb\\3Dc,DC=corp", Match),
    ] {
        assert_eq!(
            eval(&ou(Field::UserOu, rv, None), &in_dn(dn)),
            exp,
            "{rv} vs {dn}"
        );
    }
    let mut sc = crit(Field::UserOu, Operator::Equals, &["OU=Sales,DC=corp"]);
    sc.safety_critical = true;
    let sc = CompiledCriterion::compile(&sc).unwrap();
    for bad in [
        r"OU=Sa\qles,DC=corp",
        r"OU=Sales\",
        r"OU=Sales\2,DC=corp",
        r"OU=\FF,DC=corp",
    ] {
        assert_invalid(Field::UserOu, Operator::Equals, &[bad]);
        assert_eq!(
            eval_in(&sc, &in_dn(&format!("CN=x,{bad}")), ActionKind::Deny).0,
            Unknown,
            "{bad}"
        );
    }

    // Parent and grandparent process context criteria.
    let (aa, ff, bb, ee) = (
        "aa".repeat(32),
        "ff".repeat(32),
        "bb".repeat(32),
        "ee".repeat(32),
    );
    for (f, hit, miss) in [
        (
            Field::ParentPath,
            r"C:\Program Files\Acme\updater.exe",
            r"C:\Windows\System32\cmd.exe",
        ),
        (Field::ParentFileName, "updater.exe", "cmd.exe"),
        (Field::ParentHashSha256, aa.as_str(), ff.as_str()),
        (Field::ParentPublisher, "Acme Corp", "Other Vendor"),
        (
            Field::GrandparentPath,
            r"C:\Program Files\Acme\launcher.exe",
            r"C:\Windows\explorer.exe",
        ),
        (Field::GrandparentFileName, "launcher.exe", "explorer.exe"),
        (Field::GrandparentHashSha256, bb.as_str(), ee.as_str()),
        (Field::GrandparentPublisher, "Acme Corp", "Other Vendor"),
    ] {
        assert!(f.is_context());
        let yes = compile(f, Operator::Equals, &[hit]);
        assert_eq!(
            (
                eval(&yes, &ctx),
                check(f, Operator::Equals, &[miss], &ctx),
                eval(&yes, &EvaluationContext::EMPTY)
            ),
            (Match, NoMatch, Unknown),
            "{f:?}"
        );
    }
    assert!(Field::ParentPath.is_parent_context() && !Field::ParentPath.is_grandparent_context());
    assert!(
        Field::GrandparentPath.is_grandparent_context()
            && !Field::GrandparentPath.is_parent_context()
    );
}

proptest! {
    #[test]
    fn parent_and_grandparent_equals_never_matches_distinct_names(
        a in "[a-z0-9_-]{1,20}\\.exe",
        b in "[a-z0-9_-]{1,20}\\.exe",
    ) {
        prop_assume!(!a.eq_ignore_ascii_case(&b));
        let mut ctx = EvaluationContext::new();
        ctx.process.parent.file_name = Some(a.clone());
        ctx.process.grandparent.file_name = Some(a);
        let p = compile(Field::ParentFileName, Operator::Equals, &[&b]);
        let gp = compile(Field::GrandparentFileName, Operator::Equals, &[&b]);
        prop_assert_eq!(eval(&p, &ctx), NoMatch);
        prop_assert_eq!(eval(&gp, &ctx), NoMatch);
    }
}
