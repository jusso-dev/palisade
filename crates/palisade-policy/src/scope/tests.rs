use std::sync::Arc;

use proptest::prelude::*;

use super::compile::{Bias, CompiledScope, Env, eval_chain};
use super::*;
use crate::context::{EvaluationContext, SessionType};
use crate::model::TimeZoneBasis;
use crate::ops::Tri::{self, Match, NoMatch, Unknown};

const ADMINS: &str = "S-1-5-32-544";
const USERS: &str = "S-1-5-32-545";
const FINANCE: &str = "S-1-5-21-1004336348-1177238915-682003330-1105";
const ALICE: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
const TENANT: &str = "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
const CLOUD_GROUP: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4e";
const MONDAY_10: i64 = 1_789_948_800 + 10 * 3600;
const PSET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e70";
const NSET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e71";
const SSET: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e72";

#[derive(Debug)]
struct Library;

impl ScopeLibrary for Library {
    fn principal_set(&self, set: &SetRef) -> Option<Vec<String>> {
        (set.id.0.to_string() == PSET).then(|| vec![FINANCE.into(), CLOUD_GROUP.into()])
    }
    fn network_set(&self, set: &SetRef) -> Option<Vec<String>> {
        (set.id.0.to_string() == NSET)
            .then(|| vec!["192.168.10.0/24".into(), "corp.example.org".into()])
    }
    fn schedule_set(&self, set: &SetRef) -> Option<Schedule> {
        (set.id.0.to_string() == SSET).then(|| Schedule {
            windows: vec![Window {
                days: vec![Weekday::Mon],
                start: "00:00".parse().unwrap(),
                end: Some("00:00".parse().unwrap()),
                duration_mins: None,
            }],
            ..Schedule::default()
        })
    }
}

fn set(id: &str) -> SetRef {
    SetRef {
        id: crate::library::LibraryId(id.parse().unwrap()),
        pin: Pin::Latest,
    }
}
fn sid(s: &str) -> PrincipalRef {
    PrincipalRef::Sid(s.into())
}
fn principals(include: Vec<PrincipalRef>, exclude: Vec<PrincipalRef>) -> Scope {
    Scope {
        principals: Some(RefList { include, exclude }),
        ..Scope::default()
    }
}
fn p_inc(r: PrincipalRef) -> Scope {
    principals(vec![r], vec![])
}
fn p_exc(r: PrincipalRef) -> Scope {
    principals(vec![], vec![r])
}
fn tok(user: Option<&str>, groups: &[(&str, bool)]) -> Token {
    Token::new()
        .with_user(user, None)
        .with_groups(groups.iter().copied())
}
fn cloud_obj(t: &str, o: &str) -> CloudObject {
    CloudObject {
        tenant_id: t.into(),
        object_id: o.into(),
    }
}

fn compile(scope: &Scope) -> CompiledScope {
    CompiledScope::compile(
        scope,
        Env {
            library: &Library,
            basis: TimeZoneBasis::Utc,
        },
        DEFAULT_GROUP_CACHE_MAX_AGE_SECS,
    )
}
fn eval_with(scope: &Scope, ctx: &EvaluationContext, bias: Bias) -> (Tri, ScopeNotes) {
    let mut notes = ScopeNotes::default();
    (compile(scope).eval(ctx, bias, &mut notes).0, notes)
}
fn allow(scope: &Scope, ctx: &EvaluationContext) -> Tri {
    eval_with(scope, ctx, Bias::Permissive).0
}
fn deny(scope: &Scope, ctx: &EvaluationContext) -> Tri {
    eval_with(scope, ctx, Bias::Restrictive).0
}

fn ctx() -> EvaluationContext {
    let mut c = EvaluationContext::default();
    c.device.hostname = Some("FIN-WS-07".into());
    c.device.fqdn = Some("fin-ws-07.corp.example.org".into());
    c.device.groups = Some(vec!["S-1-5-21-1-2-3-4001".into()]);
    c.device.tags = Some(vec!["Site=Sydney".into()]);
    c.device.dn = Some("CN=FIN-WS-07,OU=Laptops,OU=Finance,DC=corp,DC=example,DC=org".into());
    c.session.session_type = Some(SessionType::Rdp);
    c.session.client_hostname = Some("THIN-07".into());
    c.session.client_ip = Some("10.9.8.7".parse().unwrap());
    c.network.addresses = Some(vec!["192.168.10.42".parse().unwrap()]);
    c.network.dns_suffixes = Some(vec!["corp.example.org".into()]);
    c.network.gateway_macs = Some(vec![[0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]]);
    c.network.server_reachable = Some(true);
    c.network.locations = Some(vec!["corporate".into()]);
    c.scope.process_token = Some(
        Token::new()
            .with_user(Some(ALICE), Some("CORP\\alice"))
            .with_groups([(USERS, false), (FINANCE, false), (ADMINS, true)])
            .with_cloud_groups(MONDAY_10 - 3600, [(TENANT, CLOUD_GROUP)]),
    );
    c.scope.session_token = Some(tok(Some(ALICE), &[(USERS, false)]));
    c.scope.local_groups = Some(vec![LocalGroup {
        name: "Backup Operators".into(),
        sid: "S-1-5-32-551".into(),
    }]);
    c.scope.time = Some(TrustedTime {
        unix_secs: MONDAY_10,
        trusted: true,
    });
    c.scope.device_time_zone = Some("Australia/Sydney".into());
    c.scope.device_id = Some("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e99".parse().unwrap());
    c.scope.device_sets = Some(vec![set(PSET).id]);
    c.scope.client_device_sets = Some(vec![set(NSET).id]);
    c.scope.device_cloud_groups = Some(CachedGroups::new(MONDAY_10 - 60, [(TENANT, CLOUD_GROUP)]));
    c
}

#[test]
fn principals_deny_only_cloud_cache_and_unknown_membership() {
    use PrincipalRef as P;
    use WellKnown as WK;
    let c = ctx();
    assert_eq!(
        allow(&Scope::default(), &EvaluationContext::default()),
        Match
    );
    assert_eq!(
        allow(
            &Scope {
                combine: Combine::Any,
                ..Scope::default()
            },
            &EvaluationContext::default()
        ),
        Match
    );
    assert_eq!(allow(&principals(vec![], vec![]), &c), Match);

    for (i, (inc, exc, exp)) in [
        (vec![sid(FINANCE)], vec![], Match),
        (
            vec![sid("s-1-5-21-1004336348-1177238915-682003330-01105")],
            vec![],
            Match,
        ),
        (vec![sid("S-1-5-21-9-9-9-9")], vec![], NoMatch),
        (vec![sid(FINANCE)], vec![sid(FINANCE)], NoMatch),
        (vec![], vec![sid(FINANCE)], NoMatch),
        (vec![], vec![sid("S-1-5-21-9-9-9-9")], Match),
        (vec![P::WellKnown(WK::Users)], vec![], Match),
        (vec![P::WellKnown(WK::System)], vec![], NoMatch),
        (vec![sid(ALICE)], vec![], Match),
        (
            vec![P::DirectoryGroup(DirectoryGroup {
                sid: FINANCE.into(),
                name: Some("Finance".into()),
            })],
            vec![],
            Match,
        ),
        (
            vec![P::CloudGroup(cloud_obj(
                &TENANT.to_uppercase(),
                CLOUD_GROUP,
            ))],
            vec![],
            Match,
        ),
        (vec![P::PrincipalSet(set(PSET))], vec![], Match),
        (vec![P::PrincipalSet(set(NSET))], vec![], Unknown),
        (
            vec![sid(FINANCE)],
            vec![P::UserPattern("*\\alice".into())],
            NoMatch,
        ),
        (
            vec![P::LocalGroup("backup operators".into())],
            vec![],
            NoMatch,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(allow(&principals(inc, exc), &c), exp, "principal {i}");
    }

    // Subject selection, domain controllers, local groups
    let fin = |subject| Scope {
        subject,
        ..p_inc(sid(FINANCE))
    };
    assert_eq!(
        (
            allow(&fin(ScopeSubject::ProcessUser), &c),
            allow(&fin(ScopeSubject::SessionUser), &c),
            allow(&fin(ScopeSubject::ParentProcessUser), &c)
        ),
        (Match, NoMatch, Unknown)
    );
    let mut mc = ctx();
    let dcs = p_inc(P::WellKnown(WK::DomainControllers));
    assert_eq!(allow(&dcs, &mc), NoMatch);
    for g in ["S-1-5-21-1-2-3-516", "S-1-5-9"] {
        mc.scope.process_token = Some(tok(Some(ALICE), &[(g, false)]));
        assert_eq!(allow(&dcs, &mc), Match);
    }
    let backup = p_inc(P::LocalGroup("BACKUP operators".into()));
    mc = ctx();
    assert_eq!(allow(&backup, &mc), NoMatch);
    mc.scope.process_token = Some(tok(Some(ALICE), &[("S-1-5-32-551", false)]));
    assert_eq!(allow(&backup, &mc), Match);
    mc.scope.local_groups = None;
    assert_eq!(allow(&backup, &mc), Unknown);

    // Deny-only groups always take the restrictive reading
    let admins = p_inc(P::WellKnown(WK::Administrators));
    let (r, notes) = eval_with(&admins, &c, Bias::Permissive);
    assert!(r == NoMatch && notes.contains(ScopeNote::DenyOnlyGroup) && deny(&admins, &c) == Match);
    for s in [
        p_exc(P::WellKnown(WK::Administrators)),
        Scope {
            negate: true,
            ..admins.clone()
        },
    ] {
        assert_eq!((allow(&s, &c), deny(&s, &c)), (NoMatch, Match));
    }
    mc = ctx();
    mc.scope.process_token = Some(tok(Some(ALICE), &[(ADMINS, false)]));
    assert_eq!(allow(&admins, &mc), Match);
    mc.scope.process_token = Some(tok(Some(ALICE), &[(ADMINS, false), (ADMINS, true)]));
    assert_eq!(allow(&admins, &mc), NoMatch);

    // Cloud cache staleness, offline flag, directory sync parsing
    let cloud = p_inc(P::CloudGroup(cloud_obj(TENANT, CLOUD_GROUP)));
    let now = c.scope.time.unwrap().unix_secs;
    let cache_at = |x: &mut EvaluationContext, at: i64| {
        x.scope.process_token = Some(Token::new().with_cloud_groups(at, [(TENANT, CLOUD_GROUP)]))
    };
    mc = ctx();
    cache_at(&mut mc, now - 86_400);
    assert_eq!(allow(&cloud, &mc), Match);
    mc.scope.offline_user_groups_absent = true;
    // Positive Allow include remains NoMatch, while Allow excludes/negations and Deny rules fail closed.
    assert_eq!(allow(&cloud, &mc), NoMatch);
    assert_eq!(deny(&cloud, &mc), Match);
    let cloud_exc = p_exc(P::CloudGroup(cloud_obj(TENANT, CLOUD_GROUP)));
    let cloud_neg = Scope {
        negate: true,
        ..cloud.clone()
    };
    for s in [&cloud_exc, &cloud_neg] {
        assert_eq!((allow(s, &mc), deny(s, &mc)), (NoMatch, Match));
    }
    mc.scope.offline_user_groups_absent = false;
    let bt = Token::new().with_directory_groups(now, &[CLOUD_GROUP.to_owned()]);
    let bg = bt.cloud_groups().unwrap();
    assert_eq!(
        (
            bg.contains(None, CLOUD_GROUP),
            bg.contains(Some(TENANT), CLOUD_GROUP)
        ),
        (Some(true), None)
    );
    cache_at(&mut mc, now - 86_401);
    let (r, notes) = eval_with(&cloud, &mc, Bias::Permissive);
    assert!(r == Unknown && notes.contains(ScopeNote::ScopeStale));
    cache_at(&mut mc, now + 60);
    assert_eq!(allow(&cloud, &mc), Unknown);
    cache_at(&mut mc, now);
    mc.scope.time = Some(TrustedTime {
        unix_secs: now,
        trusted: false,
    });
    assert_eq!(allow(&cloud, &mc), Unknown);
    let mut fresh = ctx();
    cache_at(&mut fresh, now - 7200);
    let short = CompiledScope::compile(
        &cloud,
        Env {
            library: &NoLibrary,
            basis: TimeZoneBasis::Utc,
        },
        MIN_GROUP_CACHE_MAX_AGE_SECS,
    );
    assert_eq!(
        short
            .eval(&fresh, Bias::Permissive, &mut ScopeNotes::default())
            .0,
        Unknown
    );

    // Disconnected principal sets & directory sync SID/malformed separation
    let scoped = p_inc(P::PrincipalSet(set(PSET)));
    let mut dc = ctx();
    dc.scope.process_token = Some(
        tok(Some(ALICE), &[(USERS, false)])
            .with_directory_groups(MONDAY_10, &[format!("{TENANT}/{CLOUD_GROUP}")]),
    );
    assert_eq!(allow(&scoped, &dc), Match);
    dc.scope.offline_user_groups_absent = true;
    assert_eq!((allow(&scoped, &dc), deny(&scoped, &dc)), (NoMatch, Match));
    let scoped_exc = p_exc(P::PrincipalSet(set(PSET)));
    assert_eq!(
        (allow(&scoped_exc, &dc), deny(&scoped_exc, &dc)),
        (NoMatch, Match)
    );
    dc.scope.process_token = Some(tok(Some(ALICE), &[(FINANCE, false)]));
    assert_eq!((allow(&scoped, &dc), deny(&scoped, &dc)), (Match, Match));
    assert_eq!(
        (allow(&scoped_exc, &dc), deny(&scoped_exc, &dc)),
        (NoMatch, NoMatch)
    );

    let synced = Token::new().with_directory_groups(
        MONDAY_10,
        &[
            FINANCE.to_owned(),
            format!("{TENANT}/{CLOUD_GROUP}").to_uppercase(),
            format!("{TENANT}/{CLOUD_GROUP}"),
        ],
    );
    let sg = synced.cloud_groups().unwrap();
    assert_eq!(
        (
            sg.contains(Some(TENANT), CLOUD_GROUP),
            sg.contains(Some(CLOUD_GROUP), CLOUD_GROUP)
        ),
        (Some(true), Some(false))
    );
    let mt =
        synced.with_directory_groups(MONDAY_10, &["invalid".to_owned(), CLOUD_GROUP.to_owned()]);
    let mg = mt.cloud_groups().unwrap();
    assert_eq!(
        (
            mg.contains(None, CLOUD_GROUP),
            mg.contains(Some(TENANT), CLOUD_GROUP),
            mg.contains(None, TENANT)
        ),
        (Some(true), None, None)
    );

    // Unknown membership fails closed; cloud-only principal set needs no groups
    let mut uc = ctx();
    let (finance, excluded) = (p_inc(sid(FINANCE)), p_exc(sid(FINANCE)));
    uc.scope.process_token = None;
    assert_eq!(
        (allow(&finance, &uc), allow(&excluded, &uc)),
        (Unknown, Unknown)
    );
    uc.scope.process_token = Some(tok(Some(ALICE), &[("not-a-sid", false)]));
    let (r, notes) = eval_with(&excluded, &uc, Bias::Permissive);
    assert!(
        r == Unknown && notes.contains(ScopeNote::FactMalformed) && allow(&finance, &uc) == Unknown
    );
    for (user, note) in [
        (Some("not-a-sid"), ScopeNote::FactMalformed),
        (None, ScopeNote::FactMissing),
    ] {
        uc.scope.process_token = Some(tok(user, &[(USERS, false)]));
        let (r, notes) = eval_with(&p_exc(sid(ALICE)), &uc, Bias::Permissive);
        assert!(r == Unknown && notes.contains(note) && allow(&p_inc(sid(USERS)), &uc) == Match);
    }
    let mut cloud_only = ctx();
    cloud_only.scope.process_token =
        Some(Token::new().with_cloud_groups(MONDAY_10, [(TENANT, CLOUD_GROUP)]));
    #[derive(Debug)]
    struct CloudSet;
    impl ScopeLibrary for CloudSet {
        fn principal_set(&self, _: &SetRef) -> Option<Vec<String>> {
            Some(vec!["1a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4f".into()])
        }
        fn network_set(&self, _: &SetRef) -> Option<Vec<String>> {
            None
        }
        fn schedule_set(&self, _: &SetRef) -> Option<Schedule> {
            None
        }
    }
    let cs = CompiledScope::compile(
        &p_exc(P::PrincipalSet(set(PSET))),
        Env {
            library: &CloudSet,
            basis: TimeZoneBasis::Utc,
        },
        DEFAULT_GROUP_CACHE_MAX_AGE_SECS,
    );
    assert_eq!(
        cs.eval(&cloud_only, Bias::Permissive, &mut ScopeNotes::default())
            .0,
        Match
    );
}

#[test]
fn device_network_session_schedule_combine_chain_and_profiles() {
    use DeviceRef as D;
    use NetworkRef as N;
    let c = ctx();
    let dev = |r: D| Scope {
        devices: Some(RefList {
            include: vec![r],
            exclude: vec![],
        }),
        ..Scope::default()
    };
    for (i, (r, exp)) in [
        (
            D::DeviceId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e99".parse().unwrap()),
            Match,
        ),
        (
            D::DeviceId("01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e98".parse().unwrap()),
            NoMatch,
        ),
        (D::HostnamePattern("fin-*".into()), Match),
        (D::HostnamePattern("*.corp.example.org".into()), Match),
        (D::HostnamePattern("HR-*".into()), NoMatch),
        (D::DeviceSet(set(PSET)), Match),
        (D::DeviceSet(set(SSET)), NoMatch),
        (
            D::DirectoryComputerGroup("S-1-5-21-1-2-3-4001".into()),
            Match,
        ),
        (
            D::Ou(OuRef {
                dn: "OU=Finance,DC=corp,DC=example,DC=org".into(),
                include_sub_ous: false,
            }),
            NoMatch,
        ),
        (
            D::Ou(OuRef {
                dn: "ou=finance,dc=corp,dc=example,dc=org".into(),
                include_sub_ous: true,
            }),
            Match,
        ),
        (
            D::CloudDeviceGroup(cloud_obj(TENANT, &CLOUD_GROUP.to_uppercase())),
            Match,
        ),
        (
            D::CloudDeviceGroup(cloud_obj(
                "7f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                CLOUD_GROUP,
            )),
            NoMatch,
        ),
        (D::Tag("site=SYDNEY".into()), Match),
        (D::Tag("site=perth".into()), NoMatch),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(allow(&dev(r), &c), exp, "dev {i}");
    }
    assert_eq!(
        allow(&dev(D::Tag("x".into())), &EvaluationContext::default()),
        Unknown
    );

    let dgrp = Scope {
        devices: Some(RefList {
            include: vec![],
            exclude: vec![D::CloudDeviceGroup(cloud_obj(TENANT, CLOUD_GROUP))],
        }),
        ..Scope::default()
    };
    let mut mc = ctx();
    assert_eq!(allow(&dgrp, &mc), NoMatch);
    mc.scope.device_cloud_groups = Some(CachedGroups::new(
        MONDAY_10 - 2 * 86_400,
        [(TENANT, CLOUD_GROUP)],
    ));
    let (r, notes) = eval_with(&dgrp, &mc, Bias::Permissive);
    assert!(r == Unknown && notes.contains(ScopeNote::ScopeStale));
    mc.scope.device_cloud_groups = None;
    assert_eq!(allow(&dgrp, &mc), Unknown);
    let mut host = ctx();
    host.device.fqdn = None;
    let (r, notes) = eval_with(
        &dev(D::HostnamePattern("HR-*".into())),
        &host,
        Bias::Permissive,
    );
    assert!(r == Unknown && notes.contains(ScopeNote::FactMissing));

    let net = |include, exclude| Scope {
        network: Some(RefList { include, exclude }),
        ..Scope::default()
    };
    let one = |r| net(vec![r], vec![]);
    for (i, (s, exp)) in [
        (one(N::Cidr("192.168.0.0/16".into())), Match),
        (one(N::Cidr("10.0.0.0/8".into())), NoMatch),
        (one(N::Range("192.168.10.40-192.168.10.50".into())), Match),
        (one(N::DnsSuffix("example.org".into())), Match),
        (one(N::DnsSuffix("other.example".into())), NoMatch),
        (one(N::GatewayMac("00:1A:2B:3C:4D:5E".into())), Match),
        (one(N::ServerReachable(true)), Match),
        (one(N::ServerReachable(false)), NoMatch),
        (one(N::LocationProfile("Corporate".into())), Match),
        (one(N::NetworkSet(set(NSET))), Match),
        (one(N::NetworkSet(set(PSET))), Unknown),
        (
            net(
                vec![N::LocationProfile("corporate".into())],
                vec![N::Cidr("192.168.10.0/24".into())],
            ),
            NoMatch,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(allow(&s, &c), exp, "net {i}");
    }

    let sessions = |types, client| Scope {
        sessions: Some(SessionFilter { types, client }),
        ..Scope::default()
    };
    assert_eq!(
        (
            allow(&sessions(vec![SessionType::Rdp], None), &c),
            allow(&sessions(vec![SessionType::Console], None), &c),
            allow(&sessions(vec![], None), &c)
        ),
        (Match, NoMatch, Match)
    );
    let cf = |h: &[&str], ip: &[&str], device_sets| ClientFilter {
        hostname: h.iter().map(|s| (*s).to_owned()).collect(),
        ip: ip.iter().map(|s| (*s).to_owned()).collect(),
        device_sets,
    };
    for (i, (f, exp)) in [
        (cf(&["thin-*"], &[], vec![]), Match),
        (cf(&["kiosk-*"], &[], vec![]), NoMatch),
        (cf(&[], &["10.9.0.0/16"], vec![]), Match),
        (cf(&[], &["10.9.8.1-10.9.8.6"], vec![]), NoMatch),
        (cf(&[], &[], vec![set(NSET)]), Match),
        (cf(&["thin-*"], &["10.0.0.0/8"], vec![set(PSET)]), NoMatch),
        (cf(&["thin-*"], &["10.0.0.0/8"], vec![set(NSET)]), Match),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            allow(&sessions(vec![SessionType::Rdp], Some(f)), &c),
            exp,
            "client {i}"
        );
    }
    let mut no_ip = c.clone();
    no_ip.session.client_ip = None;
    assert_eq!(
        allow(
            &sessions(vec![], Some(cf(&[], &["10.0.0.0/8"], vec![]))),
            &no_ip
        ),
        Unknown
    );

    // Schedules & clock integrity
    let monday = Scope {
        schedule_set: Some(set(SSET)),
        ..Scope::default()
    };
    assert_eq!(allow(&monday, &c), Match);
    let (r, notes) = eval_with(
        &Scope {
            schedule_set: Some(set(PSET)),
            ..Scope::default()
        },
        &c,
        Bias::Permissive,
    );
    assert!(r == Unknown && notes.contains(ScopeNote::SetUnresolved));
    let mut bad_clk = c.clone();
    bad_clk.scope.time = Some(TrustedTime {
        unix_secs: MONDAY_10,
        trusted: false,
    });
    assert_eq!(
        (allow(&monday, &bad_clk), deny(&monday, &bad_clk)),
        (NoMatch, Match)
    );

    // Combine, negate, and chain failure attribution
    let yes = || {
        Some(RefList {
            include: vec![sid(FINANCE)],
            exclude: vec![],
        })
    };
    let no_net = || {
        Some(RefList {
            include: vec![N::Cidr("10.0.0.0/8".into())],
            exclude: vec![],
        })
    };
    let unk_dev = || {
        Some(RefList {
            include: vec![D::DeviceSet(set(SSET))],
            exclude: vec![],
        })
    };
    let mut no_sets = c.clone();
    no_sets.scope.device_sets = None;
    let mk = |combine, negate, wd: bool| Scope {
        principals: yes(),
        network: no_net(),
        devices: wd.then(unk_dev).flatten(),
        combine,
        negate,
        ..Scope::default()
    };
    for (i, (s, cx, exp)) in [
        (mk(Combine::All, false, false), &c, NoMatch),
        (mk(Combine::Any, false, false), &c, Match),
        (mk(Combine::All, true, false), &c, Match),
        (mk(Combine::Any, true, false), &c, NoMatch),
        (mk(Combine::All, false, true), &no_sets, NoMatch),
        (mk(Combine::Any, false, true), &no_sets, Match),
        (mk(Combine::All, true, true), &no_sets, Match),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(allow(&s, cx), exp, "combine {i}");
    }
    let unk = Scope {
        principals: yes(),
        devices: unk_dev(),
        ..Scope::default()
    };
    assert_eq!(allow(&unk, &no_sets), Unknown);
    assert_eq!(
        allow(
            &Scope {
                negate: true,
                ..unk
            },
            &no_sets
        ),
        Unknown
    );

    let ok = Arc::new(compile(&Scope::default()));
    let net_fail = Arc::new(compile(&Scope {
        principals: yes(),
        network: Some(RefList {
            include: vec![N::ServerReachable(false)],
            exclude: vec![],
        }),
        ..Scope::default()
    }));
    let chain = [
        (ScopeLevel::Policy, Arc::clone(&ok)),
        (ScopeLevel::RuleSet, net_fail),
        (ScopeLevel::Rule, ok),
    ];
    let e = eval_chain(&chain, &c, Bias::Permissive);
    assert_eq!(
        (e.result, e.failure),
        (
            NoMatch,
            Some(ScopeFailure {
                level: ScopeLevel::RuleSet,
                dimension: Some(Dimension::Network)
            })
        )
    );
    assert_eq!(eval_chain(&[], &c, Bias::Permissive).result, Match);

    // Location profiles & debounce
    let profiles = CompiledProfiles::compile_without_library(&[
        LocationProfile {
            name: "Corporate".into(),
            all: vec![
                N::DnsSuffix("corp.example.org".into()),
                N::ServerReachable(true),
            ],
        },
        LocationProfile {
            name: "home".into(),
            all: vec![N::ServerReachable(false)],
        },
    ]);
    let mut nf = ctx().network;
    assert_eq!(profiles.active(&nf), ["CORPORATE"]);
    nf.server_reachable = None;
    assert!(profiles.active(&nf).is_empty());
    nf.server_reachable = Some(false);
    assert_eq!(profiles.active(&nf), ["HOME"]);
    let mut tracker = LocationTracker::new();
    let (corp, home) = (vec!["CORPORATE".to_owned()], vec!["HOME".to_owned()]);
    for (obs, t, exp) in [
        (&corp, 0, &corp),
        (&home, 1_000, &corp),
        (&corp, 2_000, &corp),
        (&home, 3_000, &corp),
        (&home, 7_999, &corp),
        (&home, 8_000, &home),
    ] {
        assert_eq!(tracker.observe(obs.clone(), t), exp.as_slice());
    }
    assert_eq!(tracker.current(), Some(home.as_slice()));
}

// --- Properties ------------------------------------------------------------

fn principal_ref() -> impl Strategy<Value = PrincipalRef> + Clone {
    prop_oneof![
        proptest::sample::select(vec![ADMINS, USERS, FINANCE, "S-1-5-21-9-9-9-9"]).prop_map(sid),
        proptest::sample::select(WellKnown::ALL.to_vec()).prop_map(PrincipalRef::WellKnown),
        Just(PrincipalRef::UserPattern("*\\alice".into())),
        Just(PrincipalRef::PrincipalSet(set(PSET))),
        Just(PrincipalRef::CloudGroup(cloud_obj(TENANT, CLOUD_GROUP))),
    ]
}

fn network_ref() -> impl Strategy<Value = NetworkRef> + Clone {
    prop_oneof![
        Just(NetworkRef::Cidr("192.168.0.0/16".into())),
        Just(NetworkRef::Cidr("10.0.0.0/8".into())),
        Just(NetworkRef::DnsSuffix("corp.example.org".into())),
        any::<bool>().prop_map(NetworkRef::ServerReachable),
        Just(NetworkRef::NetworkSet(set(NSET))),
    ]
}

fn device_ref() -> impl Strategy<Value = DeviceRef> + Clone {
    prop_oneof![
        Just(DeviceRef::HostnamePattern("FIN-*".into())),
        Just(DeviceRef::Tag("site=sydney".into())),
        Just(DeviceRef::DeviceSet(set(PSET))),
        Just(DeviceRef::DeviceSet(set(SSET))),
    ]
}

fn list<T: core::fmt::Debug + Clone>(
    s: impl Strategy<Value = T> + Clone,
) -> impl Strategy<Value = Option<RefList<T>>> {
    proptest::option::of(
        (
            proptest::collection::vec(s.clone(), 0..3),
            proptest::collection::vec(s, 0..3),
        )
            .prop_map(|(include, exclude)| RefList { include, exclude }),
    )
}

fn scope() -> impl Strategy<Value = Scope> {
    (
        list(principal_ref()),
        list(device_ref()),
        list(network_ref()),
        proptest::option::of(proptest::collection::vec(
            proptest::sample::select(SessionType::ALL.to_vec()),
            0..3,
        )),
        proptest::option::of(Just(set(SSET))),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(principals, devices, network, types, schedule_set, any, negate)| Scope {
                principals,
                devices,
                network,
                schedule_set,
                negate,
                sessions: types.map(|types| SessionFilter {
                    types,
                    client: None,
                }),
                combine: if any { Combine::Any } else { Combine::All },
                ..Scope::default()
            },
        )
}

fn context() -> impl Strategy<Value = EvaluationContext> {
    (any::<u16>(), any::<bool>(), any::<bool>()).prop_map(|(mask, trusted, admin)| {
        let mut c = ctx();
        if mask & 1 != 0 {
            c.scope.process_token = None;
        }
        if mask & 2 != 0 {
            c.network.addresses = None;
        }
        if mask & 4 != 0 {
            c.scope.device_sets = None;
        }
        if mask & 8 != 0 {
            c.session.session_type = None;
        }
        if mask & 16 != 0 {
            c.network.server_reachable = Some(false);
        }
        if mask & 32 != 0 {
            c.device.hostname = Some("HR-01".into());
            c.device.fqdn = None;
        }
        if admin {
            c.scope.process_token = Some(tok(Some(ALICE), &[(ADMINS, false)]));
        }
        if let Some(t) = &mut c.scope.time {
            t.trusted = trusted;
        }
        c
    })
}

fn bias() -> impl Strategy<Value = Bias> {
    prop_oneof![Just(Bias::Permissive), Just(Bias::Restrictive)]
}
fn rank(t: Tri) -> u8 {
    match t {
        NoMatch => 0,
        Unknown => 1,
        Match => 2,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn exclude_covering_include_never_matches(
        include in proptest::collection::vec(principal_ref(), 0..4),
        extra in proptest::collection::vec(principal_ref(), 0..3),
        net in proptest::collection::vec(network_ref(), 0..4),
        c in context(), b in bias(),
    ) {
        let mut exclude = include.clone();
        exclude.extend(extra);
        prop_assume!(!include.is_empty());
        prop_assert_ne!(eval_with(&principals(include, exclude), &c, b).0, Match);
        let mut net_ex = net.clone();
        net_ex.reverse();
        prop_assume!(!net.is_empty());
        prop_assert_ne!(eval_with(&Scope { network: Some(RefList { include: net, exclude: net_ex }), ..Scope::default() }, &c, b).0, Match);
    }

    #[test]
    fn a_scope_only_narrows(chain in proptest::collection::vec(scope(), 0..3), extra in scope(), c in context(), b in bias()) {
        let compiled: Vec<_> = chain.iter().map(|s| (ScopeLevel::RuleSet, Arc::new(compile(s)))).collect();
        let before = eval_chain(&compiled, &c, b).result;
        let mut with = compiled;
        with.push((ScopeLevel::Rule, Arc::new(compile(&extra))));
        let after = eval_chain(&with, &c, b).result;
        prop_assert!(rank(after) <= rank(before), "{before:?} -> {after:?}");
        with.reverse();
        prop_assert_eq!(eval_chain(&with, &c, b).result, after);
    }

    #[test]
    fn negate_is_kleene_not(s in scope(), c in context()) {
        let mut c = c;
        if let Some(t) = &mut c.scope.time { t.trusted = true; }
        if c.scope.process_token.as_ref().is_some_and(Token::has_deny_only) {
            c.scope.process_token = Some(tok(Some(ALICE), &[(USERS, false)]));
        }
        let (plain, negated) = (Scope { negate: false, ..s.clone() }, Scope { negate: true, ..s });
        prop_assume!(plain.has_dimension());
        for b in [Bias::Permissive, Bias::Restrictive] {
            prop_assert_eq!(eval_with(&negated, &c, b).0, eval_with(&plain, &c, b).0.not());
        }
    }

    #[test]
    fn allows_read_no_more_than_denies(s in scope(), c in context()) {
        prop_assert!(rank(allow(&s, &c)) <= rank(deny(&s, &c)));
    }

    #[test]
    fn deny_only_takes_the_restrictive_reading(
        s in scope(),
        groups in proptest::collection::vec((proptest::sample::select(vec![ADMINS, USERS, FINANCE]), any::<bool>()), 0..4),
    ) {
        let with_tok = |gs: &[(&str, bool)]| { let mut c = ctx(); c.scope.process_token = Some(tok(Some(ALICE), gs)); c };
        let filtered = with_tok(&groups);
        let deny_only: Vec<&str> = groups.iter().filter(|g| g.1).map(|g| g.0).collect();
        let absent: Vec<_> = groups.iter().filter(|g| !deny_only.contains(&g.0)).copied().collect();
        let enabled: Vec<_> = groups.iter().map(|g| (g.0, false)).collect();
        let (a, e) = (with_tok(&absent), with_tok(&enabled));
        let low = |x: Tri, y: Tri| if rank(x) <= rank(y) { x } else { y };
        let high = |x: Tri, y: Tri| if rank(x) >= rank(y) { x } else { y };
        prop_assert_eq!(allow(&s, &filtered), low(allow(&s, &a), allow(&s, &e)));
        prop_assert_eq!(deny(&s, &filtered), high(deny(&s, &a), deny(&s, &e)));
    }

    #[test]
    fn allows_read_no_more_than_denies_with_deny_only_groups(s in scope(), c in context(), filtered in any::<bool>()) {
        let mut c = c;
        if filtered { c.scope.process_token = Some(tok(Some(ALICE), &[(USERS, false), (ADMINS, true)])); }
        prop_assert!(rank(allow(&s, &c)) <= rank(deny(&s, &c)));
    }

    #[test]
    fn allows_read_no_more_than_denies_when_offline_cloud_groups_absent(s in scope(), c in context()) {
        let mut c = c;
        c.scope.offline_user_groups_absent = true;
        prop_assert!(rank(allow(&s, &c)) <= rank(deny(&s, &c)));
    }
}
