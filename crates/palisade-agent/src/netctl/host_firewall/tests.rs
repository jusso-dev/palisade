use std::collections::BTreeMap;
use std::net::IpAddr;

use palisade_core::Mode;
use palisade_policy::host_firewall::{
    Direction, Endpoint, EndpointKind, FirewallAction, FirewallMode, FirewallProtocol,
    FirewallRule, FirewallScope, FlowRequest, FwVerdict, HostFirewallPolicy, TimeZone,
};
use palisade_policy::model::Timestamp;
use palisade_policy::netapp::{ConnProtocol, NoNetLibrary};
use palisade_policy::ops::net::IpRange;

use super::HostFirewall;
use super::isolation::{
    EmergencyLockdown, MemoryResponseStore, ReleaseAuth, ResponseController, ResponseError,
    ResponseState, SavedModes, Trigger,
};
use super::knock::{
    DEFAULT_OPEN_SECS, KeywordRecord, KnockConfig, KnockGate, KnockOutcome, KnockRefusal,
    KnockRequest, MAX_KEYWORD_BYTES,
};
use super::wfp_plan::{
    FLAG_BOOTTIME, FLAG_PERSISTENT, IsolationAllow, OsFirewallState, PROVIDER_KEY, SUBLAYER_KEY,
    SUBLAYER_WEIGHT, WfpAction, WfpCondition, WfpLayer, coexistence_report, plan_isolation,
    plan_policy,
};

const NOW: i64 = 1_800_000_000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn rule(id: &str, direction: Direction, action: FirewallAction) -> FirewallRule {
    FirewallRule {
        id: id.to_owned(),
        name: String::new(),
        enabled: true,
        direction,
        action,
        priority: 0,
        protocol: FirewallProtocol::Any,
        local_ports: None,
        remote_ports: None,
        source: Endpoint::any(),
        destination: Endpoint::any(),
        process_path: None,
        parent_process_path: None,
        schedule: None,
        expires_at: None,
        log: false,
        default_deny: false,
    }
}

fn policy(mode: FirewallMode, rules: Vec<FirewallRule>) -> HostFirewallPolicy {
    HostFirewallPolicy {
        id: "fw".to_owned(),
        name: "fw".to_owned(),
        mode,
        rules,
        scope: FirewallScope::default(),
        schedule: None,
        expires_at: None,
        manage_os_firewall: false,
    }
}

fn dd(direction: Direction) -> FirewallRule {
    FirewallRule {
        default_deny: true,
        ..rule(
            &format!("dd-{}", direction.as_str()),
            direction,
            FirewallAction::Deny,
        )
    }
}

// ---- WFP plan -------------------------------------------------------------

#[test]
fn provider_and_sublayer_are_dedicated() {
    assert_ne!(PROVIDER_KEY, SUBLAYER_KEY);
    assert_eq!(SUBLAYER_WEIGHT, 0xF000);
    assert_eq!(
        PROVIDER_KEY.to_string(),
        "5a1d9c31-7e02-4b6f-9a50-3e1b772c0177"
    );
}

#[test]
fn policy_plan_golden() {
    let mut rdp = rule("rdp", Direction::Inbound, FirewallAction::Permit);
    rdp.protocol = FirewallProtocol::Tcp;
    rdp.local_ports = Some("3389".to_owned());
    rdp.source = Endpoint::new(EndpointKind::Cidr, "10.1.0.0/24");
    rdp.priority = 1;
    let mut icmp = rule("icmp", Direction::Outbound, FirewallAction::Deny);
    icmp.protocol = FirewallProtocol::Icmp;
    icmp.remote_ports = Some("1".to_owned());
    icmp.priority = 2;
    let mut dns = rule("dns6", Direction::Outbound, FirewallAction::Permit);
    dns.protocol = FirewallProtocol::Both;
    dns.destination = Endpoint::new(EndpointKind::Ip, "2001:db8::53");
    dns.source = Endpoint::new(EndpointKind::Range, "2001:db8::1-2001:db8::9");
    dns.priority = 3;
    let mut ps = rule("ps", Direction::Outbound, FirewallAction::Deny);
    ps.process_path = Some("*\\powershell.exe".to_owned());
    ps.priority = 4;
    let mut tag = rule("tag", Direction::Outbound, FirewallAction::Deny);
    tag.destination = Endpoint::new(EndpointKind::Tag, "bad");
    tag.priority = 5;
    let mut local_only = rule("local", Direction::Outbound, FirewallAction::Deny);
    local_only.source = Endpoint::new(EndpointKind::Ip, "192.168.1.10");
    local_only.priority = 6;
    let mut expired = rule("expired", Direction::Outbound, FirewallAction::Deny);
    expired.expires_at = Some(Timestamp(NOW));
    let mut off = rule("off", Direction::Outbound, FirewallAction::Deny);
    off.enabled = false;
    let p = policy(
        FirewallMode::Enforce,
        vec![
            dd(Direction::Inbound),
            dd(Direction::Outbound),
            tag,
            ps,
            dns,
            icmp,
            rdp,
            expired,
            off,
            local_only,
        ],
    );
    let plan = plan_policy(&p, NOW);
    let summary: Vec<(String, WfpLayer, u64, WfpAction, usize)> = plan
        .filters
        .iter()
        .map(|f| {
            (
                f.name.clone(),
                f.layer,
                f.weight,
                f.action,
                f.conditions.len(),
            )
        })
        .collect();
    use WfpAction::{Block, Inspect, Permit};
    use WfpLayer::*;
    let want: Vec<(&str, WfpLayer, u64, WfpAction, usize)> = vec![
        ("palisade/rule/rdp/0", AleAuthRecvAcceptV4, 6, Permit, 3),
        ("palisade/rule/icmp/1", AleAuthConnectV4, 5, Block, 1),
        ("palisade/rule/icmp/2", AleAuthConnectV6, 5, Block, 1),
        ("palisade/rule/dns6/3", AleAuthConnectV6, 4, Permit, 3),
        ("palisade/rule/dns6/4", AleAuthConnectV6, 4, Permit, 3),
        ("palisade/rule/ps/5", AleAuthConnectV4, 3, Inspect, 0),
        ("palisade/rule/ps/6", AleAuthConnectV6, 3, Inspect, 0),
        ("palisade/rule/tag/7", AleAuthConnectV4, 2, Inspect, 0),
        ("palisade/rule/tag/8", AleAuthConnectV6, 2, Inspect, 0),
        ("palisade/rule/local/9", AleAuthConnectV4, 1, Block, 1),
        (
            "palisade/rule/dd-inbound/10",
            AleAuthRecvAcceptV4,
            0,
            Block,
            0,
        ),
        (
            "palisade/rule/dd-inbound/11",
            AleAuthRecvAcceptV6,
            0,
            Block,
            0,
        ),
        (
            "palisade/rule/dd-outbound/12",
            AleAuthConnectV4,
            0,
            Block,
            0,
        ),
        (
            "palisade/rule/dd-outbound/13",
            AleAuthConnectV6,
            0,
            Block,
            0,
        ),
    ];
    let want: Vec<_> = want
        .into_iter()
        .map(|(n, l, w, a, c)| (n.to_owned(), l, w, a, c))
        .collect();
    assert_eq!(summary, want);
    assert_eq!(
        plan.filters[0].conditions,
        vec![
            WfpCondition::Protocol(6),
            WfpCondition::RemoteAddr(IpRange::parse_cidr("10.1.0.0/24").unwrap()),
            WfpCondition::LocalPort(3389, 3389),
        ]
    );
    assert_eq!(plan.filters[1].conditions, vec![WfpCondition::Protocol(1)]);
    assert_eq!(plan.filters[2].conditions, vec![WfpCondition::Protocol(58)]);
    assert!(plan.filters.iter().all(|f| f.flags == 0));
    assert_eq!(plan.persistent().count(), 0);
}

#[test]
fn monitored_direction_only_inspects() {
    let mut r = rule("r", Direction::Outbound, FirewallAction::Deny);
    r.protocol = FirewallProtocol::Udp;
    r.remote_ports = Some("53".to_owned());
    let plan = plan_policy(&policy(FirewallMode::Enforce, vec![r]), NOW);
    assert!(plan.filters.iter().all(|f| f.action == WfpAction::Inspect));
    assert_eq!(
        plan.filters[0].conditions,
        vec![WfpCondition::Protocol(17), WfpCondition::RemotePort(53, 53)]
    );
}

#[test]
fn isolation_plan_golden() {
    let allow = IsolationAllow {
        management: vec![(ip("203.0.113.5"), 8444), (ip("2001:db8::5"), 8444)],
        dns_resolvers: vec![ip("10.0.0.53")],
        allow_tag: vec![IpRange::parse_cidr("10.9.0.0/16").unwrap()],
    };
    let plan = plan_isolation(&allow);
    assert!(
        plan.filters
            .iter()
            .all(|f| f.flags == FLAG_PERSISTENT | FLAG_BOOTTIME)
    );
    assert_eq!(plan.persistent().count(), plan.filters.len());
    let origins: Vec<&str> = plan
        .filters
        .iter()
        .map(|f| f.name.split('/').nth(2).unwrap())
        .collect();
    assert_eq!(
        origins,
        vec![
            "management",
            "management",
            "dns",
            "dns",
            "dhcp",
            "dhcp",
            "dhcp",
            "dhcp",
            "allow_tag",
            "allow_tag",
            "block_all",
            "block_all",
            "block_all",
            "block_all"
        ]
    );
    let permits = plan
        .filters
        .iter()
        .filter(|f| f.action == WfpAction::Permit);
    let blocks: Vec<_> = plan
        .filters
        .iter()
        .filter(|f| f.action == WfpAction::Block)
        .collect();
    assert!(
        permits
            .clone()
            .all(|p| blocks.iter().all(|b| p.weight > b.weight))
    );
    assert_eq!(blocks.len(), 4);
    assert!(blocks.iter().all(|b| b.conditions.is_empty()));
    assert_eq!(plan.filters[1].layer, WfpLayer::AleAuthConnectV6);
    assert_eq!(
        plan.filters[2].conditions,
        vec![
            WfpCondition::Protocol(17),
            WfpCondition::RemoteAddr(IpRange::new(ip("10.0.0.53"), ip("10.0.0.53")).unwrap()),
            WfpCondition::RemotePort(53, 53),
        ]
    );
    assert_eq!(plan.filters[7].layer, WfpLayer::AleAuthRecvAcceptV6);
    assert_eq!(
        plan.filters[7].conditions[1],
        WfpCondition::LocalPort(546, 546)
    );
}

#[test]
fn coexistence_reports_without_managing() {
    let r = coexistence_report(
        OsFirewallState {
            domain: Some(true),
            private: Some(false),
            public: None,
        },
        false,
    );
    assert!(!r.managed);
    assert_eq!(r.profiles_off, vec!["private"]);
    assert_eq!(r.sublayer_weight, SUBLAYER_WEIGHT);
    assert!(coexistence_report(OsFirewallState::default(), true).managed);
}

// ---- Keyword authorisation -----------------------------------------------

fn gate() -> KnockGate {
    KnockGate::new(
        KnockConfig {
            enabled: true,
            port: 8999,
            ..KnockConfig::default()
        },
        vec![KeywordRecord::new(
            "kw1",
            "open-sesame",
            [7; 16],
            vec![(3389, 3389)],
        )],
    )
}

fn knock<'a>(source: &str, path: &'a str, tls: bool, now: i64) -> KnockRequest<'a> {
    KnockRequest {
        source: ip(source),
        path,
        tls,
        now,
    }
}

#[test]
fn keyword_is_hashed_and_disabled_by_default() {
    let rec = KeywordRecord::new("kw1", "open-sesame", [1; 16], vec![]);
    assert_ne!(
        rec.digest,
        KeywordRecord::new("kw1", "open-sesame", [2; 16], vec![]).digest
    );
    assert!(!format!("{rec:?}").contains("open-sesame"));
    let cfg = KnockConfig::default();
    assert!(!cfg.enabled && !cfg.allow_plain_http_for_lab);
    assert_eq!(cfg.open_secs, DEFAULT_OPEN_SECS);
    let mut off = KnockGate::new(cfg, vec![rec]);
    assert_eq!(
        off.request(&knock("1.2.3.4", "/open-sesame", true, NOW)),
        KnockOutcome::Refused(KnockRefusal::Disabled)
    );
    assert!(!off.config().enabled);
}

#[test]
fn keyword_opens_rdp_for_five_minutes_and_revocation_closes() {
    // Acceptance: a keyword request opens 3389 for the source for 5
    // minutes, and revoking the keyword closes it.
    let mut kw = rule("knock", Direction::Inbound, FirewallAction::Permit);
    kw.source = Endpoint::new(EndpointKind::Keyword, "kw1");
    kw.protocol = FirewallProtocol::Tcp;
    kw.local_ports = Some("3389".to_owned());
    let p = policy(FirewallMode::Enforce, vec![kw, dd(Direction::Inbound)]);
    let mut fw = HostFirewall::new(&p, &NoNetLibrary, gate());
    let tz = TimeZone::UTC;
    let flow = FlowRequest {
        direction: Direction::Inbound,
        protocol: ConnProtocol::Tcp,
        local_ip: ip("192.168.1.10"),
        local_port: 3389,
        remote_ip: ip("203.0.113.9"),
        remote_port: 50_000,
        remote_names: &[],
        process_path: None,
        parent_process_path: None,
    };
    assert_eq!(fw.decide(&flow, Some(NOW), &tz).verdict, FwVerdict::Deny);
    let out = fw
        .gate()
        .request(&knock("203.0.113.9", "/open-sesame?x=1", true, NOW));
    let KnockOutcome::Opened { event, expires_at } = out else {
        panic!("{out:?}")
    };
    assert_eq!(event.name, "network.keyword.opened");
    assert_eq!(event.ports, vec![(3389, 3389)]);
    assert_eq!(expires_at, NOW + 300);
    assert_eq!(
        fw.decide(&flow, Some(NOW + 10), &tz).verdict,
        FwVerdict::Permit
    );

    // Re-validation keeps it open while the keyword is live.
    let yes = |_: &str, _: IpAddr| true;
    assert!(fw.gate().tick(NOW + 60, &yes).is_empty());
    assert_eq!(fw.gate().grants()[0].expires_at, NOW + 360);

    // Revoke: the next check fails and it closes open_secs later.
    let mut revoked = KeywordRecord::new("kw1", "open-sesame", [7; 16], vec![(3389, 3389)]);
    revoked.revoked = true;
    fw.gate().set_keywords(vec![revoked]);
    assert!(fw.gate().tick(NOW + 120, &yes).is_empty());
    assert_eq!(fw.gate().grants()[0].expires_at, NOW + 360);
    assert!(fw.gate().tick(NOW + 180, &yes).is_empty());
    let closed = fw.gate().tick(NOW + 360, &yes);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].name, "network.keyword.closed");
    assert_eq!(closed[0].reason, Some("revoked"));
    assert_eq!(
        fw.decide(&flow, Some(NOW + 360), &tz).verdict,
        FwVerdict::Deny
    );
    // A revoked keyword opens nothing.
    assert_eq!(
        fw.gate()
            .request(&knock("203.0.113.9", "/open-sesame", true, NOW + 400)),
        KnockOutcome::Refused(KnockRefusal::Unknown)
    );

    fw.update(&p, &NoNetLibrary);
    assert_eq!(fw.compiled().order(), vec!["knock", "dd-inbound"]);
}

#[test]
fn keyword_closes_on_authorisation_failure_expiry_and_max_life() {
    let mut g = gate();
    assert!(matches!(
        g.request(&knock("10.0.0.1", "/open-sesame", true, NOW)),
        KnockOutcome::Opened { .. }
    ));
    let no = |_: &str, _: IpAddr| false;
    assert!(g.tick(NOW + 60, &no).is_empty());
    let closed = g.tick(NOW + 300, &no);
    assert_eq!(closed[0].reason, Some("authorisation_failed"));

    // Removing the keyword counts as revocation.
    let mut g = gate();
    let _ = g.request(&knock("10.0.0.1", "/open-sesame", true, NOW));
    g.set_keywords(Vec::new());
    let _ = g.tick(NOW + 60, &no);
    assert_eq!(g.tick(NOW + 360, &no)[0].reason, Some("revoked"));

    // With no re-validation due, it simply expires.
    let mut g = KnockGate::new(
        KnockConfig {
            enabled: true,
            revalidate_secs: 10_000,
            ..KnockConfig::default()
        },
        vec![KeywordRecord::new("kw1", "k", [0; 16], vec![])],
    );
    let _ = g.request(&knock("10.0.0.1", "/k", true, NOW));
    assert!(g.tick(NOW + 299, &no).is_empty());
    assert_eq!(g.tick(NOW + 300, &no)[0].reason, Some("expired"));

    // Re-validation never extends past the longest lifetime.
    let mut g = KnockGate::new(
        KnockConfig {
            enabled: true,
            max_lifetime_secs: 120,
            ..KnockConfig::default()
        },
        vec![KeywordRecord::new("kw1", "k", [0; 16], vec![])],
    );
    let _ = g.request(&knock("10.0.0.1", "/k", true, NOW));
    let yes = |_: &str, _: IpAddr| true;
    assert!(g.tick(NOW + 60, &yes).is_empty());
    assert_eq!(g.grants()[0].expires_at, NOW + 120);
    assert_eq!(g.tick(NOW + 120, &yes)[0].reason, Some("max_lifetime"));
}

#[test]
fn keyword_requests_need_https_good_paths_and_rate_limits() {
    let mut g = gate();
    assert_eq!(
        g.request(&knock("10.0.0.2", "/open-sesame", false, NOW)),
        KnockOutcome::Refused(KnockRefusal::HttpsRequired)
    );
    for bad in ["open-sesame", "/", "/a/b"] {
        assert_eq!(
            g.request(&knock("10.0.0.3", bad, true, NOW)),
            KnockOutcome::Refused(KnockRefusal::BadPath),
            "{bad}"
        );
    }
    let long = format!("/{}", "a".repeat(MAX_KEYWORD_BYTES + 1));
    assert_eq!(
        g.request(&knock("10.0.0.4", &long, true, NOW)),
        KnockOutcome::Refused(KnockRefusal::BadPath)
    );
    // Brute force: five tries a minute, then refused, whatever the guess.
    for i in 0..5 {
        let path = format!("/guess{i}");
        assert_eq!(
            g.request(&knock("10.0.0.5", &path, true, NOW)),
            KnockOutcome::Refused(KnockRefusal::Unknown)
        );
    }
    assert_eq!(
        g.request(&knock("10.0.0.5", "/open-sesame", true, NOW + 1)),
        KnockOutcome::Refused(KnockRefusal::RateLimited)
    );
    // Other sources are unaffected; the window slides.
    assert!(matches!(
        g.request(&knock("10.0.0.6", "/open-sesame", true, NOW)),
        KnockOutcome::Opened { .. }
    ));
    assert!(matches!(
        g.request(&knock("10.0.0.5", "/open-sesame", true, NOW + 60)),
        KnockOutcome::Opened { .. }
    ));
    // The lab override accepts plaintext.
    let mut lab = KnockGate::new(
        KnockConfig {
            enabled: true,
            allow_plain_http_for_lab: true,
            ..KnockConfig::default()
        },
        vec![KeywordRecord::new("kw1", "k", [0; 16], vec![])],
    );
    assert!(matches!(
        lab.request(&knock("10.0.0.7", "/k", false, NOW)),
        KnockOutcome::Opened { .. }
    ));
    assert_eq!(
        KnockRefusal::Unknown.status(),
        KnockRefusal::BadPath.status()
    );
    assert_eq!(KnockRefusal::Disabled.status(), 404);
    assert_eq!(KnockRefusal::HttpsRequired.status(), 426);
    assert_eq!(KnockRefusal::RateLimited.status(), 429);
}

// ---- Isolation and lockdown ----------------------------------------------

fn allow() -> IsolationAllow {
    IsolationAllow {
        management: vec![(ip("203.0.113.5"), 8444)],
        dns_resolvers: vec![ip("10.0.0.53")],
        allow_tag: Vec::new(),
    }
}

fn operator<'a>(has_permission: bool, reason: &'a str) -> ReleaseAuth<'a> {
    ReleaseAuth::Operator {
        actor: "alice",
        has_permission,
        reason,
    }
}

#[test]
fn isolation_survives_restart_and_releases_with_reason() {
    let mut c = ResponseController::load(MemoryResponseStore::default()).unwrap();
    assert!(c.restore_plan(&allow()).is_none());
    let effect = c
        .isolate(Trigger::Ransomware, "detector", &allow(), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(effect.event.name, "network.isolation.started");
    assert_eq!(effect.event.trigger, Some(Trigger::Ransomware));
    let plan = effect.plan.unwrap();
    assert_eq!(plan.persistent().count(), plan.filters.len());
    // Idempotent.
    assert!(
        c.isolate(Trigger::Manual, "x", &allow(), NOW)
            .unwrap()
            .is_none()
    );

    // Restart: the persisted state brings the filters back.
    let store = c.store().clone();
    let mut c = ResponseController::load(store).unwrap();
    assert_eq!(c.restore_plan(&allow()), Some(plan));
    assert_eq!(c.state().isolation.as_ref().unwrap().actor, "detector");

    let never = |_: &str| false;
    assert_eq!(
        c.release_isolation(&operator(false, "done"), &never, NOW),
        Err(ResponseError::PermissionDenied)
    );
    assert_eq!(
        c.release_isolation(&operator(true, "  "), &never, NOW),
        Err(ResponseError::ReasonRequired)
    );
    assert_eq!(
        c.release_isolation(&ReleaseAuth::OverrideCode("123456"), &never, NOW),
        Err(ResponseError::BadOverrideCode)
    );
    assert!(c.state().isolation.is_some());
    let released = c
        .release_isolation(&operator(true, " cleaned up "), &never, NOW + 5)
        .unwrap();
    assert_eq!(released.event.name, "network.isolation.released");
    assert_eq!(released.event.reason.as_deref(), Some("cleaned up"));
    assert_eq!(released.plan, Some(super::wfp_plan::WfpPlan::default()));
    assert_eq!(
        c.release_isolation(&operator(true, "x"), &never, NOW),
        Err(ResponseError::NotActive)
    );

    // Offline override code.
    let _ = c.isolate(Trigger::Tamper, "tamper", &allow(), NOW).unwrap();
    let ok = |code: &str| code == "123456";
    let released = c
        .release_isolation(&ReleaseAuth::OverrideCode("123456"), &ok, NOW)
        .unwrap();
    assert_eq!(released.event.actor.as_deref(), Some("override_code"));
    assert_eq!(released.event.reason, None);
}

#[test]
fn persistence_failure_changes_nothing() {
    let mut c = ResponseController::load(MemoryResponseStore {
        fail_next_save: true,
        ..MemoryResponseStore::default()
    })
    .unwrap();
    assert!(matches!(
        c.isolate(Trigger::Manual, "a", &allow(), NOW),
        Err(ResponseError::Persist(_))
    ));
    assert_eq!(c.state(), &ResponseState::default());
}

fn current() -> SavedModes {
    SavedModes {
        mode: Mode::Learning,
        maintenance_windows: vec!["mw1".to_owned()],
        learning_windows: vec!["lw1".to_owned()],
    }
}

#[test]
fn lockdown_saves_and_restores_modes() {
    let mut c = ResponseController::load(MemoryResponseStore::default()).unwrap();
    let start = c
        .lockdown(Trigger::Manual, &current(), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(start.event.name, "endpoint.lockdown.started");
    assert_eq!(start.mode, Some(Mode::Enforce));
    assert_eq!(start.windows, Some(current()));
    assert!(
        c.lockdown(Trigger::Manual, &current(), NOW)
            .unwrap()
            .is_none()
    );

    let never = |_: &str| false;
    let end = c
        .release_lockdown(&operator(true, "all clear"), &never, NOW)
        .unwrap();
    assert_eq!(end.event.name, "endpoint.lockdown.released");
    assert_eq!(end.mode, Some(Mode::Learning));
    assert_eq!(end.windows, Some(current()));
    assert_eq!(
        c.release_lockdown(&operator(true, "x"), &never, NOW),
        Err(ResponseError::NotActive)
    );
    let _ = c.lockdown(Trigger::Manual, &current(), NOW).unwrap();
    assert_eq!(
        c.release_lockdown(&operator(false, "x"), &never, NOW),
        Err(ResponseError::PermissionDenied)
    );
}

#[test]
fn offline_lockdown_pending_applies_on_evaluation() {
    let mut c = ResponseController::load(MemoryResponseStore::default()).unwrap();
    assert!(c.evaluate_pending(&current(), NOW).unwrap().is_none());
    c.mark_lockdown_pending(Trigger::AlertRule).unwrap();
    // Survives a restart.
    let mut c = ResponseController::load(c.store().clone()).unwrap();
    assert_eq!(c.state().lockdown_pending, Some(Trigger::AlertRule));
    let e = c.evaluate_pending(&current(), NOW).unwrap().unwrap();
    assert_eq!(e.event.trigger, Some(Trigger::AlertRule));
    assert_eq!(c.state().lockdown_pending, None);

    // A pending flag on a locked-down device is just cleared.
    c.mark_lockdown_pending(Trigger::Emergency).unwrap();
    assert!(c.evaluate_pending(&current(), NOW).unwrap().is_none());
    assert_eq!(c.state().lockdown_pending, None);
}

#[test]
fn emergency_lockdown_round_trips_modes() {
    let devices: BTreeMap<String, Mode> = [
        ("d1".to_owned(), Mode::Monitor),
        ("d2".to_owned(), Mode::Learning),
        ("d3".to_owned(), Mode::Enforce),
    ]
    .into_iter()
    .collect();
    let mut e = EmergencyLockdown::default();
    assert!(e.start(false, &devices, NOW).is_err());
    assert!(e.restore().is_err());
    let forced = e.start(true, &devices, NOW).unwrap();
    assert!(forced.values().all(|m| *m == Mode::Enforce));
    assert_eq!(forced.len(), 3);
    assert!(e.start(true, &devices, NOW).is_err());
    let json = serde_json::to_string(&e).unwrap();
    let mut e: EmergencyLockdown = serde_json::from_str(&json).unwrap();
    assert_eq!(e.restore().unwrap(), devices);
    assert_eq!(e, EmergencyLockdown::default());
}

#[test]
fn response_state_serialises() {
    let mut c = ResponseController::load(MemoryResponseStore::default()).unwrap();
    let _ = c.isolate(Trigger::Manual, "alice", &allow(), NOW).unwrap();
    let _ = c.lockdown(Trigger::Emergency, &current(), NOW).unwrap();
    let json = serde_json::to_string(c.state()).unwrap();
    let back: ResponseState = serde_json::from_str(&json).unwrap();
    assert_eq!(&back, c.state());
    assert_eq!(
        serde_json::from_str::<ResponseState>("{}").unwrap(),
        ResponseState::default()
    );
}
