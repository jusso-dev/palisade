use std::net::IpAddr;

use jiff::tz::TimeZone;

use super::evaluate::{fold_name, has_errors};
use super::tags::{
    MAX_MEMBERS, MIN_REFRESH_SECS, accept_feed, lint_tag, parse_feed_body, sha256_hex,
};
use super::*;
use crate::model::Timestamp;
use crate::netapp::{ConnDirection, ConnProtocol, NetLibrary, NoNetLibrary};
use crate::scope::{Date, DateRange, Schedule, TimeOfDay, Weekday, Window};

#[derive(Debug, Default)]
struct Lib;

impl NetLibrary for Lib {
    fn tag(&self, name: &str) -> Option<Vec<String>> {
        match name {
            "admins" => Some(vec![
                "10.1.0.0/24".to_owned(),
                "*.corp.example".to_owned(),
                "not valid!".to_owned(),
            ]),
            _ => None,
        }
    }
    fn object(&self, name: &str) -> Option<Vec<String>> {
        match name {
            "it-admin-workstations" => Some(vec!["192.168.1.20".to_owned(), "junk".to_owned()]),
            _ => None,
        }
    }
}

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

fn default_deny(id: &str, direction: Direction) -> FirewallRule {
    FirewallRule {
        default_deny: true,
        priority: -1000,
        ..rule(id, direction, FirewallAction::Deny)
    }
}

fn policy(mode: FirewallMode, rules: Vec<FirewallRule>) -> HostFirewallPolicy {
    HostFirewallPolicy {
        id: "fw".to_owned(),
        name: "Host firewall".to_owned(),
        mode,
        rules,
        scope: FirewallScope::default(),
        schedule: None,
        expires_at: None,
        manage_os_firewall: false,
    }
}

fn flow<'a>(
    direction: Direction,
    protocol: ConnProtocol,
    remote: &str,
    port: u16,
) -> FlowRequest<'a> {
    let (local_port, remote_port) = match direction {
        Direction::Inbound => (port, 50_000),
        Direction::Outbound => (50_000, port),
    };
    FlowRequest {
        direction,
        protocol,
        local_ip: ip("192.168.1.10"),
        local_port,
        remote_ip: ip(remote),
        remote_port,
        remote_names: &[],
        process_path: None,
        parent_process_path: None,
    }
}

fn facts<'a>(now: Option<i64>, grants: &'a [KeywordGrant]) -> FirewallFacts<'a> {
    static UTC: TimeZone = TimeZone::UTC;
    FirewallFacts {
        now,
        tz: &UTC,
        keyword_grants: grants,
    }
}

fn rdp_from_object() -> HostFirewallPolicy {
    let mut permit = rule("rdp-it", Direction::Inbound, FirewallAction::Permit);
    permit.protocol = FirewallProtocol::Tcp;
    permit.local_ports = Some("rdp".to_owned());
    permit.source = Endpoint::new(EndpointKind::Object, "it-admin-workstations");
    permit.log = true;
    policy(
        FirewallMode::Enforce,
        vec![permit, default_deny("in-dd", Direction::Inbound)],
    )
}

#[test]
fn rdp_object_acceptance() {
    let fw = CompiledFirewall::compile(&rdp_from_object(), &Lib);
    let f = facts(Some(NOW), &[]);
    let ok = fw.decide(
        &flow(Direction::Inbound, ConnProtocol::Tcp, "192.168.1.20", 3389),
        &f,
    );
    assert_eq!(ok.verdict, FwVerdict::Permit);
    assert_eq!(ok.rule_id.as_deref(), Some("rdp-it"));
    assert_eq!(ok.event_name(), Some(event_names::HOST_PERMITTED));
    assert!(!ok.blocked() && !ok.would_block());
    let other = fw.decide(
        &flow(Direction::Inbound, ConnProtocol::Tcp, "192.168.1.99", 3389),
        &f,
    );
    assert_eq!(other.verdict, FwVerdict::Deny);
    assert_eq!(other.rule_id.as_deref(), Some("in-dd"));
    assert!(other.blocked());
    assert_eq!(other.event_name(), Some(event_names::HOST_DENIED));
    // Default deny is tried last even though its priority is lowest.
    assert_eq!(fw.order(), vec!["rdp-it", "in-dd"]);
    assert_eq!(fw.policy().id, "fw");
}

#[test]
fn modes_downgrade_without_default_deny() {
    let mut p = policy(
        FirewallMode::Enforce,
        vec![default_deny("dd", Direction::Inbound)],
    );
    assert_eq!(
        p.effective_mode(Direction::Inbound, NOW),
        FirewallMode::Enforce
    );
    assert_eq!(
        p.effective_mode(Direction::Outbound, NOW),
        FirewallMode::Monitor
    );
    // Expired or disabled default denies do not count.
    p.rules[0].expires_at = Some(Timestamp(NOW));
    assert_eq!(
        p.effective_mode(Direction::Inbound, NOW),
        FirewallMode::Monitor
    );
    p.rules[0].expires_at = None;
    p.rules[0].enabled = false;
    assert_eq!(
        p.effective_mode(Direction::Inbound, NOW),
        FirewallMode::Monitor
    );
    p.rules[0].enabled = true;
    p.mode = FirewallMode::Monitor;
    assert_eq!(
        p.effective_mode(Direction::Inbound, NOW),
        FirewallMode::Monitor
    );

    // A monitored deny would block but does not.
    let fw = CompiledFirewall::compile(&p, &NoNetLibrary);
    let d = fw.decide(
        &flow(Direction::Inbound, ConnProtocol::Udp, "8.8.8.8", 53),
        &facts(Some(NOW), &[]),
    );
    assert!(d.would_block() && !d.blocked());
}

#[test]
fn not_governed_and_unlogged_permits() {
    let p = policy(
        FirewallMode::Enforce,
        vec![rule("web", Direction::Outbound, FirewallAction::Permit)],
    );
    let fw = CompiledFirewall::compile(&p, &NoNetLibrary);
    let f = facts(Some(NOW), &[]);
    let d = fw.decide(
        &flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 443),
        &f,
    );
    assert_eq!(d.verdict, FwVerdict::Permit);
    assert_eq!(d.event_name(), None);
    let none = fw.decide(
        &flow(Direction::Inbound, ConnProtocol::Tcp, "1.1.1.1", 443),
        &f,
    );
    assert_eq!(none.verdict, FwVerdict::NotGoverned);
    assert_eq!(none.event_name(), None);
    assert_eq!(none.rule_id, None);
}

#[test]
fn priority_and_written_order() {
    let mut a = rule("a", Direction::Outbound, FirewallAction::Deny);
    a.priority = 10;
    let mut b = rule("b", Direction::Outbound, FirewallAction::Permit);
    b.priority = 5;
    let mut c = rule("c", Direction::Outbound, FirewallAction::Deny);
    c.priority = 5;
    let mut off = rule("off", Direction::Outbound, FirewallAction::Deny);
    off.enabled = false;
    off.priority = -5;
    let fw = CompiledFirewall::compile(
        &policy(FirewallMode::Enforce, vec![a, b, c, off]),
        &NoNetLibrary,
    );
    assert_eq!(fw.order(), vec!["b", "c", "a"]);
    let d = fw.decide(
        &flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 80),
        &facts(Some(NOW), &[]),
    );
    assert_eq!(d.rule_id.as_deref(), Some("b"));
}

#[test]
fn protocols_and_ports() {
    let mut tcp = rule("tcp", Direction::Outbound, FirewallAction::Deny);
    tcp.protocol = FirewallProtocol::Tcp;
    tcp.remote_ports = Some("443".to_owned());
    let mut udp = rule("udp", Direction::Outbound, FirewallAction::Deny);
    udp.protocol = FirewallProtocol::Udp;
    udp.remote_ports = Some("53".to_owned());
    let mut both = rule("both", Direction::Outbound, FirewallAction::Deny);
    both.protocol = FirewallProtocol::Both;
    both.remote_ports = Some("123".to_owned());
    both.local_ports = Some("50000".to_owned());
    let mut icmp_with_port = rule("icmp-port", Direction::Outbound, FirewallAction::Deny);
    icmp_with_port.protocol = FirewallProtocol::Icmp;
    icmp_with_port.remote_ports = Some("1".to_owned());
    let mut icmp = rule("icmp", Direction::Outbound, FirewallAction::Deny);
    icmp.protocol = FirewallProtocol::Icmp;
    let fw = CompiledFirewall::compile(
        &policy(
            FirewallMode::Enforce,
            vec![tcp, udp, both, icmp_with_port, icmp],
        ),
        &NoNetLibrary,
    );
    let f = facts(Some(NOW), &[]);
    let id = |p, port| {
        fw.decide(&flow(Direction::Outbound, p, "1.1.1.1", port), &f)
            .rule_id
    };
    assert_eq!(id(ConnProtocol::Tcp, 443).as_deref(), Some("tcp"));
    assert_eq!(id(ConnProtocol::Udp, 443), None);
    assert_eq!(id(ConnProtocol::Udp, 53).as_deref(), Some("udp"));
    assert_eq!(id(ConnProtocol::Tcp, 123).as_deref(), Some("both"));
    assert_eq!(id(ConnProtocol::Udp, 123).as_deref(), Some("both"));
    // Rules with port lists do not match ICMP; only port-less ICMP rules match.
    assert_eq!(id(ConnProtocol::Icmp, 0).as_deref(), Some("icmp"));
    // The local port must match too.
    let mut fl = flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 123);
    fl.local_port = 1;
    assert_eq!(fw.decide(&fl, &f).rule_id, None);
}

#[test]
fn endpoints_of_every_kind() {
    let mut ipr = rule("ip", Direction::Outbound, FirewallAction::Deny);
    ipr.destination = Endpoint::new(EndpointKind::Ip, "9.9.9.9");
    let mut cidr = rule("cidr", Direction::Outbound, FirewallAction::Deny);
    cidr.destination = Endpoint::new(EndpointKind::Cidr, "203.0.113.0/24");
    let mut range = rule("range", Direction::Outbound, FirewallAction::Deny);
    range.destination = Endpoint::new(EndpointKind::Range, "198.51.100.10-20");
    let mut tag = rule("tag", Direction::Outbound, FirewallAction::Deny);
    tag.destination = Endpoint::new(EndpointKind::Tag, "admins");
    let mut dom = rule("dom", Direction::Outbound, FirewallAction::Deny);
    dom.destination = Endpoint::new(EndpointKind::Domain, "*.bad.example");
    let mut missing_tag = rule("missing", Direction::Outbound, FirewallAction::Deny);
    missing_tag.destination = Endpoint::new(EndpointKind::Tag, "nope");
    let mut missing_obj = rule("missing-obj", Direction::Outbound, FirewallAction::Deny);
    missing_obj.destination = Endpoint::new(EndpointKind::Object, "nope");
    let mut bad = rule("bad", Direction::Outbound, FirewallAction::Deny);
    bad.destination = Endpoint::new(EndpointKind::Ip, "not-an-ip");
    let mut src = rule("src", Direction::Outbound, FirewallAction::Deny);
    src.source = Endpoint::new(EndpointKind::Ip, "10.0.0.1");
    let fw = CompiledFirewall::compile(
        &policy(
            FirewallMode::Enforce,
            vec![
                missing_tag,
                missing_obj,
                bad,
                src,
                ipr,
                cidr,
                range,
                tag,
                dom,
            ],
        ),
        &Lib,
    );
    let f = facts(Some(NOW), &[]);
    let id = |remote: &str, names: &[String]| {
        let mut fl = flow(Direction::Outbound, ConnProtocol::Tcp, remote, 443);
        fl.remote_names = names;
        fw.decide(&fl, &f).rule_id
    };
    assert_eq!(id("9.9.9.9", &[]).as_deref(), Some("ip"));
    assert_eq!(id("203.0.113.7", &[]).as_deref(), Some("cidr"));
    assert_eq!(id("198.51.100.15", &[]).as_deref(), Some("range"));
    assert_eq!(id("10.1.0.5", &[]).as_deref(), Some("tag"));
    assert_eq!(
        id("8.8.8.8", &["host.corp.example".to_owned()]).as_deref(),
        Some("tag")
    );
    assert_eq!(
        id("8.8.8.8", &["x.bad.example".to_owned()]).as_deref(),
        Some("dom")
    );
    assert_eq!(id("8.8.8.8", &["bad.example".to_owned()]), None);
    assert_eq!(id("8.8.8.8", &[]), None);
    // The local side of an outbound flow is the source.
    let mut fl = flow(Direction::Outbound, ConnProtocol::Tcp, "8.8.8.8", 443);
    fl.local_ip = ip("10.0.0.1");
    assert_eq!(fw.decide(&fl, &f).rule_id.as_deref(), Some("src"));
}

#[test]
fn keyword_grants_open_and_lapse() {
    let mut knock = rule("knock", Direction::Inbound, FirewallAction::Permit);
    knock.source = Endpoint::new(EndpointKind::Keyword, "kw1");
    knock.local_ports = Some("3389".to_owned());
    let p = policy(
        FirewallMode::Enforce,
        vec![knock, default_deny("dd", Direction::Inbound)],
    );
    let fw = CompiledFirewall::compile(&p, &NoNetLibrary);
    let grants = [KeywordGrant {
        keyword_id: "kw1".to_owned(),
        source: ip("203.0.113.9"),
        expires_at: NOW + 300,
    }];
    let fl = flow(Direction::Inbound, ConnProtocol::Tcp, "203.0.113.9", 3389);
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &grants)).verdict,
        FwVerdict::Permit
    );
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW + 300), &grants)).verdict,
        FwVerdict::Deny
    );
    let other = flow(Direction::Inbound, ConnProtocol::Tcp, "203.0.113.10", 3389);
    assert_eq!(
        fw.decide(&other, &facts(Some(NOW), &grants)).verdict,
        FwVerdict::Deny
    );
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).verdict,
        FwVerdict::Deny
    );
}

#[test]
fn process_and_parent_paths() {
    let mut r = rule("ps", Direction::Outbound, FirewallAction::Deny);
    r.process_path = Some(r"C:\Windows\*\powershell.exe".to_owned());
    r.parent_process_path = Some(r"*\winword.exe".to_owned());
    let fw = CompiledFirewall::compile(&policy(FirewallMode::Enforce, vec![r]), &NoNetLibrary);
    let f = facts(Some(NOW), &[]);
    let mut fl = flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 443);
    assert_eq!(fw.decide(&fl, &f).rule_id, None);
    fl.process_path = Some(r"c:\windows\system32\WindowsPowerShell\v1.0\powershell.exe");
    assert_eq!(fw.decide(&fl, &f).rule_id, None);
    fl.parent_process_path = Some(r"C:\Program Files\Office\WINWORD.EXE");
    assert_eq!(fw.decide(&fl, &f).rule_id.as_deref(), Some("ps"));
    fl.process_path = Some(r"C:\Tools\other.exe");
    assert_eq!(fw.decide(&fl, &f).rule_id, None);
}

fn weekday_window(start: &str, end: &str) -> Schedule {
    Schedule {
        windows: vec![Window {
            days: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
                Weekday::Sat,
                Weekday::Sun,
            ],
            start: start.parse::<TimeOfDay>().unwrap(),
            end: Some(end.parse::<TimeOfDay>().unwrap()),
            duration_mins: None,
        }],
        ..Schedule::default()
    }
}

#[test]
fn schedules_expiry_and_untrusted_time() {
    // NOW is 2027-01-15T08:00:00Z.
    let mut permit = rule("permit", Direction::Outbound, FirewallAction::Permit);
    permit.schedule = Some(weekday_window("09:00", "17:00"));
    let mut deny = rule("deny", Direction::Outbound, FirewallAction::Deny);
    deny.expires_at = Some(Timestamp(NOW + 60));
    let fw = CompiledFirewall::compile(
        &policy(FirewallMode::Enforce, vec![permit, deny]),
        &NoNetLibrary,
    );
    let fl = flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 443);
    // Outside the permit's window: the deny decides.
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).rule_id.as_deref(),
        Some("deny")
    );
    // Inside the window.
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW + 3600), &[]))
            .rule_id
            .as_deref(),
        Some("permit")
    );
    // Both out: the deny expired, the window closed.
    assert_eq!(fw.decide(&fl, &facts(Some(NOW + 120), &[])).rule_id, None);
    // Without trusted time only denies are in force; expiry cannot be read.
    assert_eq!(
        fw.decide(&fl, &facts(None, &[])).rule_id.as_deref(),
        Some("deny")
    );

    // An unreadable schedule keeps a deny in force and a permit out.
    let broken = Schedule {
        dates: vec![DateRange {
            from: "2027-02-01".parse::<Date>().unwrap(),
            to: Some("2027-01-01".parse::<Date>().unwrap()),
        }],
        ..Schedule::default()
    };
    let mut p2 = rule("p2", Direction::Outbound, FirewallAction::Permit);
    p2.schedule = Some(broken.clone());
    let mut d2 = rule("d2", Direction::Outbound, FirewallAction::Deny);
    d2.schedule = Some(broken);
    let fw = CompiledFirewall::compile(&policy(FirewallMode::Enforce, vec![p2, d2]), &NoNetLibrary);
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).rule_id.as_deref(),
        Some("d2")
    );
}

#[test]
fn policy_schedule_and_expiry() {
    let mut p = policy(
        FirewallMode::Enforce,
        vec![rule("deny", Direction::Outbound, FirewallAction::Deny)],
    );
    p.expires_at = Some(Timestamp(NOW));
    let fl = flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 443);
    let fw = CompiledFirewall::compile(&p, &NoNetLibrary);
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).verdict,
        FwVerdict::NotGoverned
    );
    // Without trusted time the policy stays in force.
    assert_eq!(fw.decide(&fl, &facts(None, &[])).verdict, FwVerdict::Deny);
    p.expires_at = None;
    p.schedule = Some(weekday_window("09:00", "17:00"));
    let fw = CompiledFirewall::compile(&p, &NoNetLibrary);
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).verdict,
        FwVerdict::NotGoverned
    );
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW + 3600), &[])).verdict,
        FwVerdict::Deny
    );
}

#[test]
fn broken_port_lists_never_match() {
    let mut r = rule("bad", Direction::Outbound, FirewallAction::Deny);
    r.remote_ports = Some("http".to_owned());
    let fw = CompiledFirewall::compile(&policy(FirewallMode::Enforce, vec![r]), &NoNetLibrary);
    let fl = flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 80);
    assert_eq!(
        fw.decide(&fl, &facts(Some(NOW), &[])).verdict,
        FwVerdict::NotGoverned
    );
}

#[test]
fn lint_reports_problems() {
    let mut empty_id = rule(" ", Direction::Inbound, FirewallAction::Permit);
    empty_id.local_ports = Some("x".to_owned());
    empty_id.remote_ports = Some("99999".to_owned());
    let dup1 = rule("dup", Direction::Outbound, FirewallAction::Permit);
    let mut dup2 = rule("dup", Direction::Outbound, FirewallAction::Permit);
    dup2.source = Endpoint::new(EndpointKind::Any, "x");
    dup2.destination = Endpoint::new(EndpointKind::Tag, "");
    let mut kw_out = rule("kw-out", Direction::Outbound, FirewallAction::Permit);
    kw_out.source = Endpoint::new(EndpointKind::Keyword, "k");
    let mut kw_dest = rule("kw-dest", Direction::Inbound, FirewallAction::Permit);
    kw_dest.destination = Endpoint::new(EndpointKind::Keyword, "k");
    let mut kw_deny = rule("kw-deny", Direction::Inbound, FirewallAction::Deny);
    kw_deny.source = Endpoint::new(EndpointKind::Keyword, "k");
    let mut kw_ok = rule("kw-ok", Direction::Inbound, FirewallAction::Permit);
    kw_ok.source = Endpoint::new(EndpointKind::Keyword, "k");
    let mut dd_permit = rule("dd-permit", Direction::Inbound, FirewallAction::Permit);
    dd_permit.default_deny = true;
    let mut paths = rule("paths", Direction::Outbound, FirewallAction::Deny);
    paths.process_path = Some(String::new());
    paths.parent_process_path = Some("x".repeat(model::limits::MAX_VALUE_CHARS + 1));
    let mut icmp = rule("icmp", Direction::Outbound, FirewallAction::Deny);
    icmp.protocol = FirewallProtocol::Icmp;
    icmp.local_ports = Some("1".to_owned());
    let mut expired = rule("expired", Direction::Outbound, FirewallAction::Deny);
    expired.expires_at = Some(Timestamp(NOW - 1));
    let mut long = rule("long", Direction::Outbound, FirewallAction::Deny);
    long.destination = Endpoint::new(EndpointKind::Domain, "a".repeat(2000));
    let mut bad_dom = rule("bad-dom", Direction::Outbound, FirewallAction::Deny);
    bad_dom.destination = Endpoint::new(EndpointKind::Domain, "*.*");
    let mut bad_cidr = rule("bad-cidr", Direction::Outbound, FirewallAction::Deny);
    bad_cidr.destination = Endpoint::new(EndpointKind::Cidr, "10.0.0.1/8");
    let mut bad_range = rule("bad-range", Direction::Outbound, FirewallAction::Deny);
    bad_range.destination = Endpoint::new(EndpointKind::Range, "10.0.0.9-1");
    let mut good_dom = rule("good-dom", Direction::Outbound, FirewallAction::Deny);
    good_dom.destination = Endpoint::new(EndpointKind::Domain, "*.example.com");

    let p = policy(
        FirewallMode::Enforce,
        vec![
            empty_id, dup1, dup2, kw_out, kw_dest, kw_deny, kw_ok, dd_permit, paths, icmp, expired,
            long, bad_dom, bad_cidr, bad_range, good_dom,
        ],
    );
    let diags = lint_policy(&p, NOW);
    let codes: Vec<(Option<usize>, &str)> = diags.iter().map(|d| (d.index, d.code)).collect();
    for want in [
        (Some(0), "rule_id"),
        (Some(0), "ports"),
        (Some(2), "duplicate_id"),
        (Some(2), "endpoint"),
        (Some(3), "keyword_inbound"),
        (Some(4), "keyword_inbound"),
        (Some(5), "keyword_inbound"),
        (Some(7), "default_deny_action"),
        (Some(8), "process_path"),
        (Some(9), "icmp_ports"),
        (Some(10), "expired"),
        (Some(11), "endpoint"),
        (Some(12), "endpoint"),
        (Some(13), "endpoint"),
        (Some(14), "endpoint"),
        (None, "no_default_deny"),
    ] {
        assert!(codes.contains(&want), "{want:?} missing from {codes:?}");
    }
    assert!(!codes.contains(&(Some(6), "keyword_inbound")));
    assert!(!codes.iter().any(|(i, _)| *i == Some(15)));
    assert_eq!(codes.iter().filter(|c| c.1 == "ports").count(), 2);
    assert_eq!(codes.iter().filter(|c| c.1 == "process_path").count(), 2);
    assert!(has_errors(&diags));
    let warn = diags.iter().find(|d| d.code == "no_default_deny").unwrap();
    assert_eq!(warn.severity, FwSeverity::Warning);
    assert!(warn.message.contains("monitor-only"));

    let mut many = policy(FirewallMode::Monitor, Vec::new());
    many.rules = (0..=model::limits::MAX_RULES)
        .map(|i| rule(&format!("r{i}"), Direction::Inbound, FirewallAction::Permit))
        .collect();
    let diags = lint_policy(&many, NOW);
    assert!(diags.iter().any(|d| d.code == "too_many_rules"));
    let w = diags.iter().find(|d| d.code == "no_default_deny").unwrap();
    assert!(!w.message.contains("monitor-only"));

    let clean = policy(
        FirewallMode::Enforce,
        vec![
            default_deny("i", Direction::Inbound),
            default_deny("o", Direction::Outbound),
        ],
    );
    let diags = lint_policy(&clean, NOW);
    assert!(diags.is_empty(), "{diags:?}");
    assert!(!has_errors(&diags));
}

#[test]
fn serde_round_trip_and_defaults() {
    let text = r#"{
        "id": "fw1", "name": "Servers", "mode": "enforce",
        "rules": [{
            "id": "r1", "direction": "inbound", "action": "permit", "priority": 5,
            "protocol": "both", "local_ports": "3389",
            "source": {"kind": "object", "value": "it"},
            "expires_at": "2030-01-01T00:00:00Z", "log": true
        }, {
            "id": "dd", "direction": "inbound", "action": "deny", "default_deny": true
        }]
    }"#;
    let p: HostFirewallPolicy = serde_json::from_str(text).unwrap();
    assert_eq!(p.mode, FirewallMode::Enforce);
    assert!(p.rules[0].enabled && p.rules[0].log);
    assert_eq!(p.rules[1].protocol, FirewallProtocol::Any);
    assert_eq!(p.rules[1].source, Endpoint::any());
    assert!(!p.manage_os_firewall);
    let back: HostFirewallPolicy =
        serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
    assert_eq!(back, p);
    assert!(
        serde_json::from_str::<HostFirewallPolicy>(r#"{"id":"x","name":"y","bogus":1}"#).is_err()
    );
    assert_eq!(FirewallMode::default(), FirewallMode::Monitor);
    assert_eq!(Direction::from(ConnDirection::Inbound), Direction::Inbound);
    assert_eq!(
        Direction::from(ConnDirection::Outbound),
        Direction::Outbound
    );
    assert_eq!(fold_name(" Host.Example. "), "host.example");
}

#[test]
fn tags_compile_and_match() {
    let t = CompiledTag::compile(&[
        "10.0.0.0/8",
        "fd00::1",
        "1.2.3.4-1.2.3.9",
        "host.example",
        "*.corp.example",
        "!!",
    ]);
    assert_eq!(t.ranges().len(), 3);
    assert!(
        t.contains_ip(ip("10.9.9.9"))
            && t.contains_ip(ip("fd00::1"))
            && t.contains_ip(ip("1.2.3.5"))
    );
    assert!(!t.contains_ip(ip("11.0.0.1")));
    assert!(t.contains_name(&["host.example".to_owned()]));
    assert!(t.contains_name(&["a.corp.example".to_owned()]));
    assert!(!t.contains_name(&["corp.example".to_owned(), "x.host.example".to_owned()]));

    assert_eq!(
        DomainPattern::parse("A.Example.").unwrap(),
        DomainPattern::Exact("a.example".to_owned())
    );
    assert!(DomainPattern::parse("*.*.example").is_err());
    assert!(DomainPattern::parse("").is_err());
    assert!(matches!(
        TagMember::parse(" 10.0.0.1 ").unwrap(),
        TagMember::Block(_)
    ));
    assert!(matches!(
        TagMember::parse("::1").unwrap(),
        TagMember::Block(_)
    ));
    assert!(TagMember::parse("10.0.0.300").is_err());
}

fn tag(name: &str, members: &[&str]) -> Tag {
    Tag {
        name: name.to_owned(),
        version: 1,
        members: members.iter().map(|m| (*m).to_owned()).collect(),
        feed: None,
    }
}

#[test]
fn tag_versions_and_lint() {
    let t = tag("admins", &["10.0.0.1"]);
    assert_eq!(t.with_members(t.members.clone()), t);
    let next = t.with_members(vec!["10.0.0.2".to_owned()]);
    assert_eq!(next.version, 2);
    assert!(lint_tag(&t).is_empty());

    let mut bad = tag("bad name", &["10.0.0.1", "?"]);
    bad.feed = Some(TagFeed {
        url: "http://feed.example/list".to_owned(),
        refresh_secs: MIN_REFRESH_SECS - 1,
        pin: FeedPin::Sha256 {
            digest: "ABC".to_owned(),
        },
    });
    let codes: Vec<&str> = lint_tag(&bad).iter().map(|d| d.code).collect();
    for c in [
        "tag_name",
        "tag_member",
        "feed_https",
        "feed_refresh",
        "feed_pin",
    ] {
        assert!(codes.contains(&c), "{c} in {codes:?}");
    }
    let mut signed = tag("ok", &[]);
    signed.feed = Some(TagFeed {
        url: "https://".to_owned(),
        refresh_secs: 3600,
        pin: FeedPin::Signed {
            key_id: " ".to_owned(),
        },
    });
    let codes: Vec<&str> = lint_tag(&signed).iter().map(|d| d.code).collect();
    assert_eq!(codes, vec!["feed_https", "feed_pin"]);
    signed.feed = Some(TagFeed {
        url: "https://feed.example/x".to_owned(),
        refresh_secs: 3600,
        pin: FeedPin::Signed {
            key_id: "k1".to_owned(),
        },
    });
    assert!(lint_tag(&signed).is_empty());

    let mut big = tag("big", &[]);
    big.members = vec!["10.0.0.1".to_owned(); MAX_MEMBERS + 1];
    assert!(lint_tag(&big).iter().any(|d| d.code == "tag_too_large"));
    assert!(lint_tag(&tag("", &[])).iter().any(|d| d.code == "tag_name"));
}

#[test]
fn feeds_are_pinned() {
    let body = b"# admin hosts\n10.0.0.1\n\n*.corp.example # wildcard\n";
    let digest = sha256_hex(body);
    assert_eq!(digest.len(), 64);
    let pinned = TagFeed {
        url: "https://feed.example/x".to_owned(),
        refresh_secs: 600,
        pin: FeedPin::Sha256 { digest },
    };
    let never = |_: &str, _: &[u8], _: &[u8]| false;
    assert_eq!(
        accept_feed(&pinned, body, None, &never).unwrap(),
        vec!["10.0.0.1".to_owned(), "*.corp.example".to_owned()]
    );
    assert_eq!(
        accept_feed(&pinned, b"10.0.0.2\n", None, &never),
        Err(FeedError::DigestMismatch)
    );

    let signed = TagFeed {
        pin: FeedPin::Signed {
            key_id: "k1".to_owned(),
        },
        ..pinned
    };
    let verify =
        |key: &str, body: &[u8], sig: &[u8]| key == "k1" && sig == b"good" && !body.is_empty();
    assert!(accept_feed(&signed, body, Some(b"good"), &verify).is_ok());
    assert_eq!(
        accept_feed(&signed, body, Some(b"bad"), &verify),
        Err(FeedError::BadSignature)
    );
    assert_eq!(
        accept_feed(&signed, body, None, &verify),
        Err(FeedError::BadSignature)
    );
    assert!(matches!(
        accept_feed(&signed, b"10.0.0.1\n???\n", Some(b"good"), &verify),
        Err(FeedError::Malformed(m)) if m.starts_with("line 2")
    ));

    assert!(parse_feed_body(&[0xff, 0xfe]).is_err());
    let huge = "10.0.0.1\n".repeat(MAX_MEMBERS + 1);
    assert!(
        parse_feed_body(huge.as_bytes())
            .unwrap_err()
            .contains("more than")
    );
}

#[test]
fn diagnostics_constructors() {
    let e = FwDiagnostic::error(Some(1), "x", "m".to_owned());
    let w = FwDiagnostic::warning(None, "y", "n".to_owned());
    assert_eq!(e.severity, FwSeverity::Error);
    assert_eq!(w.severity, FwSeverity::Warning);
    assert_eq!(
        Direction::ALL.map(Direction::as_str),
        ["inbound", "outbound"]
    );
    for name in [
        event_names::KEYWORD_OPENED,
        event_names::KEYWORD_CLOSED,
        event_names::ISOLATION_STARTED,
        event_names::ISOLATION_RELEASED,
        event_names::LOCKDOWN_STARTED,
        event_names::LOCKDOWN_RELEASED,
    ] {
        assert!(name.contains('.'));
    }
}

#[test]
fn port_scoped_any_protocol_rules_do_not_match_icmp() {
    let mut permit_https = rule("permit-443", Direction::Outbound, FirewallAction::Permit);
    permit_https.protocol = FirewallProtocol::Any;
    permit_https.remote_ports = Some("443".to_owned());

    let mut permit_local = rule("permit-local", Direction::Outbound, FirewallAction::Permit);
    permit_local.protocol = FirewallProtocol::Any;
    permit_local.local_ports = Some("50000".to_owned());

    let dd = default_deny("out-dd", Direction::Outbound);
    let fw = CompiledFirewall::compile(
        &policy(FirewallMode::Enforce, vec![permit_https, permit_local, dd]),
        &NoNetLibrary,
    );
    let f = facts(Some(NOW), &[]);

    // TCP 443 still matches permit-443.
    let tcp_d = fw.decide(
        &flow(Direction::Outbound, ConnProtocol::Tcp, "1.1.1.1", 443),
        &f,
    );
    assert_eq!(tcp_d.verdict, FwVerdict::Permit);
    assert_eq!(tcp_d.rule_id.as_deref(), Some("permit-443"));

    // ICMP must NOT match either port-scoped Any rule and must fall through to default deny.
    let icmp_d = fw.decide(
        &flow(Direction::Outbound, ConnProtocol::Icmp, "1.1.1.1", 443),
        &f,
    );
    assert_eq!(icmp_d.verdict, FwVerdict::Deny);
    assert_eq!(icmp_d.rule_id.as_deref(), Some("out-dd"));

    // A port-less Any rule still matches ICMP.
    let permit_any = rule("permit-any", Direction::Outbound, FirewallAction::Permit);
    let fw_any = CompiledFirewall::compile(
        &policy(
            FirewallMode::Enforce,
            vec![permit_any, default_deny("out-dd", Direction::Outbound)],
        ),
        &NoNetLibrary,
    );
    let icmp_any = fw_any.decide(
        &flow(Direction::Outbound, ConnProtocol::Icmp, "1.1.1.1", 0),
        &f,
    );
    assert_eq!(icmp_any.verdict, FwVerdict::Permit);
    assert_eq!(icmp_any.rule_id.as_deref(), Some("permit-any"));
}
