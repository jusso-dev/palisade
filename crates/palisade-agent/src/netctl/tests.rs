//! Acceptance criteria of #176, with a mocked WFP classify: each test
//! drives [`NetController`] the way the callout and the redirector hook do.

use std::net::IpAddr;

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::netapp::{
    DestKind, DnsMode, DnsSettings, IntranetDefinition, NetAction, NetDefault, NetEntry,
    NetProtocol, NetworkAppSection, NoNetLibrary, NotifyThrottle, RuleRef, Verdict,
};

use super::dns::{NoReverse, Resolution, wire};
use super::*;

fn entry(action: NetAction, kind: DestKind, value: &str) -> NetEntry {
    NetEntry {
        action,
        dest_kind: kind,
        value: value.to_owned(),
        include_subdomains: false,
        include_subdirs: false,
        ports: None,
        protocol: NetProtocol::Any,
        url_path: None,
        priority: 0,
        comment: String::new(),
        location: Vec::new(),
    }
}

fn intranet() -> IntranetDefinition {
    IntranetDefinition {
        private_ranges: true,
        ranges: Vec::new(),
        domain_suffixes: vec!["corp.example".into()],
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        created: UtcTime(1),
    }
}

fn req(pid: u32, app: &str, profile: &str, remote: &str, port: u16) -> ConnRequest {
    ConnRequest {
        process: key(pid),
        session: 1,
        app: app.to_owned(),
        profile: profile.to_owned(),
        direction: ConnDirection::Outbound,
        protocol: ConnProtocol::Tcp,
        local_ip: Some(ip("10.0.0.2")),
        local_port: 50_000,
        remote_ip: ip(remote),
        remote_port: port,
        connect_host: None,
        http_path: None,
    }
}

fn contained_shell() -> NetworkAppSection {
    let mut corp = entry(NetAction::Allow, DestKind::Hostname, "*.corp.example");
    corp.comment = "corp hosts".into();
    NetworkAppSection {
        default: NetDefault::DenyAllExcept,
        entries: vec![corp, entry(NetAction::Allow, DestKind::Scope, "intranet")],
        notify: palisade_policy::netapp::NetNotify {
            throttle: NotifyThrottle::EveryAttempt,
            ..Default::default()
        },
        ..NetworkAppSection::default()
    }
}

#[test]
fn contained_powershell_intranet_allowed_internet_denied() {
    let c = NetController::new(intranet(), DnsSettings::default());
    c.update_section("lolbins", &contained_shell(), &NoNetLibrary)
        .unwrap();
    c.observe_dns(
        42,
        &wire::response("git.corp.example", &[], &[ip("10.20.0.5")], 300),
        0,
    );
    c.observe_dns(
        42,
        &wire::response("example.org", &[], &[ip("198.51.100.7")], 300),
        0,
    );

    let ok = c.decide_connection(
        &req(42, "powershell.exe", "LOLBins", "10.20.0.5", 443),
        &NoReverse,
        false,
        10,
    );
    assert_eq!(ok.decision.verdict, Verdict::Allow);
    assert_eq!(ok.decision.rule, RuleRef::Entry(0));
    assert!(ok.event.is_none(), "allowed events are off by default");

    let denied = c.decide_connection(
        &req(42, "powershell.exe", "lolbins", "198.51.100.7", 443),
        &NoReverse,
        false,
        20,
    );
    assert_eq!(denied.decision.verdict, Verdict::Deny);
    let ev = denied.event.unwrap();
    assert_eq!(ev.name, event_names::DENIED);
    assert_eq!(ev.event_type(), EventType::NetworkAppDecision);
    assert_eq!(ev.hostname.as_deref(), Some("example.org"));
    assert_eq!(ev.resolution, Resolution::DnsResponse);
    assert_eq!(ev.protocol, 6);
    assert_eq!(ev.remote_port, Some(443));
    assert_eq!(ev.rule, "network_app default (deny_all_except)");
    assert_eq!(
        denied.message.unwrap().text,
        "powershell.exe was blocked from connecting to example.org:443."
    );

    // An uncontained process is not governed: the host firewall decides.
    let other = c.decide_connection(
        &req(7, "notepad.exe", "none", "198.51.100.7", 443),
        &NoReverse,
        false,
        30,
    );
    assert_eq!(other.decision.verdict, Verdict::NotGoverned);
}

#[test]
fn first_connect_pends_for_dns_answer() {
    let c = NetController::new(intranet(), DnsSettings::default());
    c.update_section("p", &contained_shell(), &NoNetLibrary)
        .unwrap();
    // A public address that turns out to be a corp name (split DNS).
    let r = req(42, "powershell.exe", "p", "203.0.113.20", 443);
    let first = c.decide_connection(&r, &NoReverse, false, 0);
    assert_eq!(first.pend_ms, Some(250));
    assert!(first.event.is_none() && first.message.is_none());
    c.observe_dns(
        42,
        &wire::response("vpn.corp.example", &[], &[ip("203.0.113.20")], 60),
        100,
    );
    let again = c.decide_connection(&r, &NoReverse, true, 120);
    assert_eq!(again.decision.verdict, Verdict::Allow);
    // Still no answer after the pend: decided as it is.
    let r2 = req(42, "powershell.exe", "p", "203.0.113.99", 443);
    let after = c.decide_connection(&r2, &NoReverse, true, 400);
    assert_eq!(
        (after.decision.verdict, after.pend_ms),
        (Verdict::Deny, None)
    );
}

#[test]
fn ftp_deny_all_with_one_client_allowed() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut allow = entry(NetAction::Allow, DestKind::Hostname, "*");
    allow.ports = Some("ftp".into());
    let mut deny = entry(NetAction::Deny, DestKind::Hostname, "*");
    deny.ports = Some("ftp".into());
    deny.comment = "no FTP".into();
    c.update_section(
        "ftp-client",
        &NetworkAppSection {
            entries: vec![allow],
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    c.update_section(
        "everyone",
        &NetworkAppSection {
            entries: vec![deny],
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    for port in [20, 21] {
        let ok = c.decide_connection(
            &req(1, "ftpclient.exe", "ftp-client", "203.0.113.5", port),
            &NoReverse,
            true,
            0,
        );
        assert_eq!(ok.decision.verdict, Verdict::Allow);
        let no = c.decide_connection(
            &req(2, "other.exe", "everyone", "203.0.113.5", port),
            &NoReverse,
            true,
            0,
        );
        assert_eq!(no.decision.verdict, Verdict::Deny);
        assert_eq!(no.event.unwrap().rule, "no FTP");
    }
    let web = c.decide_connection(
        &req(2, "other.exe", "everyone", "203.0.113.5", 443),
        &NoReverse,
        true,
        0,
    );
    assert_eq!(web.decision.verdict, Verdict::Allow);
}

#[test]
fn hostname_rules_with_multiple_hosts_same_ip_on_a_cdn() {
    let dns = DnsSettings {
        multiple_hosts_same_ip: true,
        ..DnsSettings::default()
    };
    let c = NetController::new(intranet(), dns.clone());
    let section = NetworkAppSection {
        default: NetDefault::DenyAllExcept,
        entries: vec![{
            let mut e = entry(NetAction::Allow, DestKind::Hostname, "app.example.com");
            e.include_subdomains = true;
            e
        }],
        dns: Some(dns),
        ..NetworkAppSection::default()
    };
    c.update_section("browser", &section, &NoNetLibrary)
        .unwrap();
    let cdn = "198.51.100.80";
    // Two processes resolve different sites that share one CDN address.
    c.observe_dns(
        10,
        &wire::response(
            "static.app.example.com",
            &["edge-7.cdn.example.net"],
            &[ip(cdn)],
            20,
        ),
        0,
    );
    c.observe_dns(
        20,
        &wire::response("blocked.example.net", &[], &[ip(cdn)], 20),
        0,
    );
    let allowed = c.decide_connection(&req(10, "b.exe", "browser", cdn, 443), &NoReverse, false, 5);
    assert_eq!(allowed.decision.verdict, Verdict::Allow);
    // The other process's name for the same address is its own: denied,
    // where a shared address-to-name map would have allowed it.
    let denied = c.decide_connection(&req(20, "b.exe", "browser", cdn, 443), &NoReverse, true, 5);
    assert_eq!(denied.decision.verdict, Verdict::Deny);
    assert_eq!(
        denied.event.unwrap().hostname.as_deref(),
        Some("blocked.example.net")
    );
    // IPv6 CDN edges work the same way.
    c.observe_dns(
        10,
        &wire::response("img.app.example.com", &[], &[ip("2001:db8:cd::1")], 20),
        0,
    );
    let v6 = c.decide_connection(
        &req(10, "b.exe", "browser", "2001:db8:cd::1", 443),
        &NoReverse,
        false,
        5,
    );
    assert_eq!(v6.decision.verdict, Verdict::Allow);
}

#[test]
fn unc_deny_applies_through_mapped_drive() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut deny = entry(NetAction::Deny, DestKind::Unc, "\\\\fileserver\\finance\\*");
    deny.comment = "finance share".into();
    c.update_section(
        "explorer",
        &NetworkAppSection {
            entries: vec![deny],
            notify: palisade_policy::netapp::NetNotify {
                throttle: NotifyThrottle::EveryAttempt,
                template: "{app}: {destination} ({rule})".into(),
                ..Default::default()
            },
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    c.drive_mapped(1, 'Z', "\\\\fileserver\\finance");
    let share = |path: &str| ShareRequest {
        process: key(5),
        session: 1,
        app: "cmd.exe".into(),
        profile: "explorer".into(),
        path: path.into(),
    };
    for p in [
        "\\\\fileserver\\finance\\q4.xlsx",
        "Z:\\q4.xlsx",
        "Z:",
        "\\Device\\Mup\\;Z:000000000001a2b3\\fileserver\\finance\\q4.xlsx",
    ] {
        let o = c.decide_share_access(&share(p), 0);
        assert_eq!(o.decision.verdict, Verdict::Deny, "{p}");
        let ev = o.event.unwrap();
        assert_eq!(ev.resolution, Resolution::Redirector);
        assert_eq!(ev.hostname.as_deref(), Some("fileserver"));
        assert!(ev.unc_path.unwrap().starts_with("\\\\fileserver\\finance"));
        assert!(o.message.unwrap().text.contains("(finance share)"));
    }
    let public = c.decide_share_access(&share("\\\\fileserver\\public\\x"), 0);
    assert_eq!(public.decision.verdict, Verdict::Allow);
    let local = c.decide_share_access(&share("C:\\Users\\x"), 0);
    assert_eq!(local.decision.verdict, Verdict::NotGoverned);
    c.drive_unmapped(1, 'Z');
    assert_eq!(
        c.decide_share_access(&share("Z:\\q4.xlsx"), 0)
            .decision
            .verdict,
        Verdict::NotGoverned
    );
}

#[test]
fn message_throttling_is_honoured() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut s = contained_shell();
    s.notify.throttle = NotifyThrottle::OncePerAppPerSession;
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let r = req(1, "powershell.exe", "p", "198.51.100.1", 443);
    let msgs = |c: &NetController, n: u64, start: u64| {
        (0..n)
            .filter(|i| {
                c.decide_connection(&r, &NoReverse, true, start + i * 1000)
                    .message
                    .is_some()
            })
            .count()
    };
    assert_eq!(msgs(&c, 5, 0), 1);
    c.session_ended(1);
    assert_eq!(msgs(&c, 5, 10_000), 1);

    s.notify.throttle = NotifyThrottle::AtMostEveryNSeconds(3);
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    // Attempts at 100, 101, ..., 109 s: messages at 100, 103, 106, 109.
    assert_eq!(msgs(&c, 10, 100_000), 4);

    s.notify.throttle = NotifyThrottle::EveryAttempt;
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    assert_eq!(msgs(&c, 4, 200_000), 4);

    s.notify.enabled = false;
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    assert_eq!(msgs(&c, 4, 300_000), 0);
    // Events are still sent.
    assert!(c.decide_connection(&r, &NoReverse, true, 0).event.is_some());
}

#[test]
fn exception_edits_apply_without_a_full_push() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut s = contained_shell();
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    c.update_section("q", &contained_shell(), &NoNetLibrary)
        .unwrap();
    let r = req(1, "powershell.exe", "p", "198.51.100.1", 443);
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::Deny
    );
    s.entries
        .push(entry(NetAction::Allow, DestKind::Ipv4, "198.51.100.1"));
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::Allow
    );
    // Other profiles are untouched.
    let rq = req(1, "powershell.exe", "q", "198.51.100.1", 443);
    assert_eq!(
        c.decide_connection(&rq, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::Deny
    );
    // A broken edit keeps the previous section.
    s.entries
        .push(entry(NetAction::Allow, DestKind::Cidr4, "nope"));
    assert!(c.update_section("p", &s, &NoNetLibrary).is_err());
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::Allow
    );
    c.remove_section("p");
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::NotGoverned
    );
}

#[test]
fn ipv6_only_network() {
    let c = NetController::new(
        IntranetDefinition {
            private_ranges: true,
            ranges: vec!["2001:db8:100::/48".into()],
            domain_suffixes: Vec::new(),
        },
        DnsSettings::default(),
    );
    let mut dns = entry(NetAction::Allow, DestKind::Ipv6, "2001:db8:100::53");
    dns.protocol = NetProtocol::Udp;
    dns.ports = Some("53".into());
    c.update_section(
        "p",
        &NetworkAppSection {
            default: NetDefault::DenyAllExcept,
            direction: palisade_policy::netapp::NetDirection::Both,
            entries: vec![dns, entry(NetAction::Allow, DestKind::Scope, "intranet")],
            notify: palisade_policy::netapp::NetNotify {
                throttle: NotifyThrottle::EveryAttempt,
                ..Default::default()
            },
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    let v6 = |remote: &str, port: u16, proto: ConnProtocol, dir: ConnDirection| {
        let mut r = req(1, "app.exe", "p", remote, port);
        r.local_ip = Some(ip("2001:db8:100::20"));
        r.protocol = proto;
        r.direction = dir;
        c.decide_connection(&r, &NoReverse, true, 0)
    };
    let out = ConnDirection::Outbound;
    assert_eq!(
        v6("2001:db8:100::53", 53, ConnProtocol::Udp, out)
            .decision
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        v6("2001:db8:100::9", 445, ConnProtocol::Tcp, out)
            .decision
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        v6("fd00::1", 445, ConnProtocol::Tcp, out).decision.verdict,
        Verdict::Allow
    );
    let ext = v6("2001:db8:ffff::1", 443, ConnProtocol::Tcp, out);
    assert_eq!(ext.decision.verdict, Verdict::Deny);
    let ev = ext.event.unwrap();
    assert_eq!(ev.remote_ip, Some(ip("2001:db8:ffff::1")));
    let icmp = v6("2001:db8:ffff::1", 0, ConnProtocol::Icmp, out);
    assert_eq!(icmp.event.unwrap().protocol, 58);
    // Inbound from the internet, to a local port.
    let mut inbound = req(1, "app.exe", "p", "2001:db8:ffff::1", 51_000);
    inbound.direction = ConnDirection::Inbound;
    inbound.local_port = 3389;
    let o = c.decide_connection(&inbound, &NoReverse, true, 0);
    assert_eq!(o.decision.verdict, Verdict::Deny);
    assert_eq!(
        o.message.unwrap().text,
        "app.exe was blocked from connecting to [2001:db8:ffff::1]:3389."
    );
}

#[test]
fn allowed_events_are_sampled_and_audit_reported() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut s = NetworkAppSection {
        entries: vec![entry(NetAction::Audit, DestKind::Scope, "internet")],
        allowed_sample: 2,
        ..NetworkAppSection::default()
    };
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let intra = req(1, "a.exe", "p", "10.0.0.9", 443);
    let n = (0..6)
        .filter(|_| {
            c.decide_connection(&intra, &NoReverse, true, 0)
                .event
                .is_some()
        })
        .count();
    assert_eq!(n, 3);
    let e = c
        .decide_connection(
            &req(1, "a.exe", "p", "198.51.100.1", 443),
            &NoReverse,
            true,
            0,
        )
        .event
        .unwrap();
    assert_eq!(e.name, event_names::AUDITED);
    s.allowed_sample = 0;
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    assert!(
        c.decide_connection(&intra, &NoReverse, true, 0)
            .event
            .is_none()
    );
}

#[test]
fn proxy_connect_host_matching_with_lookups_disabled() {
    let dns = DnsSettings {
        mode: DnsMode::DisableLookup,
        ..DnsSettings::default()
    };
    let c = NetController::new(intranet(), dns.clone());
    let mut allow = entry(NetAction::Allow, DestKind::Hostname, "*.corp.example");
    allow.comment = "corp via proxy".into();
    c.update_section(
        "p",
        &NetworkAppSection {
            default: NetDefault::DenyAllExcept,
            entries: vec![allow],
            dns: Some(dns),
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    let mut r = req(1, "a.exe", "p", "198.51.100.200", 8080);
    r.connect_host = Some("wiki.corp.example".into());
    let o = c.decide_connection(&r, &NoReverse, false, 0);
    assert_eq!(o.decision.verdict, Verdict::Allow);
    r.connect_host = Some("example.org".into());
    let o = c.decide_connection(&r, &NoReverse, false, 0);
    assert_eq!(o.decision.verdict, Verdict::Deny);
    assert_eq!(o.pend_ms, None, "nothing to wait for without lookups");
    assert_eq!(o.event.unwrap().resolution, Resolution::ProxyConnect);
}

#[test]
fn location_changes_reevaluate_sections() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut s = contained_shell();
    s.location = vec![palisade_policy::netapp::NetLocation::VpnConnected(false)];
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let r = req(1, "powershell.exe", "p", "198.51.100.1", 443);
    c.set_location(LocationFacts {
        vpn_connected: Some(true),
        ..LocationFacts::default()
    });
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::NotGoverned
    );
    c.set_location(LocationFacts {
        vpn_connected: Some(false),
        ..LocationFacts::default()
    });
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::Deny
    );
}

fn host_section(default: NetDefault, action: NetAction, host: &str) -> NetworkAppSection {
    NetworkAppSection {
        default,
        entries: vec![entry(action, DestKind::Hostname, host)],
        ..NetworkAppSection::default()
    }
}

#[test]
fn dns_overrides_stay_with_their_profile() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let a = host_section(
        NetDefault::DenyAllExcept,
        NetAction::Allow,
        "*.corp.example",
    );
    c.update_section("a", &a, &NoNetLibrary).unwrap();
    c.observe_dns(
        1,
        &wire::response("git.corp.example", &[], &[ip("203.0.113.5")], 300),
        0,
    );
    let decide = |profile: &str| {
        c.decide_connection(
            &req(1, "x.exe", profile, "203.0.113.5", 443),
            &NoReverse,
            true,
            10,
        )
        .decision
        .verdict
    };
    assert_eq!(decide("a"), Verdict::Allow);
    // Another profile with lookups disabled does not touch A's resolver.
    let mut b = a.clone();
    b.dns = Some(DnsSettings {
        mode: DnsMode::DisableLookup,
        ..DnsSettings::default()
    });
    c.update_section("b", &b, &NoNetLibrary).unwrap();
    assert_eq!(decide("a"), Verdict::Allow);
    assert_eq!(decide("b"), Verdict::Deny, "B knows no names");
    // A third profile with the same override shares B's resolver.
    c.update_section("b2", &b, &NoNetLibrary).unwrap();
    assert_eq!(decide("b2"), Verdict::Deny);
    // Editing B back to the tenant settings rejoins the tenant resolver.
    c.update_section("b", &a, &NoNetLibrary).unwrap();
    assert_eq!(decide("b"), Verdict::Allow);
    c.remove_section("b");
    c.remove_section("b2");
    assert_eq!(decide("a"), Verdict::Allow);
    // An override equal to the tenant settings uses the tenant resolver.
    let mut same = a.clone();
    same.dns = Some(DnsSettings::default());
    c.update_section("same", &same, &NoNetLibrary).unwrap();
    assert_eq!(decide("same"), Verdict::Allow);
    // Answers reach every resolver; exits clear them all.
    let mut per_process = a.clone();
    per_process.dns = Some(DnsSettings {
        multiple_hosts_same_ip: true,
        ..DnsSettings::default()
    });
    c.update_section("pp", &per_process, &NoNetLibrary).unwrap();
    c.observe_dns(
        1,
        &wire::response("wiki.corp.example", &[], &[ip("203.0.113.5")], 300),
        20,
    );
    assert_eq!(decide("pp"), Verdict::Allow);
    c.process_exited(1);
    assert_eq!(decide("pp"), Verdict::Deny);
}

/// A reverse lookup that re-enters the controller: it would deadlock if
/// the resolver lock were held across the lookup.
struct Reentrant<'a> {
    controller: &'a NetController,
    timeout: std::cell::Cell<Option<std::time::Duration>>,
}

impl ReverseLookup for Reentrant<'_> {
    fn reverse(&self, ip: IpAddr, timeout: std::time::Duration) -> Option<Vec<String>> {
        self.timeout.set(Some(timeout));
        self.controller
            .observe_dns(9, &wire::response("other.example", &[], &[ip], 60), 0);
        self.controller.refresh_dns_cache(&EmptyCache, 0);
        Some(vec!["srv.corp.example".to_owned()])
    }
}

struct EmptyCache;
impl dns::ResolverCache for EmptyCache {
    fn entries(&self) -> Vec<DnsAnswer> {
        Vec::new()
    }
}

#[test]
fn reverse_lookups_run_without_the_resolver_lock() {
    let dns = DnsSettings {
        mode: DnsMode::ReverseDns,
        reverse_ranges: vec!["10.0.0.0/8".into()],
        ..DnsSettings::default()
    };
    let c = NetController::new(intranet(), dns);
    let s = host_section(
        NetDefault::DenyAllExcept,
        NetAction::Allow,
        "srv.corp.example",
    );
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let lookup = Reentrant {
        controller: &c,
        timeout: std::cell::Cell::new(None),
    };
    let o = c.decide_connection(&req(1, "x.exe", "p", "10.1.2.3", 443), &lookup, true, 0);
    assert_eq!(o.decision.verdict, Verdict::Allow);
    assert_eq!(lookup.timeout.get(), Some(dns::REVERSE_TIMEOUT));
    // Cached: no second lookup.
    lookup.timeout.set(None);
    let o = c.decide_connection(&req(1, "x.exe", "p", "10.1.2.3", 443), &lookup, true, 1);
    assert_eq!(o.decision.verdict, Verdict::Allow);
    assert_eq!(lookup.timeout.get(), None);
}

struct CacheOf(Vec<DnsAnswer>, std::cell::Cell<u32>);
impl dns::ResolverCache for CacheOf {
    fn entries(&self) -> Vec<DnsAnswer> {
        self.1.set(self.1.get() + 1);
        self.0.clone()
    }
}

#[test]
fn dns_cache_is_read_once_and_only_when_used() {
    let cache = CacheOf(
        vec![DnsAnswer {
            query: "git.corp.example".into(),
            aliases: Vec::new(),
            ip: ip("203.0.113.7"),
            ttl: 300,
            cname_ttls: Vec::new(),
        }],
        std::cell::Cell::new(0),
    );
    let c = NetController::new(intranet(), DnsSettings::default());
    c.refresh_dns_cache(&cache, 0);
    assert_eq!(cache.1.get(), 0, "no resolver uses the cache");
    let mut s = host_section(
        NetDefault::DenyAllExcept,
        NetAction::Allow,
        "*.corp.example",
    );
    s.dns = Some(DnsSettings {
        mode: DnsMode::DnsCache,
        ..DnsSettings::default()
    });
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    c.update_section("q", &s, &NoNetLibrary).unwrap();
    c.refresh_dns_cache(&cache, 0);
    assert_eq!(cache.1.get(), 1);
    let o = c.decide_connection(
        &req(1, "x.exe", "p", "203.0.113.7", 443),
        &NoReverse,
        true,
        1,
    );
    assert_eq!(o.decision.verdict, Verdict::Allow);
    assert_eq!(o.event, None);
}

#[test]
fn rejects_dns_cache_with_per_process_names() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let mut s = host_section(
        NetDefault::DenyAllExcept,
        NetAction::Allow,
        "*.corp.example",
    );
    s.dns = Some(DnsSettings {
        mode: DnsMode::DnsCache,
        multiple_hosts_same_ip: true,
        ..DnsSettings::default()
    });
    let err = c.update_section("p", &s, &NoNetLibrary).unwrap_err();
    assert!(err.iter().any(|d| d.code == "dns_cache_per_process"));
}

#[test]
fn first_connect_pends_when_a_hostname_deny_could_apply() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let s = host_section(NetDefault::AllowAllExcept, NetAction::Deny, "*.example.net");
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let r = req(42, "a.exe", "p", "198.51.100.30", 443);
    let first = c.decide_connection(&r, &NoReverse, false, 0);
    assert_eq!(
        (first.decision.verdict, first.pend_ms),
        (Verdict::Allow, Some(250))
    );
    assert!(first.event.is_none());
    c.observe_dns(
        42,
        &wire::response("ads.example.net", &[], &[ip("198.51.100.30")], 60),
        100,
    );
    let again = c.decide_connection(&r, &NoReverse, true, 120);
    assert_eq!(again.decision.verdict, Verdict::Deny);

    // No host name entry can change the decision: no wait.
    let s = NetworkAppSection {
        default: NetDefault::AllowAllExcept,
        entries: vec![entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.1")],
        ..NetworkAppSection::default()
    };
    c.update_section("ip", &s, &NoNetLibrary).unwrap();
    let o = c.decide_connection(
        &req(1, "a.exe", "ip", "198.51.100.30", 443),
        &NoReverse,
        false,
        0,
    );
    assert_eq!(o.pend_ms, None);
    // A host name entry of the same effect as the decision: no wait.
    let s = host_section(
        NetDefault::AllowAllExcept,
        NetAction::Allow,
        "*.example.net",
    );
    c.update_section("same", &s, &NoNetLibrary).unwrap();
    let o = c.decide_connection(
        &req(1, "a.exe", "same", "198.51.100.31", 443),
        &NoReverse,
        false,
        0,
    );
    assert_eq!(o.pend_ms, None);
    // An entry that decided before any host name entry: no wait.
    let mut first = entry(NetAction::Allow, DestKind::Ipv4, "198.51.100.32");
    first.priority = -5;
    let s = NetworkAppSection {
        default: NetDefault::AllowAllExcept,
        entries: vec![
            first,
            entry(NetAction::Deny, DestKind::Hostname, "*.example.net"),
        ],
        ..NetworkAppSection::default()
    };
    c.update_section("early", &s, &NoNetLibrary).unwrap();
    let o = c.decide_connection(
        &req(1, "a.exe", "early", "198.51.100.32", 443),
        &NoReverse,
        false,
        0,
    );
    assert_eq!((o.decision.rule, o.pend_ms), (RuleRef::Entry(0), None));
    // An entry that decided after a host name entry: wait.
    let mut late = entry(NetAction::Allow, DestKind::Ipv4, "198.51.100.33");
    late.priority = 5;
    let s = NetworkAppSection {
        default: NetDefault::AllowAllExcept,
        entries: vec![
            late,
            entry(NetAction::Deny, DestKind::Hostname, "*.example.net"),
        ],
        ..NetworkAppSection::default()
    };
    c.update_section("late", &s, &NoNetLibrary).unwrap();
    let o = c.decide_connection(
        &req(1, "a.exe", "late", "198.51.100.33", 443),
        &NoReverse,
        false,
        0,
    );
    assert_eq!((o.decision.rule, o.pend_ms), (RuleRef::Entry(0), Some(250)));
    // QUIC blocks are not changed by a name.
    let mut s = host_section(
        NetDefault::AllowAllExcept,
        NetAction::Allow,
        "*.example.net",
    );
    s.block_quic = true;
    c.update_section("quic", &s, &NoNetLibrary).unwrap();
    let mut q = req(1, "a.exe", "quic", "198.51.100.34", 443);
    q.protocol = ConnProtocol::Udp;
    let o = c.decide_connection(&q, &NoReverse, false, 0);
    assert_eq!((o.decision.rule, o.pend_ms), (RuleRef::Quic, None));
}

#[test]
fn update_section_uses_the_current_location() {
    let c = NetController::new(intranet(), DnsSettings::default());
    c.set_location(LocationFacts {
        vpn_connected: Some(true),
        ..LocationFacts::default()
    });
    let mut s = contained_shell();
    s.location = vec![palisade_policy::netapp::NetLocation::VpnConnected(false)];
    c.update_section("p", &s, &NoNetLibrary).unwrap();
    let r = req(1, "powershell.exe", "p", "198.51.100.1", 443);
    assert_eq!(
        c.decide_connection(&r, &NoReverse, true, 0)
            .decision
            .verdict,
        Verdict::NotGoverned
    );
}

#[test]
fn namespace_prefixed_drive_targets_match_direct_access() {
    let c = NetController::new(intranet(), DnsSettings::default());
    let deny = entry(NetAction::Deny, DestKind::Unc, "\\\\fileserver\\finance\\*");
    c.update_section(
        "p",
        &NetworkAppSection {
            entries: vec![deny],
            ..NetworkAppSection::default()
        },
        &NoNetLibrary,
    )
    .unwrap();
    let share = |path: &str| ShareRequest {
        process: key(5),
        session: 1,
        app: "cmd.exe".into(),
        profile: "p".into(),
        path: path.into(),
    };
    c.drive_mapped(1, 'Y', "\\\\?\\UNC\\fileserver\\finance");
    for p in ["Y:\\q4.xlsx", "\\\\?\\UNC\\fileserver\\finance\\q4.xlsx"] {
        assert_eq!(
            c.decide_share_access(&share(p), 0).decision.verdict,
            Verdict::Deny,
            "{p}"
        );
    }
    // A server-only target does not replace a valid mapping.
    c.drive_mapped(1, 'Y', "\\\\fileserver");
    assert_eq!(
        c.decide_share_access(&share("Y:\\q4.xlsx"), 0)
            .decision
            .verdict,
        Verdict::Deny
    );
    // Neither does a target that is not a share path at all.
    c.drive_mapped(1, 'Y', "C:\\finance");
    assert_eq!(
        c.decide_share_access(&share("Y:\\q4.xlsx"), 0)
            .decision
            .verdict,
        Verdict::Deny
    );
}
