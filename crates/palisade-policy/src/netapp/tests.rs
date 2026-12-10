use std::net::IpAddr;

use super::model::limits;
use super::*;
use crate::scope::NetworkRef;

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

fn section(default: NetDefault, entries: Vec<NetEntry>) -> NetworkAppSection {
    NetworkAppSection {
        default,
        entries,
        ..NetworkAppSection::default()
    }
}

fn intranet() -> IntranetDefinition {
    IntranetDefinition {
        private_ranges: true,
        ranges: Vec::new(),
        domain_suffixes: vec!["corp.example".into()],
    }
}

fn compile(s: &NetworkAppSection) -> CompiledSection {
    CompiledSection::compile(s, &intranet(), &NoNetLibrary).unwrap()
}

fn out<'a>(ip: &str, port: u16, names: &'a [String]) -> NetConnection<'a> {
    NetConnection {
        direction: ConnDirection::Outbound,
        protocol: ConnProtocol::Tcp,
        remote_ip: Some(ip.parse().unwrap()),
        port,
        names,
        unc_path: None,
        http_path: None,
    }
}

fn verdict(c: &CompiledSection, conn: &NetConnection<'_>) -> Verdict {
    c.evaluate(conn, &c.unconditional()).verdict
}

#[test]
fn contained_shell_reaches_intranet_not_internet() {
    let mut corp = entry(NetAction::Allow, DestKind::Hostname, "*.corp.example");
    corp.comment = "corp hosts".into();
    let s = compile(&section(
        NetDefault::DenyAllExcept,
        vec![corp, entry(NetAction::Allow, DestKind::Scope, "intranet")],
    ));
    let corp_names = vec!["git.corp.example".to_owned()];
    assert_eq!(
        verdict(&s, &out("10.1.2.3", 443, &corp_names)),
        Verdict::Allow
    );
    let none: Vec<String> = Vec::new();
    assert_eq!(
        verdict(&s, &out("192.168.1.10", 445, &none)),
        Verdict::Allow
    );
    let ext = vec!["example.org".to_owned()];
    let d = s.evaluate(&out("198.51.100.7", 443, &ext), &s.unconditional());
    assert_eq!((d.verdict, d.rule), (Verdict::Deny, RuleRef::Default));
    assert_eq!(s.rule_label(RuleRef::Entry(0)), "corp hosts");
    assert_eq!(
        s.rule_label(RuleRef::Default),
        "network_app default (deny_all_except)"
    );
}

#[test]
fn ftp_deny_all_with_one_client_allowed() {
    // Section of the allowed client: allow ftp to anywhere.
    let mut allow = entry(NetAction::Allow, DestKind::Hostname, "*");
    allow.ports = Some("ftp".into());
    let client = compile(&section(NetDefault::AllowAllExcept, vec![allow]));
    // Section of every other app: deny ftp to anywhere.
    let mut deny = entry(NetAction::Deny, DestKind::Hostname, "*");
    deny.ports = Some("ftp".into());
    let others = compile(&section(NetDefault::AllowAllExcept, vec![deny]));
    let none: Vec<String> = Vec::new();
    for port in [20, 21] {
        assert_eq!(
            verdict(&client, &out("203.0.113.9", port, &none)),
            Verdict::Allow
        );
        assert_eq!(
            verdict(&others, &out("203.0.113.9", port, &none)),
            Verdict::Deny
        );
    }
    assert_eq!(
        verdict(&others, &out("203.0.113.9", 22, &none)),
        Verdict::Allow
    );
}

#[test]
fn priority_orders_and_first_match_wins() {
    let mut deny = entry(NetAction::Deny, DestKind::Cidr4, "10.9.0.0/16");
    deny.priority = 10;
    let mut allow = entry(NetAction::Allow, DestKind::Ipv4, "10.9.0.5");
    allow.priority = 1;
    let mut audit = entry(NetAction::Audit, DestKind::Ipv4Range, "10.9.1.1-10.9.1.9");
    audit.priority = 5;
    let s = compile(&section(
        NetDefault::AllowAllExcept,
        vec![deny, allow, audit],
    ));
    let none: Vec<String> = Vec::new();
    let d = s.evaluate(&out("10.9.0.5", 1, &none), &s.unconditional());
    assert_eq!((d.verdict, d.rule), (Verdict::Allow, RuleRef::Entry(1)));
    assert_eq!(verdict(&s, &out("10.9.1.5", 1, &none)), Verdict::Audit);
    assert_eq!(verdict(&s, &out("10.9.7.7", 1, &none)), Verdict::Deny);
    assert_eq!(verdict(&s, &out("10.8.0.1", 1, &none)), Verdict::Allow);
}

#[test]
fn ipv6_only_entries() {
    let mut ula = entry(NetAction::Allow, DestKind::Cidr6, "fd00:1234::/32");
    ula.ports = Some("web".into());
    let s = compile(&section(
        NetDefault::DenyAllExcept,
        vec![
            ula,
            entry(NetAction::Allow, DestKind::Ipv6, "2001:db8::53"),
            entry(NetAction::Allow, DestKind::Scope, "loopback"),
            entry(NetAction::Allow, DestKind::Scope, "link_local"),
        ],
    ));
    let none: Vec<String> = Vec::new();
    assert_eq!(
        verdict(&s, &out("fd00:1234::1", 443, &none)),
        Verdict::Allow
    );
    assert_eq!(verdict(&s, &out("fd00:1234::1", 22, &none)), Verdict::Deny);
    assert_eq!(verdict(&s, &out("2001:db8::53", 53, &none)), Verdict::Allow);
    assert_eq!(verdict(&s, &out("2001:db8::54", 53, &none)), Verdict::Deny);
    assert_eq!(verdict(&s, &out("::1", 8080, &none)), Verdict::Allow);
    assert_eq!(verdict(&s, &out("fe80::1", 8080, &none)), Verdict::Allow);
    // The family must match the kind.
    let bad = section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Allow, DestKind::Cidr6, "10.0.0.0/8")],
    );
    assert!(CompiledSection::compile(&bad, &intranet(), &NoNetLibrary).is_err());
    let bad = section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Allow, DestKind::Ipv4, "::1")],
    );
    assert!(CompiledSection::compile(&bad, &intranet(), &NoNetLibrary).is_err());
}

#[test]
fn internet_scope_and_ipv6_intranet() {
    let s = compile(&section(
        NetDefault::AllowAllExcept,
        vec![entry(NetAction::Deny, DestKind::Scope, "internet")],
    ));
    let none: Vec<String> = Vec::new();
    assert_eq!(verdict(&s, &out("2001:db8::1", 443, &none)), Verdict::Deny);
    assert_eq!(verdict(&s, &out("fd00::1", 443, &none)), Verdict::Allow);
    let corp = vec!["v6.corp.example".to_owned()];
    assert_eq!(verdict(&s, &out("2001:db8::1", 443, &corp)), Verdict::Allow);
}

#[test]
fn protocols_and_icmp() {
    let mut udp = entry(NetAction::Deny, DestKind::Hostname, "*");
    udp.protocol = NetProtocol::Udp;
    udp.ports = Some("53".into());
    let mut icmp = entry(NetAction::Deny, DestKind::Scope, "internet");
    icmp.protocol = NetProtocol::Icmp;
    let s = compile(&section(NetDefault::AllowAllExcept, vec![udp, icmp]));
    let none: Vec<String> = Vec::new();
    let mut c = out("198.51.100.1", 53, &none);
    assert_eq!(verdict(&s, &c), Verdict::Allow);
    c.protocol = ConnProtocol::Udp;
    assert_eq!(verdict(&s, &c), Verdict::Deny);
    c.protocol = ConnProtocol::Icmp;
    c.port = 0;
    assert_eq!(verdict(&s, &c), Verdict::Deny);
    assert_eq!(ConnProtocol::Icmp.number(true), 58);
}

#[test]
fn url_paths_match_plaintext_http_only() {
    let mut e = entry(NetAction::Deny, DestKind::Hostname, "downloads.example.org");
    e.ports = Some("80".into());
    e.url_path = Some("/tools/*.exe".into());
    let s = compile(&section(NetDefault::AllowAllExcept, vec![e]));
    let names = vec!["downloads.example.org".to_owned()];
    let mut c = out("198.51.100.1", 80, &names);
    assert_eq!(verdict(&s, &c), Verdict::Allow, "no request seen yet");
    c.http_path = Some("/tools/setup.exe");
    assert_eq!(verdict(&s, &c), Verdict::Deny);
    c.http_path = Some("/docs/readme.txt");
    assert_eq!(verdict(&s, &c), Verdict::Allow);
}

#[test]
fn unc_entries_match_share_access() {
    let mut finance = entry(NetAction::Deny, DestKind::Unc, "\\\\fileserver\\finance\\*");
    finance.comment = "finance share".into();
    let s = compile(&section(NetDefault::AllowAllExcept, vec![finance]));
    let path = fold_unc("\\\\FILESERVER\\Finance\\Q4\\pay.xlsx").unwrap();
    let names = vec!["fileserver".to_owned()];
    let conn = NetConnection {
        direction: ConnDirection::Outbound,
        protocol: ConnProtocol::Tcp,
        remote_ip: None,
        port: 445,
        names: &names,
        unc_path: Some(&path),
        http_path: None,
    };
    let d = s.evaluate(&conn, &s.unconditional());
    assert_eq!((d.verdict, d.rule), (Verdict::Deny, RuleRef::Entry(0)));
    let other = fold_unc("\\\\fileserver\\public\\x").unwrap();
    let conn = NetConnection {
        unc_path: Some(&other),
        ..conn
    };
    assert_eq!(verdict(&s, &conn), Verdict::Allow);
    // A plain SMB socket to the server is not a share path.
    assert_eq!(verdict(&s, &out("10.0.0.5", 445, &names)), Verdict::Allow);
}

#[test]
fn direction_governs() {
    let mut s = section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Allow, DestKind::Scope, "loopback")],
    );
    let none: Vec<String> = Vec::new();
    let mut inbound = out("198.51.100.1", 3389, &none);
    inbound.direction = ConnDirection::Inbound;
    let c = compile(&s);
    assert_eq!(verdict(&c, &inbound), Verdict::NotGoverned);
    s.direction = NetDirection::Inbound;
    let c = compile(&s);
    assert_eq!(verdict(&c, &inbound), Verdict::Deny);
    assert_eq!(
        verdict(&c, &out("198.51.100.1", 443, &none)),
        Verdict::NotGoverned
    );
    s.direction = NetDirection::Both;
    let c = compile(&s);
    assert_eq!(verdict(&c, &inbound), Verdict::Deny);
    assert_eq!(verdict(&c, &out("198.51.100.1", 443, &none)), Verdict::Deny);
}

#[test]
fn encrypted_dns_and_quic_blocking() {
    let mut s = section(
        NetDefault::AllowAllExcept,
        vec![entry(NetAction::Allow, DestKind::Hostname, "*")],
    );
    s.block_quic = true;
    s.block_encrypted_dns = true;
    s.encrypted_dns_endpoints = vec!["doh.example.net".into(), "192.0.2.53".into()];
    let c = compile(&s);
    let none: Vec<String> = Vec::new();
    let mut quic = out("198.51.100.1", 443, &none);
    quic.protocol = ConnProtocol::Udp;
    assert_eq!(c.evaluate(&quic, &c.unconditional()).rule, RuleRef::Quic);
    let d = c.evaluate(&out("1.1.1.1", 443, &none), &c.unconditional());
    assert_eq!((d.verdict, d.rule), (Verdict::Deny, RuleRef::EncryptedDns));
    assert!(
        c.evaluate(&out("2001:4860:4860::8888", 443, &none), &c.unconditional())
            .blocked()
    );
    assert!(
        c.evaluate(&out("192.0.2.53", 443, &none), &c.unconditional())
            .blocked()
    );
    assert!(
        c.evaluate(&out("198.51.100.9", 853, &none), &c.unconditional())
            .blocked()
    );
    let doh = vec!["doh.example.net".to_owned()];
    assert!(
        c.evaluate(&out("198.51.100.9", 443, &doh), &c.unconditional())
            .blocked()
    );
    // Plain DNS and ordinary HTTPS still go.
    assert!(
        !c.evaluate(&out("1.1.1.1", 53, &none), &c.unconditional())
            .blocked()
    );
    assert!(
        !c.evaluate(&out("198.51.100.9", 443, &none), &c.unconditional())
            .blocked()
    );
}

#[test]
fn location_gates_entries_and_sections() {
    let mut vpn_only = entry(NetAction::Allow, DestKind::Scope, "intranet");
    vpn_only.location = vec![NetLocation::VpnConnected(true)];
    let mut office = entry(NetAction::Deny, DestKind::Scope, "internet");
    office.location = vec![
        NetLocation::Network(NetworkRef::DnsSuffix("corp.example".into())),
        NetLocation::Ssid("CorpWiFi".into()),
    ];
    let s = compile(&section(NetDefault::DenyAllExcept, vec![vpn_only, office]));
    let none: Vec<String> = Vec::new();
    let intra = out("10.0.0.1", 443, &none);
    let on_vpn = LocationFacts {
        vpn_connected: Some(true),
        ..LocationFacts::default()
    };
    let off_vpn = LocationFacts {
        vpn_connected: Some(false),
        ..LocationFacts::default()
    };
    let unknown = LocationFacts::default();
    assert_eq!(
        s.evaluate(&intra, &s.location_state(&on_vpn)).verdict,
        Verdict::Allow
    );
    assert_eq!(
        s.evaluate(&intra, &s.location_state(&off_vpn)).verdict,
        Verdict::Deny
    );
    // An unknown location never opens an allow.
    assert_eq!(
        s.evaluate(&intra, &s.location_state(&unknown)).verdict,
        Verdict::Deny
    );

    let mut gated = section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Allow, DestKind::Scope, "loopback")],
    );
    gated.location = vec![NetLocation::DomainProfile(false)];
    let g = compile(&gated);
    let at_work = LocationFacts {
        domain_profile: Some(true),
        ..LocationFacts::default()
    };
    let away = LocationFacts {
        domain_profile: Some(false),
        ..LocationFacts::default()
    };
    let ext = out("198.51.100.1", 443, &none);
    assert_eq!(
        g.evaluate(&ext, &g.location_state(&at_work)).verdict,
        Verdict::NotGoverned
    );
    assert_eq!(
        g.evaluate(&ext, &g.location_state(&away)).verdict,
        Verdict::Deny
    );
    let net = LocationFacts {
        network: crate::context::NetworkContext {
            dns_suffixes: Some(vec!["corp.example".into()]),
            ..Default::default()
        },
        ssids: Some(vec!["CorpWiFi".into()]),
        ..LocationFacts::default()
    };
    let st = s.location_state(&net);
    assert_eq!(s.evaluate(&ext, &st).rule, RuleRef::Entry(1));
}

#[derive(Debug)]
struct Lib;

impl NetLibrary for Lib {
    fn tag(&self, name: &str) -> Option<Vec<String>> {
        (name == "saas").then(|| vec!["198.51.100.0/24".into(), "files.example.com".into()])
    }
    fn object(&self, name: &str) -> Option<Vec<String>> {
        (name == "build-agents").then(|| vec!["10.50.0.7".into(), "2001:db8::7".into()])
    }
}

#[test]
fn tags_and_objects() {
    let s = CompiledSection::compile(
        &section(
            NetDefault::DenyAllExcept,
            vec![
                entry(NetAction::Allow, DestKind::Tag, "saas"),
                entry(NetAction::Allow, DestKind::Object, "build-agents"),
                entry(NetAction::Allow, DestKind::Tag, "unknown-tag"),
            ],
        ),
        &intranet(),
        &Lib,
    )
    .unwrap();
    let none: Vec<String> = Vec::new();
    assert_eq!(
        verdict(&s, &out("198.51.100.4", 443, &none)),
        Verdict::Allow
    );
    let n = vec!["eu.files.example.com".to_owned()];
    assert_eq!(verdict(&s, &out("203.0.113.1", 443, &n)), Verdict::Allow);
    assert_eq!(verdict(&s, &out("2001:db8::7", 22, &none)), Verdict::Allow);
    assert_eq!(verdict(&s, &out("203.0.113.1", 443, &none)), Verdict::Deny);
}

#[test]
fn lint_warns_and_errors() {
    let mut https_path = entry(NetAction::Deny, DestKind::Hostname, "example.org");
    https_path.url_path = Some("/x".into());
    let mut long = entry(NetAction::Deny, DestKind::Hostname, "example.org");
    long.ports = Some("80".into());
    long.url_path = Some(format!("/{}", "a".repeat(390)));
    let mut bad_ports = entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.1");
    bad_ports.ports = Some("http".into());
    let mut s = section(
        NetDefault::AllowAllExcept,
        vec![https_path, long, bad_ports],
    );
    s.notify.template = "{app} {nope} {port}".into();
    s.notify.throttle = NotifyThrottle::AtMostEveryNSeconds(0);
    let d = lint_section(&s);
    let has = |code: &str, sev: Severity| d.iter().any(|x| x.code == code && x.severity == sev);
    assert!(has("url_path_https", Severity::Warning));
    assert!(has("url_too_long", Severity::Error));
    assert!(has("ports_invalid", Severity::Error));
    assert!(has("notify_unknown_variable", Severity::Warning));
    assert!(has("notify_throttle_invalid", Severity::Error));
    assert!(CompiledSection::compile(&s, &intranet(), &NoNetLibrary).is_err());

    let s = section(
        NetDefault::AllowAllExcept,
        vec![
            entry(NetAction::Deny, DestKind::Hostname, "*"),
            entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.1"),
        ],
    );
    let d = lint_section(&s);
    assert!(
        d.iter()
            .any(|x| x.code == "entry_unreachable" && x.entry == Some(1))
    );
}

#[test]
fn templates_render() {
    let t = "{app} blocked: {destination}:{port} by {rule}. {other} {";
    assert_eq!(
        render_template(t, "powershell.exe", "example.org", "443", "r\u{7}1"),
        "powershell.exe blocked: example.org:443 by r1. {other} {"
    );
    assert_eq!(
        render_template(model::DEFAULT_TEMPLATE, "a", "b", "1", "r"),
        "a was blocked from connecting to b:1."
    );
}

#[test]
fn section_round_trips_through_json() {
    let json = serde_json::json!({
        "default": "deny_all_except",
        "direction": "both",
        "block_quic": true,
        "notify": { "throttle": { "at_most_every_n_seconds": 30 }, "template": "{app}" },
        "dns": { "mode": "reverse_dns", "multiple_hosts_same_ip": true,
                 "reverse_ranges": ["10.0.0.0/8"] },
        "entries": [
            { "action": "allow", "dest_kind": "hostname", "value": "corp.example",
              "include_subdomains": true, "ports": "web,ssh", "protocol": "tcp",
              "priority": 1, "comment": "corp",
              "location": [{ "vpn_connected": true }, { "network": { "cidr": "10.0.0.0/8" } }] },
            { "action": "deny", "dest_kind": "unc", "value": "\\\\fs\\fin", "include_subdirs": true }
        ]
    });
    let s: NetworkAppSection = serde_json::from_value(json).unwrap();
    assert_eq!(s.notify.throttle, NotifyThrottle::AtMostEveryNSeconds(30));
    assert_eq!(s.entries[0].location.len(), 2);
    let back: NetworkAppSection =
        serde_json::from_value(serde_json::to_value(&s).unwrap()).unwrap();
    assert_eq!(back, s);
    assert!(
        serde_json::from_value::<NetworkAppSection>(serde_json::json!({ "bogus": 1 })).is_err()
    );
    let _: IpAddr = "::1".parse().unwrap();
}

#[test]
fn lint_flags_section_limits_and_dns_settings() {
    let mut s = section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Allow, DestKind::Ipv4, "192.0.2.1"); limits::MAX_ENTRIES + 1],
    );
    s.location = vec![NetLocation::VpnConnected(true); limits::MAX_LOCATION_TESTS + 1];
    s.notify.template = "x".repeat(limits::MAX_TEMPLATE_CHARS + 1);
    s.dns = Some(DnsSettings {
        mode: DnsMode::ReverseDns,
        reverse_max_entries: limits::MAX_REVERSE_ENTRIES + 1,
        pend_ms: limits::MAX_PEND_MS + 1,
        ..DnsSettings::default()
    });
    let codes: Vec<&str> = lint_section(&s)
        .into_iter()
        .filter(|d| d.entry.is_none())
        .map(|d| d.code)
        .collect();
    for code in [
        "too_many_entries",
        "too_many_location_tests",
        "notify_template_too_long",
        "dns_pend_too_long",
        "dns_reverse_cache_too_large",
        "dns_reverse_no_ranges",
    ] {
        assert!(codes.contains(&code), "{code}");
    }
    assert!(!codes.contains(&"dns_reverse_range_invalid"));

    // Defaults are within limits; a bad range is an error.
    let dns = DnsSettings::default();
    assert_eq!(
        (
            dns.mode,
            dns.reverse_max_entries,
            dns.reverse_ttl_secs,
            dns.pend_ms
        ),
        (DnsMode::DnsResponseParse, 4096, 300, 250)
    );
    let mut s = section(NetDefault::AllowAllExcept, Vec::new());
    s.dns = Some(DnsSettings {
        mode: DnsMode::ReverseDns,
        reverse_ranges: vec!["10.0.0.0/8".into(), "not-a-range".into()],
        ..dns
    });
    let d = lint_section(&s);
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].code, d[0].severity),
        ("dns_reverse_range_invalid", Severity::Error)
    );
}

#[test]
fn lint_flags_entry_fields_and_unused_options() {
    let blank = entry(NetAction::Deny, DestKind::Hostname, "  ");
    let mut chatty = entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.1");
    chatty.comment = "c".repeat(limits::MAX_COMMENT_CHARS + 1);
    chatty.location = vec![NetLocation::DomainProfile(true); limits::MAX_LOCATION_TESTS + 1];
    let mut icmp = entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.2");
    icmp.protocol = NetProtocol::Icmp;
    icmp.ports = Some("80".into());
    let mut subdomains = entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.3");
    subdomains.include_subdomains = true;
    let mut subdirs = entry(NetAction::Deny, DestKind::Hostname, "example.org");
    subdirs.include_subdirs = true;
    let mut unc = entry(NetAction::Deny, DestKind::Unc, "\\\\fs\\share");
    unc.ports = Some("445".into());
    let s = section(
        NetDefault::AllowAllExcept,
        vec![blank, chatty, icmp, subdomains, subdirs, unc],
    );
    let d = lint_section(&s);
    let at = |i: usize, code: &str, sev: Severity| {
        d.iter()
            .any(|x| x.entry == Some(i) && x.code == code && x.severity == sev)
    };
    assert!(at(0, "value_invalid", Severity::Error));
    assert!(at(1, "comment_too_long", Severity::Error));
    assert!(at(1, "too_many_location_tests", Severity::Error));
    assert!(at(2, "ports_with_icmp", Severity::Warning));
    assert!(at(3, "option_unused", Severity::Warning));
    assert!(at(4, "option_unused", Severity::Warning));
    assert!(at(5, "unc_with_ports", Severity::Warning));
    let over = entry(
        NetAction::Deny,
        DestKind::Hostname,
        &"a".repeat(limits::MAX_VALUE_CHARS + 1),
    );
    let d = lint_section(&section(NetDefault::AllowAllExcept, vec![over]));
    assert!(d.iter().any(|x| x.code == "value_invalid"));
}

#[test]
fn lint_checks_url_paths() {
    let with = |kind: DestKind, value: &str, path: &str, protocol: NetProtocol| {
        let mut e = entry(NetAction::Deny, kind, value);
        e.ports = Some("80".into());
        e.url_path = Some(path.into());
        e.protocol = protocol;
        e
    };
    let s = section(
        NetDefault::AllowAllExcept,
        vec![
            with(DestKind::Hostname, "example.org", "tools", NetProtocol::Tcp),
            with(
                DestKind::Hostname,
                "example.org",
                "/a\u{1}b",
                NetProtocol::Tcp,
            ),
            with(DestKind::Cidr4, "10.0.0.0/8", "/x", NetProtocol::Tcp),
            with(DestKind::Hostname, "example.org", "/x", NetProtocol::Udp),
            with(DestKind::Ipv6, "2001:db8::1", "*.exe", NetProtocol::Icmp),
            with(DestKind::Ipv4, "192.0.2.1", "/ok", NetProtocol::Tcp),
        ],
    );
    let d = lint_section(&s);
    let codes = |i: usize| -> Vec<&str> {
        d.iter()
            .filter(|x| x.entry == Some(i))
            .map(|x| x.code)
            .collect()
    };
    assert_eq!(codes(0), ["url_path_invalid"]);
    assert_eq!(codes(1), ["url_path_invalid"]);
    assert_eq!(codes(2), ["url_path_kind"]);
    assert_eq!(codes(3), ["url_path_protocol"]);
    // ICMP with ports is flagged as well as the path's protocol.
    assert_eq!(codes(4), ["ports_with_icmp", "url_path_protocol"]);
    assert!(codes(5).is_empty(), "plaintext HTTP path on port 80");
}

#[test]
fn lint_reports_entries_that_repeat_the_default() {
    // A lone allow under allow_all_except does nothing.
    let d = lint_section(&section(
        NetDefault::AllowAllExcept,
        vec![entry(NetAction::Allow, DestKind::Ipv4, "192.0.2.1")],
    ));
    assert!(
        d.iter()
            .any(|x| x.code == "entry_matches_default" && x.entry == Some(0))
    );
    // The same allow ahead of a deny is an exception to it.
    let d = lint_section(&section(
        NetDefault::AllowAllExcept,
        vec![
            entry(NetAction::Allow, DestKind::Ipv4, "192.0.2.1"),
            entry(NetAction::Deny, DestKind::Cidr4, "192.0.2.0/24"),
        ],
    ));
    assert!(!d.iter().any(|x| x.code == "entry_matches_default"));
    // A deny under deny_all_except repeats that default too.
    let d = lint_section(&section(
        NetDefault::DenyAllExcept,
        vec![entry(NetAction::Deny, DestKind::Ipv4, "192.0.2.1")],
    ));
    assert!(d.iter().any(|x| x.code == "entry_matches_default"));
}

#[test]
fn compile_rejects_bad_values_and_definitions() {
    let one = |kind: DestKind, value: &str| {
        CompiledSection::compile(
            &section(
                NetDefault::DenyAllExcept,
                vec![entry(NetAction::Allow, kind, value)],
            ),
            &intranet(),
            &NoNetLibrary,
        )
        .unwrap_err()
    };
    for (kind, value) in [
        (DestKind::Ipv4, "not-an-ip"),
        (DestKind::Cidr4, "10.0.0.1"),
        (DestKind::Cidr6, "fd00::1"),
        (DestKind::Ipv4Range, "10.0.0.1"),
        (DestKind::Scope, "elsewhere"),
    ] {
        let e = one(kind, value);
        assert_eq!(
            (e[0].entry, e[0].code),
            (Some(0), "value_invalid"),
            "{value}"
        );
    }

    // A bad intranet is reported with the section's own errors.
    let bad_intranet = IntranetDefinition {
        domain_suffixes: vec!["bad suffix".into()],
        ..intranet()
    };
    let mut s = section(NetDefault::DenyAllExcept, Vec::new());
    let e = CompiledSection::compile(&s, &bad_intranet, &NoNetLibrary).unwrap_err();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].code, "intranet_invalid");
    s.notify.throttle = NotifyThrottle::AtMostEveryNSeconds(0);
    let e = CompiledSection::compile(&s, &bad_intranet, &NoNetLibrary).unwrap_err();
    let codes: Vec<&str> = e.iter().map(|d| d.code).collect();
    assert_eq!(codes, ["intranet_invalid", "notify_throttle_invalid"]);

    // An extra encrypted-DNS endpoint must be a block or a host name.
    let mut s = section(NetDefault::AllowAllExcept, Vec::new());
    s.block_encrypted_dns = true;
    s.encrypted_dns_endpoints = vec!["not a host".into()];
    let e = CompiledSection::compile(&s, &intranet(), &NoNetLibrary).unwrap_err();
    assert_eq!(e[0].code, "encrypted_dns_invalid");
}

#[test]
fn compiled_section_exposes_source_labels_and_protocols() {
    let mut s = section(
        NetDefault::AllowAllExcept,
        vec![
            entry(NetAction::Deny, DestKind::Tag, "saas"),
            entry(NetAction::Deny, DestKind::Object, "build-agents"),
        ],
    );
    s.entries[1].comment = "   ".into();
    let c = compile(&s);
    assert_eq!(c.source(), &s);
    assert_eq!(
        c.intranet().classify(None, &["git.corp.example".into()]),
        NetScope::Intranet
    );
    // With no library, tags and objects resolve to nothing and never match.
    let none: Vec<String> = Vec::new();
    let d = c.evaluate(&out("198.51.100.4", 443, &none), &c.unconditional());
    assert_eq!((d.verdict, d.rule), (Verdict::Allow, RuleRef::Default));
    assert_eq!(c.rule_label(RuleRef::Entry(1)), "network_app entry 2");
    assert_eq!(c.rule_label(RuleRef::Entry(9)), "network_app entry 10");
    assert_eq!(
        c.rule_label(RuleRef::Default),
        "network_app default (allow_all_except)"
    );
    assert_eq!(c.rule_label(RuleRef::EncryptedDns), "block_encrypted_dns");
    assert_eq!(c.rule_label(RuleRef::Quic), "block_quic");
    assert_eq!(c.rule_label(RuleRef::None), "");
    assert_eq!(NoNetLibrary.object("x"), None);

    let numbers = [
        ConnProtocol::Tcp.number(false),
        ConnProtocol::Udp.number(true),
        ConnProtocol::Icmp.number(false),
        ConnProtocol::Icmp.number(true),
    ];
    assert_eq!(numbers, [6, 17, 1, 58]);
    let names =
        [ConnProtocol::Tcp, ConnProtocol::Udp, ConnProtocol::Icmp].map(ConnProtocol::as_str);
    assert_eq!(names, ["tcp", "udp", "icmp"]);
}

#[test]
fn share_access_skips_entries_with_ports_and_wrong_ssid_fails_location() {
    let mut ported = entry(NetAction::Deny, DestKind::Hostname, "*");
    ported.ports = Some("445".into());
    let mut wifi = entry(NetAction::Deny, DestKind::Scope, "intranet");
    wifi.location = vec![NetLocation::Ssid("CorpWiFi".into())];
    let s = compile(&section(NetDefault::AllowAllExcept, vec![ported, wifi]));
    let path = fold_unc("\\\\fs\\share\\x").unwrap();
    let names = vec!["fs.corp.example".to_owned()];
    let conn = NetConnection {
        direction: ConnDirection::Outbound,
        protocol: ConnProtocol::Tcp,
        remote_ip: None,
        port: 445,
        names: &names,
        unc_path: Some(&path),
        http_path: None,
    };
    let cafe = LocationFacts {
        ssids: Some(vec!["CafeWiFi".into()]),
        ..LocationFacts::default()
    };
    let office = LocationFacts {
        ssids: Some(vec!["CorpWiFi".into()]),
        ..LocationFacts::default()
    };
    // The share access is not matched by the entry with ports.
    let d = s.evaluate(&conn, &s.location_state(&cafe));
    assert_eq!((d.verdict, d.rule), (Verdict::Allow, RuleRef::Default));
    let d = s.evaluate(&conn, &s.location_state(&office));
    assert_eq!((d.verdict, d.rule), (Verdict::Deny, RuleRef::Entry(1)));
}
