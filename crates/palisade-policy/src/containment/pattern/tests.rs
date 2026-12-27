//! Tests of the resource patterns and tries, including property tests that
//! the tries agree with a naive evaluator.

use std::net::IpAddr;

use proptest::prelude::*;

use super::*;

fn naive_path_match(pattern: &[Comp], comps: &[String]) -> bool {
    match pattern.split_first() {
        None => comps.is_empty(),
        Some((Comp::Globstar, rest)) => {
            (0..=comps.len()).any(|k| naive_path_match(rest, &comps[k..]))
        }
        Some((Comp::Lit(l), rest)) => {
            comps.first().is_some_and(|c| c == l) && naive_path_match(rest, &comps[1..])
        }
        Some((Comp::Wild(w), rest)) => {
            comps.first().is_some_and(|c| wild_match(w, c)) && naive_path_match(rest, &comps[1..])
        }
    }
}

fn naive_first(patterns: &[(PathPattern, u32)], comps: &[String], op: Operation) -> Option<usize> {
    patterns.iter().position(|(p, ops)| {
        p.var.is_none() && ops & op.bit() != 0 && naive_path_match(&p.comps, comps)
    })
}

fn trie_of(patterns: &[(PathPattern, u32)]) -> PathIndex {
    let mut idx = PathIndex::new(false);
    for (i, (p, ops)) in patterns.iter().enumerate() {
        idx.insert(
            p,
            Term {
                index: i,
                ops: *ops,
            },
        );
    }
    idx
}

#[test]
fn literal_wildcard_and_globstar_components_match() {
    let p = PathPattern::parse(r"C:\Program Files\*\bin\**\*.exe", false).unwrap();
    let idx = trie_of(&[(p, Operation::Execute.bit())]);
    let none = PathVars::default();
    let hit = |s: &str| idx.lookup(&file_components(s), Operation::Execute, &none);
    assert_eq!(hit(r"c:\program files\tool\BIN\x.exe"), Some(0));
    assert_eq!(hit(r"C:\Program Files\tool\bin\a\b\c\x.EXE"), Some(0));
    assert_eq!(hit(r"C:\Program Files\tool\lib\x.exe"), None);
    assert_eq!(hit(r"C:\Program Files\x.exe"), None);
}

#[test]
fn equivalent_spellings_of_a_path_match_alike() {
    let p = PathPattern::parse(r"C:\Windows\System32\cmd.exe", false).unwrap();
    let idx = trie_of(&[(p, Operation::Launch.bit())]);
    let none = PathVars::default();
    for s in [
        r"\\?\C:\Windows\System32\cmd.exe",
        r"c:/windows/system32/CMD.EXE",
        r"C:\Windows\.\System32\..\System32\cmd.exe",
        r"C:\Windows\System32\cmd.exe::$DATA",
    ] {
        assert_eq!(
            idx.lookup(&file_components(s), Operation::Launch, &none),
            Some(0),
            "{s}"
        );
    }
}

#[test]
fn operations_outside_the_mask_do_not_match() {
    let p = PathPattern::parse(r"C:\data\**", false).unwrap();
    let idx = trie_of(&[(p, Operation::Read.bit())]);
    let c = file_components(r"C:\data\a.txt");
    assert_eq!(
        idx.lookup(&c, Operation::Read, &PathVars::default()),
        Some(0)
    );
    assert_eq!(idx.lookup(&c, Operation::Write, &PathVars::default()), None);
}

#[test]
fn the_first_matching_exception_wins_whatever_its_shape() {
    let pats = [
        (PathPattern::parse(r"**\*.exe", false).unwrap(), u32::MAX),
        (
            PathPattern::parse(r"C:\tools\a.exe", false).unwrap(),
            u32::MAX,
        ),
    ];
    let idx = trie_of(&pats);
    let c = file_components(r"C:\tools\a.exe");
    assert_eq!(
        idx.lookup(&c, Operation::Execute, &PathVars::default()),
        Some(0)
    );
}

#[test]
fn path_variables_resolve_per_process() {
    let p = PathPattern::parse(r"%TEMP%\**", false).unwrap();
    let a = PathPattern::parse(r"%APPDIR%\logs\*", false).unwrap();
    let idx = trie_of(&[(p, u32::MAX), (a, u32::MAX)]);
    let vars = PathVars {
        app_dir: Some(r"C:\Apps\Tool".to_owned()),
        temp: Some(r"C:\Users\u\AppData\Local\Temp".to_owned()),
        user_profile: None,
    };
    let look = |s: &str| idx.lookup(&file_components(s), Operation::Write, &vars);
    assert_eq!(look(r"C:\Users\u\AppData\Local\Temp\x\y.tmp"), Some(0));
    assert_eq!(look(r"C:\apps\tool\LOGS\a.log"), Some(1));
    assert_eq!(look(r"C:\apps\other\logs\a.log"), None);
    assert_eq!(
        idx.lookup(
            &file_components(r"C:\apps\tool\logs\a.log"),
            Operation::Write,
            &PathVars::default()
        ),
        None,
        "an unresolved variable matches nothing"
    );
}

#[test]
fn unc_paths_only_match_unc_patterns() {
    let p = PathPattern::parse(r"\\**", false).unwrap();
    let idx = trie_of(&[(p, u32::MAX)]);
    let none = PathVars::default();
    assert_eq!(
        idx.lookup(
            &file_components(r"\\server\share\x"),
            Operation::Read,
            &none
        ),
        Some(0)
    );
    assert_eq!(
        idx.lookup(&file_components(r"C:\x"), Operation::Read, &none),
        None
    );
}

#[test]
fn registry_hives_are_canonical() {
    assert_eq!(
        split_components(r"HKEY_LOCAL_MACHINE\Software\X", true),
        split_components(r"\REGISTRY\MACHINE\SOFTWARE\x", true)
    );
    assert_eq!(
        split_components(r"\Registry\User\S-1\Software", true)[0],
        "HKU"
    );
}

#[test]
fn malformed_patterns_are_rejected() {
    for bad in [
        "",
        "  ",
        r"C:\a**b",
        r"%WINDIR%\x",
        r"C:\%TEMP%",
        r"%TEMP%x",
        "a\u{7}b",
        r"C:\a\..\b",
    ] {
        assert!(PathPattern::parse(bad, false).is_err(), "{bad:?}");
    }
}

#[test]
fn network_index_matches_cidr_domain_class_and_port() {
    let mut idx = NetIndex::default();
    let pat = |to: NetworkDestination, ports: Vec<PortRange>| NetworkPattern { to, ports };
    let all = u32::MAX;
    let entries = [
        pat(NetworkDestination::Cidr("10.1.0.0/16".into()), vec![]),
        pat(
            NetworkDestination::Domain("example.org".into()),
            vec![PortRange {
                from: 443,
                to: None,
            }],
        ),
        pat(NetworkDestination::Class(NetworkClass::Internet), vec![]),
        pat(NetworkDestination::Cidr("2001:db8::/32".into()), vec![]),
    ];
    for (i, e) in entries.iter().enumerate() {
        idx.insert(&parse_destination(&e.to).unwrap(), net_term(i, all, e));
    }
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    let op = Operation::Connect;
    assert_eq!(idx.lookup(ip("10.1.2.3"), None, 80, op), Some(0));
    assert_eq!(idx.lookup(ip("::ffff:10.1.2.3"), None, 80, op), Some(0));
    assert_eq!(
        idx.lookup(ip("93.184.216.34"), Some("www.Example.org."), 443, op),
        Some(1)
    );
    assert_eq!(
        idx.lookup(ip("93.184.216.34"), Some("www.example.org"), 80, op),
        Some(2)
    );
    assert_eq!(idx.lookup(None, Some("badexample.org"), 443, op), None);
    assert_eq!(idx.lookup(ip("192.168.1.1"), None, 80, op), None);
    // Both the internet class (2) and the block (3) match: the first wins.
    assert_eq!(idx.lookup(ip("2001:db8::1"), None, 80, op), Some(2));
}

#[test]
fn address_classes() {
    let c = |s: &str| classify(s.parse().unwrap());
    assert_eq!(c("127.0.0.1"), NetworkClass::Loopback);
    assert_eq!(c("::1"), NetworkClass::Loopback);
    assert_eq!(c("10.0.0.1"), NetworkClass::Intranet);
    assert_eq!(c("172.16.0.1"), NetworkClass::Intranet);
    assert_eq!(c("192.168.0.1"), NetworkClass::Intranet);
    assert_eq!(c("169.254.1.1"), NetworkClass::Intranet);
    assert_eq!(c("100.64.0.1"), NetworkClass::Intranet);
    assert_eq!(c("fd00::1"), NetworkClass::Intranet);
    assert_eq!(c("fe80::1"), NetworkClass::Intranet);
    assert_eq!(c("8.8.8.8"), NetworkClass::Internet);
    assert_eq!(c("2606:4700::1"), NetworkClass::Internet);
    assert_eq!(c("::ffff:8.8.8.8"), NetworkClass::Internet);
}

#[test]
fn device_patterns_match_whole_ids_without_case() {
    let mut idx = DeviceIndex::default();
    idx.insert(
        r"USBSTOR\*",
        Term {
            index: 0,
            ops: u32::MAX,
        },
    );
    assert_eq!(idx.lookup(r"usbstor\disk&ven_x", Operation::Read), Some(0));
    assert_eq!(idx.lookup(r"PCI\VEN_1", Operation::Read), None);
}

fn comp_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("A".to_owned()),
        Just("B".to_owned()),
        Just("AB".to_owned()),
        Just("X.EXE".to_owned()),
        Just("*".to_owned()),
        Just("A*".to_owned()),
        Just("?".to_owned()),
        Just("*.EXE".to_owned()),
        Just("**".to_owned()),
    ]
}

fn pattern_strategy() -> impl Strategy<Value = (PathPattern, u32)> {
    (
        proptest::collection::vec(comp_strategy(), 1..5),
        prop_oneof![
            Just(u32::MAX),
            Just(Operation::Read.bit()),
            Just(Operation::Write.bit())
        ],
    )
        .prop_filter_map("valid pattern", |(comps, ops)| {
            PathPattern::parse(&format!(r"C:\{}", comps.join(r"\")), false)
                .ok()
                .map(|p| (p, ops))
        })
}

fn input_strategy() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(
        prop_oneof![
            Just("A".to_owned()),
            Just("B".to_owned()),
            Just("AB".to_owned()),
            Just("AA".to_owned()),
            Just("X.EXE".to_owned()),
            Just("Y.EXE".to_owned()),
        ],
        0..6,
    )
    .prop_map(|mut v| {
        v.insert(0, "C:".to_owned());
        v
    })
}

fn ip_strategy() -> impl Strategy<Value = (u32, u32)> {
    (any::<u32>(), 0u32..=32).prop_map(|(v, len)| {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        (v & mask, len)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn path_trie_agrees_with_naive_first_match(
        patterns in proptest::collection::vec(pattern_strategy(), 0..12),
        input in input_strategy(),
        write in any::<bool>(),
    ) {
        let op = if write { Operation::Write } else { Operation::Read };
        let idx = trie_of(&patterns);
        prop_assert_eq!(
            idx.lookup(&input, op, &PathVars::default()),
            naive_first(&patterns, &input, op)
        );
    }

    #[test]
    fn cidr_trie_agrees_with_naive_first_match(
        blocks in proptest::collection::vec(ip_strategy(), 0..16),
        addr in any::<u32>(),
    ) {
        let mut idx = NetIndex::default();
        let pats: Vec<NetworkPattern> = blocks
            .iter()
            .map(|(v, len)| NetworkPattern {
                to: NetworkDestination::Cidr(format!("{}/{len}", std::net::Ipv4Addr::from(*v))),
                ports: Vec::new(),
            })
            .collect();
        for (i, p) in pats.iter().enumerate() {
            idx.insert(&parse_destination(&p.to).unwrap(), net_term(i, u32::MAX, p));
        }
        let naive = blocks.iter().position(|(v, len)| {
            let mask = if *len == 0 { 0 } else { u32::MAX << (32 - len) };
            addr & mask == *v
        });
        let ip = IpAddr::V4(addr.into());
        prop_assert_eq!(idx.lookup(Some(ip), None, 1, Operation::Connect), naive);
    }

    #[test]
    fn domain_trie_agrees_with_naive_suffix_match(
        suffixes in proptest::collection::vec(proptest::sample::select(vec!["a.b", "b", "c.a.b", "x.y", "y"]), 0..8),
        host in proptest::sample::select(vec!["a.b", "c.a.b", "d.c.a.b", "zb", "y", "x.y", "q.x.y", "b.a"]),
    ) {
        let mut idx = NetIndex::default();
        for (i, s) in suffixes.iter().enumerate() {
            let p = NetworkPattern { to: NetworkDestination::Domain((*s).to_owned()), ports: Vec::new() };
            idx.insert(&parse_destination(&p.to).unwrap(), net_term(i, u32::MAX, &p));
        }
        let naive = suffixes.iter().position(|s| crate::scope::text::dns_within(host, s));
        prop_assert_eq!(idx.lookup(None, Some(host), 1, Operation::Connect), naive);
    }

    #[test]
    fn wild_match_never_panics_and_star_matches_everything(text in "[A-Z.]{0,12}") {
        prop_assert!(wild_match(&['*'], &text));
        let _ = wild_match(&['?', '*', 'A'], &text);
    }
}

#[test]
fn many_globstars_do_not_blow_up_on_a_deep_path() {
    // Trying every split of the path between the `**`s would never finish.
    let pattern = PathPattern::parse(&format!("{}ZZ", "**\\A\\".repeat(20)), false).unwrap();
    let index = trie_of(&[(pattern, u32::MAX)]);
    let mut comps = vec!["A".to_owned(); 300];
    let lookup = |c: &[String]| index.lookup(c, Operation::Read, &PathVars::default());
    assert_eq!(lookup(&comps), None);
    comps.push("ZZ".to_owned());
    assert_eq!(lookup(&comps), Some(0));
}

#[test]
fn ipv4_mapped_ipv6_cidr_normalises_and_matches_dual_stack() {
    let op = Operation::Connect;
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());

    // Valid IPv4-mapped IPv6 CIDRs normalise prefix by subtracting 96.
    let mapped_10 = parse_destination(&NetworkDestination::Cidr("::ffff:10.0.0.0/104".into()))
        .expect("valid mapped /104");
    assert_eq!(
        mapped_10,
        ParsedDest::Block {
            value: u128::from(0x0a00_0000u32),
            prefix: 8,
            v6: false,
        }
    );
    let mapped_all = parse_destination(&NetworkDestination::Cidr("::ffff:0.0.0.0/96".into()))
        .expect("valid mapped /96");
    assert_eq!(
        mapped_all,
        ParsedDest::Block {
            value: 0,
            prefix: 0,
            v6: false,
        }
    );

    // Rejects prefix < 96, host bits set, bad syntax, and > 128.
    for bad in [
        "::ffff:10.0.0.0/80",
        "::ffff:0.0.0.0/95",
        "::ffff:10.0.0.1/104",
        "::ffff:10.0.0.0/129",
        "not-a-cidr",
        "bad-ip/24",
        "10.0.0.0/bad",
    ] {
        assert!(
            parse_destination(&NetworkDestination::Cidr(bad.into())).is_err(),
            "{bad} must be rejected"
        );
    }

    // Inserting the normalised /104 into NetIndex matches both IPv4 and ::ffff: IPv4-mapped.
    let mut idx = NetIndex::default();
    let pat = NetworkPattern {
        to: NetworkDestination::Cidr("::ffff:10.0.0.0/104".into()),
        ports: Vec::new(),
    };
    idx.insert(&mapped_10, net_term(0, u32::MAX, &pat));
    assert_eq!(idx.lookup(ip("10.42.0.1"), None, 443, op), Some(0));
    assert_eq!(idx.lookup(ip("::ffff:10.42.0.1"), None, 443, op), Some(0));
    assert_eq!(idx.lookup(ip("11.0.0.1"), None, 443, op), None);
    assert_eq!(idx.lookup(ip("::ffff:11.0.0.1"), None, 443, op), None);

    // An IPv6 catch-all or prefix covering ::ffff:0:0/96 matches IPv4 and ::ffff: runtime addresses.
    let mut v6_idx = NetIndex::default();
    let v6_all = NetworkPattern {
        to: NetworkDestination::Cidr("::/0".into()),
        ports: Vec::new(),
    };
    v6_idx.insert(
        &parse_destination(&v6_all.to).unwrap(),
        net_term(0, u32::MAX, &v6_all),
    );
    assert_eq!(v6_idx.lookup(ip("10.1.2.3"), None, 80, op), Some(0));
    assert_eq!(v6_idx.lookup(ip("::ffff:10.1.2.3"), None, 80, op), Some(0));
    assert_eq!(v6_idx.lookup(ip("2001:db8::1"), None, 80, op), Some(0));

    // BitTrie::insert guards prefix > self.bits without panicking or inserting a bogus rule.
    let mut trie = BitTrie::new(32);
    trie.insert(u128::from(0x0a00_0000u32), 104, net_term(0, u32::MAX, &pat));
    let mut best = None;
    trie.lookup(u128::from(0x0a00_0001u32), op, 80, &mut best);
    assert_eq!(best, None);

    // split_addr maps IPv4-mapped IPv6 to its IPv4 value.
    assert_eq!(
        split_addr("::ffff:10.0.0.1".parse().unwrap()),
        (u128::from(0x0a00_0001u32), false)
    );
}
