//! Integration tests and fuzz corpus seeds for `palisade_proto::syslog` (#207).

use std::path::Path;

use palisade_proto::events::{
    EventType, Host, HostId, Labels, Outcome, TenantId, Timestamp, Uuid7,
};
use palisade_proto::mapping::Envelope;
use palisade_proto::syslog::{CidrAllowlist, normalize_network_event, parse_syslog};

/// Writes seed inputs for `syslog_encode` (#198): an option byte, then a
/// hostile string.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/crates/palisade-proto/fuzz/corpus/syslog_encode" \
///     cargo test -p palisade-proto --test syslog -- --ignored write_syslog_encode_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_syslog_encode_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let seeds: [(&str, u8, &str); 6] = [
        ("plain-json", 0, "C:\\Windows\\notepad.exe"),
        ("crlf-cef", 2, "evil\r\n<13>1 forged - - - - x"),
        ("pipes-cef-3164", 3, "a|b=c\\d]e\"f"),
        ("tab-leef2", 4, "x\ty^z\u{85}\u{2028}"),
        ("leef1-caret", 28, "^^^\t\t"),
        ("kv-long", 70, "q \"=\\ "),
    ];
    for (name, bits, text) in seeds {
        let mut bytes = vec![bits];
        bytes.extend_from_slice(text.as_bytes());
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    }
}

/// Writes seed inputs for `syslog_parse`.
///
/// ```text
/// PALISADE_FUZZ_SEED_DIR="$PWD/crates/palisade-proto/fuzz/corpus/syslog_parse" \
///     cargo test -p palisade-proto --test syslog -- --ignored write_syslog_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_syslog_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, text: &str| {
        std::fs::write(dir.join(format!("seed-{name}")), text.as_bytes()).unwrap();
    };

    write(
        "rfc5424-cef",
        "<134>1 2026-11-30T11:55:00Z fw-01 edgewall 421 - [meta@32473 env=\"prod\"] CEF:0|Acme|EdgeWall|2.4|FW-100|Outbound Block|7|src=10.1.2.3 spt=54321 dst=198.51.100.7 dpt=443 proto=TCP act=block deviceDirection=1 dhost=bad.example.test\n",
    );
    write(
        "rfc3164-leef2",
        "<14>Nov 30 11:59:59 border-gw fw[99]: LEEF:2.0|Acme|Gateway|1.0|DENY_CONN|^|src=192.0.2.10^dst=203.0.113.5^dstPort=22^proto=tcp^action=deny",
    );
    write(
        "rfc3164-leef1",
        "<14>Nov  3 04:05:06 gw02 fw: LEEF:1.0|Acme|Gateway|1.0|ALLOW\tsrc=10.0.0.1\tdst=198.51.100.9\tdstPort=443\taction=allow",
    );
    write(
        "rfc5424-kv",
        "<134>1 2026-11-30T11:50:00+02:00 gw01 pktfilter - - - action=allow src_ip=10.0.0.5 dst_ip=198.51.100.20 dst_port=80 proto=tcp direction=outbound",
    );
    write(
        "rfc5424-regex",
        "<134>1 2026-11-30T11:55:00Z fw-01 edgefw - - - DENY TCP 10.50.1.8:51000 -> 198.51.100.9:443",
    );
    write(
        "rfc5424-custom-kv",
        "<134>1 2026-11-30T11:56:00Z proxy-01 proxy - - - src:10.0.0.5;dst:203.0.113.4;dpt:8443;proto:tcp;act:\"allow\"",
    );
    write("cidr-v6", "2001:db8::/32");
}

#[test]
fn syslog_round_trip_and_allowlist() {
    let now = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
    let msg = parse_syslog(
        b"<134>1 2026-11-30T11:55:00Z fw-01 netwall - - - CEF:0|Acme|NetWall|1.0|10|Deny|8|src=10.0.0.5 dst=198.51.100.8 dpt=4444 proto=tcp act=deny",
        now,
    )
    .unwrap();
    let mut b = [1u8; 16];
    b[6] = 0x70;
    b[8] = 0x80;
    let id = Uuid7::from_bytes(b).unwrap();
    let env = Envelope {
        event_id: id,
        tenant_id: TenantId(id),
        host: Host {
            id: HostId(id),
            name: None,
            fqdn: None,
            domain: None,
            os: None,
            os_build: None,
            arch: None,
            agent_version: None,
            ips: Default::default(),
            groups: Default::default(),
        },
        seq: 0,
        prev_hash: None,
        clock_synced: true,
        ts_agent_monotonic: None,
        clock_skew_ms: None,
        labels: Labels::default(),
    };
    let ev = normalize_network_event(&msg, &env, now).unwrap();
    assert_eq!(ev.event_type, EventType::NetworkHostDecision);
    assert_eq!(ev.outcome, Outcome::Blocked);
    let allow = CidrAllowlist::from_strs(["10.0.0.0/8"]).unwrap();
    assert!(allow.is_allowed("10.1.2.3".parse().unwrap()));
}
