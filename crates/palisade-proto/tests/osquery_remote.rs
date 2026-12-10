//! osquery remote TLS API payload fuzz seeds (#370).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::path::Path;

use palisade_proto::discovery::osquery_remote::{
    WireLimits, parse_distributed_write, parse_enroll, parse_logger, parse_node_key,
};

fn seeds() -> Vec<(u8, String)> {
    let sha = "ab".repeat(32);
    vec![
        (
            0,
            r#"{"enroll_secret":"tenant-secret-123456","host_identifier":"ws-1","host_details":{"system_info":{"uuid":"4c4c4544-0042-3510-8051-b4c04f4a3132","hardware_serial":"SN1","hostname":"ws-1"},"osquery_info":{"version":"5.12.1"},"os_version":{"platform":"windows"}}}"#.to_owned(),
        ),
        (1, r#"{"node_key":"0123456789abcdef"}"#.to_owned()),
        (
            2,
            format!(
                r#"{{"node_key":"k","queries":{{"q1":[{{"pid":"4","path":"C:\\a.exe","sha256":"{sha}"}}],"q2":""}},"statuses":{{"q1":0,"q2":1}},"messages":{{"q2":"no such table"}}}}"#
            ),
        ),
        (
            3,
            format!(
                r#"{{"node_key":"k","log_type":"result","data":[{{"name":"p","hostIdentifier":"h","unixTime":1764000000,"snapshot":[{{"path":"C:\\a.exe","sha256":"{sha}"}}]}},"{{\"name\":\"s\"}}"]}}"#
            ),
        ),
    ]
}

/// Writes the `osquery_remote` fuzz seeds into `$PALISADE_FUZZ_SEED_DIR`:
///
/// ```text
///     cargo test -p palisade-proto --test osquery_remote -- --ignored write_osquery_remote_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_osquery_remote_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for (i, (pick, body)) in seeds().iter().enumerate() {
        let mut bytes = vec![*pick];
        bytes.extend_from_slice(body.as_bytes());
        std::fs::write(dir.join(format!("seed-{i}")), bytes).unwrap();
    }
}

#[test]
fn the_osquery_remote_seeds_parse() {
    let l = WireLimits::DEFAULT;
    let s = seeds();
    assert!(
        parse_enroll(s[0].1.as_bytes(), &l)
            .unwrap()
            .hardware_uuid
            .is_some()
    );
    assert_eq!(
        parse_node_key(s[1].1.as_bytes(), &l).unwrap(),
        "0123456789abcdef"
    );
    assert_eq!(
        parse_distributed_write(s[2].1.as_bytes(), &l)
            .unwrap()
            .results
            .len(),
        2
    );
    assert_eq!(
        parse_logger(s[3].1.as_bytes(), &l).unwrap().records.len(),
        2
    );
}
