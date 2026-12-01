//! The exported event-log reader's and the discovery importers' fuzz
//! seeds (#73).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::path::Path;

use palisade_proto::eventlog::evtx::fixture;

/// Seeds for the `evtx_file` fuzz target: small exported event-log files.
///
/// ```sh
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/evtx_file" \
///     cargo test -p palisade-proto --test evtx -- --ignored write_evtx_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_evtx_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let pair = fixture::audit_pair(1, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
    std::fs::write(dir.join("seed-pair"), fixture::file(&pair)).unwrap();
    std::fs::write(dir.join("seed-one"), fixture::file(&pair[..1])).unwrap();
}

#[test]
fn the_seed_files_read() {
    let pair = fixture::audit_pair(1, 1_764_000_000, [0xab; 32], "C:\\t\\a.exe");
    let data = fixture::file(&pair);
    let n = palisade_proto::eventlog::evtx::open(&data, Default::default())
        .unwrap()
        .filter(Result::is_ok)
        .count();
    assert_eq!(n, 2);
}

/// Seeds for the `discovery_import` fuzz target: one byte picks the
/// importer (0 CSV, 1 osquery, 2 offline scan), then the upload.
///
/// ```sh
/// PALISADE_FUZZ_SEED_DIR="$PWD/fuzz/corpus/discovery_import" \
///     cargo test -p palisade-proto --test evtx -- --ignored write_discovery_fuzz_seeds
/// ```
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_discovery_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let sha = "ab".repeat(32);
    let seeds: [(u8, String); 4] = [
        (
            0,
            format!(
                "Timestamp,DeviceName,ActionType,FileName,FolderPath,SHA1,SHA256,PublisherName,PublisherTBSHash,AuthenticodeHash\r\n\
                 2026-11-24T03:15:22Z,HOST,AppControlCodeIntegrityPolicyAudited,a.exe,\"C:\\t\",{},{sha},\"P, Inc\",{sha},{sha}\r\n",
                "1".repeat(40)
            ),
        ),
        (
            1,
            format!(
                "{{\"hostIdentifier\":\"h\",\"unixTime\":1764000000,\"columns\":{{\"path\":\"C:\\\\a.exe\",\"sha256\":\"{sha}\",\"result\":\"trusted\",\"subject_name\":\"P\"}}}}\n\
                 {{\"snapshot\":[{{\"name\":\"App\",\"version\":\"1\"}}]}}"
            ),
        ),
        (
            1,
            format!("[{{\"path\":\"C:\\\\a.exe\",\"sha256\":\"{sha}\",\"pid\":\"4\"}}]"),
        ),
        (
            2,
            format!(
                "{{\"schema\":\"palisade.offline-scan.v1\",\"scanned_at\":\"2026-11-24T00:00:00Z\",\"device\":{{\"name\":\"LAB\"}},\"entries\":[{{\"path\":\"C:\\\\a.exe\",\"sha256\":\"{sha}\"}}]}}"
            ),
        ),
    ];
    for (i, (pick, body)) in seeds.iter().enumerate() {
        let mut bytes = vec![*pick];
        bytes.extend_from_slice(body.as_bytes());
        std::fs::write(dir.join(format!("seed-{i}")), bytes).unwrap();
    }
}

#[test]
fn the_discovery_seeds_import() {
    use palisade_proto::discovery::{Limits, csv, osquery, scan};
    let sha = "ab".repeat(32);
    let c = format!("Timestamp,ActionType,SHA256\n2026-11-24T03:15:22Z,Blocked,{sha}\n");
    assert_eq!(
        csv::import(c.as_bytes(), &csv::Profile::builtin(), Limits::DEFAULT)
            .unwrap()
            .items
            .len(),
        1
    );
    let o = format!("[{{\"path\":\"a.exe\",\"sha256\":\"{sha}\"}}]");
    assert_eq!(
        osquery::import(o.as_bytes(), None, Limits::DEFAULT)
            .unwrap()
            .items
            .len(),
        1
    );
    let s = format!(
        "{{\"schema\":\"palisade.offline-scan.v1\",\"scanned_at\":\"2026-11-24T00:00:00Z\",\"device\":{{\"name\":\"L\"}},\"entries\":[{{\"path\":\"a\",\"sha256\":\"{sha}\"}}]}}"
    );
    assert_eq!(
        scan::import(s.as_bytes(), Limits::DEFAULT)
            .unwrap()
            .outcome
            .items
            .len(),
        1
    );
}

#[test]
fn native_companions_keep_both_reported_tbs_hashes_without_creating_a_discovery_item() {
    use palisade_proto::discovery::{Limits, evtx};
    use palisade_proto::eventlog::evtx as reader;
    use palisade_proto::mapping::MappingSet;

    let bytes = include_bytes!("fixtures/native-import/ci-client.evtx");
    let records = reader::open(bytes, reader::Limits::DEFAULT)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(records.len(), 39);
    let record = &records
        .iter()
        .find(|r| r.record_id == 8)
        .unwrap()
        .decoded
        .record;
    assert_eq!(record.event_id, 3089);
    assert_eq!(
        record.activity_id.unwrap().to_string(),
        "6872164d-1cc2-0000-c756-7268c21cd801"
    );
    assert_eq!(record.fields.get("TotalSignatureCount").unwrap(), "1");
    assert_eq!(record.fields.get("Signature").unwrap(), "0");
    assert_eq!(
        record.fields.get("PublisherTBSHash").unwrap(),
        "F2B86C44144AAB38C9C3080496B43716EF9FF973"
    );
    assert_eq!(
        record.fields.get("IssuerTBSHash").unwrap(),
        "4843A82ED3B1F2BFBEE9671960E1940C942F688D"
    );

    let result = evtx::import(bytes, &MappingSet::builtin().unwrap(), Limits::DEFAULT).unwrap();
    assert!(result.items.is_empty());
    assert_eq!(result.skipped, 23); // 16 unmatched companions and seven general events.
    assert_eq!(result.rejected_total, 16);
    assert!(
        result
            .rejected
            .iter()
            .all(|r| r.reason.contains("no SHA-256"))
    );
}
