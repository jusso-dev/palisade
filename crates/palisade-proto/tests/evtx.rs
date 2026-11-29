//! The exported event-log reader's fuzz seeds (#73).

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
