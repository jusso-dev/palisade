//! Shared fixture location for host and disposable guest integration tests.

pub fn fileid_fixture(relative: &str) -> Vec<u8> {
    let root = std::env::var_os("PALISADE_TEST_FILEID_FIXTURES").map_or_else(
        || {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../palisade-fileid/tests/fixtures")
        },
        std::path::PathBuf::from,
    );
    std::fs::read(root.join(relative)).unwrap()
}
