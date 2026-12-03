//! `cargo xtask check-secrets`: repository secret and test-fixture hygiene (#227).
//!
//! Enforces two rules across every tracked and untracked-but-not-ignored file:
//!
//! 1. **No real-looking private keys outside `tests/fixtures/`.** Any PEM
//!    private-key block (`-----BEGIN ... PRIVATE KEY-----` or
//!    `-----BEGIN PGP PRIVATE KEY BLOCK-----`) with a substantial base64 body
//!    (at least [`REAL_KEY_MIN_BODY_CHARS`] base64 characters) outside a
//!    `tests/fixtures/` directory fails the check. Test keys should be
//!    generated at run time rather than committed.
//! 2. **Test key fixtures must be marked `TEST-ONLY`.** Any PEM private-key
//!    block inside a `tests/fixtures/` directory must carry an explicit
//!    `TEST-ONLY` marker (in its file name or contents) so synthetic fixtures
//!    are unambiguously distinguishable from real credentials.

use std::path::Path;

/// Minimum number of base64 body characters following a PEM private-key begin
/// header for a block to count as a real-looking private key rather than a
/// tiny redactor unit-test stub.
pub const REAL_KEY_MIN_BODY_CHARS: usize = 32;

/// Marker required on any private-key fixture stored under `tests/fixtures/`.
pub const TEST_ONLY_MARKER: &str = "TEST-ONLY";

const PEM_BEGIN_PREFIX: &str = "-----BEGIN ";
const PEM_END_PREFIX: &str = "-----END ";
const PEM_KEY_SUFFIX: &str = "PRIVATE KEY-----";
const PGP_KEY_SUFFIX: &str = "PGP PRIVATE KEY BLOCK-----";

/// Whether `path` (repository-relative, forward slashes) lives inside a
/// `tests/fixtures/` directory.
#[must_use]
pub fn is_test_fixture_path(path: &str) -> bool {
    path.starts_with("tests/fixtures/") || path.contains("/tests/fixtures/")
}

/// Scans `text` (from repository-relative `path`) for private-key policy
/// violations.
#[must_use]
pub fn scan_file(path: &str, text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let in_fixtures = is_test_fixture_path(path);
    let has_test_only = path.contains(TEST_ONLY_MARKER) || text.contains(TEST_ONLY_MARKER);

    let mut search_from = 0;
    while let Some(rel_begin) = text[search_from..].find(PEM_BEGIN_PREFIX) {
        let begin_idx = search_from + rel_begin;
        let line_end = text[begin_idx..]
            .find('\n')
            .map_or(text.len(), |off| begin_idx + off);
        let header_line = &text[begin_idx..line_end];

        // Find the closing `-----` of a private-key header on this line.
        let key_header_end = find_private_key_header_end(header_line);
        if let Some(rel_header_end) = key_header_end {
            let line_num = 1 + text[..begin_idx].bytes().filter(|&b| b == b'\n').count();
            let body_start = begin_idx + rel_header_end;
            let body_end = text[body_start..]
                .find(PEM_END_PREFIX)
                .map_or(text.len(), |off| body_start + off);
            let body = &text[body_start..body_end];
            let body_chars = count_base64_body_chars(body);

            if in_fixtures {
                if !has_test_only {
                    violations.push(format!(
                        "{path}:{line_num}: private-key fixture under tests/fixtures/ is missing a `{TEST_ONLY_MARKER}` marker (#227)"
                    ));
                }
            } else if body_chars >= REAL_KEY_MIN_BODY_CHARS {
                violations.push(format!(
                    "{path}:{line_num}: real-looking private key outside tests/fixtures/ (#227); generate test keys at run time or move fake fixtures under tests/fixtures/ with a `{TEST_ONLY_MARKER}` marker"
                ));
            }
            search_from = body_end;
        } else {
            search_from = begin_idx + PEM_BEGIN_PREFIX.len();
        }
    }
    violations
}

/// If `line` starts with a PEM private-key begin header, returns its byte
/// length.
fn find_private_key_header_end(line: &str) -> Option<usize> {
    for suffix in [PEM_KEY_SUFFIX, PGP_KEY_SUFFIX] {
        if let Some(pos) = line.find(suffix) {
            let label = &line[PEM_BEGIN_PREFIX.len()..pos];
            // Only uppercase ASCII letters, digits, spaces and hyphens appear
            // in real PEM type labels (e.g. `RSA `, `EC `, `ENCRYPTED `, ``).
            if label
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ' || b == b'-')
            {
                return Some(pos + suffix.len());
            }
        }
    }
    None
}

/// Counts contiguous base64 payload characters in `body`, ignoring whitespace
/// and escaped `\n`/`\r` sequences (so multi-line keys embedded in source
/// strings are counted accurately). Stops at quotes or comments that clearly
/// end a string literal.
fn count_base64_body_chars(body: &str) -> usize {
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && matches!(bytes.get(i + 1), Some(b'n' | b'r' | b't')) {
            i += 2;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            count += 1;
            i += 1;
            continue;
        }
        // Any non-base64 punctuation (such as `"`, `;`, `{`, `[`) ends the
        // encoded key body.
        break;
    }
    count
}

/// Checks every file in `files` (repository-relative paths) under `root`.
///
/// # Errors
///
/// Returns an error if a file cannot be read.
pub fn check(root: &Path, files: &[String]) -> Result<Vec<String>, String> {
    let mut violations = Vec::new();
    for path in files {
        let bytes =
            std::fs::read(root.join(path)).map_err(|e| format!("cannot read {path}: {e}"))?;
        // Scan UTF-8 text (lossy fallback ensures binary files containing
        // embedded ASCII PEM blocks are still caught).
        let text = String::from_utf8_lossy(&bytes);
        violations.extend(scan_file(path, &text));
    }
    Ok(violations)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem(kind: &str, body: &str) -> String {
        let begin = ["-----", "BEGIN ", kind, "-----"].concat();
        let end = ["-----", "END ", kind, "-----"].concat();
        format!("{begin}\n{body}\n{end}\n")
    }

    #[test]
    fn rejects_real_looking_private_keys_outside_fixtures() {
        let fake_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7test";
        let key = pem("RSA PRIVATE KEY", fake_body);
        let v = scan_file("crates/palisade-server/src/example.rs", &key);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(
            v[0].contains("real-looking private key outside tests/fixtures/"),
            "{v:?}"
        );

        let pkcs8 = pem("PRIVATE KEY", fake_body);
        assert_eq!(scan_file("docs/example.md", &pkcs8).len(), 1);
    }

    #[test]
    fn ignores_public_certificates_and_short_redactor_stubs() {
        let cert = pem(
            "CERTIFICATE",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtotallyPublicCertBody",
        );
        assert!(scan_file("crates/palisade-server/src/tls.rs", &cert).is_empty());

        // Tiny redactor unit-test stub (< 32 base64 chars).
        let stub = pem("PRIVATE KEY", "MIGHAgEAMBMG");
        assert!(scan_file("crates/palisade-server/src/redact.rs", &stub).is_empty());
    }

    #[test]
    fn requires_test_only_marker_on_key_fixtures() {
        let fake_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7test";
        let unmarked = pem("EC PRIVATE KEY", fake_body);
        let v = scan_file("crates/palisade-proto/tests/fixtures/key.pem", &unmarked);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].contains("TEST-ONLY"), "{v:?}");

        // Marked in content passes.
        let marked_content = format!("# TEST-ONLY synthetic key\n{unmarked}");
        assert!(
            scan_file(
                "crates/palisade-proto/tests/fixtures/key.pem",
                &marked_content
            )
            .is_empty()
        );

        // Marked in filename passes.
        assert!(
            scan_file(
                "crates/palisade-proto/tests/fixtures/TEST-ONLY-key.pem",
                &unmarked
            )
            .is_empty()
        );
    }

    #[test]
    fn this_repository_passes() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if !root.join(".git").exists() {
            return;
        }
        let (files, _) = crate::unsafe_code::repository_files(&root).unwrap();
        let violations = check(&root, &files).unwrap();
        assert!(violations.is_empty(), "{violations:#?}");
    }
}
