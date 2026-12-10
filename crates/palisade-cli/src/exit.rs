//! The documented, stable exit codes of `pal` (#189).
//!
//! Scripts depend on these numbers, so a code never changes meaning. The
//! table is repeated in the crate README, and a test keeps the two in step.

use std::process::ExitCode;

/// Success.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved by the documented table (#189); no command returns it yet"
    )
)]
pub const SUCCESS: u8 = 0;
/// Any error without a more specific code.
pub const GENERIC: u8 = 1;
/// Invalid command-line usage, or a confirmation refused in non-interactive mode.
pub const USAGE: u8 = 2;
/// Not authenticated (no token, or the server rejected it).
pub const AUTH: u8 = 3;
/// Authenticated, but the permission is missing.
pub const FORBIDDEN: u8 = 4;
/// The resource does not exist.
pub const NOT_FOUND: u8 = 5;
/// A conflict or failed precondition (stale revision, ETag mismatch).
pub const CONFLICT: u8 = 6;
/// Still rate-limited after the retries.
pub const RATE_LIMITED: u8 = 7;
/// The input failed validation (locally or on the server).
pub const VALIDATION: u8 = 8;
/// `pal policy lint` found errors.
pub const LINT_ERRORS: u8 = 10;
/// `pal policy lint --fail-on warning` found warnings.
pub const LINT_WARNINGS: u8 = 11;
/// Policy tests failed.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved by the documented table (#189); no command returns it yet"
    )
)]
pub const TESTS_FAILED: u8 = 12;
/// A plan has changes (with `--detailed-exitcode`).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved by the documented table (#189); no command returns it yet"
    )
)]
pub const PLAN_CHANGES: u8 = 13;
/// The simulated impact is over the threshold.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved by the documented table (#189); no command returns it yet"
    )
)]
pub const SIMULATION_THRESHOLD: u8 = 14;
/// The server failed (HTTP 5xx).
pub const SERVER_ERROR: u8 = 20;

/// Every code with its meaning, in the order the README documents them.
#[cfg(test)]
pub const TABLE: &[(u8, &str)] = &[
    (SUCCESS, "success"),
    (GENERIC, "generic error"),
    (USAGE, "usage error"),
    (AUTH, "auth error"),
    (FORBIDDEN, "forbidden"),
    (NOT_FOUND, "not found"),
    (CONFLICT, "conflict/precondition"),
    (RATE_LIMITED, "rate-limited (after retries)"),
    (VALIDATION, "validation failed"),
    (LINT_ERRORS, "lint errors"),
    (LINT_WARNINGS, "lint warnings with `--fail-on warning`"),
    (TESTS_FAILED, "tests failed"),
    (
        PLAN_CHANGES,
        "plan has changes (with `--detailed-exitcode`)",
    ),
    (SIMULATION_THRESHOLD, "simulation impact over threshold"),
    (SERVER_ERROR, "server error"),
];

/// The exit code for a failed HTTP status.
pub const fn for_status(status: u16) -> u8 {
    match status {
        401 => AUTH,
        403 => FORBIDDEN,
        404 | 410 => NOT_FOUND,
        409 | 412 | 428 => CONFLICT,
        429 => RATE_LIMITED,
        400 | 422 => VALIDATION,
        500..=599 => SERVER_ERROR,
        _ => GENERIC,
    }
}

/// `code` as a process exit code.
pub fn code(code: u8) -> ExitCode {
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_to_the_documented_codes() {
        for (status, want) in [
            (400, VALIDATION),
            (401, AUTH),
            (403, FORBIDDEN),
            (404, NOT_FOUND),
            (409, CONFLICT),
            (412, CONFLICT),
            (422, VALIDATION),
            (429, RATE_LIMITED),
            (500, SERVER_ERROR),
            (503, SERVER_ERROR),
            (418, GENERIC),
        ] {
            assert_eq!(for_status(status), want, "{status}");
        }
    }

    #[test]
    fn readme_documents_every_exit_code() {
        let readme = include_str!("../README.md");
        for (code, meaning) in TABLE {
            let row = format!("| {code} | {meaning} |");
            assert!(readme.contains(&row), "README is missing `{row}`");
        }
    }
}
