//! Pure, deterministic evaluation of ephemeral build trust (#168).

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::Timestamp;

use super::model::{
    EphemeralTrustEntry, EphemeralTrustPolicy, EphemeralTrustScope, EphemeralTrustSource,
    FileOrigin,
};

/// Canonical allow-reason string emitted in `devtrust.used` events.
pub const ALLOW_REASON_EPHEMERAL_BUILD_TRUST: &str = "ephemeral_build_trust";

/// Whether evaluation was triggered by process creation or DLL/image loading.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionKind {
    /// Executable process creation.
    #[default]
    ProcessExecute,
    /// Dynamic library or module image load (e.g. test runner loading a freshly built DLL).
    ImageLoad,
}

/// Pure facts supplied to [`evaluate_ephemeral_trust`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EphemeralTrustRequest {
    /// Lowercase SHA-256 hex digest of the file being executed or loaded.
    pub sha256: String,
    /// Optional Authenticode SHA-256 hex digest of the PE image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256: Option<String>,
    /// Path from which the file is being executed or loaded.
    pub path: String,
    /// Canonical SID of the executing user.
    pub user_sid: String,
    /// Local device identifier.
    pub device_id: String,
    /// Trusted UTC time from the agent clock.
    pub now: Timestamp,
    /// Provenance origin of the file being executed.
    #[serde(default)]
    pub origin: FileOrigin,
    /// Currently active developer-mode session ID, if developer mode is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_dev_mode_session_id: Option<String>,
    /// Active toolchain versions keyed by `builder_root_toolchain_id`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active_toolchain_versions: BTreeMap<String, String>,
    /// Process execution vs DLL/image load.
    #[serde(default)]
    pub execution_kind: ExecutionKind,
}

/// Specific reason ephemeral trust did not allow an execution or image load.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralTrustDenyReason {
    /// Origin is `fetched`, `internet`, `email`, or `removable`.
    BlockedOrigin(FileOrigin),
    /// Target path is outside `policy.output_locations` (e.g. copied to `%TEMP%`).
    OutsideOutputLocations,
    /// No candidate entry matched the file's SHA-256 or Authenticode SHA-256.
    NoMatchingEntry,
    /// Matching hash belonged to a different device (ephemeral trust is never cross-device).
    WrongDevice,
    /// Matching hash belonged to a different user under `user` scope.
    WrongUser,
    /// Matching entry had expired at `now`.
    Expired,
    /// `require_same_path` is enabled and the execution path differed from the entry path.
    PathMismatch,
    /// Entry's `toolchain_version` does not match the active toolchain version.
    ToolchainVersionMismatch,
    /// Required developer-mode session is absent or does not match the entry's session.
    DevModeSessionMismatch,
}

impl EphemeralTrustDenyReason {
    /// Priority used to report the most informative denial when multiple
    /// hash-matching candidates fail for different reasons.
    #[must_use]
    pub const fn specificity_rank(self) -> u8 {
        match self {
            Self::BlockedOrigin(_) => 90,
            Self::OutsideOutputLocations => 85,
            Self::DevModeSessionMismatch => 70,
            Self::ToolchainVersionMismatch => 60,
            Self::PathMismatch => 50,
            Self::Expired => 40,
            Self::WrongUser => 30,
            Self::WrongDevice => 20,
            Self::NoMatchingEntry => 10,
        }
    }
}

impl fmt::Display for EphemeralTrustDenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockedOrigin(origin) => {
                write!(f, "origin `{origin}` is disallowed for ephemeral trust")
            }
            Self::OutsideOutputLocations => {
                f.write_str("execution path is outside configured output_locations")
            }
            Self::NoMatchingEntry => {
                f.write_str("no ephemeral trust entry matched the file digest")
            }
            Self::WrongDevice => f.write_str("ephemeral trust entry belongs to a different device"),
            Self::WrongUser => f.write_str("ephemeral trust entry belongs to a different user"),
            Self::Expired => f.write_str("ephemeral trust entry has expired"),
            Self::PathMismatch => {
                f.write_str("execution path does not match the recorded build path")
            }
            Self::ToolchainVersionMismatch => {
                f.write_str("entry toolchain_version does not match the active toolchain version")
            }
            Self::DevModeSessionMismatch => {
                f.write_str("developer mode session is inactive or does not match entry session")
            }
        }
    }
}

/// Pure result of [`evaluate_ephemeral_trust`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EphemeralTrustDecision {
    /// Execution or image load is allowed by a valid ephemeral trust entry.
    Allow {
        /// Index of the winning entry inside the caller's `candidates` slice.
        matched_index: usize,
        /// Stable allow reason (`"ephemeral_build_trust"`).
        allow_reason: String,
        /// Matched entry source (`toolchain_built` or `self_authorised`).
        source: EphemeralTrustSource,
        /// Root toolchain identifier from the matched entry.
        builder_root_toolchain_id: String,
        /// Updated expiry timestamp to persist when `policy.sliding` extends the entry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sliding_new_expires_at: Option<Timestamp>,
    },
    /// Ephemeral trust did not allow the execution or image load.
    Deny {
        /// Most specific reason no candidate entry granted trust.
        reason: EphemeralTrustDenyReason,
    },
}

impl EphemeralTrustDecision {
    /// Returns `true` when the decision is [`Self::Allow`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Normalises a Windows or POSIX file path for case-insensitive comparison and
/// directory containment checks.
///
/// Rejects parent-directory traversal (`..`) by returning `None`.
#[must_use]
pub fn normalize_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unified = trimmed.replace('/', "\\");
    let is_unc = unified.starts_with("\\\\");
    let body = if is_unc {
        unified.trim_start_matches('\\')
    } else {
        unified.as_str()
    };
    let mut parts: Vec<String> = Vec::new();
    for segment in body.split('\\') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        parts.push(segment.to_ascii_lowercase());
    }
    if parts.is_empty() {
        return None;
    }
    if is_unc {
        Some(format!("\\\\{}", parts.join("\\")))
    } else if unified.starts_with('\\') {
        Some(format!("\\{}", parts.join("\\")))
    } else {
        Some(parts.join("\\"))
    }
}

/// Returns `true` when `path` is inside at least one directory in
/// `output_locations` (enforcing segment boundaries and rejecting `..`).
#[must_use]
pub fn is_path_in_output_locations(path: &str, output_locations: &[String]) -> bool {
    let Some(norm_path) = normalize_path(path) else {
        return false;
    };
    output_locations.iter().any(|loc| {
        let Some(norm_loc) = normalize_path(loc) else {
            return false;
        };
        if norm_path == norm_loc {
            return true;
        }
        norm_path
            .strip_prefix(norm_loc.as_str())
            .is_some_and(|rest| rest.starts_with('\\'))
    })
}

fn hashes_match(entry: &EphemeralTrustEntry, request: &EphemeralTrustRequest) -> bool {
    if !request.sha256.is_empty() && entry.sha256.eq_ignore_ascii_case(&request.sha256) {
        return true;
    }
    if let (Some(entry_auth), Some(req_auth)) = (
        entry.authenticode_sha256.as_deref(),
        request.authenticode_sha256.as_deref(),
    ) && !req_auth.is_empty()
        && entry_auth.eq_ignore_ascii_case(req_auth)
    {
        return true;
    }
    false
}

/// Evaluates whether an execution or image load is allowed by ephemeral build trust.
///
/// Enforces:
/// 1. Origin guard rejecting `fetched`, `internet`, `email`, and `removable`.
/// 2. Copy-containment inside `policy.output_locations`.
/// 3. Digest match on `sha256` or `authenticode_sha256`.
/// 4. Strict local-device binding (never cross-device) and `user` vs `device` scope.
/// 5. Unexpired TTL (`now < min(expires_at, max_expires_at)`).
/// 6. Optional exact-path check when `policy.require_same_path` is enabled.
/// 7. Active `toolchain_version` match for toolchain-built entries.
/// 8. Active `dev_mode_session_id` match when required by policy or entry binding.
#[must_use]
pub fn evaluate_ephemeral_trust(
    policy: &EphemeralTrustPolicy,
    request: &EphemeralTrustRequest,
    candidates: &[EphemeralTrustEntry],
) -> EphemeralTrustDecision {
    if request.origin.is_blocked_for_ephemeral_trust() {
        return EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::BlockedOrigin(request.origin),
        };
    }

    if !is_path_in_output_locations(&request.path, &policy.output_locations) {
        return EphemeralTrustDecision::Deny {
            reason: EphemeralTrustDenyReason::OutsideOutputLocations,
        };
    }

    let req_norm_path = normalize_path(&request.path);
    let mut best_deny = EphemeralTrustDenyReason::NoMatchingEntry;

    for (idx, entry) in candidates.iter().enumerate() {
        if !hashes_match(entry, request) {
            continue;
        }

        if entry.device_id != request.device_id {
            record_more_specific(&mut best_deny, EphemeralTrustDenyReason::WrongDevice);
            continue;
        }

        if policy.scope == EphemeralTrustScope::User
            && !entry.user_sid.eq_ignore_ascii_case(&request.user_sid)
        {
            record_more_specific(&mut best_deny, EphemeralTrustDenyReason::WrongUser);
            continue;
        }

        if entry.is_expired_at(request.now) {
            record_more_specific(&mut best_deny, EphemeralTrustDenyReason::Expired);
            continue;
        }

        if policy.require_same_path && normalize_path(&entry.path) != req_norm_path {
            record_more_specific(&mut best_deny, EphemeralTrustDenyReason::PathMismatch);
            continue;
        }

        if entry.source == EphemeralTrustSource::ToolchainBuilt
            && let Some(expected_version) = request
                .active_toolchain_versions
                .get(&entry.builder_root_toolchain_id)
            && entry.toolchain_version != *expected_version
        {
            record_more_specific(
                &mut best_deny,
                EphemeralTrustDenyReason::ToolchainVersionMismatch,
            );
            continue;
        }

        if policy.requires_dev_mode || entry.dev_mode_session_id.is_some() {
            let session_matches = match (
                entry.dev_mode_session_id.as_deref(),
                request.active_dev_mode_session_id.as_deref(),
            ) {
                (Some(entry_sess), Some(active_sess)) => entry_sess == active_sess,
                _ => false,
            };
            if !session_matches {
                record_more_specific(
                    &mut best_deny,
                    EphemeralTrustDenyReason::DevModeSessionMismatch,
                );
                continue;
            }
        }

        let sliding_new_expires_at =
            policy.compute_sliding_expiry(request.now, entry.expires_at, entry.max_expires_at);
        return EphemeralTrustDecision::Allow {
            matched_index: idx,
            allow_reason: ALLOW_REASON_EPHEMERAL_BUILD_TRUST.to_owned(),
            source: entry.source,
            builder_root_toolchain_id: entry.builder_root_toolchain_id.clone(),
            sliding_new_expires_at,
        };
    }

    EphemeralTrustDecision::Deny { reason: best_deny }
}

fn record_more_specific(best: &mut EphemeralTrustDenyReason, candidate: EphemeralTrustDenyReason) {
    if candidate.specificity_rank() > best.specificity_rank() {
        *best = candidate;
    }
}
