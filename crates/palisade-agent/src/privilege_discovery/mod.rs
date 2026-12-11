//! Admin-rights discovery, privilege monitoring, and local-admin inventory (#160).
//!
//! Before removing standing local administrator rights (#161), operators need
//! visibility into what currently requires elevated privileges on endpoints.
//! This module implements the three endpoint-side pillars:
//!
//! - [`collector`]: **Privilege discovery mode** — passively collects every
//!   interactive process launched with an administrative or elevated token
//!   (`privilege.process_admin_token`), elevated OS components, and UAC prompts
//!   / local-admin credential uses (`privilege.uac_prompt`), with command-line
//!   secret redaction, noise exclusions, rate limiting, and bounded local
//!   deduplication into batch upload payloads.
//! - [`monitor`]: **Privilege monitoring** — records file, registry, service,
//!   driver, and sensitive-privilege operations by elevated or admin processes
//!   that would fail under a standard user's filtered token, supporting `off`,
//!   `summary`, `unique`, and `all` collection modes with per-process record
//!   caps and minimum-rights remediation analysis.
//! - [`inventory`]: **Local-admin and privileged-group inventory** — snapshots
//!   members of `Administrators` and other privileged local groups (resolving
//!   nested directory groups when online), classifies built-in, domain, local,
//!   cloud, well-known, and orphaned SIDs, detects group membership changes
//!   from Security audit events (4728/4729/4732/4733/4756/4757) or periodic
//!   polls, and produces pre-removal backup snapshot reports.

#![forbid(unsafe_code)]

pub mod collector;
pub mod inventory;
pub mod monitor;
#[cfg(test)]
mod tests;

use std::fmt;

use palisade_proto::comms::health::privacy::health_redactor;
use serde::{Deserialize, Serialize};

pub use collector::{
    AggregatedProcessRecord, DEFAULT_UPLOAD_INTERVAL_MINUTES, DiscoveryCollector, DiscoveryConfig,
    DiscoveryConfigError, DiscoveryUploadBatch, ElevationSource, IntegrityLevel,
    MAX_DISCOVERY_WINDOW_DAYS, MIN_UPLOAD_INTERVAL_MINUTES, NoiseExclusion,
    ProcessTokenObservation, RequestedExecutionLevel, SessionType, StandardProcessSummary,
    TokenElevationType, UacPromptKind, UacPromptObservation, UacPromptOutcome, UacPromptRecord,
    detect_os_component, normalize_cmdline, redact_cmdline,
};
pub use inventory::{
    BuiltinAdminPosture, DEFAULT_INVENTORY_GROUPS, DomainGroupResolver, GroupChangeKind,
    GroupMemberEntry, GroupMembershipChangeEvent, HostAdminInventorySnapshot, InventoryConfig,
    InventoryGroupSpec, MemberClassification, MembershipSource, NoDomainResolver,
    PreRemovalBackupReport, PrivilegedGroupSnapshot, SecurityGroupEvent, collect_host_inventory,
    diff_snapshots, from_security_event,
};
pub use monitor::{
    AccessCheckEvaluator, DEFAULT_MAX_RECORDS_PER_PROCESS, DEFAULT_RETENTION_DAYS,
    DefaultHeuristicAccessChecker, MinimumRightsAnalysis, MinimumRightsRemediation,
    MonitorActivityEvent, OperationCategory, PrivilegeMonitor, PrivilegeMonitoringConfig,
    PrivilegeMonitoringMode, PrivilegedOperationKind, ProcessMonitorReport, RawOperation,
    SensitivePrivilege, UniqueOperationEntry,
};

/// Canonical event type for an interactive process started with an admin token.
pub const EVENT_PROCESS_ADMIN_TOKEN: &str = "privilege.process_admin_token";
/// Canonical event type for an observed UAC prompt or elevation request.
pub const EVENT_UAC_PROMPT: &str = "privilege.uac_prompt";
/// Canonical event type for a privileged operation recorded by monitoring.
pub const EVENT_MONITOR_ACTIVITY: &str = "privilege.monitor.activity";
/// Canonical event type for a local privileged-group membership change.
pub const EVENT_GROUP_MEMBERSHIP_CHANGED: &str = "privilege.group_membership_changed";

/// Maximum parent-chain depth captured for discovered processes.
pub const MAX_PARENT_CHAIN_DEPTH: usize = 3;

/// Identity metadata for an executable or OS component image.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageIdentity {
    /// Full file path on disk (normalised or as observed).
    pub path: String,
    /// Lowercase hex SHA-256 digest of the file, when computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified Authenticode publisher / signer CN, when signed and trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE version-resource `ProductName`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// PE version-resource `FileVersion`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// PE version-resource `OriginalFileName`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Coarse file type (`exe`, `msi`, `dll`, `script`, `cpl`, `msc`, `other`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<String>,
}

impl ImageIdentity {
    /// Returns the base filename derived from `original_filename` or `path`.
    #[must_use]
    pub fn file_name(&self) -> &str {
        if let Some(orig) = self
            .original_filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return orig;
        }
        self.path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.path)
    }

    /// Stable canonical key used to aggregate launches of the same binary.
    #[must_use]
    pub fn canonical_identity_key(&self) -> String {
        if let Some(hash) = self
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            format!("sha256:{}", hash.to_ascii_lowercase())
        } else {
            format!("path:{}", self.path.replace('/', "\\").to_ascii_lowercase())
        }
    }
}

/// One ancestor entry in a discovered process's parent chain (up to 3 levels).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParentProcessRef {
    /// Process identifier of the ancestor.
    pub pid: u32,
    /// Image path of the ancestor.
    pub path: String,
    /// Lowercase SHA-256 digest of the ancestor image, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified publisher of the ancestor image, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// Scrubs credentials, tokens, and private keys from a command line using
/// the shared Palisade E18 redaction rules before local aggregation or upload.
pub(crate) fn scrub_secret_text(raw: &str) -> String {
    let base = match health_redactor() {
        Ok(r) => r.redact(raw),
        Err(_) => "<redacted>".to_owned(),
    };
    scrub_extra_cli_flags(&base)
}

/// Additional command-line secret scrubbing for common elevation/installer flags
/// (`-p`, `--pass`, `--secret`, `--token`, `--apikey`, `ADMINPASS=`, etc.)
/// that may use space-separated values or Windows `/flag:value` syntax.
fn scrub_extra_cli_flags(input: &str) -> String {
    const MARKER: &str = palisade_policy::trace::privacy::REDACTED;
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(tokens.len());
    let mut redact_next = false;

    for tok in tokens {
        if redact_next {
            out.push(MARKER.to_owned());
            redact_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if is_flag_expecting_secret_value(&lower) {
            out.push(tok.to_owned());
            redact_next = true;
            continue;
        }
        if let Some(k) = split_inline_secret_arg(tok) {
            out.push(format!("{k}{MARKER}"));
            continue;
        }
        out.push(tok.to_owned());
    }
    out.join(" ")
}

fn is_flag_expecting_secret_value(lower: &str) -> bool {
    matches!(
        lower,
        "-p" | "/p"
            | "--pass"
            | "--password"
            | "-password"
            | "/password"
            | "--passwd"
            | "--secret"
            | "-secret"
            | "--token"
            | "-token"
            | "--api-key"
            | "--apikey"
            | "--access-token"
            | "--client-secret"
            | "--bearer"
    )
}

fn split_inline_secret_arg(tok: &str) -> Option<&str> {
    let sep_idx = tok.find(['=', ':'])?;
    // Ignore Windows drive paths like `C:\...` or URLs like `https://...`
    if sep_idx <= 1 {
        return None;
    }
    let key = &tok[..sep_idx];
    if key.contains(['\\', '/']) && !key.starts_with('/') {
        return None;
    }
    let key_clean = key.trim_start_matches(['-', '/']).to_ascii_lowercase();
    if key_clean.ends_with("file") || key_clean.ends_with("path") {
        return None;
    }
    let is_secret_key = [
        "pass",
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "client_secret",
        "client-secret",
        "authkey",
        "credential",
        "regcode",
    ]
    .iter()
    .any(|needle| key_clean.contains(needle));

    if is_secret_key && sep_idx + 1 < tok.len() {
        Some(&tok[..=sep_idx])
    } else {
        None
    }
}

/// Simple display error helper for module operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryError(pub String);

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DiscoveryError {}
