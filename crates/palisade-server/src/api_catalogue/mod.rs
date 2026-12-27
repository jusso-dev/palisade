//! REST API resource coverage, endpoint catalogue, destructive confirmation
//! guard, high-severity sensitive audit helpers, and gap-closing management
//! endpoints (#186).
//!
//! This module provides:
//! - [`inventory`]: Canonical 12-family endpoint catalogue cross-validated
//!   against [`crate::mgmt::routes::ROUTE_SPECS`] and
//!   [`crate::mgmt::rbac::lookup_permission`], console action to OpenAPI
//!   `operationId` mappings, and deterministic Markdown matrix rendering.
//! - [`confirm`]: Destructive-action confirmation guard (`Prefer: confirm` or
//!   `?confirm=true`) and high-severity audit helpers for sensitive endpoints.
//! - [`routes`]: Tenant-isolated REST endpoints closing the remaining resource
//!   catalogue gaps (hashes, inventory search, certificates, publishers,
//!   categories, scheduled tasks, typed settings, imports, signed bundle
//!   exports, SCIM 2.0 list endpoints, and live coverage introspection).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::BTreeMap;
use std::sync::PoisonError;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod confirm;
pub mod inventory;
pub mod routes;

#[cfg(test)]
mod tests;

/// Maximum number of SHA-256 hashes allowed in a single query or batch call.
pub const MAX_HASH_BATCH: usize = 1_000;

/// Maximum page size returned by inventory search.
pub const MAX_INVENTORY_LIMIT: usize = 200;

/// Default page size returned by inventory search.
pub const DEFAULT_INVENTORY_LIMIT: usize = 50;

/// Supported typed server settings sections for `/api/v1/settings/{section}`.
pub const SETTINGS_SECTIONS: &[&str] = &["smtp", "auth", "password_policy", "retention", "proxy"];

/// Errors returned by [`ApiCatalogueStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    /// Target resource was not found in the acting tenant.
    NotFound(String),
    /// Request input failed validation.
    Validation(String),
    /// Resource conflicted with an existing tenant record (e.g. duplicate slug).
    Conflict(String),
}

/// Hash list bucket (`allow` or `block`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HashListKind {
    /// Explicitly allowed file hash.
    Allow,
    /// Explicitly blocked file hash.
    Block,
}

impl HashListKind {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Trust state applied to observed certificates, publishers, and inventory files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    /// Explicitly trusted by policy.
    Trusted,
    /// Explicitly blocked by policy.
    Blocked,
    /// Explicitly marked untrusted.
    Untrusted,
    /// Observed without an explicit override.
    Neutral,
}

impl TrustState {
    /// Parses a case-insensitive trust state string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trusted" => Some(Self::Trusted),
            "blocked" => Some(Self::Blocked),
            "untrusted" => Some(Self::Untrusted),
            "neutral" => Some(Self::Neutral),
            _ => None,
        }
    }

    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Blocked => "blocked",
            Self::Untrusted => "untrusted",
            Self::Neutral => "neutral",
        }
    }
}

/// Entry in a tenant's allow or block SHA-256 hash list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HashListEntry {
    /// Normalized lowercase 64-character SHA-256 hex digest.
    pub sha256: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Target list (`allow` or `block`).
    pub list: HashListKind,
    /// Optional operator note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Principal who last updated this hash entry.
    pub updated_by: String,
    /// RFC 3339 UTC timestamp of last update.
    pub updated_at: String,
}

/// Single result returned by `POST /api/v1/hashes/query`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HashQueryResult {
    /// Normalized lowercase 64-character SHA-256 hex digest.
    pub sha256: String,
    /// Effective status (`allow`, `block`, or `unknown`).
    pub status: String,
    /// Matching list when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<HashListKind>,
    /// Optional operator note when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// RFC 3339 UTC timestamp when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

/// Observed fleet file inventory record searchable via `GET /api/v1/inventory/search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InventoryFileRecord {
    /// Stable record UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Base file name.
    pub file_name: String,
    /// Normalised observed file path.
    pub path: String,
    /// Lowercase SHA-256 digest.
    pub sha256: String,
    /// Signing publisher display name, if signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Number of endpoints reporting this file.
    pub computer_count: u64,
    /// First-seen RFC 3339 timestamp.
    pub first_seen: String,
    /// Last-seen RFC 3339 timestamp.
    pub last_seen: String,
    /// Current effective trust state.
    pub trust_state: TrustState,
}

/// Observed signing certificate record managed via `/api/v1/certificates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CertificateRecord {
    /// Stable certificate UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// SHA-256 thumbprint of the DER certificate.
    pub thumbprint: String,
    /// Subject distinguished name.
    pub subject: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// RFC 3339 validity start.
    pub not_before: String,
    /// RFC 3339 validity end.
    pub not_after: String,
    /// Current trust state.
    pub trust_state: TrustState,
    /// Optional operator reason for trust state change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Principal who last modified the trust state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Last update RFC 3339 timestamp.
    pub updated_at: String,
    /// Monotonic revision counter.
    pub revision: i64,
}

/// Observed software publisher record managed via `/api/v1/publishers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublisherRecord {
    /// Stable publisher UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Publisher display name.
    pub name: String,
    /// Primary certificate thumbprint.
    pub thumbprint: String,
    /// Count of distinct observed products signed by this publisher.
    pub product_count: u64,
    /// Current trust state.
    pub trust_state: TrustState,
    /// Optional operator reason for trust state change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Principal who last modified the trust state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Last update RFC 3339 timestamp.
    pub updated_at: String,
    /// Monotonic revision counter.
    pub revision: i64,
}

/// Policy and rule category managed via `/api/v1/categories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CategoryRecord {
    /// Stable category UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Human-readable display name.
    pub name: String,
    /// Unique per-tenant lowercase slug.
    pub slug: String,
    /// Short description.
    pub description: String,
    /// Optional hex colour tag for console presentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub colour: Option<String>,
    /// Optional parent category ID within the same tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Principal who created the category.
    pub created_by: String,
    /// Creation RFC 3339 timestamp.
    pub created_at: String,
    /// Last update RFC 3339 timestamp.
    pub updated_at: String,
    /// Monotonic revision counter.
    pub revision: i64,
}

/// Operational scheduled task type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledTaskKind {
    /// Fleet baseline rescan across target groups.
    BaselineRescan,
    /// Fleet file inventory sweep.
    InventorySweep,
    /// Policy bundle synchronisation check.
    PolicySync,
    /// Audit log archival verification.
    AuditArchive,
    /// Endpoint compliance posture probe.
    ComplianceProbe,
    /// Custom administrative operational task.
    Custom,
}

/// Current execution status of a scheduled task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledTaskStatus {
    /// Scheduled and waiting for next trigger.
    Idle,
    /// Currently executing.
    Running,
    /// Last run was aborted by an operator.
    Aborted,
    /// Last run completed successfully.
    Completed,
}

/// Recurring or on-demand operational task managed via `/api/v1/scheduled-tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduledTask {
    /// Stable task UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Task display name.
    pub name: String,
    /// Task classification.
    pub task_type: ScheduledTaskKind,
    /// Standard 5-field cron schedule expression.
    pub schedule_cron: String,
    /// Target computer group IDs (empty means all tenant groups).
    pub target_group_ids: Vec<String>,
    /// Whether scheduled triggers are active.
    pub enabled: bool,
    /// Current runtime status.
    pub status: ScheduledTaskStatus,
    /// Timestamp of most recent execution trigger.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    /// Identifier of most recent execution run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run_id: Option<String>,
    /// Reason captured when last aborted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<String>,
    /// Total number of triggered runs.
    pub run_count: u64,
    /// Principal who created the task.
    pub created_by: String,
    /// Creation RFC 3339 timestamp.
    pub created_at: String,
    /// Last update RFC 3339 timestamp.
    pub updated_at: String,
}

/// Typed SMTP outbound mail settings (`/api/v1/settings/smtp`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmtpSettings {
    /// Whether SMTP delivery is enabled.
    pub enabled: bool,
    /// SMTP relay host name.
    pub host: String,
    /// SMTP port (typically 587 or 465).
    pub port: u16,
    /// Envelope sender address.
    pub from_address: String,
    /// Require STARTTLS before authentication.
    pub use_starttls: bool,
    /// Optional SMTP username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Secret reference identifier (never stores plaintext passwords).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// Connection timeout in seconds.
    pub timeout_secs: u32,
}

impl Default for SmtpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            host: "smtp.internal.example".to_owned(),
            port: 587,
            from_address: "palisade@internal.example".to_owned(),
            use_starttls: true,
            username: None,
            secret_ref: None,
            timeout_secs: 15,
        }
    }
}

/// Typed authentication and session settings (`/api/v1/settings/auth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    /// Require MFA for console sign-in.
    pub mfa_required: bool,
    /// Idle session expiry in minutes.
    pub session_idle_timeout_mins: u32,
    /// Maximum absolute session lifetime in hours.
    pub session_max_lifetime_hours: u32,
    /// Enabled primary authentication methods (`local`, `oidc`, `saml`, `ldap`).
    pub allowed_methods: Vec<String>,
    /// Step-up authentication freshness window in seconds.
    pub step_up_window_secs: u32,
    /// Failed login attempts before temporary lockout.
    pub lockout_threshold: u32,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            mfa_required: true,
            session_idle_timeout_mins: 30,
            session_max_lifetime_hours: 12,
            allowed_methods: vec!["local".to_owned(), "oidc".to_owned()],
            step_up_window_secs: 300,
            lockout_threshold: 5,
        }
    }
}

/// Typed password policy settings (`/api/v1/settings/password_policy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicySettings {
    /// Minimum required passphrase length (`>= 12`).
    pub min_length: u32,
    /// Require at least one uppercase letter.
    pub require_uppercase: bool,
    /// Require at least one lowercase letter.
    pub require_lowercase: bool,
    /// Require at least one decimal digit.
    pub require_digit: bool,
    /// Require at least one symbol character.
    pub require_symbol: bool,
    /// Number of prior password hashes remembered to block reuse.
    pub history_depth: u32,
    /// Optional password rotation age in days (`0` disables expiry).
    pub max_age_days: u32,
}

impl Default for PasswordPolicySettings {
    fn default() -> Self {
        Self {
            min_length: 14,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_symbol: false,
            history_depth: 5,
            max_age_days: 0,
        }
    }
}

/// Typed data retention settings (`/api/v1/settings/retention`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionSettings {
    /// Execution event retention period in days. The same setting as the
    /// tenant's `retention_days_events`.
    pub events_days: u32,
    /// Admin audit log retention period in days.
    pub audit_days: u32,
    /// Approval workflow history retention period in days.
    pub approvals_days: u32,
    /// Fleet file inventory retention period in days.
    pub inventory_days: u32,
    /// Preserve archived audit segments in immutable storage.
    pub immutable_archive: bool,
}

impl Default for RetentionSettings {
    fn default() -> Self {
        Self {
            events_days: 400,
            audit_days: 365,
            approvals_days: 365,
            inventory_days: 180,
            immutable_archive: true,
        }
    }
}

/// Typed outbound HTTP proxy settings (`/api/v1/settings/proxy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxySettings {
    /// Whether outbound requests route through an HTTP/HTTPS proxy.
    pub enabled: bool,
    /// Optional HTTPS proxy endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_proxy_url: Option<String>,
    /// Hosts or CIDRs bypassing the proxy.
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// Enforce TLS certificate verification on proxied connections.
    pub verify_tls: bool,
    /// Proxy connection timeout in seconds.
    pub connect_timeout_secs: u32,
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            https_proxy_url: None,
            no_proxy: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
            verify_tls: true,
            connect_timeout_secs: 15,
        }
    }
}

/// Typed server settings container across all five settings sections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServerSettingsBundle {
    /// Outbound SMTP configuration.
    pub smtp: SmtpSettings,
    /// Authentication and session policy.
    pub auth: AuthSettings,
    /// Local account password policy.
    pub password_policy: PasswordPolicySettings,
    /// Data retention policy.
    pub retention: RetentionSettings,
    /// Outbound proxy configuration.
    pub proxy: ProxySettings,
    /// Revision counter per settings section.
    pub revisions: BTreeMap<String, i64>,
    /// Last updated RFC 3339 timestamp per settings section.
    pub updated_at: BTreeMap<String, String>,
}

impl Default for ServerSettingsBundle {
    fn default() -> Self {
        let mut revisions = BTreeMap::new();
        for section in SETTINGS_SECTIONS {
            revisions.insert((*section).to_owned(), 1);
        }
        Self {
            smtp: SmtpSettings::default(),
            auth: AuthSettings::default(),
            password_policy: PasswordPolicySettings::default(),
            retention: RetentionSettings::default(),
            proxy: ProxySettings::default(),
            revisions,
            updated_at: BTreeMap::new(),
        }
    }
}

/// Supported policy and rule import formats for `/api/v1/imports`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    /// Native Palisade JSON bundle.
    PalisadeJson,
    /// OS-native code integrity XML policy.
    OsNativeXml,
    /// OS-native legacy rule-collection XML policy.
    OsLegacyXml,
    /// CSV SHA-256 hash list.
    CsvHashes,
    /// YAML rule definitions.
    YamlRules,
}

impl ImportFormat {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PalisadeJson => "palisade_json",
            Self::OsNativeXml => "os_native_xml",
            Self::OsLegacyXml => "os_legacy_xml",
            Self::CsvHashes => "csv_hashes",
            Self::YamlRules => "yaml_rules",
        }
    }
}

/// Execution mode for a policy or hash import job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportMode {
    /// Validate and report fidelity without mutating tenant state.
    DryRun,
    /// Merge imported items into existing tenant state.
    Merge,
    /// Replace existing tenant state for imported collections.
    Replace,
}

impl ImportMode {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::Merge => "merge",
            Self::Replace => "replace",
        }
    }
}

/// Outcome status of a recorded import operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportStatus {
    /// Dry-run validation completed without modifying state.
    DryRunComplete,
    /// Import applied to tenant state.
    Completed,
    /// Import failed validation.
    Failed,
}

/// Conversion fidelity report generated for every `/api/v1/imports` call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportFidelityReport {
    /// Total parsed source items.
    pub total_items: usize,
    /// Items imported cleanly (or eligible in `dry_run`).
    pub imported_items: usize,
    /// Items skipped (e.g. duplicates or unsupported records).
    pub skipped_items: usize,
    /// Items converted with semantic narrowing or approximation.
    pub lossy_items: usize,
    /// Overall fidelity score from `0.0` to `100.0`.
    pub fidelity_score_pct: f64,
    /// Human-readable diagnostic warnings.
    pub warnings: Vec<String>,
    /// Source constructs that could not be mapped verbatim.
    pub unmapped_constructs: Vec<String>,
}

/// Persisted import operation record returned by `POST /api/v1/imports` and
/// `GET /api/v1/imports/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ImportRecord {
    /// Stable import UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Source format.
    pub format: ImportFormat,
    /// Execution mode.
    pub mode: ImportMode,
    /// Execution status.
    pub status: ImportStatus,
    /// Source file or bundle label.
    pub source_name: String,
    /// SHA-256 digest of the submitted import payload.
    pub source_digest: String,
    /// Conversion fidelity report.
    pub fidelity: ImportFidelityReport,
    /// Principal who initiated the import.
    pub created_by: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// Detached signature metadata returned by `POST /api/v1/exports/bundles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BundleSignature {
    /// Signature algorithm identifier (`Ed25519`).
    pub algorithm: String,
    /// Short key fingerprint (`sha256` prefix of public key).
    pub key_id: String,
    /// Base64url-encoded 32-byte Ed25519 public key.
    pub public_key_b64: String,
    /// Base64url-encoded 64-byte Ed25519 signature over `content_digest`.
    pub signature_b64: String,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct TenantCatalogueBucket {
    hashes: BTreeMap<String, HashListEntry>,
    inventory: BTreeMap<String, InventoryFileRecord>,
    certificates: BTreeMap<String, CertificateRecord>,
    publishers: BTreeMap<String, PublisherRecord>,
    categories: BTreeMap<String, CategoryRecord>,
    scheduled_tasks: BTreeMap<String, ScheduledTask>,
    settings: ServerSettingsBundle,
    imports: BTreeMap<String, ImportRecord>,
}

struct BundleSigner {
    key_pair: Ed25519KeyPair,
    key_id: String,
    public_key_b64: String,
}

impl std::fmt::Debug for BundleSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleSigner")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl BundleSigner {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let key_pair = Ed25519KeyPair::generate_pkcs8(&rng)
            .ok()
            .and_then(|doc| Ed25519KeyPair::from_pkcs8(doc.as_ref()).ok())
            .or_else(|| Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).ok());
        // `from_seed_unchecked` on a 32-byte slice only fails if length != 32.
        let key_pair = match key_pair {
            Some(kp) => kp,
            None => unreachable!("32-byte Ed25519 seed is always accepted by ring"),
        };
        let pub_bytes = key_pair.public_key().as_ref();
        let digest = Sha256::digest(pub_bytes);
        let key_id = hex_encode(&digest[..8]);
        let public_key_b64 = URL_SAFE_NO_PAD.encode(pub_bytes);
        Self {
            key_pair,
            key_id,
            public_key_b64,
        }
    }

    fn sign_digest(&self, content_digest: &str) -> BundleSignature {
        let sig = self.key_pair.sign(content_digest.as_bytes());
        BundleSignature {
            algorithm: "Ed25519".to_owned(),
            key_id: self.key_id.clone(),
            public_key_b64: self.public_key_b64.clone(),
            signature_b64: URL_SAFE_NO_PAD.encode(sig.as_ref()),
        }
    }
}

/// Verifies a [`BundleSignature`] produced by `POST /api/v1/exports/bundles`
/// against a canonical `content_digest`.
#[must_use]
pub fn verify_bundle_signature(content_digest: &str, signature: &BundleSignature) -> bool {
    if signature.algorithm != "Ed25519" {
        return false;
    }
    let Ok(pub_bytes) = URL_SAFE_NO_PAD.decode(&signature.public_key_b64) else {
        return false;
    };
    let Ok(sig_bytes) = URL_SAFE_NO_PAD.decode(&signature.signature_b64) else {
        return false;
    };
    let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
    verifier
        .verify(content_digest.as_bytes(), &sig_bytes)
        .is_ok()
}

/// Tenant-isolated in-memory store backing the #186 REST catalogue endpoints.
#[derive(Debug)]
pub struct ApiCatalogueStore {
    tenants: Tracked<BTreeMap<String, TenantCatalogueBucket>>,
    signer: BundleSigner,
}

impl Default for ApiCatalogueStore {
    fn default() -> Self {
        Self {
            tenants: Tracked::new(BTreeMap::new()),
            signer: BundleSigner::generate(),
        }
    }
}

impl ApiCatalogueStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.tenants, "catalogue", self, |k, _| Some(k.clone())).readable()]
    }

    fn lock_tenants(&self) -> TrackedGuard<'_, BTreeMap<String, TenantCatalogueBucket>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Signs a canonical bundle digest with the server's Ed25519 bundle key.
    #[must_use]
    pub fn sign_bundle_digest(&self, content_digest: &str) -> BundleSignature {
        self.signer.sign_digest(content_digest)
    }

    /// Queries up to [`MAX_HASH_BATCH`] normalized SHA-256 hashes against a
    /// tenant's allow and block lists.
    pub fn query_hashes(
        &self,
        tenant_id: &str,
        hashes: &[String],
    ) -> Result<Vec<HashQueryResult>, CatalogueError> {
        if hashes.is_empty() {
            return Err(CatalogueError::Validation(
                "hashes must contain at least one SHA-256 digest".to_owned(),
            ));
        }
        if hashes.len() > MAX_HASH_BATCH {
            return Err(CatalogueError::Validation(format!(
                "hashes exceeds maximum batch size of {MAX_HASH_BATCH}"
            )));
        }
        let mut normalized = Vec::with_capacity(hashes.len());
        for raw in hashes {
            normalized.push(normalize_sha256(raw)?);
        }
        let guard = self.lock_tenants();
        let bucket = guard.get(tenant_id);
        let results = normalized
            .into_iter()
            .map(|sha256| {
                if let Some(entry) = bucket.and_then(|b| b.hashes.get(&sha256)) {
                    HashQueryResult {
                        sha256,
                        status: entry.list.as_str().to_owned(),
                        list: Some(entry.list),
                        note: entry.note.clone(),
                        updated_at: Some(entry.updated_at.clone()),
                    }
                } else {
                    HashQueryResult {
                        sha256,
                        status: "unknown".to_owned(),
                        list: None,
                        note: None,
                        updated_at: None,
                    }
                }
            })
            .collect();
        Ok(results)
    }

    /// Adds or removes up to [`MAX_HASH_BATCH`] hashes in a tenant's allow or
    /// block list. Returns `(applied, unchanged, total_in_list)`.
    pub fn batch_mutate_hashes(
        &self,
        tenant_id: &str,
        list: HashListKind,
        remove: bool,
        entries: &[(String, Option<String>)],
        actor: &str,
        now_rfc3339: &str,
    ) -> Result<(usize, usize, usize), CatalogueError> {
        if entries.is_empty() {
            return Err(CatalogueError::Validation(
                "hashes must contain at least one SHA-256 digest".to_owned(),
            ));
        }
        if entries.len() > MAX_HASH_BATCH {
            return Err(CatalogueError::Validation(format!(
                "hashes exceeds maximum batch size of {MAX_HASH_BATCH}"
            )));
        }
        let mut validated = Vec::with_capacity(entries.len());
        for (raw, note) in entries {
            validated.push((normalize_sha256(raw)?, note.clone()));
        }

        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        let mut applied = 0usize;
        let mut unchanged = 0usize;

        for (sha256, note) in validated {
            if remove {
                match bucket.hashes.get(&sha256) {
                    Some(existing) if existing.list == list => {
                        bucket.hashes.remove(&sha256);
                        applied += 1;
                    }
                    _ => {
                        unchanged += 1;
                    }
                }
            } else {
                let already_same = bucket
                    .hashes
                    .get(&sha256)
                    .is_some_and(|e| e.list == list && e.note == note);
                if already_same {
                    unchanged += 1;
                } else {
                    bucket.hashes.insert(
                        sha256.clone(),
                        HashListEntry {
                            sha256,
                            tenant_id: tenant_id.to_owned(),
                            list,
                            note,
                            updated_by: actor.to_owned(),
                            updated_at: now_rfc3339.to_owned(),
                        },
                    );
                    applied += 1;
                }
            }
        }

        let total_in_list = bucket.hashes.values().filter(|e| e.list == list).count();
        Ok((applied, unchanged, total_in_list))
    }

    /// Lists all hash list entries for a tenant (used by bundle export).
    #[must_use]
    pub fn list_hashes(&self, tenant_id: &str) -> Vec<HashListEntry> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .map(|b| b.hashes.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Replaces all hash list entries for a tenant (used by `replace` imports).
    pub fn replace_hashes(&self, tenant_id: &str, entries: Vec<HashListEntry>) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        bucket.hashes.clear();
        for entry in entries {
            bucket.hashes.insert(entry.sha256.clone(), entry);
        }
    }

    /// Inserts or updates a fleet file inventory record for a tenant.
    pub fn upsert_inventory_file(&self, record: InventoryFileRecord) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(record.tenant_id.clone()).or_default();
        bucket.inventory.insert(record.id.clone(), record);
    }

    /// Searches a tenant's fleet file inventory by optional free-text query,
    /// file name, SHA-256 hash, path, publisher, and trust state.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn search_inventory(
        &self,
        tenant_id: &str,
        q: Option<&str>,
        name: Option<&str>,
        hash: Option<&str>,
        path: Option<&str>,
        publisher: Option<&str>,
        trust_state: Option<TrustState>,
        offset: usize,
        limit: usize,
    ) -> (Vec<InventoryFileRecord>, usize) {
        let guard = self.lock_tenants();
        let Some(bucket) = guard.get(tenant_id) else {
            return (Vec::new(), 0);
        };
        let q_lc = q.map(str::to_ascii_lowercase);
        let name_lc = name.map(str::to_ascii_lowercase);
        let hash_lc = hash.map(str::to_ascii_lowercase);
        let path_lc = path.map(str::to_ascii_lowercase);
        let pub_lc = publisher.map(str::to_ascii_lowercase);

        let mut matched: Vec<InventoryFileRecord> = bucket
            .inventory
            .values()
            .filter_map(|rec| {
                let mut effective = rec.clone();
                if let Some(hl) = bucket.hashes.get(&effective.sha256) {
                    effective.trust_state = match hl.list {
                        HashListKind::Allow => TrustState::Trusted,
                        HashListKind::Block => TrustState::Blocked,
                    };
                }
                if let Some(ts) = trust_state
                    && effective.trust_state != ts
                {
                    return None;
                }
                if let Some(ref needle) = q_lc {
                    let hit = effective.file_name.to_ascii_lowercase().contains(needle)
                        || effective.path.to_ascii_lowercase().contains(needle)
                        || effective.sha256.to_ascii_lowercase().contains(needle)
                        || effective
                            .publisher
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(needle));
                    if !hit {
                        return None;
                    }
                }
                if let Some(ref needle) = name_lc
                    && !effective.file_name.to_ascii_lowercase().contains(needle)
                {
                    return None;
                }
                if let Some(ref needle) = hash_lc
                    && !effective.sha256.to_ascii_lowercase().contains(needle)
                {
                    return None;
                }
                if let Some(ref needle) = path_lc
                    && !effective.path.to_ascii_lowercase().contains(needle)
                {
                    return None;
                }
                if let Some(ref needle) = pub_lc
                    && !effective
                        .publisher
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(needle))
                {
                    return None;
                }
                Some(effective)
            })
            .collect();

        matched.sort_by(|a, b| a.file_name.cmp(&b.file_name).then_with(|| a.id.cmp(&b.id)));
        let total = matched.len();
        let page = matched.into_iter().skip(offset).take(limit).collect();
        (page, total)
    }

    /// Inserts or updates a certificate record for a tenant.
    pub fn upsert_certificate(&self, record: CertificateRecord) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(record.tenant_id.clone()).or_default();
        bucket.certificates.insert(record.id.clone(), record);
    }

    /// Lists certificates in a tenant with optional trust state and text filters.
    #[must_use]
    pub fn list_certificates(
        &self,
        tenant_id: &str,
        trust_state: Option<TrustState>,
        q: Option<&str>,
    ) -> Vec<CertificateRecord> {
        let guard = self.lock_tenants();
        let Some(bucket) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let q_lc = q.map(str::to_ascii_lowercase);
        bucket
            .certificates
            .values()
            .filter(|c| {
                if let Some(ts) = trust_state
                    && c.trust_state != ts
                {
                    return false;
                }
                if let Some(ref needle) = q_lc {
                    let hit = c.subject.to_ascii_lowercase().contains(needle)
                        || c.issuer.to_ascii_lowercase().contains(needle)
                        || c.thumbprint.to_ascii_lowercase().contains(needle);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Updates a certificate's trust state within a tenant.
    pub fn patch_certificate(
        &self,
        tenant_id: &str,
        id: &str,
        trust_state: TrustState,
        reason: Option<String>,
        actor: &str,
        now_rfc3339: &str,
    ) -> Result<(CertificateRecord, CertificateRecord), CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "certificate `{id}` not found"
            )));
        };
        let Some(rec) = bucket.certificates.get_mut(id) else {
            return Err(CatalogueError::NotFound(format!(
                "certificate `{id}` not found"
            )));
        };
        let before = rec.clone();
        rec.trust_state = trust_state;
        rec.reason = reason;
        rec.updated_by = Some(actor.to_owned());
        rec.updated_at = now_rfc3339.to_owned();
        rec.revision += 1;
        Ok((before, rec.clone()))
    }

    /// Inserts or updates a publisher record for a tenant.
    pub fn upsert_publisher(&self, record: PublisherRecord) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(record.tenant_id.clone()).or_default();
        bucket.publishers.insert(record.id.clone(), record);
    }

    /// Lists publishers in a tenant with optional trust state and text filters.
    #[must_use]
    pub fn list_publishers(
        &self,
        tenant_id: &str,
        trust_state: Option<TrustState>,
        q: Option<&str>,
    ) -> Vec<PublisherRecord> {
        let guard = self.lock_tenants();
        let Some(bucket) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let q_lc = q.map(str::to_ascii_lowercase);
        bucket
            .publishers
            .values()
            .filter(|p| {
                if let Some(ts) = trust_state
                    && p.trust_state != ts
                {
                    return false;
                }
                if let Some(ref needle) = q_lc {
                    let hit = p.name.to_ascii_lowercase().contains(needle)
                        || p.thumbprint.to_ascii_lowercase().contains(needle);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Updates a publisher's trust state within a tenant.
    pub fn patch_publisher(
        &self,
        tenant_id: &str,
        id: &str,
        trust_state: TrustState,
        reason: Option<String>,
        actor: &str,
        now_rfc3339: &str,
    ) -> Result<(PublisherRecord, PublisherRecord), CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "publisher `{id}` not found"
            )));
        };
        let Some(rec) = bucket.publishers.get_mut(id) else {
            return Err(CatalogueError::NotFound(format!(
                "publisher `{id}` not found"
            )));
        };
        let before = rec.clone();
        rec.trust_state = trust_state;
        rec.reason = reason;
        rec.updated_by = Some(actor.to_owned());
        rec.updated_at = now_rfc3339.to_owned();
        rec.revision += 1;
        Ok((before, rec.clone()))
    }

    /// Lists rule/policy categories in a tenant.
    #[must_use]
    pub fn list_categories(
        &self,
        tenant_id: &str,
        q: Option<&str>,
        parent_id: Option<&str>,
    ) -> Vec<CategoryRecord> {
        let guard = self.lock_tenants();
        let Some(bucket) = guard.get(tenant_id) else {
            return Vec::new();
        };
        let q_lc = q.map(str::to_ascii_lowercase);
        bucket
            .categories
            .values()
            .filter(|c| {
                if let Some(pid) = parent_id
                    && c.parent_id.as_deref() != Some(pid)
                {
                    return false;
                }
                if let Some(ref needle) = q_lc {
                    let hit = c.name.to_ascii_lowercase().contains(needle)
                        || c.slug.to_ascii_lowercase().contains(needle)
                        || c.description.to_ascii_lowercase().contains(needle);
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Creates a new category within a tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn create_category(
        &self,
        id: String,
        tenant_id: &str,
        name: String,
        slug: Option<String>,
        description: String,
        colour: Option<String>,
        parent_id: Option<String>,
        actor: &str,
        now_rfc3339: &str,
    ) -> Result<CategoryRecord, CatalogueError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 120 {
            return Err(CatalogueError::Validation(
                "category name must be between 1 and 120 characters".to_owned(),
            ));
        }
        let slug = slug
            .as_deref()
            .map(normalize_slug)
            .unwrap_or_else(|| normalize_slug(trimmed_name));
        if slug.is_empty() {
            return Err(CatalogueError::Validation(
                "category slug must contain at least one alphanumeric character".to_owned(),
            ));
        }

        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        if bucket.categories.values().any(|c| c.slug == slug) {
            return Err(CatalogueError::Conflict(format!(
                "category with slug `{slug}` already exists"
            )));
        }
        if let Some(ref pid) = parent_id
            && !bucket.categories.contains_key(pid)
        {
            return Err(CatalogueError::Validation(format!(
                "parent category `{pid}` does not exist in tenant"
            )));
        }
        let rec = CategoryRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            name: trimmed_name.to_owned(),
            slug,
            description,
            colour,
            parent_id,
            created_by: actor.to_owned(),
            created_at: now_rfc3339.to_owned(),
            updated_at: now_rfc3339.to_owned(),
            revision: 1,
        };
        bucket.categories.insert(id, rec.clone());
        Ok(rec)
    }

    /// Updates an existing category within a tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn patch_category(
        &self,
        tenant_id: &str,
        id: &str,
        name: Option<String>,
        description: Option<String>,
        colour: Option<Option<String>>,
        parent_id: Option<Option<String>>,
        now_rfc3339: &str,
    ) -> Result<(CategoryRecord, CategoryRecord), CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "category `{id}` not found"
            )));
        };
        if let Some(Some(ref pid)) = parent_id {
            if pid == id {
                return Err(CatalogueError::Validation(
                    "category cannot be its own parent".to_owned(),
                ));
            }
            if !bucket.categories.contains_key(pid) {
                return Err(CatalogueError::Validation(format!(
                    "parent category `{pid}` does not exist in tenant"
                )));
            }
        }
        let Some(rec) = bucket.categories.get_mut(id) else {
            return Err(CatalogueError::NotFound(format!(
                "category `{id}` not found"
            )));
        };
        let before = rec.clone();
        if let Some(n) = name {
            let trimmed = n.trim();
            if trimmed.is_empty() || trimmed.len() > 120 {
                return Err(CatalogueError::Validation(
                    "category name must be between 1 and 120 characters".to_owned(),
                ));
            }
            rec.name = trimmed.to_owned();
        }
        if let Some(d) = description {
            rec.description = d;
        }
        if let Some(c) = colour {
            rec.colour = c;
        }
        if let Some(p) = parent_id {
            rec.parent_id = p;
        }
        rec.updated_at = now_rfc3339.to_owned();
        rec.revision += 1;
        Ok((before, rec.clone()))
    }

    /// Deletes a category within a tenant, returning the removed record.
    pub fn delete_category(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<CategoryRecord, CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "category `{id}` not found"
            )));
        };
        if bucket
            .categories
            .values()
            .any(|c| c.parent_id.as_deref() == Some(id))
        {
            return Err(CatalogueError::Conflict(format!(
                "category `{id}` still has child categories"
            )));
        }
        bucket
            .categories
            .remove(id)
            .ok_or_else(|| CatalogueError::NotFound(format!("category `{id}` not found")))
    }

    /// Replaces all categories for a tenant (used by `replace` imports).
    pub fn replace_categories(&self, tenant_id: &str, records: Vec<CategoryRecord>) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        bucket.categories.clear();
        for rec in records {
            bucket.categories.insert(rec.id.clone(), rec);
        }
    }

    /// Lists scheduled tasks for a tenant.
    #[must_use]
    pub fn list_scheduled_tasks(
        &self,
        tenant_id: &str,
        status: Option<ScheduledTaskStatus>,
        enabled: Option<bool>,
    ) -> Vec<ScheduledTask> {
        let guard = self.lock_tenants();
        let Some(bucket) = guard.get(tenant_id) else {
            return Vec::new();
        };
        bucket
            .scheduled_tasks
            .values()
            .filter(|t| {
                if let Some(s) = status
                    && t.status != s
                {
                    return false;
                }
                if let Some(en) = enabled
                    && t.enabled != en
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Creates a scheduled task in a tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn create_scheduled_task(
        &self,
        id: String,
        tenant_id: &str,
        name: String,
        task_type: ScheduledTaskKind,
        schedule_cron: String,
        target_group_ids: Vec<String>,
        enabled: bool,
        actor: &str,
        now_rfc3339: &str,
    ) -> Result<ScheduledTask, CatalogueError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 120 {
            return Err(CatalogueError::Validation(
                "task name must be between 1 and 120 characters".to_owned(),
            ));
        }
        validate_cron_expression(&schedule_cron)?;
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        let task = ScheduledTask {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            name: trimmed_name.to_owned(),
            task_type,
            schedule_cron: schedule_cron.trim().to_owned(),
            target_group_ids,
            enabled,
            status: ScheduledTaskStatus::Idle,
            last_run_at: None,
            last_run_id: None,
            abort_reason: None,
            run_count: 0,
            created_by: actor.to_owned(),
            created_at: now_rfc3339.to_owned(),
            updated_at: now_rfc3339.to_owned(),
        };
        bucket.scheduled_tasks.insert(id, task.clone());
        Ok(task)
    }

    /// Triggers an immediate execution of a tenant's scheduled task.
    pub fn run_scheduled_task_now(
        &self,
        tenant_id: &str,
        id: &str,
        run_id: String,
        now_rfc3339: &str,
    ) -> Result<ScheduledTask, CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "scheduled task `{id}` not found"
            )));
        };
        let Some(task) = bucket.scheduled_tasks.get_mut(id) else {
            return Err(CatalogueError::NotFound(format!(
                "scheduled task `{id}` not found"
            )));
        };
        if task.status == ScheduledTaskStatus::Running {
            return Err(CatalogueError::Conflict(format!(
                "scheduled task `{id}` is already running"
            )));
        }
        task.status = ScheduledTaskStatus::Running;
        task.last_run_at = Some(now_rfc3339.to_owned());
        task.last_run_id = Some(run_id);
        task.abort_reason = None;
        task.run_count = task.run_count.saturating_add(1);
        task.updated_at = now_rfc3339.to_owned();
        Ok(task.clone())
    }

    /// Aborts a scheduled task within a tenant.
    pub fn abort_scheduled_task(
        &self,
        tenant_id: &str,
        id: &str,
        reason: Option<String>,
        now_rfc3339: &str,
    ) -> Result<ScheduledTask, CatalogueError> {
        let mut guard = self.lock_tenants();
        let Some(bucket) = guard.get_mut(tenant_id) else {
            return Err(CatalogueError::NotFound(format!(
                "scheduled task `{id}` not found"
            )));
        };
        let Some(task) = bucket.scheduled_tasks.get_mut(id) else {
            return Err(CatalogueError::NotFound(format!(
                "scheduled task `{id}` not found"
            )));
        };
        task.status = ScheduledTaskStatus::Aborted;
        task.abort_reason = reason;
        task.updated_at = now_rfc3339.to_owned();
        Ok(task.clone())
    }

    /// Returns a tenant's complete typed settings bundle.
    #[must_use]
    pub fn get_settings_bundle(&self, tenant_id: &str) -> ServerSettingsBundle {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .map(|b| b.settings.clone())
            .unwrap_or_default()
    }

    /// Updates a typed settings section for a tenant.
    pub fn update_settings_section(
        &self,
        tenant_id: &str,
        section: &str,
        payload: serde_json::Value,
        now_rfc3339: &str,
    ) -> Result<(serde_json::Value, serde_json::Value, i64), CatalogueError> {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(tenant_id.to_owned()).or_default();
        let (before, after) = match section {
            "smtp" => {
                let parsed: SmtpSettings = serde_json::from_value(payload).map_err(|e| {
                    CatalogueError::Validation(format!("invalid smtp settings: {e}"))
                })?;
                validate_smtp(&parsed)?;
                let before = serde_json::to_value(&bucket.settings.smtp).unwrap_or_default();
                let after = serde_json::to_value(&parsed).unwrap_or_default();
                bucket.settings.smtp = parsed;
                (before, after)
            }
            "auth" => {
                let parsed: AuthSettings = serde_json::from_value(payload).map_err(|e| {
                    CatalogueError::Validation(format!("invalid auth settings: {e}"))
                })?;
                validate_auth(&parsed)?;
                let before = serde_json::to_value(&bucket.settings.auth).unwrap_or_default();
                let after = serde_json::to_value(&parsed).unwrap_or_default();
                bucket.settings.auth = parsed;
                (before, after)
            }
            "password_policy" => {
                let parsed: PasswordPolicySettings =
                    serde_json::from_value(payload).map_err(|e| {
                        CatalogueError::Validation(format!("invalid password_policy settings: {e}"))
                    })?;
                validate_password_policy_settings(&parsed)?;
                let before =
                    serde_json::to_value(&bucket.settings.password_policy).unwrap_or_default();
                let after = serde_json::to_value(&parsed).unwrap_or_default();
                bucket.settings.password_policy = parsed;
                (before, after)
            }
            "retention" => {
                let parsed: RetentionSettings = serde_json::from_value(payload).map_err(|e| {
                    CatalogueError::Validation(format!("invalid retention settings: {e}"))
                })?;
                validate_retention(&parsed)?;
                let before = serde_json::to_value(&bucket.settings.retention).unwrap_or_default();
                let after = serde_json::to_value(&parsed).unwrap_or_default();
                bucket.settings.retention = parsed;
                (before, after)
            }
            "proxy" => {
                let parsed: ProxySettings = serde_json::from_value(payload).map_err(|e| {
                    CatalogueError::Validation(format!("invalid proxy settings: {e}"))
                })?;
                validate_proxy(&parsed)?;
                let before = serde_json::to_value(&bucket.settings.proxy).unwrap_or_default();
                let after = serde_json::to_value(&parsed).unwrap_or_default();
                bucket.settings.proxy = parsed;
                (before, after)
            }
            _ => {
                return Err(CatalogueError::NotFound(format!(
                    "unknown settings section `{section}`"
                )));
            }
        };

        let rev = bucket
            .settings
            .revisions
            .entry(section.to_owned())
            .and_modify(|r| *r += 1)
            .or_insert(2);
        let new_rev = *rev;
        bucket
            .settings
            .updated_at
            .insert(section.to_owned(), now_rfc3339.to_owned());
        Ok((before, after, new_rev))
    }

    /// Stores an import record for a tenant.
    pub fn record_import(&self, record: ImportRecord) {
        let mut guard = self.lock_tenants();
        let bucket = guard.entry(record.tenant_id.clone()).or_default();
        bucket.imports.insert(record.id.clone(), record);
    }

    /// Retrieves a tenant-scoped import record by ID.
    #[must_use]
    pub fn get_import(&self, tenant_id: &str, id: &str) -> Option<ImportRecord> {
        let guard = self.lock_tenants();
        guard
            .get(tenant_id)
            .and_then(|b| b.imports.get(id).cloned())
    }
}

/// Validates and normalizes a 64-character hexadecimal SHA-256 digest.
pub fn normalize_sha256(raw: &str) -> Result<String, CatalogueError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CatalogueError::Validation(format!(
            "invalid SHA-256 digest `{trimmed}`: expected 64 hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Computes a lowercase SHA-256 hex digest over arbitrary bytes.
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn normalize_slug(raw: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    slug
}

fn validate_cron_expression(expr: &str) -> Result<(), CatalogueError> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(CatalogueError::Validation(
            "schedule_cron must be a standard 5-field cron expression".to_owned(),
        ));
    }
    for field in fields {
        if !field
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'/' | b',' | b'-'))
        {
            return Err(CatalogueError::Validation(format!(
                "invalid cron field `{field}`"
            )));
        }
    }
    Ok(())
}

fn validate_smtp(s: &SmtpSettings) -> Result<(), CatalogueError> {
    if s.port == 0 {
        return Err(CatalogueError::Validation(
            "smtp.port must be non-zero".to_owned(),
        ));
    }
    if s.timeout_secs == 0 || s.timeout_secs > 300 {
        return Err(CatalogueError::Validation(
            "smtp.timeout_secs must be between 1 and 300".to_owned(),
        ));
    }
    if s.enabled && (s.host.trim().is_empty() || !s.from_address.contains('@')) {
        return Err(CatalogueError::Validation(
            "enabled smtp settings require non-empty host and valid from_address".to_owned(),
        ));
    }
    Ok(())
}

fn validate_auth(s: &AuthSettings) -> Result<(), CatalogueError> {
    if s.session_idle_timeout_mins == 0 || s.session_idle_timeout_mins > 1440 {
        return Err(CatalogueError::Validation(
            "auth.session_idle_timeout_mins must be between 1 and 1440".to_owned(),
        ));
    }
    if s.session_max_lifetime_hours == 0 || s.session_max_lifetime_hours > 720 {
        return Err(CatalogueError::Validation(
            "auth.session_max_lifetime_hours must be between 1 and 720".to_owned(),
        ));
    }
    if s.lockout_threshold == 0 || s.lockout_threshold > 100 {
        return Err(CatalogueError::Validation(
            "auth.lockout_threshold must be between 1 and 100".to_owned(),
        ));
    }
    if s.allowed_methods.is_empty() {
        return Err(CatalogueError::Validation(
            "auth.allowed_methods must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn validate_password_policy_settings(s: &PasswordPolicySettings) -> Result<(), CatalogueError> {
    if s.min_length < 12 || s.min_length > 128 {
        return Err(CatalogueError::Validation(
            "password_policy.min_length must be between 12 and 128".to_owned(),
        ));
    }
    if s.history_depth > 24 {
        return Err(CatalogueError::Validation(
            "password_policy.history_depth must be at most 24".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_retention(s: &RetentionSettings) -> Result<(), CatalogueError> {
    if s.events_days == 0 || s.audit_days == 0 || s.approvals_days == 0 || s.inventory_days == 0 {
        return Err(CatalogueError::Validation(
            "retention periods must each be at least 1 day".to_owned(),
        ));
    }
    let events = crate::mgmt::tenants::MIN_EVENT_RETENTION_DAYS
        ..=crate::mgmt::tenants::MAX_EVENT_RETENTION_DAYS;
    if !events.contains(&s.events_days) {
        return Err(CatalogueError::Validation(format!(
            "retention.events_days must be between {} and {}",
            events.start(),
            events.end()
        )));
    }
    Ok(())
}

fn validate_proxy(s: &ProxySettings) -> Result<(), CatalogueError> {
    if s.connect_timeout_secs == 0 || s.connect_timeout_secs > 300 {
        return Err(CatalogueError::Validation(
            "proxy.connect_timeout_secs must be between 1 and 300".to_owned(),
        ));
    }
    if s.enabled {
        let Some(url) = s.https_proxy_url.as_deref() else {
            return Err(CatalogueError::Validation(
                "enabled proxy settings require https_proxy_url".to_owned(),
            ));
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(CatalogueError::Validation(
                "proxy.https_proxy_url must start with http:// or https://".to_owned(),
            ));
        }
    }
    if !s.verify_tls {
        return Err(CatalogueError::Validation(
            "proxy.verify_tls must remain enabled".to_owned(),
        ));
    }
    Ok(())
}
