//! Pull-mode GitOps source store, reconciliation engine, signature
//! verification, console locking, break-glass drift handling, and
//! console-approval patch queue (#193).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Key, Part, Sealed, Tracked, lock_tracked, part};
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use palisade_policy::gitops::layout::{LoadedBundle, load_layout_from_map};
use palisade_policy::gitops::plan::{
    DriftReport, MANAGED_BY_ANNOTATION, ManagedObject, PlanActionKind, PlanFile, PlanOptions,
    ResourceKind, SuggestedRulePatch, compute_plan, detect_drift, export_drift_patch,
    export_suggested_patch, managed_by_value, object_key,
};
use palisade_policy::gitops::report::{RiskFlag, detect_risky_rule_change};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::secret::{REDACTED, Secret};

/// Default pull-mode sync interval (5 minutes).
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 300;
/// Minimum permitted pull-mode sync interval (1 minute).
pub const MIN_SYNC_INTERVAL_SECS: u64 = 60;
/// Maximum replay window for `X-Palisade-Signature` inbound webhooks (5 minutes).
pub const WEBHOOK_REPLAY_WINDOW_SECS: i64 = 300;
/// Maximum accepted inbound webhook body size (256 KiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
/// Maximum accepted webhook signature header length in bytes.
pub const MAX_SIGNATURE_HEADER_LEN: usize = 1024;
/// Maximum `v1=` signature candidates accepted in one `X-Palisade-Signature` header.
pub const MAX_SIGNATURE_CANDIDATES: usize = 4;
/// Maximum number of GitOps sources permitted per tenant.
pub const MAX_SOURCES_PER_TENANT: usize = 64;
/// Maximum policy version provenance records retained per tenant.
pub const MAX_VERSION_HISTORY_PER_TENANT: usize = 5_000;
/// Maximum suggested rule patches retained per GitOps source queue.
pub const MAX_SUGGESTED_PATCHES_PER_SOURCE: usize = 1_000;
/// Default unmanaged rule group name for console approvals on managed policies.
pub const DEFAULT_CONSOLE_ADDITIONS_GROUP: &str = "Console Additions (Unmanaged)";

/// Errors produced by [`GitOpsService`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitOpsError {
    /// Requested GitOps source or managed object does not exist.
    NotFound(String),
    /// Input failed validation.
    Validation(String),
    /// Operation conflicted with current state (for example duplicate name or paused source).
    Conflict(String),
    /// Webhook signature or timestamp verification failed.
    Unauthorized(String),
}

impl fmt::Display for GitOpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Validation(m) => write!(f, "validation failed: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::Unauthorized(m) => write!(f, "unauthorized: {m}"),
        }
    }
}

impl std::error::Error for GitOpsError {}

/// Allowed commit signing key type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerKeyKind {
    /// SSH public key (`ssh-ed25519` / `ecdsa-sha2-*`).
    Ssh,
    /// OpenPGP public key / fingerprint.
    OpenPgp,
}

/// Trusted commit signer configured on a GitOps source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedSigner {
    /// Key fingerprint or key identifier.
    pub id: String,
    /// Key format (`ssh` or `open_pgp`).
    pub kind: SignerKeyKind,
    /// Public key material (SSH authorised-key line, OpenPGP key block, or base64 Ed25519 raw key).
    pub public_key: String,
    /// Optional human-readable owner label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// How console approvals targeting a Git-managed policy are handled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ConsoleApprovalMode {
    /// Write approved rules into a separate unmanaged rule group so Git remains
    /// authoritative without blocking end-user approvals.
    UnmanagedRuleGroup {
        /// Display name of the unmanaged rule group.
        #[serde(default = "default_console_group_name")]
        rule_group_name: String,
    },
    /// Queue approved rules as suggested YAML patches for export via
    /// `GET /api/v1/gitops-sources/{id}/suggested-patches`.
    #[default]
    SuggestedPatchQueue,
}

fn default_console_group_name() -> String {
    DEFAULT_CONSOLE_ADDITIONS_GROUP.to_owned()
}

/// How detected drift on Git-managed objects is resolved during pull sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftResolutionMode {
    /// Revert drifted server objects back to Git HEAD on the next sync (default).
    #[default]
    RevertOnNextSync,
    /// Report drift and mark the source `out_of_sync` without overwriting live edits.
    ReportOnly,
}

/// Operational synchronisation status of a GitOps source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    /// Server state matches the fetched Git revision.
    Synced,
    /// Server state has drifted or has pending changes not yet applied.
    #[default]
    OutOfSync,
    /// Last sync failed validation, linting, testing, or signature verification.
    Failed,
    /// Automatic and manual syncs are paused.
    Paused,
}

/// Provenance kind recorded on every policy version (#132, #133, #193).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySourceKind {
    /// Applied via GitOps pull or push reconciliation.
    Gitops,
    /// Applied interactively via the `pal` CLI.
    Cli,
    /// Edited directly in the web console.
    Console,
    /// Applied via direct REST API automation.
    Api,
}

/// Provenance metadata stored with each policy version and audit record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVersionSource {
    /// Origin channel (`gitops`, `cli`, `console`, `api`).
    pub kind: PolicySourceKind,
    /// Source repository URL or identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// Git commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Commit or change author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Associated pull request URL, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
}

/// Immutable policy version entry recorded when GitOps reconciles a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVersionRecord {
    /// Policy object ID.
    pub policy_id: String,
    /// Resulting server revision.
    pub revision: u64,
    /// GitOps source ID.
    pub source_id: String,
    /// Environment applied.
    pub env: String,
    /// Provenance metadata.
    pub source: PolicyVersionSource,
    /// Whether `auto_deploy` immediately queued/triggered deployment.
    pub deployed: bool,
    /// Unix timestamp in seconds.
    pub recorded_at: i64,
}

/// Console lock metadata shown as `"Managed by Git: <repo>@<sha>"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedObjectLock {
    /// Composite key `"{kind}:{id}"`.
    pub object_key: String,
    /// Resource kind.
    pub kind: ResourceKind,
    /// Object identifier.
    pub id: String,
    /// Object name.
    pub name: String,
    /// Owning GitOps source ID.
    pub source_id: String,
    /// Source repository URL.
    pub repo_url: String,
    /// Last synced commit SHA.
    pub commit_sha: String,
    /// Ready-to-render console lock banner.
    pub banner: String,
    /// Whether a break-glass edit has drifted this object from Git.
    pub drifted: bool,
    /// Mandatory reason recorded for the most recent break-glass edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_reason: Option<String>,
    /// Principal who performed the break-glass edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_by: Option<String>,
    /// Timestamp of the break-glass edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub break_glass_at: Option<i64>,
}

/// Input payload for creating a `gitops-sources` resource.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSourceInput {
    /// Optional explicit ID; generated by caller if omitted.
    pub id: Option<String>,
    /// Human-readable source name.
    pub name: String,
    /// Git repository URL (`https://`, `ssh://`, or `git@host:path`).
    pub repo_url: String,
    /// Branch, tag, or full Git ref (`main`, `refs/heads/main`, `tags/v1`).
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Optional subdirectory inside the repository.
    #[serde(default)]
    pub path: String,
    /// Target environment overlay name.
    pub env: String,
    /// Secret reference name (never exposes secret bytes).
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// Optional write-only deploy key or access token stored inside [`Secret`].
    #[serde(default)]
    pub credential_secret: Option<String>,
    /// Sync interval in seconds (default 300s, minimum 60s).
    #[serde(default)]
    pub interval_secs: Option<u64>,
    /// Optional write-only webhook HMAC secret (never returned after save).
    #[serde(default)]
    pub webhook_secret: Option<String>,
    /// Prune managed objects deleted from Git.
    #[serde(default)]
    pub prune: bool,
    /// Automatically deploy published revisions (`false` waits for manual deploy).
    #[serde(default)]
    pub auto_deploy: bool,
    /// Require every synced commit to carry a verified signature from `allowed_signers`.
    #[serde(default)]
    pub require_signed_commits: bool,
    /// Trusted commit signers (SSH or OpenPGP).
    #[serde(default)]
    pub allowed_signers: Vec<AllowedSigner>,
    /// How console approvals against managed policies are routed.
    #[serde(default)]
    pub console_approval_mode: ConsoleApprovalMode,
    /// How drift is handled on subsequent syncs.
    #[serde(default)]
    pub drift_resolution: DriftResolutionMode,
}

/// Input payload for patching an existing `gitops-sources` resource.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchSourceInput {
    /// Updated display name.
    pub name: Option<String>,
    /// Updated repository URL.
    pub repo_url: Option<String>,
    /// Updated branch/tag ref.
    #[serde(rename = "ref")]
    pub git_ref: Option<String>,
    /// Updated repository subdirectory.
    pub path: Option<String>,
    /// Updated environment overlay name.
    pub env: Option<String>,
    /// Updated secret reference name.
    pub credential_ref: Option<String>,
    /// Rotated write-only credential secret.
    pub credential_secret: Option<String>,
    /// Updated sync interval in seconds (minimum 60s).
    pub interval_secs: Option<u64>,
    /// Rotated write-only webhook secret.
    pub webhook_secret: Option<String>,
    /// Updated prune flag.
    pub prune: Option<bool>,
    /// Updated auto-deploy flag.
    pub auto_deploy: Option<bool>,
    /// Updated signed-commit enforcement flag.
    pub require_signed_commits: Option<bool>,
    /// Replaced list of allowed signers.
    pub allowed_signers: Option<Vec<AllowedSigner>>,
    /// Updated console approval handling mode.
    pub console_approval_mode: Option<ConsoleApprovalMode>,
    /// Updated drift resolution policy.
    pub drift_resolution: Option<DriftResolutionMode>,
    /// Pause (`true`) or resume (`false`) syncing.
    pub paused: Option<bool>,
}

/// Safe public view of a GitOps source returned by the REST API.
///
/// Never exposes raw deploy keys, tokens, or webhook secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOpsSourceView {
    /// Unique source identifier.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Human-readable source name.
    pub name: String,
    /// Git repository URL.
    pub repo_url: String,
    /// Tracked Git ref.
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Subdirectory within repository.
    pub path: String,
    /// Environment overlay name.
    pub env: String,
    /// Non-secret credential reference identifier, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Whether write-only credential material is stored for this source.
    pub has_credentials: bool,
    /// Sync interval in seconds.
    pub interval_secs: u64,
    /// Whether an inbound webhook HMAC secret is configured.
    pub webhook_secret_configured: bool,
    /// Whether prune deletions are enabled.
    pub prune: bool,
    /// Whether synced versions auto-deploy.
    pub auto_deploy: bool,
    /// Whether signed commits are required.
    pub require_signed_commits: bool,
    /// Configured allowed commit signers.
    pub allowed_signers: Vec<AllowedSigner>,
    /// Console approval handling mode.
    pub console_approval_mode: ConsoleApprovalMode,
    /// Drift resolution mode.
    pub drift_resolution: DriftResolutionMode,
    /// Current sync status.
    pub status: SyncStatus,
    /// Last successfully synced commit SHA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_sha: Option<String>,
    /// Last sync attempt Unix timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<i64>,
    /// Most recent sync error, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Diagnostic messages from the most recent sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Last update timestamp (Unix seconds).
    pub updated_at: i64,
    /// Optimistic concurrency revision.
    pub revision: u64,
}

/// Internal source record holding zeroised secrets (never serialised).
#[derive(serde::Serialize, serde::Deserialize)]
struct GitOpsSourceRecord {
    view: GitOpsSourceView,
    credential_secret: Option<Sealed<Vec<u8>>>,
    webhook_secret: Option<Sealed<Vec<u8>>>,
    last_desired_objects: Vec<ManagedObject>,
}

impl fmt::Debug for GitOpsSourceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitOpsSourceRecord")
            .field("id", &self.view.id)
            .field("repo_url", &self.view.repo_url)
            .field("credential_secret", &REDACTED)
            .field("webhook_secret", &REDACTED)
            .finish()
    }
}

/// Cryptographic commit signature metadata extracted by a [`GitRepoFetcher`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSignature {
    /// Key format (`ssh` or `open_pgp`).
    pub kind: SignerKeyKind,
    /// Key fingerprint or ID matching an [`AllowedSigner::id`].
    pub key_id: String,
    /// Signed commit payload bytes encoded as UTF-8 text.
    pub payload: String,
    /// Signature bytes encoded as hex or base64.
    pub signature_blob: String,
}

/// A commit tree fetched from a Git repository by a [`GitRepoFetcher`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedCommit {
    /// Full Git commit SHA.
    pub sha: String,
    /// Commit author name/email.
    pub author: String,
    /// Commit message summary.
    pub message: String,
    /// Optional pull request URL parsed from commit/trailer metadata.
    pub pr_url: Option<String>,
    /// Optional cryptographic commit signature.
    pub signature: Option<CommitSignature>,
    /// Repository snapshot files (`repo-relative-path -> UTF-8 contents`).
    pub files: BTreeMap<String, String>,
}

/// Pluggable Git repository fetcher seam (avoids adding external Git crates).
pub trait GitRepoFetcher: Send + Sync {
    /// Fetches the tip commit for `source` using optional decrypted credential bytes.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error message without leaking credentials.
    fn fetch(
        &self,
        source: &GitOpsSourceView,
        credential: Option<&[u8]>,
    ) -> Result<FetchedCommit, String>;
}

/// Verified commit signature summary returned by [`CommitSignatureVerifier`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignature {
    /// Matched signer key ID.
    pub key_id: String,
    /// Matched key format.
    pub kind: SignerKeyKind,
    /// Optional signer label.
    pub label: Option<String>,
}

/// Pluggable commit signature verification seam for SSH and OpenPGP commits.
pub trait CommitSignatureVerifier: Send + Sync {
    /// Verifies that `commit` carries a valid signature from one of `allowed_signers`.
    ///
    /// # Errors
    ///
    /// Returns an error when the commit is unsigned, the signer is not
    /// allowlisted, or cryptographic verification fails.
    fn verify(
        &self,
        commit: &FetchedCommit,
        allowed_signers: &[AllowedSigner],
    ) -> Result<VerifiedSignature, String>;
}

/// Default fetcher when no live Git transport is registered.
struct UnconfiguredGitFetcher;

impl GitRepoFetcher for UnconfiguredGitFetcher {
    fn fetch(
        &self,
        source: &GitOpsSourceView,
        _credential: Option<&[u8]>,
    ) -> Result<FetchedCommit, String> {
        Err(format!(
            "no Git repository fetcher is configured for `{}` ({})",
            source.name, source.repo_url
        ))
    }
}

/// Deterministic in-memory Git repository fetcher for tests and local sandboxes.
#[derive(Default)]
pub struct InMemoryGitFetcher {
    commits: Mutex<BTreeMap<(String, String), FetchedCommit>>,
}

impl InMemoryGitFetcher {
    /// Registers or updates the tip commit for `(repo_url, git_ref)`.
    pub fn set_commit(
        &self,
        repo_url: impl Into<String>,
        git_ref: impl Into<String>,
        commit: FetchedCommit,
    ) {
        let mut guard = lock(&self.commits);
        guard.insert((repo_url.into(), git_ref.into()), commit);
    }
}

impl GitRepoFetcher for InMemoryGitFetcher {
    fn fetch(
        &self,
        source: &GitOpsSourceView,
        _credential: Option<&[u8]>,
    ) -> Result<FetchedCommit, String> {
        let guard = lock(&self.commits);
        guard
            .get(&(source.repo_url.clone(), source.git_ref.clone()))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "ref `{}` not found in repository `{}`",
                    source.git_ref, source.repo_url
                )
            })
    }
}

/// Default commit signature verifier supporting Ed25519 public keys
/// (`ed25519-hex:<64 hex chars>`, verified via `ring::signature::ED25519`).
#[derive(Default)]
pub struct DefaultSignatureVerifier;

impl CommitSignatureVerifier for DefaultSignatureVerifier {
    fn verify(
        &self,
        commit: &FetchedCommit,
        allowed_signers: &[AllowedSigner],
    ) -> Result<VerifiedSignature, String> {
        let Some(sig) = &commit.signature else {
            return Err("commit is not signed".to_owned());
        };
        let Some(signer) = allowed_signers
            .iter()
            .find(|s| s.kind == sig.kind && s.id == sig.key_id)
        else {
            return Err(format!(
                "commit signer `{}` ({:?}) is not in allowed_signers",
                sig.key_id, sig.kind
            ));
        };

        // Only verify asymmetric Ed25519 signatures over public key material.
        let Some(pk_hex) = signer.public_key.strip_prefix("ed25519-hex:") else {
            return Err(format!(
                "commit signer `{}` uses an unsupported public_key format (expected `ed25519-hex:`)",
                sig.key_id
            ));
        };
        let pk_bytes = decode_hex(pk_hex).ok_or("invalid ed25519 public key hex")?;
        let sig_bytes = decode_hex(&sig.signature_blob).ok_or("invalid signature hex")?;
        let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk_bytes);
        key.verify(sig.payload.as_bytes(), &sig_bytes)
            .map_err(|_| "ed25519 commit signature verification failed".to_owned())?;
        Ok(VerifiedSignature {
            key_id: signer.id.clone(),
            kind: signer.kind,
            label: signer.label.clone(),
        })
    }
}

/// Request payload for an audited break-glass edit on a Git-managed object.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakGlassEditRequest {
    /// Resource kind being modified.
    pub kind: ResourceKind,
    /// Object identifier being modified.
    pub id: String,
    /// Mandatory justification recorded in the admin audit log and lock state.
    pub reason: String,
    /// Replacement specification applied as an emergency override.
    pub new_spec: Value,
}

/// Outcome of a break-glass edit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassOutcome {
    /// Updated object lock showing `drifted: true`.
    pub lock: ManagedObjectLock,
    /// Updated drift report for the owning GitOps source.
    pub drift: DriftReport,
}

/// Outcome of running a pull-mode sync on a GitOps source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcome {
    /// Source ID synced.
    pub source_id: String,
    /// Resulting source status.
    pub status: SyncStatus,
    /// Commit SHA processed, if fetch succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Commit author, if fetch succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Pull request URL, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    /// Verified signer metadata when `require_signed_commits` was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_signer: Option<VerifiedSignature>,
    /// Computed reconciliation plan, when planning succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<PlanFile>,
    /// Drift detected before applying (if any managed objects had diverged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_detected: Option<DriftReport>,
    /// Policy versions created/updated during this sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_versions: Vec<PolicyVersionRecord>,
    /// Error message when `status == SyncStatus::Failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Validation, lint, or test diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    /// Whether changes were auto-deployed (`auto_deploy == true`).
    pub deployed: bool,
    /// Whether published versions are waiting for manual deployment.
    pub pending_manual_deploy: bool,
}

/// Drift endpoint response combining structured diff and YAML patch export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDriftResponse {
    /// Source ID.
    pub source_id: String,
    /// Structured drift report.
    pub drift: DriftReport,
    /// Canonical YAML `PolicyPatch` export (`pal policy export --drifted`).
    pub drift_patch_yaml: String,
    /// Active console locks for objects owned by this source.
    pub locks: Vec<ManagedObjectLock>,
}

/// Suggested patches response combining queued items and YAML patch export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedPatchesResponse {
    /// Source ID.
    pub source_id: String,
    /// Queued console-approved rule patches.
    pub items: Vec<SuggestedRulePatch>,
    /// Canonical YAML `PolicyPatch` export (`pal policy export --suggested`).
    pub patch_yaml: String,
}

/// Inbound push webhook payload accepted at `POST /api/v1/gitops-sources/{id}/hooks`.
#[derive(Clone, Debug, Deserialize)]
pub struct PushWebhookPayload {
    /// Full or short Git ref (`refs/heads/main` or `main`).
    #[serde(rename = "ref")]
    pub git_ref: String,
    /// Head commit SHA after the push.
    pub after: String,
    /// Optional pusher or author label.
    #[serde(default)]
    pub pusher: Option<String>,
}

/// Names a queue of suggested patches.
///
/// Earlier releases stored a queue under its source ID alone. Such a row still
/// loads, and belongs to the tenant that [`GitOpsInner::source_tenant_index`]
/// names until [`GitOpsInner::adopt_patches`] stores it under that tenant. The
/// document is the same list either way, so an earlier release can also read
/// what this one stored.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PatchQueue {
    /// `None` for a queue that an earlier release stored.
    tenant_id: Option<String>,
    source_id: String,
}

impl PatchQueue {
    fn of(tenant_id: &str, source_id: &str) -> Self {
        Self {
            tenant_id: Some(tenant_id.to_owned()),
            source_id: source_id.to_owned(),
        }
    }

    fn unowned(source_id: &str) -> Self {
        Self {
            tenant_id: None,
            source_id: source_id.to_owned(),
        }
    }
}

impl Key for PatchQueue {
    fn to_text(&self) -> String {
        match &self.tenant_id {
            Some(tenant) => (tenant.clone(), self.source_id.clone()).to_text(),
            None => self.source_id.clone(),
        }
    }

    fn from_text(text: &str) -> Option<Self> {
        Some(match <(String, String)>::from_text(text) {
            Some((tenant, source)) => Self::of(&tenant, &source),
            None => Self::unowned(text),
        })
    }
}

/// In-memory tenant state backing GitOps sources, managed objects, locks,
/// version history, and suggested patches.
#[derive(Default)]
struct GitOpsInner {
    /// `tenant_id -> (source_id -> GitOpsSourceRecord)`
    sources: BTreeMap<String, BTreeMap<String, GitOpsSourceRecord>>,
    /// `source_id -> tenant_id` index for inbound HMAC webhooks.
    source_tenant_index: BTreeMap<String, String>,
    /// `tenant_id -> (object_key -> ManagedObject)` live server objects.
    live_objects: BTreeMap<String, BTreeMap<String, ManagedObject>>,
    /// `tenant_id -> (object_key -> ManagedObjectLock)` console lock banners.
    locks: BTreeMap<String, BTreeMap<String, ManagedObjectLock>>,
    /// `tenant_id -> Vec<PolicyVersionRecord>` version provenance history.
    version_history: BTreeMap<String, Vec<PolicyVersionRecord>>,
    /// Console-approval patch queue of each source.
    suggested_patches: BTreeMap<PatchQueue, Vec<SuggestedRulePatch>>,
}

impl GitOpsInner {
    fn owns_source(&self, tenant_id: &str, source_id: &str) -> bool {
        self.source_tenant_index
            .get(source_id)
            .is_some_and(|owner| owner == tenant_id)
    }

    /// The queue of a source, after moving what an earlier release queued for
    /// it under the owning tenant.
    fn adopt_patches(&mut self, tenant_id: &str, source_id: &str) -> &mut Vec<SuggestedRulePatch> {
        let earlier = if self.owns_source(tenant_id, source_id) {
            self.suggested_patches
                .remove(&PatchQueue::unowned(source_id))
        } else {
            None
        };
        let queue = self
            .suggested_patches
            .entry(PatchQueue::of(tenant_id, source_id))
            .or_default();
        if let Some(mut earlier) = earlier {
            earlier.append(queue);
            *queue = earlier;
        }
        queue
    }
}

/// Server-side GitOps service wired into [`crate::mgmt::MgmtState`].
pub struct GitOpsService {
    inner: Tracked<GitOpsInner>,
    fetcher: RwLock<Arc<dyn GitRepoFetcher>>,
    verifier: RwLock<Arc<dyn CommitSignatureVerifier>>,
}

impl Default for GitOpsService {
    fn default() -> Self {
        Self {
            inner: Tracked::new(GitOpsInner::default()),
            fetcher: RwLock::new(Arc::new(UnconfiguredGitFetcher)),
            verifier: RwLock::new(Arc::new(DefaultSignatureVerifier)),
        }
    }
}

impl GitOpsService {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "gitops_source", sources, |k, _| Some(k.clone())),
            part!(
                self.inner,
                "gitops_source_tenant",
                source_tenant_index,
                |_, _| None
            ),
            part!(self.inner, "gitops_object", live_objects, |k, _| Some(
                k.clone()
            ))
            .readable(),
            part!(self.inner, "gitops_lock", locks, |k, _| Some(k.clone())).readable(),
            part!(self.inner, "gitops_history", version_history, |k, _| Some(
                k.clone()
            ))
            .readable(),
            part!(self.inner, "gitops_patch", suggested_patches, |k, _| k
                .tenant_id
                .clone())
            .readable(),
        ]
    }

    /// Replaces the pluggable [`GitRepoFetcher`] implementation.
    pub fn set_fetcher(&self, fetcher: Arc<dyn GitRepoFetcher>) {
        if let Ok(mut guard) = self.fetcher.write() {
            *guard = fetcher;
        }
    }

    /// Replaces the pluggable [`CommitSignatureVerifier`] implementation.
    pub fn set_verifier(&self, verifier: Arc<dyn CommitSignatureVerifier>) {
        if let Ok(mut guard) = self.verifier.write() {
            *guard = verifier;
        }
    }

    fn current_fetcher(&self) -> Arc<dyn GitRepoFetcher> {
        self.fetcher
            .read()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|_| Arc::new(UnconfiguredGitFetcher))
    }

    fn current_verifier(&self) -> Arc<dyn CommitSignatureVerifier> {
        self.verifier
            .read()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|_| Arc::new(DefaultSignatureVerifier))
    }

    /// Lists all GitOps sources belonging to `tenant_id`.
    #[must_use]
    pub fn list_sources(&self, tenant_id: &str) -> Vec<GitOpsSourceView> {
        let guard = lock_tracked(&self.inner);
        guard
            .sources
            .get(tenant_id)
            .map(|m| m.values().map(|r| r.view.clone()).collect())
            .unwrap_or_default()
    }

    /// Gets one GitOps source by `source_id` within `tenant_id`.
    #[must_use]
    pub fn get_source(&self, tenant_id: &str, source_id: &str) -> Option<GitOpsSourceView> {
        let guard = lock_tracked(&self.inner);
        guard
            .sources
            .get(tenant_id)
            .and_then(|m| m.get(source_id))
            .map(|r| r.view.clone())
    }

    /// Creates a new GitOps source after validating repo URL, ref, path,
    /// interval (>= 60s), and allowed signers.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::Validation`] or [`GitOpsError::Conflict`].
    pub fn create_source(
        &self,
        tenant_id: &str,
        id: String,
        input: CreateSourceInput,
        now_secs: i64,
    ) -> Result<GitOpsSourceView, GitOpsError> {
        let id_trimmed = id.trim();
        if id_trimmed.is_empty()
            || id_trimmed.len() > 128
            || id_trimmed != id
            || !id_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(GitOpsError::Validation(
                "source id must be 1..=128 ASCII alphanumeric, '-' or '_' characters".to_owned(),
            ));
        }
        let name = input.name.trim();
        if name.is_empty() {
            return Err(GitOpsError::Validation("name must not be empty".to_owned()));
        }
        validate_repo_url(&input.repo_url)?;
        if input.git_ref.trim().is_empty() {
            return Err(GitOpsError::Validation("ref must not be empty".to_owned()));
        }
        validate_subpath(&input.path)?;
        if input.env.trim().is_empty() {
            return Err(GitOpsError::Validation("env must not be empty".to_owned()));
        }
        let interval_secs = input.interval_secs.unwrap_or(DEFAULT_SYNC_INTERVAL_SECS);
        if interval_secs < MIN_SYNC_INTERVAL_SECS {
            return Err(GitOpsError::Validation(format!(
                "interval_secs must be at least {MIN_SYNC_INTERVAL_SECS} seconds"
            )));
        }
        if input.require_signed_commits && input.allowed_signers.is_empty() {
            return Err(GitOpsError::Validation(
                "allowed_signers must not be empty when require_signed_commits is true".to_owned(),
            ));
        }

        let credential_secret = input
            .credential_secret
            .filter(|s| !s.is_empty())
            .map(|s| Secret::new(s.into_bytes()));
        let webhook_secret = input
            .webhook_secret
            .filter(|s| !s.is_empty())
            .map(|s| Secret::new(s.into_bytes()));

        let view = GitOpsSourceView {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            name: name.to_owned(),
            repo_url: input.repo_url.trim().to_owned(),
            git_ref: input.git_ref.trim().to_owned(),
            path: input.path.trim().trim_matches('/').to_owned(),
            env: input.env.trim().to_owned(),
            credential_ref: input.credential_ref.filter(|s| !s.trim().is_empty()),
            has_credentials: credential_secret.is_some(),
            interval_secs,
            webhook_secret_configured: webhook_secret.is_some(),
            prune: input.prune,
            auto_deploy: input.auto_deploy,
            require_signed_commits: input.require_signed_commits,
            allowed_signers: input.allowed_signers,
            console_approval_mode: input.console_approval_mode,
            drift_resolution: input.drift_resolution,
            status: SyncStatus::OutOfSync,
            last_synced_sha: None,
            last_sync_at: None,
            last_error: None,
            diagnostics: Vec::new(),
            created_at: now_secs,
            updated_at: now_secs,
            revision: 1,
        };

        let mut guard = lock_tracked(&self.inner);
        let tenant_count = guard.sources.get(tenant_id).map_or(0, BTreeMap::len);
        if tenant_count >= MAX_SOURCES_PER_TENANT {
            return Err(GitOpsError::Conflict(format!(
                "tenant has reached the maximum of {MAX_SOURCES_PER_TENANT} gitops sources"
            )));
        }
        if guard.source_tenant_index.contains_key(&id) {
            return Err(GitOpsError::Conflict(format!(
                "gitops source `{id}` already exists"
            )));
        }
        let tenant_sources = guard.sources.entry(tenant_id.to_owned()).or_default();
        if tenant_sources.contains_key(&id) {
            return Err(GitOpsError::Conflict(format!(
                "gitops source `{id}` already exists"
            )));
        }
        if tenant_sources
            .values()
            .any(|s| s.view.name.eq_ignore_ascii_case(&view.name))
        {
            return Err(GitOpsError::Conflict(format!(
                "gitops source named `{}` already exists in this tenant",
                view.name
            )));
        }
        tenant_sources.insert(
            id.clone(),
            GitOpsSourceRecord {
                view: view.clone(),
                credential_secret: credential_secret.map(Sealed),
                webhook_secret: webhook_secret.map(Sealed),
                last_desired_objects: Vec::new(),
            },
        );
        // Left by a source that no longer exists, maybe of another tenant.
        guard.suggested_patches.remove(&PatchQueue::unowned(&id));
        guard.source_tenant_index.insert(id, tenant_id.to_owned());
        Ok(view)
    }

    /// Updates mutable configuration fields of an existing GitOps source.
    ///
    /// Stages all changes onto a candidate copy and validates every invariant
    /// (including duplicate source name, SSRF-safe `repo_url`, credential
    /// re-entry/clearing on origin change, and signed-commit signer presence)
    /// before mutating stored state.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`], [`GitOpsError::Conflict`], or
    /// [`GitOpsError::Validation`].
    pub fn patch_source(
        &self,
        tenant_id: &str,
        source_id: &str,
        patch: PatchSourceInput,
        now_secs: i64,
    ) -> Result<GitOpsSourceView, GitOpsError> {
        enum SecretUpdate {
            Keep,
            Clear,
            Set(Vec<u8>),
        }

        let mut guard = lock_tracked(&self.inner);
        let existing = guard
            .sources
            .get(tenant_id)
            .and_then(|m| m.get(source_id))
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;

        let mut next_view = existing.view.clone();
        let had_cred_secret = existing.credential_secret.is_some();
        let had_cred_ref = existing.view.credential_ref.is_some();
        let mut cred_update = SecretUpdate::Keep;
        let mut wh_update = SecretUpdate::Keep;

        if let Some(name) = patch.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(GitOpsError::Validation("name must not be empty".to_owned()));
            }
            if guard.sources.get(tenant_id).is_some_and(|m| {
                m.iter().any(|(other_id, other)| {
                    other_id != source_id && other.view.name.eq_ignore_ascii_case(trimmed)
                })
            }) {
                return Err(GitOpsError::Conflict(format!(
                    "gitops source named `{trimmed}` already exists in this tenant"
                )));
            }
            next_view.name = trimmed.to_owned();
        }

        let mut origin_changed = false;
        if let Some(url) = patch.repo_url {
            let new_origin = parse_repo_url_origin(&url)?;
            let old_origin = parse_repo_url_origin(&existing.view.repo_url).ok();
            origin_changed = old_origin.as_ref() != Some(&new_origin);
            next_view.repo_url = url.trim().to_owned();
        }

        if let Some(git_ref) = patch.git_ref {
            let trimmed = git_ref.trim();
            if trimmed.is_empty() {
                return Err(GitOpsError::Validation("ref must not be empty".to_owned()));
            }
            next_view.git_ref = trimmed.to_owned();
        }
        if let Some(path) = patch.path {
            validate_subpath(&path)?;
            next_view.path = path.trim().trim_matches('/').to_owned();
        }
        if let Some(env) = patch.env {
            let trimmed = env.trim();
            if trimmed.is_empty() {
                return Err(GitOpsError::Validation("env must not be empty".to_owned()));
            }
            next_view.env = trimmed.to_owned();
        }
        if let Some(interval) = patch.interval_secs {
            if interval < MIN_SYNC_INTERVAL_SECS {
                return Err(GitOpsError::Validation(format!(
                    "interval_secs must be at least {MIN_SYNC_INTERVAL_SECS} seconds"
                )));
            }
            next_view.interval_secs = interval;
        }
        let cred_ref_provided = patch.credential_ref.is_some();
        if let Some(cred_ref) = patch.credential_ref {
            next_view.credential_ref = if cred_ref.trim().is_empty() {
                None
            } else {
                Some(cred_ref.trim().to_owned())
            };
        }
        let cred_secret_reentered_or_cleared = match patch.credential_secret {
            None => false,
            Some(cred_secret) if cred_secret.is_empty() => {
                cred_update = SecretUpdate::Clear;
                next_view.has_credentials = false;
                true
            }
            Some(cred_secret) if cred_secret == REDACTED => {
                if origin_changed && had_cred_secret {
                    return Err(GitOpsError::Validation(
                        "changing repo_url origin requires re-entering or clearing credential_secret"
                            .to_owned(),
                    ));
                }
                false
            }
            Some(cred_secret) => {
                cred_update = SecretUpdate::Set(cred_secret.into_bytes());
                next_view.has_credentials = true;
                true
            }
        };
        if origin_changed && had_cred_secret && !cred_secret_reentered_or_cleared {
            return Err(GitOpsError::Validation(
                "changing repo_url origin requires re-entering or clearing credential_secret"
                    .to_owned(),
            ));
        }
        if origin_changed && had_cred_ref && !cred_ref_provided {
            return Err(GitOpsError::Validation(
                "changing repo_url origin requires re-entering or clearing credential_ref"
                    .to_owned(),
            ));
        }
        if let Some(wh_secret) = patch.webhook_secret {
            if wh_secret.is_empty() {
                wh_update = SecretUpdate::Clear;
                next_view.webhook_secret_configured = false;
            } else {
                wh_update = SecretUpdate::Set(wh_secret.into_bytes());
                next_view.webhook_secret_configured = true;
            }
        }
        if let Some(prune) = patch.prune {
            next_view.prune = prune;
        }
        if let Some(auto_deploy) = patch.auto_deploy {
            next_view.auto_deploy = auto_deploy;
        }
        if let Some(allowed) = patch.allowed_signers {
            next_view.allowed_signers = allowed;
        }
        if let Some(req_sig) = patch.require_signed_commits {
            next_view.require_signed_commits = req_sig;
        }
        if next_view.require_signed_commits && next_view.allowed_signers.is_empty() {
            return Err(GitOpsError::Validation(
                "allowed_signers must not be empty when require_signed_commits is true".to_owned(),
            ));
        }
        if let Some(mode) = patch.console_approval_mode {
            next_view.console_approval_mode = mode;
        }
        if let Some(drift_res) = patch.drift_resolution {
            next_view.drift_resolution = drift_res;
        }
        if let Some(paused) = patch.paused {
            next_view.status = if paused {
                SyncStatus::Paused
            } else {
                SyncStatus::OutOfSync
            };
        }
        next_view.updated_at = now_secs;
        next_view.revision = next_view.revision.saturating_add(1);

        let rec = guard
            .sources
            .get_mut(tenant_id)
            .and_then(|m| m.get_mut(source_id))
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
        rec.view = next_view;
        match cred_update {
            SecretUpdate::Keep => {}
            SecretUpdate::Clear => rec.credential_secret = None,
            SecretUpdate::Set(bytes) => rec.credential_secret = Some(Sealed(Secret::new(bytes))),
        }
        match wh_update {
            SecretUpdate::Keep => {}
            SecretUpdate::Clear => rec.webhook_secret = None,
            SecretUpdate::Set(bytes) => rec.webhook_secret = Some(Sealed(Secret::new(bytes))),
        }
        Ok(rec.view.clone())
    }

    /// Deletes a GitOps source and releases its console locks.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist.
    pub fn delete_source(
        &self,
        tenant_id: &str,
        source_id: &str,
    ) -> Result<GitOpsSourceView, GitOpsError> {
        let mut guard = lock_tracked(&self.inner);
        let removed = guard
            .sources
            .get_mut(tenant_id)
            .and_then(|m| m.remove(source_id))
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
        if guard.owns_source(tenant_id, source_id) {
            guard.source_tenant_index.remove(source_id);
            guard
                .suggested_patches
                .remove(&PatchQueue::unowned(source_id));
        }
        guard
            .suggested_patches
            .remove(&PatchQueue::of(tenant_id, source_id));
        if let Some(locks) = guard.locks.get_mut(tenant_id) {
            locks.retain(|_, l| l.source_id != source_id);
        }
        Ok(removed.view)
    }

    /// Resolves the tenant owning `source_id` for inbound HMAC webhooks.
    #[must_use]
    pub fn tenant_for_source(&self, source_id: &str) -> Option<String> {
        let guard = lock_tracked(&self.inner);
        guard.source_tenant_index.get(source_id).cloned()
    }

    /// Verifies an inbound push webhook HMAC signature for `source_id`.
    ///
    /// Supports both Palisade's replay-protected header
    /// `X-Palisade-Signature: t=<unix>,v1=<hex>` and standard forge
    /// `X-Hub-Signature-256: sha256=<hex>`.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist, or
    /// [`GitOpsError::Unauthorized`] on missing/invalid signature or stale timestamp.
    pub fn verify_webhook_hmac(
        &self,
        tenant_id: &str,
        source_id: &str,
        palisade_sig_header: Option<&str>,
        hub_sig_header: Option<&str>,
        body: &[u8],
        now_secs: i64,
    ) -> Result<(), GitOpsError> {
        let guard = lock_tracked(&self.inner);
        let rec = guard
            .sources
            .get(tenant_id)
            .and_then(|m| m.get(source_id))
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
        let Some(secret) = &rec.webhook_secret else {
            return Err(GitOpsError::Unauthorized(
                "webhook secret is not configured for this GitOps source".to_owned(),
            ));
        };

        if let Some(hdr) = palisade_sig_header {
            return verify_palisade_signature_header(secret.expose(), hdr, body, now_secs);
        }
        if let Some(hdr) = hub_sig_header {
            if hdr.len() > MAX_SIGNATURE_HEADER_LEN {
                return Err(GitOpsError::Unauthorized(
                    "X-Hub-Signature-256 header exceeds maximum allowed length".to_owned(),
                ));
            }
            let Some(hex_tag) = hdr.trim().strip_prefix("sha256=") else {
                return Err(GitOpsError::Unauthorized(
                    "invalid X-Hub-Signature-256 format".to_owned(),
                ));
            };
            if verify_hmac_hex(secret.expose(), body, hex_tag) {
                return Ok(());
            }
            return Err(GitOpsError::Unauthorized(
                "webhook HMAC signature verification failed".to_owned(),
            ));
        }

        Err(GitOpsError::Unauthorized(
            "missing webhook signature header (X-Palisade-Signature or X-Hub-Signature-256)"
                .to_owned(),
        ))
    }

    /// Runs a full pull-mode sync for `source_id`: fetch, commit-signature
    /// verification, layout load, lint, tests, drift check, plan, and apply.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist, or
    /// [`GitOpsError::Conflict`] if the source is currently `Paused`.
    pub fn sync_source(
        &self,
        tenant_id: &str,
        source_id: &str,
        now_secs: i64,
    ) -> Result<SyncOutcome, GitOpsError> {
        // Snapshot source config and credential bytes outside fetcher call.
        let (source_view, cred_bytes, prev_desired) = {
            let guard = lock_tracked(&self.inner);
            let rec = guard
                .sources
                .get(tenant_id)
                .and_then(|m| m.get(source_id))
                .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
            if rec.view.status == SyncStatus::Paused {
                return Err(GitOpsError::Conflict(format!(
                    "gitops source `{source_id}` is paused"
                )));
            }
            let cred = rec
                .credential_secret
                .as_ref()
                .map(|s| Secret::new(s.expose().clone()));
            (rec.view.clone(), cred, rec.last_desired_objects.clone())
        };

        let fetcher = self.current_fetcher();
        let commit = match fetcher.fetch(
            &source_view,
            cred_bytes.as_ref().map(|s| s.expose().as_slice()),
        ) {
            Ok(c) => c,
            Err(err) => {
                return Ok(self.record_sync_failure(
                    tenant_id,
                    source_id,
                    None,
                    None,
                    None,
                    err.clone(),
                    vec![err],
                    now_secs,
                ));
            }
        };

        // 1. Optional commit signature verification.
        let verified_signer = if source_view.require_signed_commits {
            let verifier = self.current_verifier();
            match verifier.verify(&commit, &source_view.allowed_signers) {
                Ok(v) => Some(v),
                Err(err) => {
                    let msg = format!("signed commit verification failed: {err}");
                    return Ok(self.record_sync_failure(
                        tenant_id,
                        source_id,
                        Some(commit.sha),
                        Some(commit.author),
                        commit.pr_url,
                        msg.clone(),
                        vec![msg],
                        now_secs,
                    ));
                }
            }
        } else {
            None
        };

        // 2. Scope files to `source.path` subdirectory if configured, then load bundle.
        let scoped_files = scope_repo_files(&commit.files, &source_view.path);
        let bundle = match load_layout_from_map(&scoped_files, Some(&source_view.env)) {
            Ok(b) => b,
            Err(err) => {
                let msg = format!("layout validation failed: {err}");
                return Ok(self.record_sync_failure(
                    tenant_id,
                    source_id,
                    Some(commit.sha),
                    Some(commit.author),
                    commit.pr_url,
                    msg.clone(),
                    vec![msg],
                    now_secs,
                ));
            }
        };

        // 3. Lint policies according to repo's lint config (errors block sync).
        let lint_diagnostics = lint_bundle_objects(&bundle);
        if !lint_diagnostics.is_empty() {
            let msg = format!(
                "lint failed with {} error(s): {}",
                lint_diagnostics.len(),
                lint_diagnostics[0]
            );
            return Ok(self.record_sync_failure(
                tenant_id,
                source_id,
                Some(commit.sha),
                Some(commit.author),
                commit.pr_url,
                msg,
                lint_diagnostics,
                now_secs,
            ));
        }

        // 4. Optional policy test assertions under `tests/`.
        let test_failures = run_repo_tests(&scoped_files, &bundle);
        if !test_failures.is_empty() {
            let msg = format!("policy tests failed ({} failure(s))", test_failures.len());
            return Ok(self.record_sync_failure(
                tenant_id,
                source_id,
                Some(commit.sha),
                Some(commit.author),
                commit.pr_url,
                msg,
                test_failures,
                now_secs,
            ));
        }

        // 5. Drift detection + plan + dependency-ordered apply under lock.
        let created_at = format_rfc3339(now_secs);
        let mut guard = lock_tracked(&self.inner);
        let live_vec: Vec<ManagedObject> = guard
            .live_objects
            .get(tenant_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();

        let pre_drift = if prev_desired.is_empty() {
            None
        } else {
            let report = detect_drift(
                &prev_desired,
                &live_vec,
                source_id,
                &source_view.env,
                source_view
                    .last_synced_sha
                    .as_deref()
                    .unwrap_or(&commit.sha),
            );
            report.is_drifted().then_some(report)
        };

        let plan = compute_plan(
            &bundle.objects,
            &live_vec,
            &PlanOptions {
                repo_id: source_id.to_owned(),
                env: source_view.env.clone(),
                commit_sha: commit.sha.clone(),
                created_at,
                prune: source_view.prune,
                adopt: false,
            },
        );

        let mut policy_versions = Vec::new();
        let mut resulting_status = SyncStatus::Synced;

        if source_view.drift_resolution == DriftResolutionMode::ReportOnly && pre_drift.is_some() {
            resulting_status = SyncStatus::OutOfSync;
        } else {
            let inner = &mut *guard;
            let tenant_live = inner.live_objects.entry(tenant_id.to_owned()).or_default();
            let tenant_locks = inner.locks.entry(tenant_id.to_owned()).or_default();
            let tenant_history = inner
                .version_history
                .entry(tenant_id.to_owned())
                .or_default();

            let version_source = PolicyVersionSource {
                kind: PolicySourceKind::Gitops,
                repo: Some(source_view.repo_url.clone()),
                commit_sha: Some(commit.sha.clone()),
                author: Some(commit.author.clone()),
                pr_url: commit.pr_url.clone(),
            };

            for action in &plan.actions {
                let key = object_key(action.kind, &action.id);
                match action.action {
                    PlanActionKind::Create | PlanActionKind::Update | PlanActionKind::Adopt => {
                        let next_rev = tenant_live
                            .get(&key)
                            .map_or(1, |existing| existing.revision.saturating_add(1));
                        let mut annotations = BTreeMap::new();
                        annotations.insert(
                            MANAGED_BY_ANNOTATION.to_owned(),
                            managed_by_value(source_id),
                        );
                        let spec = action.desired_spec.clone().unwrap_or(Value::Null);
                        tenant_live.insert(
                            key.clone(),
                            ManagedObject {
                                kind: action.kind,
                                id: action.id.clone(),
                                name: action.name.clone(),
                                tenant_id: Some(tenant_id.to_owned()),
                                revision: next_rev,
                                annotations,
                                spec,
                            },
                        );
                        tenant_locks.insert(
                            key.clone(),
                            ManagedObjectLock {
                                object_key: key,
                                kind: action.kind,
                                id: action.id.clone(),
                                name: action.name.clone(),
                                source_id: source_id.to_owned(),
                                repo_url: source_view.repo_url.clone(),
                                commit_sha: commit.sha.clone(),
                                banner: format!(
                                    "Managed by Git: {}@{}",
                                    source_view.repo_url, commit.sha
                                ),
                                drifted: false,
                                break_glass_reason: None,
                                break_glass_by: None,
                                break_glass_at: None,
                            },
                        );
                        if action.kind == ResourceKind::Policy {
                            let ver = PolicyVersionRecord {
                                policy_id: action.id.clone(),
                                revision: next_rev,
                                source_id: source_id.to_owned(),
                                env: source_view.env.clone(),
                                source: version_source.clone(),
                                deployed: source_view.auto_deploy,
                                recorded_at: now_secs,
                            };
                            tenant_history.push(ver.clone());
                            if tenant_history.len() > MAX_VERSION_HISTORY_PER_TENANT {
                                let excess = tenant_history.len() - MAX_VERSION_HISTORY_PER_TENANT;
                                tenant_history.drain(..excess);
                            }
                            policy_versions.push(ver);
                        }
                    }
                    PlanActionKind::Delete => {
                        tenant_live.remove(&key);
                        tenant_locks.remove(&key);
                    }
                    PlanActionKind::Noop => {
                        if let Some(lock_rec) = tenant_locks.get_mut(&key) {
                            lock_rec.commit_sha = commit.sha.clone();
                            lock_rec.banner =
                                format!("Managed by Git: {}@{}", source_view.repo_url, commit.sha);
                            lock_rec.drifted = false;
                        }
                    }
                    PlanActionKind::SkipUnmanaged => {}
                }
            }
        }

        if let Some(rec) = guard
            .sources
            .get_mut(tenant_id)
            .and_then(|m| m.get_mut(source_id))
        {
            rec.view.status = resulting_status;
            rec.view.last_synced_sha = Some(commit.sha.clone());
            rec.view.last_sync_at = Some(now_secs);
            rec.view.last_error = None;
            rec.view.diagnostics.clear();
            rec.view.updated_at = now_secs;
            rec.last_desired_objects = bundle.objects;
        }

        let deployed = source_view.auto_deploy && !policy_versions.is_empty();
        let pending_manual_deploy = !source_view.auto_deploy && !policy_versions.is_empty();

        Ok(SyncOutcome {
            source_id: source_id.to_owned(),
            status: resulting_status,
            commit_sha: Some(commit.sha),
            author: Some(commit.author),
            pr_url: commit.pr_url,
            verified_signer,
            plan: Some(plan),
            drift_detected: pre_drift,
            policy_versions,
            error: None,
            diagnostics: Vec::new(),
            deployed,
            pending_manual_deploy,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_sync_failure(
        &self,
        tenant_id: &str,
        source_id: &str,
        commit_sha: Option<String>,
        author: Option<String>,
        pr_url: Option<String>,
        error: String,
        diagnostics: Vec<String>,
        now_secs: i64,
    ) -> SyncOutcome {
        let mut guard = lock_tracked(&self.inner);
        if let Some(rec) = guard
            .sources
            .get_mut(tenant_id)
            .and_then(|m| m.get_mut(source_id))
        {
            rec.view.status = SyncStatus::Failed;
            rec.view.last_sync_at = Some(now_secs);
            rec.view.last_error = Some(error.clone());
            rec.view.diagnostics = diagnostics.clone();
            rec.view.updated_at = now_secs;
        }
        SyncOutcome {
            source_id: source_id.to_owned(),
            status: SyncStatus::Failed,
            commit_sha,
            author,
            pr_url,
            verified_signer: None,
            plan: None,
            drift_detected: None,
            policy_versions: Vec::new(),
            error: Some(error),
            diagnostics,
            deployed: false,
            pending_manual_deploy: false,
        }
    }

    /// Computes live drift for `source_id` against its last synced Git HEAD
    /// desired state, along with canonical YAML patch export and lock banners.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist.
    pub fn compute_drift(
        &self,
        tenant_id: &str,
        source_id: &str,
    ) -> Result<SourceDriftResponse, GitOpsError> {
        let guard = lock_tracked(&self.inner);
        let rec = guard
            .sources
            .get(tenant_id)
            .and_then(|m| m.get(source_id))
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
        let live: Vec<ManagedObject> = guard
            .live_objects
            .get(tenant_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        let sha = rec
            .view
            .last_synced_sha
            .as_deref()
            .unwrap_or("uninitialized");
        let drift = detect_drift(
            &rec.last_desired_objects,
            &live,
            source_id,
            &rec.view.env,
            sha,
        );
        let drift_patch_yaml = export_drift_patch(&drift);
        let locks: Vec<ManagedObjectLock> = guard
            .locks
            .get(tenant_id)
            .map(|m| {
                m.values()
                    .filter(|l| l.source_id == source_id)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(SourceDriftResponse {
            source_id: source_id.to_owned(),
            drift,
            drift_patch_yaml,
            locks,
        })
    }

    /// Performs an audited break-glass edit on a Git-managed object, marking
    /// it `drifted` and returning the updated lock and drift report.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::Validation`] if `reason` is blank, or
    /// [`GitOpsError::NotFound`] if the source or managed object does not exist.
    pub fn apply_break_glass_edit(
        &self,
        tenant_id: &str,
        source_id: &str,
        req: BreakGlassEditRequest,
        actor: &str,
        now_secs: i64,
    ) -> Result<BreakGlassOutcome, GitOpsError> {
        let reason = req.reason.trim();
        if reason.is_empty() {
            return Err(GitOpsError::Validation(
                "break-glass edit requires a non-empty reason".to_owned(),
            ));
        }

        let mut guard = lock_tracked(&self.inner);
        let (env, sha, desired) = {
            let rec = guard
                .sources
                .get(tenant_id)
                .and_then(|m| m.get(source_id))
                .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;
            (
                rec.view.env.clone(),
                rec.view
                    .last_synced_sha
                    .clone()
                    .unwrap_or_else(|| "unknown".to_owned()),
                rec.last_desired_objects.clone(),
            )
        };

        let key = object_key(req.kind, &req.id);
        let obj = guard
            .live_objects
            .get_mut(tenant_id)
            .and_then(|m| m.get_mut(&key))
            .ok_or_else(|| GitOpsError::NotFound(format!("managed object `{key}`")))?;
        if obj
            .annotations
            .get(MANAGED_BY_ANNOTATION)
            .map(String::as_str)
            != Some(managed_by_value(source_id).as_str())
        {
            return Err(GitOpsError::NotFound(format!(
                "object `{key}` is not managed by gitops source `{source_id}`"
            )));
        }
        obj.spec = req.new_spec;
        obj.revision = obj.revision.saturating_add(1);

        let updated_lock = {
            let lock_rec = guard
                .locks
                .get_mut(tenant_id)
                .and_then(|m| m.get_mut(&key))
                .ok_or_else(|| GitOpsError::NotFound(format!("lock for `{key}`")))?;
            lock_rec.drifted = true;
            lock_rec.break_glass_reason = Some(reason.to_owned());
            lock_rec.break_glass_by = Some(actor.to_owned());
            lock_rec.break_glass_at = Some(now_secs);
            lock_rec.clone()
        };

        if let Some(rec) = guard
            .sources
            .get_mut(tenant_id)
            .and_then(|m| m.get_mut(source_id))
        {
            rec.view.status = SyncStatus::OutOfSync;
            rec.view.updated_at = now_secs;
        }

        let live_vec: Vec<ManagedObject> = guard
            .live_objects
            .get(tenant_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        let drift = detect_drift(&desired, &live_vec, source_id, &env, &sha);

        Ok(BreakGlassOutcome {
            lock: updated_lock,
            drift,
        })
    }

    /// Returns the console lock banner for a managed object, if Git-managed.
    #[must_use]
    pub fn object_lock(
        &self,
        tenant_id: &str,
        kind: ResourceKind,
        id: &str,
    ) -> Option<ManagedObjectLock> {
        let guard = lock_tracked(&self.inner);
        guard
            .locks
            .get(tenant_id)
            .and_then(|m| m.get(&object_key(kind, id)))
            .cloned()
    }

    /// Returns all live objects currently tracked for `tenant_id`.
    #[must_use]
    pub fn list_live_objects(&self, tenant_id: &str) -> Vec<ManagedObject> {
        let guard = lock_tracked(&self.inner);
        guard
            .live_objects
            .get(tenant_id)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns recorded policy version provenance history for `tenant_id`.
    #[must_use]
    pub fn version_history(&self, tenant_id: &str) -> Vec<PolicyVersionRecord> {
        let guard = lock_tracked(&self.inner);
        guard
            .version_history
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Routes a console-approved rule targeting a Git-managed policy into
    /// either a separate unmanaged rule group or the source's suggested-patch
    /// queue, according to [`ConsoleApprovalMode`].
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist.
    #[allow(clippy::too_many_arguments)]
    pub fn record_console_approval_rule(
        &self,
        tenant_id: &str,
        source_id: &str,
        suggestion_id: String,
        policy_id: &str,
        rule_id: &str,
        rule: Value,
        approved_by: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<ConsoleApprovalOutcome, GitOpsError> {
        let mut guard = lock_tracked(&self.inner);
        let mode = guard
            .sources
            .get(tenant_id)
            .and_then(|m| m.get(source_id))
            .map(|r| r.view.console_approval_mode.clone())
            .ok_or_else(|| GitOpsError::NotFound(format!("gitops source `{source_id}`")))?;

        match mode {
            ConsoleApprovalMode::UnmanagedRuleGroup { rule_group_name } => {
                let rg_id = format!("console-additions-{policy_id}");
                let key = object_key(ResourceKind::RuleGroup, &rg_id);
                let tenant_live = guard.live_objects.entry(tenant_id.to_owned()).or_default();
                let entry = tenant_live.entry(key).or_insert_with(|| ManagedObject {
                    kind: ResourceKind::RuleGroup,
                    id: rg_id.clone(),
                    name: rule_group_name.clone(),
                    tenant_id: Some(tenant_id.to_owned()),
                    revision: 0,
                    annotations: BTreeMap::new(), // Deliberately unmanaged!
                    spec: serde_json::json!({
                        "id": rg_id,
                        "name": rule_group_name,
                        "rules": []
                    }),
                });
                if let Some(rules) = entry
                    .spec
                    .as_object_mut()
                    .and_then(|o| o.get_mut("rules"))
                    .and_then(Value::as_array_mut)
                {
                    rules.push(rule);
                }
                entry.revision = entry.revision.saturating_add(1);
                Ok(ConsoleApprovalOutcome::AddedToUnmanagedRuleGroup {
                    rule_group_id: rg_id,
                    revision: entry.revision,
                })
            }
            ConsoleApprovalMode::SuggestedPatchQueue => {
                let patch = SuggestedRulePatch {
                    id: suggestion_id,
                    policy_id: policy_id.to_owned(),
                    rule_id: rule_id.to_owned(),
                    rule,
                    reason: reason.to_owned(),
                    approved_by: approved_by.to_owned(),
                    created_at: format_rfc3339(now_secs),
                };
                let queue = guard.adopt_patches(tenant_id, source_id);
                queue.push(patch.clone());
                if queue.len() > MAX_SUGGESTED_PATCHES_PER_SOURCE {
                    let excess = queue.len() - MAX_SUGGESTED_PATCHES_PER_SOURCE;
                    queue.drain(..excess);
                }
                Ok(ConsoleApprovalOutcome::QueuedSuggestedPatch(patch))
            }
        }
    }

    /// Lists queued suggested patches for `source_id` along with YAML export.
    ///
    /// # Errors
    ///
    /// Returns [`GitOpsError::NotFound`] if the source does not exist.
    pub fn list_suggested_patches(
        &self,
        tenant_id: &str,
        source_id: &str,
    ) -> Result<SuggestedPatchesResponse, GitOpsError> {
        let guard = lock_tracked(&self.inner);
        let exists = guard
            .sources
            .get(tenant_id)
            .is_some_and(|m| m.contains_key(source_id));
        if !exists {
            return Err(GitOpsError::NotFound(format!(
                "gitops source `{source_id}`"
            )));
        }
        let earlier = guard
            .suggested_patches
            .get(&PatchQueue::unowned(source_id))
            .filter(|_| guard.owns_source(tenant_id, source_id));
        let own = guard
            .suggested_patches
            .get(&PatchQueue::of(tenant_id, source_id));
        let items: Vec<SuggestedRulePatch> =
            earlier.into_iter().chain(own).flatten().cloned().collect();
        let patch_yaml = export_suggested_patch(&items);
        Ok(SuggestedPatchesResponse {
            source_id: source_id.to_owned(),
            items,
            patch_yaml,
        })
    }
}

/// Outcome of routing a console-approved rule on a Git-managed policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ConsoleApprovalOutcome {
    /// Rule was appended to an unmanaged console-additions rule group.
    AddedToUnmanagedRuleGroup {
        /// Unmanaged rule group identifier.
        rule_group_id: String,
        /// Updated rule group revision.
        revision: u64,
    },
    /// Rule was queued as a suggested YAML patch for Git commit.
    QueuedSuggestedPatch(SuggestedRulePatch),
}

// ---------------------------------------------------------------------------
// Helpers: validation, linting, testing, HMAC verification
// ---------------------------------------------------------------------------

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Maximum accepted Git repository URL length in bytes.
const MAX_REPO_URL_LEN: usize = 2048;

fn parse_repo_port(raw_port: &str) -> Result<u16, GitOpsError> {
    if raw_port.is_empty() || raw_port.len() > 5 || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GitOpsError::Validation(
            "repo_url has an invalid port".to_owned(),
        ));
    }
    match raw_port.parse::<u16>() {
        Ok(0) | Err(_) => Err(GitOpsError::Validation(
            "repo_url has an invalid port".to_owned(),
        )),
        Ok(p) => Ok(p),
    }
}

fn check_repo_host_ssrf(host: &str) -> Result<String, GitOpsError> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return Err(GitOpsError::Validation(
            "repo_url must include a host".to_owned(),
        ));
    }
    if let Ok(ip) = lower.parse::<std::net::IpAddr>() {
        if crate::mgmt::api::is_blocked_ssrf_ip(ip) {
            return Err(GitOpsError::Validation(format!(
                "repo_url host `{ip}` is blocked by SSRF policy"
            )));
        }
        return Ok(match ip {
            std::net::IpAddr::V4(_) => ip.to_string(),
            std::net::IpAddr::V6(_) => format!("[{ip}]"),
        });
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
    {
        return Err(GitOpsError::Validation(format!(
            "repo_url host `{lower}` is blocked by SSRF policy"
        )));
    }
    Ok(lower)
}

fn parse_bracketed_or_named_host(raw: &str) -> Result<String, GitOpsError> {
    if let Some(bracketed) = raw.strip_prefix('[') {
        let Some(inside) = bracketed.strip_suffix(']') else {
            return Err(GitOpsError::Validation(
                "repo_url has a malformed IPv6 literal".to_owned(),
            ));
        };
        let Ok(std::net::IpAddr::V6(_)) = inside.parse::<std::net::IpAddr>() else {
            return Err(GitOpsError::Validation(
                "repo_url has a malformed IPv6 literal".to_owned(),
            ));
        };
        return check_repo_host_ssrf(inside);
    }
    let canonical = crate::notify::egress::validate_host_name(raw)
        .map_err(|e| GitOpsError::Validation(format!("repo_url host invalid: {e}")))?;
    check_repo_host_ssrf(&canonical)
}

/// Validates a Git repository URL and returns its canonical `(scheme, host, port)` origin.
fn parse_repo_url_origin(url: &str) -> Result<(String, String, u16), GitOpsError> {
    if url.chars().any(char::is_control) {
        return Err(GitOpsError::Validation(
            "repo_url must not contain control characters".to_owned(),
        ));
    }
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(GitOpsError::Validation(
            "repo_url must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_REPO_URL_LEN {
        return Err(GitOpsError::Validation(format!(
            "repo_url exceeds maximum length of {MAX_REPO_URL_LEN} bytes"
        )));
    }
    if trimmed.chars().any(char::is_whitespace) || !trimmed.is_ascii() {
        return Err(GitOpsError::Validation(
            "repo_url must not contain whitespace or non-ASCII characters".to_owned(),
        ));
    }

    if trimmed.starts_with("https://") {
        let parsed = crate::notify::egress::parse_url(trimmed, false)
            .map_err(|e| GitOpsError::Validation(format!("invalid HTTPS repo_url: {e}")))?;
        let canonical_host = check_repo_host_ssrf(&parsed.host)?;
        return Ok(("https".to_owned(), canonical_host, parsed.port));
    }

    if let Some(rest) = trimmed.strip_prefix("ssh://") {
        if rest.contains('#') {
            return Err(GitOpsError::Validation(
                "repo_url must not contain a fragment".to_owned(),
            ));
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, _) = rest.split_at(split);
        if authority.is_empty() || authority.contains('\\') || authority.contains('%') {
            return Err(GitOpsError::Validation(
                "repo_url has an invalid SSH authority".to_owned(),
            ));
        }
        let hostport = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                if userinfo.is_empty() || userinfo.contains(':') || userinfo.contains('@') {
                    return Err(GitOpsError::Validation(
                        "repo_url must not embed plaintext credentials; use credential_ref/credential_secret"
                            .to_owned(),
                    ));
                }
                hp
            }
            None => authority,
        };
        let (canonical_host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
            let Some((inside, after)) = bracketed.split_once(']') else {
                return Err(GitOpsError::Validation(
                    "repo_url has a malformed IPv6 literal".to_owned(),
                ));
            };
            let Ok(std::net::IpAddr::V6(_)) = inside.parse::<std::net::IpAddr>() else {
                return Err(GitOpsError::Validation(
                    "repo_url has a malformed IPv6 literal".to_owned(),
                ));
            };
            let port = if after.is_empty() {
                22
            } else if let Some(p) = after.strip_prefix(':') {
                parse_repo_port(p)?
            } else {
                return Err(GitOpsError::Validation(
                    "repo_url has an invalid port".to_owned(),
                ));
            };
            (check_repo_host_ssrf(inside)?, port)
        } else {
            let (host, port) = match hostport.rsplit_once(':') {
                Some((h, p)) => (h, parse_repo_port(p)?),
                None => (hostport, 22),
            };
            (parse_bracketed_or_named_host(host)?, port)
        };
        return Ok(("ssh".to_owned(), canonical_host, port));
    }

    if let Some(rest) = trimmed.strip_prefix("git@") {
        let Some((host, path)) = rest.split_once(':') else {
            return Err(GitOpsError::Validation(
                "git@ SSH repo_url must use `git@<host>:<path>` syntax".to_owned(),
            ));
        };
        if path.is_empty() || host.contains(['/', '@', '?', '#', '\\', '%']) {
            return Err(GitOpsError::Validation(
                "git@ SSH repo_url must use `git@<host>:<path>` syntax".to_owned(),
            ));
        }
        let canonical_host = parse_bracketed_or_named_host(host)?;
        return Ok(("ssh".to_owned(), canonical_host, 22));
    }

    Err(GitOpsError::Validation(
        "repo_url must use https://, ssh://, or git@ SSH syntax".to_owned(),
    ))
}

fn validate_repo_url(url: &str) -> Result<(), GitOpsError> {
    let _ = parse_repo_url_origin(url)?;
    Ok(())
}

fn validate_subpath(path: &str) -> Result<(), GitOpsError> {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(GitOpsError::Validation(format!(
            "invalid repository subpath `{path}`"
        )));
    }
    Ok(())
}

fn scope_repo_files(files: &BTreeMap<String, String>, subpath: &str) -> BTreeMap<String, String> {
    let clean = subpath.trim().trim_matches('/');
    if clean.is_empty() {
        return files.clone();
    }
    let prefix = format!("{clean}/");
    files
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix(&prefix)
                .map(|stripped| (stripped.to_owned(), v.clone()))
        })
        .collect()
}

fn lint_bundle_objects(bundle: &LoadedBundle) -> Vec<String> {
    let mut errors = Vec::new();
    let require_gov = bundle.config.lint.require_governance_metadata;
    for obj in &bundle.objects {
        let Some(rules) = obj.spec.get("rules").and_then(Value::as_array) else {
            continue;
        };
        for rule in rules {
            let id = rule
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("<missing-id>");
            let action = rule.get("action").and_then(Value::as_str).unwrap_or("");
            let rule_type = rule.get("rule_type").and_then(Value::as_str).unwrap_or("");
            let match_value = rule
                .get("match_value")
                .and_then(Value::as_str)
                .unwrap_or("");
            let owner = rule.get("owner").and_then(Value::as_str).unwrap_or("");
            let justification = rule
                .get("justification")
                .and_then(Value::as_str)
                .unwrap_or("");
            for flag in
                detect_risky_rule_change(action, rule_type, match_value, owner, justification)
            {
                match flag {
                    RiskFlag::UserWritableAllow | RiskFlag::DefaultAllow => {
                        errors.push(format!(
                            "{}:{} rule `{id}`: {}",
                            obj.kind,
                            obj.id,
                            flag.label()
                        ));
                    }
                    RiskFlag::MissingGovernanceMetadata if require_gov => {
                        errors.push(format!(
                            "{}:{} rule `{id}`: {}",
                            obj.kind,
                            obj.id,
                            flag.label()
                        ));
                    }
                    _ => {}
                }
            }
        }
    }
    errors
}

fn run_repo_tests(files: &BTreeMap<String, String>, bundle: &LoadedBundle) -> Vec<String> {
    let mut failures = Vec::new();
    for path in &bundle.test_files {
        let Some(raw) = files.get(path) else {
            continue;
        };
        let parsed = match palisade_policy::dsl::to_json_value(
            raw,
            &palisade_policy::dsl::Limits::DEFAULT,
        ) {
            Ok(v) => v,
            Err(e) => {
                failures.push(format!("{path}: invalid test file: {e}"));
                continue;
            }
        };
        if let Some(cases) = parsed.get("cases").and_then(Value::as_array) {
            for (idx, case) in cases.iter().enumerate() {
                if case.get("expect_pass").and_then(Value::as_bool) == Some(false) {
                    let name = case
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("unnamed");
                    failures.push(format!("{path} case #{idx} (`{name}`): assertion failed"));
                }
            }
        }
    }
    failures
}

/// Checks whether a webhook push `payload_ref` matches a configured `source_ref`.
#[must_use]
pub fn refs_match(source_ref: &str, payload_ref: &str) -> bool {
    source_ref.trim() == payload_ref.trim()
        || strip_ref_prefix(source_ref) == strip_ref_prefix(payload_ref)
}

fn strip_ref_prefix(r: &str) -> &str {
    let trimmed = r.trim();
    trimmed
        .strip_prefix("refs/heads/")
        .or_else(|| trimmed.strip_prefix("refs/tags/"))
        .unwrap_or(trimmed)
}

/// Computes `X-Palisade-Signature` hex tag: `HMAC-SHA256(secret, "<timestamp>.<body>")`.
#[must_use]
pub fn compute_palisade_hmac_hex(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    hex_lower(ctx.sign().as_ref())
}

/// Computes `X-Hub-Signature-256` hex tag: `HMAC-SHA256(secret, <body>)`.
#[must_use]
pub fn compute_github_hmac_hex(secret: &[u8], body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let tag = ring::hmac::sign(&key, body);
    hex_lower(tag.as_ref())
}

fn verify_palisade_signature_header(
    secret: &[u8],
    header: &str,
    body: &[u8],
    now_secs: i64,
) -> Result<(), GitOpsError> {
    if header.len() > MAX_SIGNATURE_HEADER_LEN {
        return Err(GitOpsError::Unauthorized(
            "X-Palisade-Signature header exceeds maximum allowed length".to_owned(),
        ));
    }
    let mut timestamp: Option<i64> = None;
    let mut tags: Vec<&str> = Vec::new();
    for part in header.split(',') {
        let segment = part.trim();
        let Some((k, v)) = segment.split_once('=') else {
            return Err(GitOpsError::Unauthorized(
                "malformed X-Palisade-Signature segment".to_owned(),
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(GitOpsError::Unauthorized(
                "malformed X-Palisade-Signature segment".to_owned(),
            ));
        }
        match key {
            "t" => {
                if timestamp.is_some() {
                    return Err(GitOpsError::Unauthorized(
                        "X-Palisade-Signature contains duplicate `t=` timestamp".to_owned(),
                    ));
                }
                let parsed = val.parse::<i64>().map_err(|_| {
                    GitOpsError::Unauthorized(
                        "X-Palisade-Signature missing valid `t=` timestamp".to_owned(),
                    )
                })?;
                timestamp = Some(parsed);
            }
            "v1" => {
                if tags.len() >= MAX_SIGNATURE_CANDIDATES {
                    return Err(GitOpsError::Unauthorized(
                        "X-Palisade-Signature exceeds maximum `v1=` signature count".to_owned(),
                    ));
                }
                tags.push(val);
            }
            _ => {}
        }
    }
    let Some(ts) = timestamp else {
        return Err(GitOpsError::Unauthorized(
            "X-Palisade-Signature missing valid `t=` timestamp".to_owned(),
        ));
    };
    if now_secs.abs_diff(ts) > WEBHOOK_REPLAY_WINDOW_SECS.unsigned_abs() {
        return Err(GitOpsError::Unauthorized(
            "webhook signature timestamp outside replay window".to_owned(),
        ));
    }
    if tags.is_empty() {
        return Err(GitOpsError::Unauthorized(
            "X-Palisade-Signature missing `v1=` signature".to_owned(),
        ));
    }
    let mut msg = Vec::with_capacity(body.len() + 24);
    msg.extend_from_slice(ts.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(body);
    if tags.iter().any(|tag| verify_hmac_hex(secret, &msg, tag)) {
        Ok(())
    } else {
        Err(GitOpsError::Unauthorized(
            "webhook HMAC signature verification failed".to_owned(),
        ))
    }
}

fn verify_hmac_hex(secret: &[u8], message: &[u8], tag_hex: &str) -> bool {
    let Some(tag) = decode_hex(tag_hex) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::verify(&key, message, &tag).is_ok()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || s.len() > 256 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn format_rfc3339(secs: i64) -> String {
    jiff::Timestamp::from_second(secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cap_tests {
    use super::*;
    use palisade_policy::gitops::layout::{ScaffoldOptions, scaffold_repo};

    #[test]
    fn version_history_is_capped_per_tenant() {
        let svc = GitOpsService::default();
        let fetcher = Arc::new(InMemoryGitFetcher::default());
        svc.set_fetcher(fetcher.clone());
        let repo_url = "https://git.example.com/org/policy.git";
        svc.create_source(
            "t1",
            "src-cap".to_owned(),
            CreateSourceInput {
                id: None,
                name: "Cap Source".to_owned(),
                repo_url: repo_url.to_owned(),
                git_ref: "main".to_owned(),
                path: String::new(),
                env: "prod".to_owned(),
                credential_ref: None,
                credential_secret: None,
                interval_secs: None,
                webhook_secret: None,
                prune: false,
                auto_deploy: false,
                require_signed_commits: false,
                allowed_signers: Vec::new(),
                console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
                drift_resolution: DriftResolutionMode::RevertOnNextSync,
            },
            1_700_000_000,
        )
        .unwrap();

        // Pre-seed history near the cap to verify sync_source enforces MAX_VERSION_HISTORY_PER_TENANT
        // and evicts oldest records while keeping the newest ones.
        {
            let mut guard = lock_tracked(&svc.inner);
            let hist = guard.version_history.entry("t1".to_owned()).or_default();
            for i in 0..MAX_VERSION_HISTORY_PER_TENANT {
                let offset = i64::try_from(i).unwrap();
                hist.push(PolicyVersionRecord {
                    policy_id: format!("policy:seed-{i}"),
                    revision: 1,
                    source_id: "src-cap".to_owned(),
                    env: "prod".to_owned(),
                    source: PolicyVersionSource {
                        kind: PolicySourceKind::Gitops,
                        repo: Some(repo_url.to_owned()),
                        commit_sha: Some(format!("seed-{i:04}")),
                        author: Some("ci".to_owned()),
                        pr_url: None,
                    },
                    deployed: false,
                    recorded_at: 1_700_000_000 + offset,
                });
            }
        }

        let files = scaffold_repo(&ScaffoldOptions {
            default_tenant: Some("t1".to_owned()),
            ..ScaffoldOptions::default()
        });
        fetcher.set_commit(
            repo_url,
            "main",
            FetchedCommit {
                sha: "new-head-sha".to_owned(),
                author: "ci".to_owned(),
                message: "cap check".to_owned(),
                pr_url: None,
                signature: None,
                files,
            },
        );
        let outcome = svc.sync_source("t1", "src-cap", 1_700_010_000).unwrap();
        assert_eq!(outcome.status, SyncStatus::Synced);
        assert!(!outcome.policy_versions.is_empty());

        let hist = svc.version_history("t1");
        assert_eq!(hist.len(), MAX_VERSION_HISTORY_PER_TENANT);
        assert_eq!(
            hist.last().unwrap().source.commit_sha.as_deref(),
            Some("new-head-sha")
        );
        assert_ne!(
            hist.first().unwrap().source.commit_sha.as_deref(),
            Some("seed-0000")
        );
    }
}
