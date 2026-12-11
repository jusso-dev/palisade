//! Server-side GitOps pull-mode synchronisation, console locking, drift
//! detection, break-glass edits, suggested-patch queues, and HMAC-verified
//! inbound push webhooks (#193).

#![forbid(unsafe_code)]

pub mod routes;
pub mod store;

#[cfg(test)]
mod tests;

pub use store::{
    AllowedSigner, BreakGlassEditRequest, CommitSignature, CommitSignatureVerifier,
    ConsoleApprovalMode, CreateSourceInput, DefaultSignatureVerifier, DriftResolutionMode,
    FetchedCommit, GitOpsError, GitOpsService, GitOpsSourceView, GitRepoFetcher,
    InMemoryGitFetcher, ManagedObjectLock, PatchSourceInput, PolicySourceKind, PolicyVersionRecord,
    PolicyVersionSource, SignerKeyKind, SyncOutcome, SyncStatus, VerifiedSignature,
    compute_github_hmac_hex, compute_palisade_hmac_hex,
};
