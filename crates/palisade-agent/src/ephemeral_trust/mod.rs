//! Agent-side ephemeral trust store and runtime for local build outputs (#168).
//!
//! - [`store`]: HMAC-SHA256 + [`crate::policy_cache::Protector`]-sealed local
//!   trust database indexed by `sha256`, `authenticode_sha256`, `file_id`, and
//!   normalised path, enforcing per-user caps with O(log N) expired-first LRU
//!   eviction, 1 GiB size cap, post-close flat + Authenticode hashing, and
//!   incremental-linker in-place refresh.
//! - [`runtime`]: end-to-end build-output trust creation, execution and
//!   image-load evaluation, write-after-close / rename-over / byte-mutation
//!   invalidation, dev-mode / device-risk / admin-purge / toolchain-version
//!   revocation, optional self-authorisation with forensic quarantine hook,
//!   aggregated `devtrust.*` telemetry, and frequently-trusted promotion
//!   candidate detection.

#![forbid(unsafe_code)]

pub mod runtime;
pub mod store;

#[cfg(test)]
mod tests;

pub use runtime::{
    AdminPurgeFilter, BuilderFileClosedEvent, CreatedRunSummary, DevTrustTelemetryEvent,
    EphemeralTrustRuntime, ExecutionCheckRequest, ExecutionCheckResult, ExpiredSummary,
    FileContentInput, InvalidationReason, PromotionAction, PromotionCandidate,
    QuarantineArchiveHook, QuarantineReceipt, QuarantineUploadRequest, SelfAuthoriseError,
    SelfAuthoriseRequest, SelfAuthoriseResult, TrustCreationOutcome,
};
pub use store::{
    EPHEMERAL_TRUST_STORE_PURPOSE, EphemeralTrustHmacKey, EphemeralTrustStore,
    EphemeralTrustStoreError, FileSealedStoreBackend, MemorySealedStoreBackend, PostCloseDigest,
    SealedStoreBackend, UpsertOutcome, hash_bytes_post_close, hash_file_post_close,
};
