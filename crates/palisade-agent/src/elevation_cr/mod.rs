//! Agent-side offline challenge/response elevation verification and sealed
//! protected storage (#159).
//!
//! - [`crypto`]: Mode S (`HKDF-SHA256` per-device key derivation with 2-key
//!   overlap + 8-digit `HMAC-SHA256`), Mode L confidential request sealing
//!   (`X25519 + HKDF-SHA256 + AES-256-GCM`), and Mode L/P/T Ed25519
//!   authorisation verification against pinned tenant public keys.
//! - [`store`]: Sealed local store (`Protector`-encrypted, explicitly NOT
//!   stored in NTFS extended attributes), challenge persistence across cancel,
//!   3-attempt lockout (rejecting even correct codes while locked out),
//!   single-use nonce/`jti` replay cache, monotonic clock-rollback detection,
//!   file-hash-bound multi-use persistence, and reconnect upload queue.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod store;

#[cfg(test)]
mod tests;

pub use crypto::{
    CrCryptoError, DeviceCrKey, DeviceCrKeyRing, MasterCrKey, MatchedKeySlot, PinnedSigningKey,
    PinnedSigningKeySet, TenantEncryptionKeyPair, TenantEncryptionPublicKey, TenantSigningKeyPair,
    VerificationContext, VerifiedModeS, compute_context_digest, compute_mode_s_response,
    generate_mode_s_challenge, generate_mode_s_challenge_with_nonce, seal_mode_l_request,
    verify_mode_s_response, verify_signed_authorisation,
};
pub use store::{
    ClockRollbackGuard, ELEVATION_CR_STORE_PURPOSE, ElevationCrEvent, ElevationCrStore,
    ElevationCrStoreBackend, ElevationCrStoreError, FileSealedBackend, GrantedElevation,
    InMemorySealedBackend, LockoutRecord, OfflineElevationRecord, PendingChallengeRecord,
    PersistedAuthorisation,
};
