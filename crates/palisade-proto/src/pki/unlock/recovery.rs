//! Transaction-scoped recovery approvals. The v2 payload starts with the unlock
//! claim fields, followed by the transaction UUID, architecture byte, and the
//! source then destination release (three big-endian u32s, SHA-256, SHA-512).
//! Only the recovery verifier accepts this version and signature domain.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{Claims, ClaimsError, DecodeError, IssueError, Operations, Reader, crockford};
use crate::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use crate::pki::{
    Domain, Signature, SignatureAlgorithm, Signer, SkewTolerance, TrustSet, VerifyError,
};
use crate::update::{AgentVersion, Arch, Sha512Hex, UpdateManifest};

const VERSION: u8 = 2;
const SCOPE_LEN: usize = 16 + 1 + 2 * (12 + 32 + 64);
const MAX_BINARY: usize = super::MAX_TOKEN_LEN + SCOPE_LEN;

/// Device-authenticated retrieval of an already issued recovery credential.
pub const PATH_RECOVERY_GRANT: &str = "/v1/update/recovery-grant";
/// Upper bound for the grouped textual representation.
pub const MAX_GRANT_BYTES: usize = MAX_BINARY * 2;

/// One update attempt per enrolled device per rollout. A terminal device is
/// never re-offered the same rollout. Preserve the rollout's UUIDv7 timestamp
/// and derive its random field from both identifiers, independent of any grant.
#[must_use]
pub fn rollout_transaction(rollout: Uuid7, device: HostId) -> Uuid7 {
    let mut input = b"palisade-rollout-transaction-v1\0".to_vec();
    input.extend_from_slice(rollout.as_bytes());
    input.extend_from_slice(device.0.as_bytes());
    let hash = crate::pki::crypto::sha256(&input);
    let mut bytes = *rollout.as_bytes();
    bytes[6..].copy_from_slice(&hash[..10]);
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    match Uuid7::from_bytes(bytes) {
        Some(id) => id,
        None => unreachable!("version and variant set above"),
    }
}

/// Version and verified MSI digests from a release manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRelease {
    /// Agent version installed by this package.
    pub version: AgentVersion,
    /// Package SHA-256.
    pub sha256: Sha256Hex,
    /// Package SHA-512.
    pub sha512: Sha512Hex,
}

impl From<&UpdateManifest> for RecoveryRelease {
    fn from(manifest: &UpdateManifest) -> Self {
        Self {
            version: manifest.version,
            sha256: manifest.sha256,
            sha512: manifest.sha512,
        }
    }
}

/// Immutable identity of the downgrade within one device's update journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryScope {
    /// Unique per update attempt, stable across interruption of that attempt.
    pub transaction: Uuid7,
    /// Common architecture of both verified packages.
    pub arch: Arch,
    /// Failed candidate (N+1).
    pub source: RecoveryRelease,
    /// Previously installed package (N).
    pub destination: RecoveryRelease,
}

impl RecoveryScope {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(SCOPE_LEN);
        bytes.extend_from_slice(self.transaction.as_bytes());
        bytes.push(match self.arch {
            Arch::X86_64 => 1,
            Arch::Aarch64 => 2,
        });
        for release in [self.source, self.destination] {
            for component in [
                release.version.major,
                release.version.minor,
                release.version.patch,
            ] {
                bytes.extend_from_slice(&component.to_be_bytes());
            }
            bytes.extend_from_slice(release.sha256.as_bytes());
            bytes.extend_from_slice(release.sha512.as_bytes());
        }
        bytes
    }
}

fn valid_scope(claims: &Claims, scope: &RecoveryScope) -> bool {
    claims.single_use
        && claims.ops == Operations::DOWNGRADE
        && scope.source.version > scope.destination.version
}

/// Signs a recovery approval with the management unlock key.
///
/// # Errors
/// Refuses invalid claims, a non-downgrade scope, or a signing failure.
pub fn sign(
    claims: &Claims,
    scope: &RecoveryScope,
    signer: &dyn Signer,
) -> Result<String, IssueError> {
    if !valid_scope(claims, scope) {
        return Err(IssueError::Claims(ClaimsError::InvalidRecovery));
    }
    let mut bytes = claims.encode(VERSION).map_err(IssueError::Claims)?;
    bytes.extend_from_slice(&scope.encode());
    let sig = signer
        .sign(&claims.kid, Domain::Recovery, &bytes)
        .map_err(IssueError::Signer)?;
    bytes.push(sig.algorithm().code());
    bytes.extend_from_slice(sig.bytes());
    Ok(crockford::encode_grouped(&bytes))
}

/// Why a recovery approval could not authorize this transaction.
#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryError {
    /// Malformed or unsupported envelope.
    Decode(DecodeError),
    /// Untrusted key or invalid signature.
    Signature(VerifyError),
    /// Tenant, device, transaction or releases differ from the expected scope.
    Scope,
    /// Trusted time is outside the approval window.
    OutsideWindow,
    /// Delivered revocation or prior redemption blocks this nonce.
    UnavailableNonce,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => e.fmt(f),
            Self::Signature(e) => e.fmt(f),
            Self::Scope => f.write_str("recovery approval scope mismatch"),
            Self::OutsideWindow => f.write_str("outside recovery approval validity window"),
            Self::UnavailableNonce => f.write_str("recovery approval revoked or spent"),
        }
    }
}
impl std::error::Error for RecoveryError {}

impl From<DecodeError> for RecoveryError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

/// Verifies an approval against independently established device identity and
/// journal/package evidence. Returns only its nonce for durable redemption.
/// The caller supplies trusted time and checks its delivered revocations and
/// spent nonces. Verification alone does not consume the nonce.
///
/// # Errors
/// Rejects malformed or untrusted approvals, scope mismatches, times outside
/// the half-open validity window and unavailable nonces.
pub fn verify(
    text: &str,
    trust: &TrustSet,
    tenant: TenantId,
    device: HostId,
    expected: &RecoveryScope,
    now: Timestamp,
    nonce_unavailable: impl FnOnce(&[u8; 16]) -> bool,
) -> Result<[u8; 16], RecoveryError> {
    let grant = verify_grant(text, trust, tenant, device, expected, now)?;
    if nonce_unavailable(&grant.nonce) {
        return Err(RecoveryError::UnavailableNonce);
    }
    Ok(grant.nonce)
}

/// Receipt material from verified signed claims. The digest covers the entire
/// signed payload, including identity, scope, nonce and validity window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedRecoveryGrant {
    /// Nonce checked against delivered revocations and prior redemptions.
    pub nonce: [u8; 16],
    /// Earliest trusted floor at which the receipt can be pruned.
    pub expires: Timestamp,
    /// SHA-256 of the canonical signed payload, independent of text grouping.
    pub payload_hash: Sha256Hex,
}

/// Verifies the signature and exact scope for a protected-state redeemer.
/// The redeemer must check revocations and commit nonce consumption before use.
///
/// # Errors
/// Rejects malformed, untrusted, out-of-scope or out-of-window grants.
pub fn verify_grant(
    text: &str,
    trust: &TrustSet,
    tenant: TenantId,
    device: HostId,
    expected: &RecoveryScope,
    now: Timestamp,
) -> Result<VerifiedRecoveryGrant, RecoveryError> {
    // Grouped Crockford needs fewer than two characters per input byte.
    if text.len() > MAX_GRANT_BYTES {
        return Err(DecodeError::TooLong.into());
    }
    let bytes = crockford::decode(text).ok_or(DecodeError::Text)?;
    if bytes.len() > MAX_BINARY {
        return Err(DecodeError::TooLong.into());
    }
    let mut reader = Reader(&bytes);
    let claims = Claims::decode(&mut reader, VERSION)?;
    let scope = reader.take(SCOPE_LEN)?;
    let payload = bytes
        .get(..bytes.len() - reader.0.len())
        .ok_or(DecodeError::Truncated)?;
    let alg = SignatureAlgorithm::from_code(reader.u8()?).ok_or(DecodeError::UnknownAlgorithm)?;
    let signature = Signature::new(claims.kid, alg, reader.take(alg.signature_len())?.to_vec())
        .map_err(|_| DecodeError::Truncated)?;
    reader.finish()?;
    trust
        .verify(
            Domain::Recovery,
            payload,
            &signature,
            now,
            SkewTolerance::ZERO,
        )
        .map_err(RecoveryError::Signature)?;
    if claims.tenant != tenant
        || claims.device != device
        || !valid_scope(&claims, expected)
        || scope != expected.encode()
    {
        return Err(RecoveryError::Scope);
    }
    if now < claims.not_before || now >= claims.expires {
        return Err(RecoveryError::OutsideWindow);
    }
    Ok(VerifiedRecoveryGrant {
        nonce: claims.nonce,
        expires: claims.expires,
        payload_hash: Sha256Hex::from_bytes(crate::pki::crypto::sha256(payload)),
    })
}
