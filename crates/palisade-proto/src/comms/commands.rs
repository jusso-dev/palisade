//! End-to-end signed server commands (`GetCommands` / `AckCommands`, #62).
//!
//! Commands delivered from the server (or through an untrusted relay) are
//! signed under [`Domain::Command`] and verified against the device's pinned
//! [`TrustSet`] before execution. Transport authentication alone is never
//! trusted for commands (ADR 0015, ADR 0017).
//!
//! Every [`CommandEnvelope`] is rejected fail-closed if:
//! - it has no signatures (`Unsigned`);
//! - a known trust-set key's signature is invalid or mislabelled (`BadSignature`);
//! - no trusted, in-validity key verified the payload (`UntrustedSigner`);
//! - its payload is malformed or uses an unknown format version;
//! - `tenant_id` or `device_id` does not match this device (`WrongTarget`);
//! - `now` is before `issued_at - skew` (`NotYetValid`) or at/after `expires_at` (`Expired`);
//! - its lifetime exceeds [`MAX_COMMAND_LIFETIME_MICROS`] (`LifetimeTooLong`);
//! - its `command_id` or 128-bit `nonce` has already been seen (`Replayed`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::Base64;
use super::repo::Command as RepoCommand;
use crate::events::{BoundedVec, HostId, TenantId, Text, Timestamp, Uuid7};
use crate::pki::{
    Domain, Kid, Signature, SignatureAlgorithm, Signer, SignerError, SkewTolerance, TrustSet,
    VerifyError,
};

/// The signed commands endpoint (`GET /v1/commands`, mTLS).
pub const PATH_COMMANDS: &str = "/v1/commands";
/// The command acknowledgement endpoint (`POST /v1/commands/ack`, mTLS).
pub const PATH_COMMANDS_ACK: &str = "/v1/commands/ack";

/// The command payload format version.
pub const COMMAND_FORMAT_VERSION: u8 = 1;
/// Most signed commands returned in one `GetCommands` batch.
pub const MAX_COMMANDS_PER_BATCH: usize = 16;
/// Most signatures carried on one [`CommandEnvelope`].
pub const MAX_COMMAND_SIGNATURES: usize = 8;
/// Largest signed [`CommandPayload`] JSON bytes accepted.
pub const MAX_COMMAND_PAYLOAD: usize = 8 * 1024;
/// Largest `GetCommands` or `AckCommands` HTTP body accepted, in bytes.
pub const MAX_COMMANDS_BODY: usize = 128 * 1024;
/// Maximum lifetime of a signed command: 7 days, in microseconds.
pub const MAX_COMMAND_LIFETIME_MICROS: i64 = 7 * 86_400 * 1_000_000;
/// Maximum duration a rapid check-in command may request, in seconds (1 hour).
pub const MAX_RAPID_CHECKIN_DURATION_S: u32 = 3_600;
/// Maximum entries kept in [`CommandReplayCache`] before rejecting new commands fail-closed.
pub const MAX_REPLAY_ENTRIES: usize = 4_096;

/// One signed command action the server can instruct a device to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandAction {
    /// Trigger an immediate check-in round.
    ForceCheckIn,
    /// Fetch and apply the latest published policy. When `emergency` is `true`,
    /// the agent bypasses any configured daily `policy_apply_window`.
    RefreshPolicy {
        /// Whether to bypass `policy_apply_window`.
        #[serde(default)]
        emergency: bool,
    },
    /// Collect and report fresh diagnostics on the next check-in.
    CollectDiagnostics,
    /// Temporarily switch the check-in loop into rapid polling mode.
    EnterRapidCheckIn {
        /// Duration of rapid check-in, in seconds (1..=[`MAX_RAPID_CHECKIN_DURATION_S`]).
        duration_s: u32,
    },
    /// Execute a repository sync command (identity upload, file retrieval, or reset, #64).
    Repository {
        /// The repository command to dispatch locally.
        command: RepoCommand,
    },
}

/// The exact payload signed inside a [`CommandEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandPayload {
    /// Format version (`1`).
    pub version: u8,
    /// Unique identifier for this command and its acknowledgement.
    pub command_id: Uuid7,
    /// Tenant this command is bound to.
    pub tenant_id: TenantId,
    /// Device this command is bound to.
    pub device_id: HostId,
    /// Random 128-bit single-use replay nonce.
    pub nonce: Base64<16>,
    /// When the server issued this command.
    pub issued_at: Timestamp,
    /// Instant at or after which the command must be rejected.
    pub expires_at: Timestamp,
    /// The action to execute.
    pub action: CommandAction,
}

impl CommandPayload {
    /// Validates structural bounds and time invariants on this payload.
    ///
    /// # Errors
    ///
    /// [`CommandRejection`] if any invariant fails.
    pub fn validate_structure(&self) -> Result<(), CommandRejection> {
        if self.version != COMMAND_FORMAT_VERSION {
            return Err(CommandRejection::UnsupportedVersion);
        }
        if self.nonce.as_bytes().len() != 16 {
            return Err(CommandRejection::Malformed);
        }
        let lifetime = self
            .expires_at
            .unix_micros()
            .checked_sub(self.issued_at.unix_micros())
            .ok_or(CommandRejection::Malformed)?;
        if lifetime <= 0 {
            return Err(CommandRejection::Malformed);
        }
        if lifetime > MAX_COMMAND_LIFETIME_MICROS {
            return Err(CommandRejection::LifetimeTooLong);
        }
        if let CommandAction::EnterRapidCheckIn { duration_s } = self.action
            && (duration_s == 0 || duration_s > MAX_RAPID_CHECKIN_DURATION_S)
        {
            return Err(CommandRejection::Malformed);
        }
        Ok(())
    }
}

/// One cryptographic signature over a [`CommandEnvelope`]'s payload bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSignature {
    /// The signing key ID (32 lowercase hex digits).
    pub kid: Text<32>,
    /// The signature algorithm label (`ecdsa-p384-sha384` or `ed25519`).
    pub alg: Text<32>,
    /// The raw signature bytes.
    pub sig: Base64<96>,
}

/// An end-to-end signed server command envelope (#62).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandEnvelope {
    /// The exact UTF-8 JSON bytes of [`CommandPayload`] that were signed.
    pub payload: Base64<MAX_COMMAND_PAYLOAD>,
    /// One or more signatures over [`Domain::Command`] followed by `payload`.
    pub signatures: BoundedVec<CommandSignature, MAX_COMMAND_SIGNATURES>,
}

/// Errors encountered while signing a [`CommandEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// The payload failed structural validation.
    InvalidPayload(CommandRejection),
    /// At least one signing key ID is required (at most [`MAX_COMMAND_SIGNATURES`]).
    InvalidKeyList,
    /// The payload could not be encoded or exceeded [`MAX_COMMAND_PAYLOAD`].
    Encode,
    /// The signer failed to produce a signature.
    Sign(SignerError),
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(r) => write!(f, "invalid command payload: {r}"),
            Self::InvalidKeyList => f.write_str("between 1 and 8 signing keys are required"),
            Self::Encode => f.write_str("command payload could not be encoded within bounds"),
            Self::Sign(e) => write!(f, "command signing failed: {e}"),
        }
    }
}

impl std::error::Error for CommandError {}

/// Why a [`CommandEnvelope`] was rejected fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandRejection {
    /// The envelope carried no signatures.
    Unsigned,
    /// The envelope or payload JSON was malformed.
    Malformed,
    /// The payload version is unsupported.
    UnsupportedVersion,
    /// The payload validity window exceeds [`MAX_COMMAND_LIFETIME_MICROS`].
    LifetimeTooLong,
    /// A known trust-set key produced an invalid or mislabelled signature.
    BadSignature,
    /// No valid signature from a currently trusted key in the trust set verified.
    UntrustedSigner,
    /// The command targets a different tenant or device.
    WrongTarget,
    /// Trusted time is earlier than `issued_at - skew`.
    NotYetValid,
    /// Trusted time is at or after `expires_at`.
    Expired,
    /// The command ID or nonce was already processed (or replay cache is full).
    Replayed,
}

impl CommandRejection {
    /// A concise machine-readable rejection reason for acknowledgements and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::Malformed => "malformed",
            Self::UnsupportedVersion => "unsupported_version",
            Self::LifetimeTooLong => "lifetime_too_long",
            Self::BadSignature => "bad_signature",
            Self::UntrustedSigner => "untrusted_signer",
            Self::WrongTarget => "wrong_target",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::Replayed => "replayed",
        }
    }
}

impl fmt::Display for CommandRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for CommandRejection {}

impl CommandEnvelope {
    /// Encodes `payload` and signs the exact bytes with every key in `kids`
    /// under [`Domain::Command`].
    ///
    /// # Errors
    ///
    /// [`CommandError`] if `payload` is invalid, `kids` is empty or too large,
    /// or signing fails.
    pub fn sign(
        payload: &CommandPayload,
        signer: &dyn Signer,
        kids: &[Kid],
    ) -> Result<Self, CommandError> {
        payload
            .validate_structure()
            .map_err(CommandError::InvalidPayload)?;
        if kids.is_empty() || kids.len() > MAX_COMMAND_SIGNATURES {
            return Err(CommandError::InvalidKeyList);
        }
        let bytes = serde_json::to_vec(payload).map_err(|_| CommandError::Encode)?;
        let encoded = Base64::new(bytes).map_err(|_| CommandError::Encode)?;
        let mut sigs = Vec::with_capacity(kids.len());
        for kid in kids {
            let signature = signer
                .sign(kid, Domain::Command, encoded.as_bytes())
                .map_err(CommandError::Sign)?;
            sigs.push(CommandSignature {
                kid: Text::new(signature.kid().to_string()).map_err(|_| CommandError::Encode)?,
                alg: Text::new(signature.algorithm().label()).map_err(|_| CommandError::Encode)?,
                sig: Base64::new(signature.bytes().to_vec()).map_err(|_| CommandError::Encode)?,
            });
        }
        let signatures = BoundedVec::new(sigs).map_err(|_| CommandError::InvalidKeyList)?;
        Ok(Self {
            payload: encoded,
            signatures,
        })
    }

    /// Best-effort extraction of `command_id` from an unverified envelope, used
    /// only so the agent can report a `Rejected` [`CommandAck`] back to the
    /// server when verification fails. Never trust any field returned here.
    #[must_use]
    pub fn unverified_command_id(&self) -> Option<Uuid7> {
        serde_json::from_slice::<CommandPayload>(self.payload.as_bytes())
            .ok()
            .map(|p| p.command_id)
    }

    /// Verifies this envelope fail-closed against `trust`, binding it to
    /// `(tenant, device)` at trusted time `now` with `skew` tolerance on
    /// `issued_at` and key validity (never extending `expires_at`).
    ///
    /// # Errors
    ///
    /// [`CommandRejection`] on the first failed check.
    pub fn verify(
        &self,
        trust: &TrustSet,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        skew: SkewTolerance,
    ) -> Result<CommandPayload, CommandRejection> {
        if self.signatures.is_empty() {
            return Err(CommandRejection::Unsigned);
        }
        let mut verified = false;
        let mut seen_kids = std::collections::BTreeSet::new();
        for entry in self.signatures.iter() {
            let kid = Kid::from_str(entry.kid.as_str()).map_err(|_| CommandRejection::Malformed)?;
            if !seen_kids.insert(kid) {
                return Err(CommandRejection::Malformed);
            }
            let alg = SignatureAlgorithm::from_str(entry.alg.as_str())
                .map_err(|_| CommandRejection::Malformed)?;
            let signature = Signature::new(kid, alg, entry.sig.as_bytes().to_vec())
                .map_err(|_| CommandRejection::Malformed)?;
            match trust.verify(
                Domain::Command,
                self.payload.as_bytes(),
                &signature,
                now,
                skew,
            ) {
                Ok(_) => verified = true,
                Err(VerifyError::UnknownKey(_)) => {}
                Err(VerifyError::Time(_)) => {}
                Err(
                    VerifyError::BadSignature
                    | VerifyError::AlgorithmMismatch
                    | VerifyError::AlgorithmNotAccepted(_),
                ) => return Err(CommandRejection::BadSignature),
            }
        }
        if !verified {
            return Err(CommandRejection::UntrustedSigner);
        }
        let payload: CommandPayload = serde_json::from_slice(self.payload.as_bytes())
            .map_err(|_| CommandRejection::Malformed)?;
        payload.validate_structure()?;
        if payload.tenant_id != tenant || payload.device_id != device {
            return Err(CommandRejection::WrongTarget);
        }
        let earliest = payload
            .issued_at
            .unix_micros()
            .saturating_sub(skew.as_micros());
        if now.unix_micros() < earliest {
            return Err(CommandRejection::NotYetValid);
        }
        if now.unix_micros() >= payload.expires_at.unix_micros() {
            return Err(CommandRejection::Expired);
        }
        Ok(payload)
    }
}

/// Reply to `GET /v1/commands` / `AgentService.GetCommands`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandBatch {
    /// Pending signed command envelopes for this device.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub commands: BoundedVec<CommandEnvelope, MAX_COMMANDS_PER_BATCH>,
}

/// Outcome of handling one signed command on the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandAckStatus {
    /// Command verified and queued locally.
    Accepted,
    /// Command verified and executed.
    Executed,
    /// Command failed cryptographic, target, expiry, or replay verification.
    Rejected,
    /// Command verified, but local execution failed.
    Failed,
}

/// Acknowledgement for one server command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAck {
    /// The command ID being acknowledged.
    pub command_id: Uuid7,
    /// Final or current handling status.
    pub status: CommandAckStatus,
    /// Trusted agent timestamp when the command was handled.
    pub acknowledged_at: Timestamp,
    /// Optional bounded diagnostic detail or rejection reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Text<256>>,
}

/// Request body for `POST /v1/commands/ack` / `AgentService.AckCommands`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAckBatch {
    /// Acknowledgements for handled commands.
    #[serde(default, skip_serializing_if = "BoundedVec::is_empty")]
    pub acks: BoundedVec<CommandAck, MAX_COMMANDS_PER_BATCH>,
}

/// Server receipt for `POST /v1/commands/ack` / `AgentService.AckCommands`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAckReceipt {
    /// Number of acknowledgements matched and recorded.
    pub acknowledged: u32,
    /// Number of acknowledgements whose `command_id` was not pending.
    pub unknown: u32,
}

/// Bounded in-memory replay cache for verified signed commands.
///
/// Tracks both `command_id` and 128-bit `nonce` until each command's
/// `expires_at` passes. Fails closed (`CommandRejection::Replayed`) if a
/// duplicate is seen or if the cache reaches [`MAX_REPLAY_ENTRIES`] with no
/// expired entries to evict.
#[derive(Clone, Debug, Default)]
pub struct CommandReplayCache {
    by_id: BTreeMap<Uuid7, Timestamp>,
    by_nonce: BTreeMap<[u8; 16], Timestamp>,
}

impl CommandReplayCache {
    /// Creates an empty replay cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes entries whose `expires_at <= now`.
    pub fn prune(&mut self, now: Timestamp) {
        self.by_id
            .retain(|_, exp| exp.unix_micros() > now.unix_micros());
        self.by_nonce
            .retain(|_, exp| exp.unix_micros() > now.unix_micros());
    }

    /// Checks and records `payload`'s `command_id` and `nonce`.
    ///
    /// # Errors
    ///
    /// [`CommandRejection::Replayed`] if either identifier has already been
    /// recorded or the cache is saturated, and [`CommandRejection::Malformed`]
    /// if the nonce is not 16 bytes.
    pub fn check_and_record(
        &mut self,
        payload: &CommandPayload,
        now: Timestamp,
    ) -> Result<(), CommandRejection> {
        self.prune(now);
        let nonce: [u8; 16] = payload
            .nonce
            .as_bytes()
            .try_into()
            .map_err(|_| CommandRejection::Malformed)?;
        if self.by_id.contains_key(&payload.command_id) || self.by_nonce.contains_key(&nonce) {
            return Err(CommandRejection::Replayed);
        }
        if self.by_id.len() >= MAX_REPLAY_ENTRIES || self.by_nonce.len() >= MAX_REPLAY_ENTRIES {
            return Err(CommandRejection::Replayed);
        }
        self.by_id.insert(payload.command_id, payload.expires_at);
        self.by_nonce.insert(nonce, payload.expires_at);
        Ok(())
    }

    /// Number of active command IDs currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether no active command IDs are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

/// Generates a random 128-bit command replay nonce from the OS CSPRNG.
///
/// # Errors
///
/// [`SignerError::Failed`] if the OS secure random source fails.
pub fn random_nonce() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    crate::pki::crypto::random(&mut nonce).map_err(|e| SignerError::Failed(e.0))?;
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{KeyPurpose, KeyStatus, SoftwareSigner, TrustedKey, Validity};

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    fn setup() -> (SoftwareSigner, Kid, TrustSet, TenantId, HostId) {
        let mut signer = SoftwareSigner::new();
        let alg = SignatureAlgorithm::EcdsaP384Sha384;
        let root = signer.generate(KeyPurpose::RootCa, alg).unwrap();
        let policy = signer.generate(KeyPurpose::PolicySigning, alg).unwrap();
        let validity = Validity::new(ts(1_700_000_000), ts(1_800_000_000)).unwrap();
        let mut trust = TrustSet::new(1, ts(1_700_000_000), &[alg]).unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root).unwrap(),
                    KeyPurpose::RootCa,
                    alg,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_policy_key(
                TrustedKey::new(
                    signer.public_key(&policy).unwrap(),
                    KeyPurpose::PolicySigning,
                    alg,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        let tenant = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap());
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        (signer, policy, trust, tenant, device)
    }

    fn sample_payload(tenant: TenantId, device: HostId) -> CommandPayload {
        CommandPayload {
            version: COMMAND_FORMAT_VERSION,
            command_id: Uuid7::from_str("019a0000-0000-7000-8000-000000000101").unwrap(),
            tenant_id: tenant,
            device_id: device,
            nonce: Base64::new(vec![0x42; 16]).unwrap(),
            issued_at: ts(1_750_000_000),
            expires_at: ts(1_750_003_600),
            action: CommandAction::RefreshPolicy { emergency: true },
        }
    }

    #[test]
    fn signed_command_verifies_and_rejects_unsigned_tampered_expired_wrong_target_and_replayed() {
        let (signer, kid, trust, tenant, device) = setup();
        let now = ts(1_750_000_100);
        let payload = sample_payload(tenant, device);
        let env = CommandEnvelope::sign(&payload, &signer, &[kid]).unwrap();

        // Valid verification
        let verified = env
            .verify(&trust, tenant, device, now, SkewTolerance::DEFAULT)
            .unwrap();
        assert_eq!(verified, payload);

        // Replay cache accepts once, then rejects duplicate command_id or nonce
        let mut cache = CommandReplayCache::new();
        assert!(cache.check_and_record(&verified, now).is_ok());
        assert_eq!(
            cache.check_and_record(&verified, now),
            Err(CommandRejection::Replayed)
        );
        // Same nonce with different command_id is also rejected
        let mut same_nonce = payload.clone();
        same_nonce.command_id = Uuid7::from_str("019a0000-0000-7000-8000-000000000102").unwrap();
        assert_eq!(
            cache.check_and_record(&same_nonce, now),
            Err(CommandRejection::Replayed)
        );

        // Unsigned rejected fail-closed
        let unsigned = CommandEnvelope {
            payload: env.payload.clone(),
            signatures: BoundedVec::default(),
        };
        assert_eq!(
            unsigned.verify(&trust, tenant, device, now, SkewTolerance::DEFAULT),
            Err(CommandRejection::Unsigned)
        );

        // Tampered payload rejected fail-closed
        let mut bad_bytes = env.payload.as_bytes().to_vec();
        if let Some(first) = bad_bytes.first_mut() {
            *first ^= 0x01;
        }
        let tampered = CommandEnvelope {
            payload: Base64::new(bad_bytes).unwrap(),
            signatures: env.signatures.clone(),
        };
        assert_eq!(
            tampered.verify(&trust, tenant, device, now, SkewTolerance::DEFAULT),
            Err(CommandRejection::BadSignature)
        );

        // Expired rejected fail-closed (no skew grace on expiry)
        assert_eq!(
            env.verify(
                &trust,
                tenant,
                device,
                ts(1_750_003_600),
                SkewTolerance::DEFAULT
            ),
            Err(CommandRejection::Expired)
        );

        // Not yet valid beyond skew rejected
        assert_eq!(
            env.verify(
                &trust,
                tenant,
                device,
                ts(1_749_999_000),
                SkewTolerance::DEFAULT
            ),
            Err(CommandRejection::NotYetValid)
        );

        // Wrong device rejected
        let other_device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap());
        assert_eq!(
            env.verify(&trust, tenant, other_device, now, SkewTolerance::DEFAULT),
            Err(CommandRejection::WrongTarget)
        );

        // Cross-domain signature (Domain::Policy) rejected
        let policy_sig = signer
            .sign(&kid, Domain::Policy, env.payload.as_bytes())
            .unwrap();
        let wrong_domain = CommandEnvelope {
            payload: env.payload.clone(),
            signatures: BoundedVec::new(vec![CommandSignature {
                kid: Text::new(policy_sig.kid().to_string()).unwrap(),
                alg: Text::new(policy_sig.algorithm().label()).unwrap(),
                sig: Base64::new(policy_sig.bytes().to_vec()).unwrap(),
            }])
            .unwrap(),
        };
        assert_eq!(
            wrong_domain.verify(&trust, tenant, device, now, SkewTolerance::DEFAULT),
            Err(CommandRejection::BadSignature)
        );
    }
}
