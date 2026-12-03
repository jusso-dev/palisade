//! Break-glass unlock tokens (#222, mechanism A): a compact structure that
//! the server signs with an `unlock-token` key, bound to one device, and
//! that the agent verifies offline against the trust set it already holds.
//!
//! # What a token says
//!
//! [`Claims`]: the device and tenant it is for, the [`Operations`] it
//! allows, its `nbf`/`exp` window (at most [`MAX_LIFETIME`], 4 h by
//! default on the server), a 128-bit nonce, the issuing administrator, the
//! reason, an optional ticket reference, and whether it is single-use.
//!
//! # What the agent checks
//!
//! [`UnlockToken::verify`], in this order, failing on the first problem:
//!
//! 1. The signing key is listed in the trust set's unlock keys, the
//!    signature names that key's own algorithm, the trust set accepts the
//!    algorithm, and the key's validity window contains `now`.
//! 2. The signature verifies over [`Domain::Unlock`]'s prefix and the
//!    payload, so no other signed object can pass as a token.
//! 3. The device and tenant are this device's.
//! 4. `nbf <= now < exp`. There is no skew allowance on `exp`: a token
//!    never lasts longer than it says.
//!
//! `now` must be the agent's trusted time (#220, ADR 0018), never the wall
//! clock alone. Single-use enforcement needs state, so the agent does it:
//! it records the nonce durably *before* acting on the token and refuses a
//! nonce it has seen (`unlock.replay_rejected`).
//!
//! # Encoding
//!
//! The signed payload is a fixed-layout binary encoding with one valid
//! encoding per token; the decoder refuses anything else.
//!
//! ```text
//! payload  = version:u8 (= 1)
//!            kid:[u8;16]
//!            device:[u8;16] tenant:[u8;16]          UUIDv7
//!            ops:u16                                 known bits only, not 0
//!            nbf:i64 exp:i64                         nbf < exp <= nbf + 30 days
//!            nonce:[u8;16]
//!            issuer:[u8;16]                          UUIDv7
//!            flags:u8                                bit 0: single use
//!            reason_len:u8 (1..=128) reason:utf8
//!            ticket_len:u8 (0..=64)  ticket:utf8
//! token    = payload alg:u8 sig:[u8; length fixed by alg]
//! ```
//!
//! Integers are big-endian; timestamps are microseconds since the Unix
//! epoch. The reason and ticket hold no control characters, so a token can
//! never inject lines into a log.
//!
//! [`UnlockToken::to_text`] renders the token in Crockford base32, in
//! groups of five separated by `-`, for reading out or pasting.
//! [`UnlockToken::from_text`] accepts lower case, spaces and hyphens, and
//! Crockford's aliases (`O` for `0`, `I` and `L` for `1`).
//!
//! # Open question, decided closed
//!
//! A token that is not single-use may only allow
//! [`Operation::Diagnostics`] (#222's proposal). Every other reusable token
//! is refused, by the encoder and the decoder.

pub mod recovery;

use std::fmt;

use crate::events::{HostId, TenantId, Timestamp, Uuid7};

use super::Domain;
use super::key::{Kid, SignatureAlgorithm};
use super::signer::{Signature, Signer, SignerError};
use super::time::{SkewTolerance, TimeError};
use super::trust_set::TrustSet;

/// The payload format version this module reads and writes.
pub const FORMAT_VERSION: u8 = 1;
/// The longest a token may be valid: 30 days.
pub const MAX_LIFETIME_MICROS: i64 = 30 * 86_400 * 1_000_000;
/// The longest a token may be valid, as a duration.
pub const MAX_LIFETIME: std::time::Duration = std::time::Duration::from_secs(30 * 86_400);
/// The default lifetime the server gives a token: 4 hours.
pub const DEFAULT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(4 * 3600);
/// The longest reason, in bytes.
pub const MAX_REASON: usize = 128;
/// The longest ticket reference, in bytes.
pub const MAX_TICKET: usize = 64;
/// The longest binary token: the payload at its largest, plus the longest
/// signature.
pub const MAX_TOKEN_LEN: usize =
    1 + 16 + 16 + 16 + 2 + 8 + 8 + 16 + 16 + 1 + 1 + MAX_REASON + 1 + MAX_TICKET + 1 + 96;
/// The longest binary signed device-release command (#222): payload + algorithm + P-384 signature.
pub const MAX_RELEASE_LEN: usize = 1 + 16 + 16 + 16 + 8 + 8 + 16 + 16 + 1 + MAX_REASON + 1 + 96;
/// The longest text form accepted, before spaces and hyphens are removed.
pub const MAX_TEXT_LEN: usize = 1024;

const FLAG_SINGLE_USE: u8 = 0x01;

/// One operation a token can unlock (#222's protected operations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Operation {
    /// Stop the agent service.
    Stop,
    /// Disable enforcement locally.
    DisableEnforcement,
    /// Uninstall the agent.
    Uninstall,
    /// Install an older version.
    Downgrade,
    /// Change the tamper level locally.
    ChangeTamperLevel,
    /// Enter maintenance mode.
    Maintenance,
    /// Export the decrypted policy cache.
    ExportPolicy,
    /// Collect full diagnostics.
    Diagnostics,
}

impl Operation {
    /// Every operation, in bit order.
    pub const ALL: &'static [Self] = &[
        Self::Stop,
        Self::DisableEnforcement,
        Self::Uninstall,
        Self::Downgrade,
        Self::ChangeTamperLevel,
        Self::Maintenance,
        Self::ExportPolicy,
        Self::Diagnostics,
    ];

    /// The operation's bit in [`Operations`].
    #[must_use]
    pub const fn bit(self) -> u16 {
        match self {
            Self::Stop => 1 << 0,
            Self::DisableEnforcement => 1 << 1,
            Self::Uninstall => 1 << 2,
            Self::Downgrade => 1 << 3,
            Self::ChangeTamperLevel => 1 << 4,
            Self::Maintenance => 1 << 5,
            Self::ExportPolicy => 1 << 6,
            Self::Diagnostics => 1 << 7,
        }
    }

    /// The operation's name in events and on the command line.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::DisableEnforcement => "disable_enforcement",
            Self::Uninstall => "uninstall",
            Self::Downgrade => "downgrade",
            Self::ChangeTamperLevel => "change_tamper_level",
            Self::Maintenance => "maintenance",
            Self::ExportPolicy => "export_policy",
            Self::Diagnostics => "diagnostics",
        }
    }

    /// Parses an operation name produced by [`Self::label`] as well as the
    /// descriptive `#222` aliases (`maintenance_mode`,
    /// `export_decrypted_policy_cache`, `collect_full_diagnostics`).
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "maintenance_mode" => Some(Self::Maintenance),
            "export_decrypted_policy_cache" => Some(Self::ExportPolicy),
            "collect_full_diagnostics" => Some(Self::Diagnostics),
            other => Self::ALL.iter().copied().find(|op| op.label() == other),
        }
    }

    /// Zero-based bit index (`0..8`) for compact notice encoding.
    #[must_use]
    pub const fn index(self) -> u8 {
        match self {
            Self::Stop => 0,
            Self::DisableEnforcement => 1,
            Self::Uninstall => 2,
            Self::Downgrade => 3,
            Self::ChangeTamperLevel => 4,
            Self::Maintenance => 5,
            Self::ExportPolicy => 6,
            Self::Diagnostics => 7,
        }
    }

    /// Inverse of [`Self::index`].
    #[must_use]
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::Stop),
            1 => Some(Self::DisableEnforcement),
            2 => Some(Self::Uninstall),
            3 => Some(Self::Downgrade),
            4 => Some(Self::ChangeTamperLevel),
            5 => Some(Self::Maintenance),
            6 => Some(Self::ExportPolicy),
            7 => Some(Self::Diagnostics),
            _ => None,
        }
    }
}

/// Generates a random 128-bit unlock token nonce from the OS CSPRNG.
///
/// # Errors
///
/// [`SignerError::Failed`] if the OS secure random source fails.
pub fn random_nonce() -> Result<[u8; 16], SignerError> {
    let mut nonce = [0u8; 16];
    super::crypto::random(&mut nonce).map_err(|e| SignerError::Failed(e.0))?;
    Ok(nonce)
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A non-empty set of [`Operation`]s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Operations(u16);

impl Operations {
    /// A downgrade alone.
    pub const DOWNGRADE: Self = Self(Operation::Downgrade.bit());

    const KNOWN: u16 = 0x00ff;

    /// The set of `ops`, or `None` if it is empty.
    #[must_use]
    pub fn new(ops: &[Operation]) -> Option<Self> {
        let bits = ops.iter().fold(0, |acc, op| acc | op.bit());
        Self::from_bits(bits)
    }

    /// The set with these bits, or `None` if it is empty or has an unknown
    /// bit.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if bits == 0 || bits & !Self::KNOWN != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// The bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether `op` is in the set.
    #[must_use]
    pub const fn contains(self, op: Operation) -> bool {
        self.0 & op.bit() != 0
    }

    /// The operations in the set, in bit order.
    pub fn iter(self) -> impl Iterator<Item = Operation> {
        Operation::ALL
            .iter()
            .copied()
            .filter(move |op| self.contains(*op))
    }
}

/// What a token grants, to whom, for how long.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    /// The signing key.
    pub kid: Kid,
    /// The one device the token is for.
    pub device: HostId,
    /// That device's tenant.
    pub tenant: TenantId,
    /// What it unlocks.
    pub ops: Operations,
    /// Not valid before this instant.
    pub not_before: Timestamp,
    /// Not valid at or after this instant.
    pub expires: Timestamp,
    /// A random 128-bit value; the agent's replay key.
    pub nonce: [u8; 16],
    /// The administrator who issued it.
    pub issuer: Uuid7,
    /// Why it was issued. 1 to [`MAX_REASON`] bytes, no control characters.
    pub reason: String,
    /// The change or incident ticket, if any. At most [`MAX_TICKET`] bytes,
    /// no control characters.
    pub ticket: Option<String>,
    /// Whether it may be used once only.
    pub single_use: bool,
}

impl Claims {
    /// Checks the rules in the module docs that do not need a key.
    ///
    /// # Errors
    ///
    /// The first [`ClaimsError`] that applies.
    pub fn validate(&self) -> Result<(), ClaimsError> {
        let (nbf, exp) = (self.not_before.unix_micros(), self.expires.unix_micros());
        if exp <= nbf {
            return Err(ClaimsError::EmptyWindow);
        }
        if exp.saturating_sub(nbf) > MAX_LIFETIME_MICROS {
            return Err(ClaimsError::TooLong);
        }
        if self.reason.is_empty() || self.reason.len() > MAX_REASON {
            return Err(ClaimsError::Reason);
        }
        if self.reason.chars().any(char::is_control) {
            return Err(ClaimsError::Reason);
        }
        if let Some(ticket) = &self.ticket
            && (ticket.is_empty()
                || ticket.len() > MAX_TICKET
                || ticket.chars().any(char::is_control))
        {
            return Err(ClaimsError::Ticket);
        }
        if !self.single_use && self.ops != Operations(Operation::Diagnostics.bit()) {
            return Err(ClaimsError::ReusableNotDiagnostics);
        }
        Ok(())
    }

    fn encode(&self, version: u8) -> Result<Vec<u8>, ClaimsError> {
        self.validate()?;
        let mut out = Vec::with_capacity(MAX_TOKEN_LEN);
        out.push(version);
        out.extend_from_slice(self.kid.as_bytes());
        out.extend_from_slice(self.device.0.as_bytes());
        out.extend_from_slice(self.tenant.0.as_bytes());
        out.extend_from_slice(&self.ops.bits().to_be_bytes());
        out.extend_from_slice(&self.not_before.unix_micros().to_be_bytes());
        out.extend_from_slice(&self.expires.unix_micros().to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(self.issuer.as_bytes());
        out.push(if self.single_use { FLAG_SINGLE_USE } else { 0 });
        // `validate` bounds both lengths well below 256.
        push_str(&mut out, &self.reason);
        push_str(&mut out, self.ticket.as_deref().unwrap_or(""));
        Ok(out)
    }

    fn decode(r: &mut Reader<'_>, expected_version: u8) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != expected_version {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        let kid = Kid::from_bytes(r.array()?);
        let device = HostId(r.uuid()?);
        let tenant = TenantId(r.uuid()?);
        let ops = Operations::from_bits(u16::from_be_bytes(r.array()?))
            .ok_or(DecodeError::BadOperations)?;
        let not_before = r.timestamp()?;
        let expires = r.timestamp()?;
        let nonce = r.array()?;
        let issuer = r.uuid()?;
        let flags = r.u8()?;
        if flags & !FLAG_SINGLE_USE != 0 {
            return Err(DecodeError::UnknownFlags);
        }
        let reason = r.string(MAX_REASON)?;
        let ticket = r.string(MAX_TICKET)?;
        let claims = Self {
            kid,
            device,
            tenant,
            ops,
            not_before,
            expires,
            nonce,
            issuer,
            reason,
            ticket: (!ticket.is_empty()).then_some(ticket),
            single_use: flags & FLAG_SINGLE_USE != 0,
        };
        claims.validate().map_err(DecodeError::Claims)?;
        Ok(claims)
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    out.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(s.as_bytes());
}

/// A signed unlock token.
#[derive(Clone, PartialEq, Eq)]
pub struct UnlockToken {
    claims: Claims,
    payload: Vec<u8>,
    signature: Signature,
}

impl fmt::Debug for UnlockToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockToken")
            .field("claims", &self.claims)
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

impl UnlockToken {
    /// Encodes `claims` and signs them with the key `claims.kid` in
    /// `signer`, in the [`Domain::Unlock`] domain.
    ///
    /// # Errors
    ///
    /// [`IssueError::Claims`] for claims that break a rule, and
    /// [`IssueError::Signer`] if signing fails, including a key whose
    /// purpose is not `unlock-token`.
    pub fn sign<S: Signer + ?Sized>(claims: Claims, signer: &S) -> Result<Self, IssueError> {
        let payload = claims.encode(FORMAT_VERSION).map_err(IssueError::Claims)?;
        let signature = signer
            .sign(&claims.kid, Domain::Unlock, &payload)
            .map_err(IssueError::Signer)?;
        Ok(Self {
            claims,
            payload,
            signature,
        })
    }

    /// The claims, as decoded. Not verified until [`Self::verify`] says so.
    #[must_use]
    pub const fn claims(&self) -> &Claims {
        &self.claims
    }

    /// The binary token.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.payload.clone();
        out.push(self.signature.algorithm().code());
        out.extend_from_slice(self.signature.bytes());
        out
    }

    /// Decodes a binary token. The signature is not checked: use
    /// [`Self::verify`].
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for anything but one canonical token.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_TOKEN_LEN {
            return Err(DecodeError::TooLong);
        }
        let mut r = Reader(bytes);
        let claims = Claims::decode(&mut r, FORMAT_VERSION)?;
        let payload_len = bytes.len().saturating_sub(r.0.len());
        let payload = bytes.get(..payload_len).ok_or(DecodeError::Truncated)?;
        let alg = SignatureAlgorithm::from_code(r.u8()?).ok_or(DecodeError::UnknownAlgorithm)?;
        let sig = r.take(alg.signature_len())?.to_vec();
        r.finish()?;
        let signature = Signature::new(claims.kid, alg, sig).map_err(|_| DecodeError::Truncated)?;
        Ok(Self {
            claims,
            payload: payload.to_vec(),
            signature,
        })
    }

    /// The token in Crockford base32, in groups of five joined by `-`.
    #[must_use]
    pub fn to_text(&self) -> String {
        crockford::encode_grouped(&self.encode())
    }

    /// Reads [`Self::to_text`]'s form; see the module docs for what is
    /// tolerated.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Text`] for text that is not Crockford base32, and
    /// otherwise as [`Self::decode`].
    pub fn from_text(text: &str) -> Result<Self, DecodeError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(DecodeError::TooLong);
        }
        let bytes = crockford::decode(text).ok_or(DecodeError::Text)?;
        Self::decode(&bytes)
    }

    /// Verifies the token for this `device` and `tenant` against `trust`
    /// at `now` (trusted time), as the module docs describe. `skew` is
    /// allowed on the key's validity window and on `nbf`, never on `exp`.
    ///
    /// # Errors
    ///
    /// The first [`Rejection`] that applies.
    pub fn verify(
        &self,
        trust: &TrustSet,
        device: HostId,
        tenant: TenantId,
        now: Timestamp,
        skew: SkewTolerance,
    ) -> Result<&Claims, Rejection> {
        let kid = self.claims.kid;
        let key = trust
            .unlock_keys()
            .find(|k| k.kid() == kid)
            .ok_or(Rejection::UnknownKey(kid))?;
        let alg = self.signature.algorithm();
        if key.algorithm() != alg || !trust.algorithms().any(|a| a == alg) {
            return Err(Rejection::AlgorithmNotAccepted(alg));
        }
        key.validity()
            .check(now, skew)
            .map_err(|e| Rejection::KeyNotValid(kid, e))?;
        if !key
            .public_key()
            .verify(alg, Domain::Unlock, &self.payload, self.signature.bytes())
        {
            return Err(Rejection::BadSignature);
        }
        if self.claims.device != device || self.claims.tenant != tenant {
            return Err(Rejection::OtherDevice);
        }
        let now_us = now.unix_micros();
        if now_us.saturating_add(skew.as_micros()) < self.claims.not_before.unix_micros() {
            return Err(Rejection::NotYetValid);
        }
        if now_us >= self.claims.expires.unix_micros() {
            return Err(Rejection::Expired);
        }
        Ok(&self.claims)
    }
}

/// Claims for a server-signed device release command (#222): explicitly
/// releases one device from management so it may uninstall without a separate
/// unlock token when policy permits `uninstall.allow_without_token_when_unmanaged`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseClaims {
    /// The signing `unlock-token` key.
    pub kid: Kid,
    /// The device being released.
    pub device: HostId,
    /// That device's tenant.
    pub tenant: TenantId,
    /// Not valid before this instant.
    pub issued_at: Timestamp,
    /// Not valid at or after this instant (at most [`MAX_LIFETIME`] after
    /// `issued_at`).
    pub expires: Timestamp,
    /// Random 128-bit command identifier.
    pub nonce: [u8; 16],
    /// The administrator who issued the release.
    pub issuer: Uuid7,
    /// Mandatory justification (1..=[`MAX_REASON`] bytes, no control chars).
    pub reason: String,
}

impl ReleaseClaims {
    /// Validates window bounds and reason text.
    ///
    /// # Errors
    ///
    /// [`ClaimsError`] if the window or reason is invalid.
    pub fn validate(&self) -> Result<(), ClaimsError> {
        let (nbf, exp) = (self.issued_at.unix_micros(), self.expires.unix_micros());
        if exp <= nbf {
            return Err(ClaimsError::EmptyWindow);
        }
        if exp.saturating_sub(nbf) > MAX_LIFETIME_MICROS {
            return Err(ClaimsError::TooLong);
        }
        if self.reason.is_empty() || self.reason.len() > MAX_REASON {
            return Err(ClaimsError::Reason);
        }
        if self.reason.chars().any(char::is_control) {
            return Err(ClaimsError::Reason);
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, ClaimsError> {
        self.validate()?;
        let mut out = Vec::with_capacity(MAX_RELEASE_LEN);
        out.push(FORMAT_VERSION);
        out.extend_from_slice(self.kid.as_bytes());
        out.extend_from_slice(self.device.0.as_bytes());
        out.extend_from_slice(self.tenant.0.as_bytes());
        out.extend_from_slice(&self.issued_at.unix_micros().to_be_bytes());
        out.extend_from_slice(&self.expires.unix_micros().to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(self.issuer.as_bytes());
        push_str(&mut out, &self.reason);
        Ok(out)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let version = r.u8()?;
        if version != FORMAT_VERSION {
            return Err(DecodeError::UnsupportedVersion(version));
        }
        let kid = Kid::from_bytes(r.array()?);
        let device = HostId(r.uuid()?);
        let tenant = TenantId(r.uuid()?);
        let issued_at = r.timestamp()?;
        let expires = r.timestamp()?;
        let nonce = r.array()?;
        let issuer = r.uuid()?;
        let reason = r.string(MAX_REASON)?;
        let claims = Self {
            kid,
            device,
            tenant,
            issued_at,
            expires,
            nonce,
            issuer,
            reason,
        };
        claims.validate().map_err(DecodeError::Claims)?;
        Ok(claims)
    }
}

/// A signed device-release command (#222), verified offline against the
/// device's trust set under [`Domain::Release`].
#[derive(Clone, PartialEq, Eq)]
pub struct ReleaseCommand {
    claims: ReleaseClaims,
    payload: Vec<u8>,
    signature: Signature,
}

impl fmt::Debug for ReleaseCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleaseCommand")
            .field("claims", &self.claims)
            .field("signature", &self.signature)
            .finish_non_exhaustive()
    }
}

impl ReleaseCommand {
    /// Encodes `claims` and signs them with `claims.kid` in [`Domain::Release`].
    ///
    /// # Errors
    ///
    /// [`IssueError`] if claims or signing fail.
    pub fn sign<S: Signer + ?Sized>(claims: ReleaseClaims, signer: &S) -> Result<Self, IssueError> {
        let payload = claims.encode().map_err(IssueError::Claims)?;
        let signature = signer
            .sign(&claims.kid, Domain::Release, &payload)
            .map_err(IssueError::Signer)?;
        Ok(Self {
            claims,
            payload,
            signature,
        })
    }

    /// The decoded claims (unverified until [`Self::verify`] succeeds).
    #[must_use]
    pub const fn claims(&self) -> &ReleaseClaims {
        &self.claims
    }

    /// The canonical binary representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.payload.clone();
        out.push(self.signature.algorithm().code());
        out.extend_from_slice(self.signature.bytes());
        out
    }

    /// Decodes a canonical binary release command.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for malformed or non-canonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_RELEASE_LEN {
            return Err(DecodeError::TooLong);
        }
        let mut r = Reader(bytes);
        let claims = ReleaseClaims::decode(&mut r)?;
        let payload_len = bytes.len().saturating_sub(r.0.len());
        let payload = bytes.get(..payload_len).ok_or(DecodeError::Truncated)?;
        let alg = SignatureAlgorithm::from_code(r.u8()?).ok_or(DecodeError::UnknownAlgorithm)?;
        let sig = r.take(alg.signature_len())?.to_vec();
        r.finish()?;
        let signature = Signature::new(claims.kid, alg, sig).map_err(|_| DecodeError::Truncated)?;
        Ok(Self {
            claims,
            payload: payload.to_vec(),
            signature,
        })
    }

    /// Encodes as grouped Crockford base32 text.
    #[must_use]
    pub fn to_text(&self) -> String {
        crockford::encode_grouped(&self.encode())
    }

    /// Decodes from Crockford base32 text.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on invalid text or payload.
    pub fn from_text(text: &str) -> Result<Self, DecodeError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(DecodeError::TooLong);
        }
        let bytes = crockford::decode(text).ok_or(DecodeError::Text)?;
        Self::decode(&bytes)
    }

    /// Verifies the release command for `device` and `tenant` against `trust`
    /// at `now`. Uses [`Domain::Release`] so an [`UnlockToken`] can never
    /// verify as a release command and vice versa.
    ///
    /// # Errors
    ///
    /// The first [`Rejection`] that applies.
    pub fn verify(
        &self,
        trust: &TrustSet,
        device: HostId,
        tenant: TenantId,
        now: Timestamp,
        skew: SkewTolerance,
    ) -> Result<&ReleaseClaims, Rejection> {
        let kid = self.claims.kid;
        let key = trust
            .unlock_keys()
            .find(|k| k.kid() == kid)
            .ok_or(Rejection::UnknownKey(kid))?;
        let alg = self.signature.algorithm();
        if key.algorithm() != alg || !trust.algorithms().any(|a| a == alg) {
            return Err(Rejection::AlgorithmNotAccepted(alg));
        }
        key.validity()
            .check(now, skew)
            .map_err(|e| Rejection::KeyNotValid(kid, e))?;
        if !key
            .public_key()
            .verify(alg, Domain::Release, &self.payload, self.signature.bytes())
        {
            return Err(Rejection::BadSignature);
        }
        if self.claims.device != device || self.claims.tenant != tenant {
            return Err(Rejection::OtherDevice);
        }
        let now_us = now.unix_micros();
        if now_us.saturating_add(skew.as_micros()) < self.claims.issued_at.unix_micros() {
            return Err(Rejection::NotYetValid);
        }
        if now_us >= self.claims.expires.unix_micros() {
            return Err(Rejection::Expired);
        }
        Ok(&self.claims)
    }
}

/// Why a token could not be issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueError {
    /// The claims break a rule.
    Claims(ClaimsError),
    /// The signer failed.
    Signer(SignerError),
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Claims(e) => e.fmt(f),
            Self::Signer(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for IssueError {}

/// A rule the claims break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimsError {
    /// `exp` is not after `nbf`.
    EmptyWindow,
    /// Valid for longer than [`MAX_LIFETIME`].
    TooLong,
    /// The reason is empty, too long or holds a control character.
    Reason,
    /// The ticket is empty (use `None`), too long or holds a control
    /// character.
    Ticket,
    /// Recovery requires a single-use downgrade for a strictly older release.
    InvalidRecovery,
    /// A reusable token allows more than diagnostics.
    ReusableNotDiagnostics,
}

impl fmt::Display for ClaimsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyWindow => "the token expires before it starts",
            Self::TooLong => "the token is valid for more than 30 days",
            Self::Reason => "the reason must be 1 to 128 bytes with no control characters",
            Self::Ticket => "the ticket must be 1 to 64 bytes with no control characters",
            Self::InvalidRecovery => "invalid recovery approval scope",
            Self::ReusableNotDiagnostics => "only a diagnostics token may be reusable",
        })
    }
}

impl std::error::Error for ClaimsError {}

/// Bytes or text that are not one canonical token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ends early.
    Truncated,
    /// Bytes follow the signature.
    TrailingBytes,
    /// Longer than any token.
    TooLong,
    /// The format version is not [`FORMAT_VERSION`].
    UnsupportedVersion(u8),
    /// A UUID is not version 7.
    BadUuid,
    /// A timestamp is outside years 0001 to 9999.
    InvalidTimestamp,
    /// The operations are empty or hold an unknown bit.
    BadOperations,
    /// A flag bit is not known.
    UnknownFlags,
    /// A string is too long or not UTF-8.
    BadString,
    /// The signature algorithm is not known.
    UnknownAlgorithm,
    /// The claims break a rule.
    Claims(ClaimsError),
    /// The text is not Crockford base32.
    Text,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("the token ends early"),
            Self::TrailingBytes => f.write_str("bytes follow the signature"),
            Self::TooLong => f.write_str("the token is too long"),
            Self::UnsupportedVersion(v) => write!(f, "token format version {v} is not supported"),
            Self::BadUuid => f.write_str("an ID is not a version 7 UUID"),
            Self::InvalidTimestamp => f.write_str("a timestamp is out of range"),
            Self::BadOperations => f.write_str("the operations are empty or unknown"),
            Self::UnknownFlags => f.write_str("unknown flags"),
            Self::BadString => f.write_str("a text field is too long or not UTF-8"),
            Self::UnknownAlgorithm => f.write_str("unknown signature algorithm"),
            Self::Claims(e) => e.fmt(f),
            Self::Text => f.write_str("not a token: unexpected characters"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Why the agent refused a token that decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The signing key is not an unlock key in the trust set.
    UnknownKey(Kid),
    /// The signature names an algorithm that is not the key's, or that the
    /// trust set does not accept.
    AlgorithmNotAccepted(SignatureAlgorithm),
    /// The signing key is outside its validity window.
    KeyNotValid(Kid, TimeError),
    /// The signature does not verify.
    BadSignature,
    /// The token is for another device or tenant.
    OtherDevice,
    /// `now` is before `nbf`.
    NotYetValid,
    /// `now` is at or after `exp`.
    Expired,
}

impl Rejection {
    /// A stable name for events.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UnknownKey(_) => "unknown_key",
            Self::AlgorithmNotAccepted(_) => "algorithm_not_accepted",
            Self::KeyNotValid(..) => "key_not_valid",
            Self::BadSignature => "bad_signature",
            Self::OtherDevice => "other_device",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey(kid) => write!(f, "key {kid} is not a trusted unlock key"),
            Self::AlgorithmNotAccepted(alg) => write!(f, "{alg} is not accepted for this key"),
            Self::KeyNotValid(kid, e) => write!(f, "unlock key {kid}: {e}"),
            Self::BadSignature => f.write_str("the signature does not verify"),
            Self::OtherDevice => f.write_str("the token is for another device"),
            Self::NotYetValid => f.write_str("the token is not valid yet"),
            Self::Expired => f.write_str("the token has expired"),
        }
    }
}

impl std::error::Error for Rejection {}

/// A bounds-checked reader over untrusted bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(DecodeError::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn uuid(&mut self) -> Result<Uuid7, DecodeError> {
        Uuid7::from_bytes(self.array()?).ok_or(DecodeError::BadUuid)
    }

    fn timestamp(&mut self) -> Result<Timestamp, DecodeError> {
        Timestamp::from_unix_micros(i64::from_be_bytes(self.array()?))
            .ok_or(DecodeError::InvalidTimestamp)
    }

    fn string(&mut self, max: usize) -> Result<String, DecodeError> {
        let len = usize::from(self.u8()?);
        if len > max {
            return Err(DecodeError::BadString);
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| DecodeError::BadString)
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}

/// Crockford base32, without a check symbol.
pub mod crockford {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    /// Symbols per group in [`encode_grouped`].
    pub const GROUP: usize = 5;

    /// Encodes `bytes`, most significant bit first; the last symbol is
    /// padded with zero bits.
    #[must_use]
    pub fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().saturating_mul(8).div_ceil(5));
        let (mut acc, mut bits) = (0u32, 0u32);
        for &b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(symbol(acc >> bits));
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(symbol(acc << (5 - bits)));
        }
        out
    }

    fn symbol(v: u32) -> char {
        let i = usize::try_from(v & 31).unwrap_or(0);
        char::from(ALPHABET.get(i).copied().unwrap_or(b'0'))
    }

    /// [`encode`], in groups of [`GROUP`] joined by `-`.
    #[must_use]
    pub fn encode_grouped(bytes: &[u8]) -> String {
        let plain = encode(bytes);
        let mut out = String::with_capacity(plain.len() + plain.len() / GROUP);
        for (i, c) in plain.chars().enumerate() {
            if i > 0 && i % GROUP == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// Decodes text from [`encode`] or [`encode_grouped`]. Spaces and
    /// hyphens are ignored, case does not matter, and `O`, `I` and `L` read
    /// as `0`, `1` and `1`. `None` for any other character, or padding bits
    /// that are not zero.
    #[must_use]
    pub fn decode(text: &str) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(text.len().saturating_mul(5) / 8);
        let (mut acc, mut bits) = (0u32, 0u32);
        for c in text.chars() {
            if c == '-' || c.is_ascii_whitespace() {
                continue;
            }
            let v = value(c)?;
            acc = (acc << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            }
            acc &= (1 << bits) - 1;
        }
        // A trailing partial symbol must be padding only: fewer than 5 bits,
        // all zero.
        (bits < 5 && acc == 0).then_some(out)
    }

    fn value(c: char) -> Option<u32> {
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let pos = ALPHABET.iter().position(|&a| char::from(a) == c)?;
        u32::try_from(pos).ok()
    }
}

#[cfg(test)]
mod tests {
    // Tests may index: a panic is a test failure.
    #![allow(clippy::indexing_slicing)]

    use proptest::prelude::*;

    use super::*;
    use crate::pki::{KeyPurpose, KeyStatus, SoftwareSigner, TrustedKey, Validity};

    const MINUTE: i64 = 60 * 1_000_000;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [n; 16];
        b[6] = 0x70 | (n & 0x0f);
        b[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn at(micros: i64) -> Timestamp {
        Timestamp::from_unix_micros(micros).unwrap()
    }

    /// 2026-11-24T00:00:00Z.
    const NOW: i64 = 1_795_478_400_000_000;

    struct Fixture {
        signer: SoftwareSigner,
        unlock: Kid,
        policy: Kid,
        trust: TrustSet,
    }

    fn fixture(alg: SignatureAlgorithm) -> Fixture {
        let mut signer = SoftwareSigner::new();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let root = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let unlock = signer.generate(KeyPurpose::UnlockToken, alg).unwrap();
        let policy = signer.generate(KeyPurpose::PolicySigning, p384).unwrap();
        let year = Validity::new(at(NOW - 180 * DAY), at(NOW + 180 * DAY)).unwrap();
        let listed = |kid: Kid, a| {
            TrustedKey::new(
                signer.public_key(&kid).unwrap(),
                signer.purpose(&kid).unwrap(),
                a,
                KeyStatus::Active,
                year,
            )
            .unwrap()
        };
        let mut trust = TrustSet::new(1, at(NOW), &[p384, SignatureAlgorithm::Ed25519]).unwrap();
        trust.add_trust_key(listed(root, p384)).unwrap();
        trust.add_unlock_key(listed(unlock, alg)).unwrap();
        trust.add_policy_key(listed(policy, p384)).unwrap();
        Fixture {
            signer,
            unlock,
            policy,
            trust,
        }
    }

    fn claims(kid: Kid) -> Claims {
        Claims {
            kid,
            device: HostId(uuid(1)),
            tenant: TenantId(uuid(2)),
            ops: Operations::new(&[Operation::Stop, Operation::Uninstall]).unwrap(),
            not_before: at(NOW - MINUTE),
            expires: at(NOW + 4 * HOUR),
            nonce: [9; 16],
            issuer: uuid(3),
            reason: "replace the disk".to_owned(),
            ticket: Some("CHG-1234".to_owned()),
            single_use: true,
        }
    }

    fn verify(f: &Fixture, token: &UnlockToken, now: i64) -> Result<Claims, Rejection> {
        token
            .verify(
                &f.trust,
                HostId(uuid(1)),
                TenantId(uuid(2)),
                at(now),
                SkewTolerance::DEFAULT,
            )
            .cloned()
    }

    #[test]
    fn recovery_v2_requires_exact_scope_time_nonce_and_signature_domain() {
        use crate::events::Sha256Hex;
        use crate::update::{Arch, Sha512Hex};
        use recovery::{RecoveryError, RecoveryRelease, RecoveryScope};

        let f = fixture(SignatureAlgorithm::Ed25519);
        let mut claims = claims(f.unlock);
        claims.ops = Operations::DOWNGRADE;
        let source = RecoveryRelease {
            version: "1.1.0".parse().unwrap(),
            sha256: Sha256Hex::from_bytes([1; 32]),
            sha512: Sha512Hex::from_bytes([2; 64]),
        };
        let destination = RecoveryRelease {
            version: "1.0.0".parse().unwrap(),
            sha256: Sha256Hex::from_bytes([3; 32]),
            sha512: Sha512Hex::from_bytes([4; 64]),
        };
        let scope = RecoveryScope {
            transaction: uuid(4),
            arch: Arch::X86_64,
            source,
            destination,
        };
        let token = recovery::sign(&claims, &scope, &f.signer).unwrap();
        let check = |text: &str, scope: &RecoveryScope| {
            recovery::verify(
                text,
                &f.trust,
                claims.tenant,
                claims.device,
                scope,
                at(NOW),
                |_| false,
            )
        };
        assert_eq!(check(&token, &scope), Ok(claims.nonce));
        let mutations: &[fn(&mut RecoveryScope)] = &[
            |s| s.transaction = uuid(5),
            |s| s.arch = Arch::Aarch64,
            |s| s.source.version.patch += 1,
            |s| s.destination.version.patch += 1,
            |s| s.source.sha256 = s.destination.sha256,
            |s| s.source.sha512 = s.destination.sha512,
            |s| s.destination.sha256 = s.source.sha256,
            |s| s.destination.sha512 = s.source.sha512,
        ];
        for mutate in mutations {
            let mut changed = scope;
            mutate(&mut changed);
            assert_eq!(check(&token, &changed), Err(RecoveryError::Scope));
        }
        for (tenant, device) in [
            (TenantId(uuid(5)), claims.device),
            (claims.tenant, HostId(uuid(5))),
        ] {
            assert_eq!(
                recovery::verify(&token, &f.trust, tenant, device, &scope, at(NOW), |_| false),
                Err(RecoveryError::Scope)
            );
        }
        for time in [at(claims.not_before.unix_micros() - 1), claims.expires] {
            assert_eq!(
                recovery::verify(
                    &token,
                    &f.trust,
                    claims.tenant,
                    claims.device,
                    &scope,
                    time,
                    |_| false
                ),
                Err(RecoveryError::OutsideWindow)
            );
        }
        assert_eq!(
            recovery::verify(
                &token,
                &f.trust,
                claims.tenant,
                claims.device,
                &scope,
                at(NOW),
                |spent| *spent == claims.nonce
            ),
            Err(RecoveryError::UnavailableNonce)
        );
        assert!(UnlockToken::from_text(&token).is_err());
        assert!(ReleaseCommand::from_text(&token).is_err());
        let legacy = UnlockToken::sign(claims.clone(), &f.signer).unwrap();
        assert!(matches!(
            check(&legacy.to_text(), &scope),
            Err(RecoveryError::Decode(DecodeError::UnsupportedVersion(1)))
        ));

        let mut bytes = crockford::decode(&token).unwrap();
        let payload_len = bytes.len() - 1 - SignatureAlgorithm::Ed25519.signature_len();
        // Substitute the destination SHA-512 in both the wire scope and the
        // expected package evidence. Only the signature can catch this change.
        let mut substituted = bytes.clone();
        substituted[payload_len - 64..payload_len].copy_from_slice(source.sha512.as_bytes());
        let mut substituted_scope = scope;
        substituted_scope.destination.sha512 = source.sha512;
        assert_eq!(
            check(&crockford::encode(&substituted), &substituted_scope),
            Err(RecoveryError::Signature(
                crate::pki::VerifyError::BadSignature
            ))
        );
        let wrong_domain = f
            .signer
            .sign(&claims.kid, Domain::Unlock, &bytes[..payload_len])
            .unwrap();
        bytes[payload_len + 1..].copy_from_slice(wrong_domain.bytes());
        assert_eq!(
            check(&crockford::encode(&bytes), &scope),
            Err(RecoveryError::Signature(
                crate::pki::VerifyError::BadSignature
            ))
        );
        bytes.push(0);
        assert_eq!(
            check(&crockford::encode(&bytes), &scope),
            Err(RecoveryError::Decode(DecodeError::TrailingBytes))
        );

        let upgrade = RecoveryScope {
            source: destination,
            destination: source,
            ..scope
        };
        assert!(recovery::sign(&claims, &upgrade, &f.signer).is_err());
        claims.kid = f.policy;
        assert!(recovery::sign(&claims, &scope, &f.signer).is_err());
        claims.kid = f.unlock;
        claims.ops = Operations::new(&[Operation::Stop, Operation::Downgrade]).unwrap();
        assert!(recovery::sign(&claims, &scope, &f.signer).is_err());
    }

    #[test]
    fn a_token_round_trips_through_bytes_and_text_and_verifies() {
        for alg in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::EcdsaP384Sha384,
        ] {
            let f = fixture(alg);
            let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
            let bytes = token.encode();
            assert!(bytes.len() <= MAX_TOKEN_LEN);
            assert_eq!(UnlockToken::decode(&bytes).unwrap(), token);
            let text = token.to_text();
            assert!(
                text.split('-')
                    .all(|g| g.len() <= crockford::GROUP && !g.is_empty())
            );
            assert_eq!(UnlockToken::from_text(&text).unwrap(), token);
            // Lower case, spaces and the O/I/L aliases are tolerated.
            let sloppy = text.to_lowercase().replace('-', " ");
            assert_eq!(UnlockToken::from_text(&sloppy).unwrap(), token);
            let aliased = text.replace('0', "O").replace('1', "l");
            assert_eq!(UnlockToken::from_text(&aliased).unwrap(), token);
            assert_eq!(verify(&f, &token, NOW).unwrap(), claims(f.unlock));
            assert!(!format!("{token:?}").is_empty());
        }
    }

    #[test]
    fn an_ed25519_token_is_short_enough_to_read_out() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let mut c = claims(f.unlock);
        c.reason = "disk".to_owned();
        c.ticket = None;
        let text = UnlockToken::sign(c, &f.signer).unwrap().to_text();
        // 199 bytes: 319 symbols plus hyphens.
        assert!(text.len() < 400, "{}", text.len());
    }

    #[test]
    fn a_token_for_another_device_or_tenant_is_refused() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
        let other = token.verify(
            &f.trust,
            HostId(uuid(4)),
            TenantId(uuid(2)),
            at(NOW),
            SkewTolerance::DEFAULT,
        );
        assert_eq!(other.unwrap_err(), Rejection::OtherDevice);
        let other = token.verify(
            &f.trust,
            HostId(uuid(1)),
            TenantId(uuid(4)),
            at(NOW),
            SkewTolerance::DEFAULT,
        );
        assert_eq!(other.unwrap_err(), Rejection::OtherDevice);
    }

    #[test]
    fn the_window_is_enforced_with_no_grace_on_expiry() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
        let exp = NOW + 4 * HOUR;
        assert!(verify(&f, &token, exp - 1).is_ok());
        assert_eq!(verify(&f, &token, exp), Err(Rejection::Expired));
        assert_eq!(verify(&f, &token, exp + DAY), Err(Rejection::Expired));
        // `nbf` has the skew allowance.
        assert!(verify(&f, &token, NOW - MINUTE - 4 * MINUTE).is_ok());
        assert_eq!(
            verify(&f, &token, NOW - MINUTE - 6 * MINUTE),
            Err(Rejection::NotYetValid)
        );
    }

    #[test]
    fn a_key_that_is_not_an_unlock_key_or_out_of_window_is_refused() {
        let f = fixture(SignatureAlgorithm::EcdsaP384Sha384);
        // A policy key cannot sign the unlock domain at all.
        assert!(matches!(
            UnlockToken::sign(claims(f.policy), &f.signer),
            Err(IssueError::Signer(SignerError::WrongPurpose { .. }))
        ));
        // An unlock key the trust set does not list.
        let mut other = SoftwareSigner::new();
        let stranger = other
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let token = UnlockToken::sign(claims(stranger), &other).unwrap();
        assert_eq!(
            verify(&f, &token, NOW),
            Err(Rejection::UnknownKey(stranger))
        );
        // The listed key, outside its window.
        let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
        assert!(matches!(
            verify(&f, &token, NOW + 200 * DAY),
            Err(Rejection::KeyNotValid(..))
        ));
    }

    #[test]
    fn any_changed_byte_fails() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
        let bytes = token.encode();
        for i in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[i] ^= 0x01;
            if let Ok(t) = UnlockToken::decode(&changed) {
                assert!(verify(&f, &t, NOW).is_err(), "byte {i}");
            }
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            UnlockToken::decode(&trailing),
            Err(DecodeError::TrailingBytes)
        );
        assert_eq!(
            UnlockToken::decode(&bytes[..bytes.len() - 1]),
            Err(DecodeError::Truncated)
        );
        assert_eq!(UnlockToken::decode(&[]), Err(DecodeError::Truncated));
        let mut v2 = bytes;
        v2[0] = 2;
        assert_eq!(
            UnlockToken::decode(&v2),
            Err(DecodeError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn the_algorithm_must_be_the_keys_and_accepted_by_the_set() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let token = UnlockToken::sign(claims(f.unlock), &f.signer).unwrap();
        // Relabel the signature as ECDSA (with an ECDSA-length signature).
        let mut forged = token.payload.clone();
        forged.push(SignatureAlgorithm::EcdsaP384Sha384.code());
        forged.extend_from_slice(&[0; 96]);
        let forged = UnlockToken::decode(&forged).unwrap();
        assert_eq!(
            verify(&f, &forged, NOW),
            Err(Rejection::AlgorithmNotAccepted(
                SignatureAlgorithm::EcdsaP384Sha384
            ))
        );
        // A set that no longer accepts Ed25519.
        let mut only_p384 = fixture(SignatureAlgorithm::Ed25519);
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut set = TrustSet::new(2, at(NOW), &[p384]).unwrap();
        set.add_trust_key(only_p384.trust.trust_keys().next().unwrap().clone())
            .unwrap();
        only_p384.trust = set;
        let token = UnlockToken::sign(claims(only_p384.unlock), &only_p384.signer).unwrap();
        assert_eq!(
            verify(&only_p384, &token, NOW),
            Err(Rejection::UnknownKey(only_p384.unlock))
        );
    }

    #[test]
    fn claims_rules_are_enforced_by_encoder_and_decoder() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let bad = |edit: fn(&mut Claims), want: ClaimsError| {
            let mut c = claims(f.unlock);
            edit(&mut c);
            assert_eq!(c.validate(), Err(want));
            assert_eq!(
                UnlockToken::sign(c, &f.signer).unwrap_err(),
                IssueError::Claims(want)
            );
        };
        bad(|c| c.expires = c.not_before, ClaimsError::EmptyWindow);
        bad(
            |c| c.expires = at(c.not_before.unix_micros() + 30 * DAY + 1),
            ClaimsError::TooLong,
        );
        bad(|c| c.reason = String::new(), ClaimsError::Reason);
        bad(
            |c| c.reason = "a".repeat(MAX_REASON + 1),
            ClaimsError::Reason,
        );
        bad(|c| c.reason = "line\nbreak".to_owned(), ClaimsError::Reason);
        bad(|c| c.ticket = Some(String::new()), ClaimsError::Ticket);
        bad(
            |c| c.ticket = Some("t".repeat(MAX_TICKET + 1)),
            ClaimsError::Ticket,
        );
        bad(
            |c| c.ticket = Some("\u{1b}[2J".to_owned()),
            ClaimsError::Ticket,
        );
        bad(
            |c| c.single_use = false,
            ClaimsError::ReusableNotDiagnostics,
        );

        // Exactly 30 days, and a reusable diagnostics token, are fine.
        let mut ok = claims(f.unlock);
        ok.expires = at(ok.not_before.unix_micros() + 30 * DAY);
        assert!(ok.validate().is_ok());
        let mut diag = claims(f.unlock);
        diag.single_use = false;
        diag.ops = Operations::new(&[Operation::Diagnostics]).unwrap();
        diag.ticket = None;
        let token = UnlockToken::sign(diag.clone(), &f.signer).unwrap();
        assert_eq!(verify(&f, &token, NOW).unwrap(), diag);

        // A hand-built reusable stop token does not decode.
        let mut c = claims(f.unlock);
        c.single_use = false;
        let mut payload = Vec::new();
        payload.push(FORMAT_VERSION);
        payload.extend_from_slice(c.kid.as_bytes());
        payload.extend_from_slice(c.device.0.as_bytes());
        payload.extend_from_slice(c.tenant.0.as_bytes());
        payload.extend_from_slice(&c.ops.bits().to_be_bytes());
        payload.extend_from_slice(&c.not_before.unix_micros().to_be_bytes());
        payload.extend_from_slice(&c.expires.unix_micros().to_be_bytes());
        payload.extend_from_slice(&c.nonce);
        payload.extend_from_slice(c.issuer.as_bytes());
        payload.push(0);
        push_str(&mut payload, &c.reason);
        push_str(&mut payload, "");
        payload.push(SignatureAlgorithm::Ed25519.code());
        payload.extend_from_slice(&[0; 64]);
        assert_eq!(
            UnlockToken::decode(&payload),
            Err(DecodeError::Claims(ClaimsError::ReusableNotDiagnostics))
        );
    }

    #[test]
    fn unknown_operations_flags_and_algorithms_do_not_decode() {
        let f = fixture(SignatureAlgorithm::Ed25519);
        let bytes = UnlockToken::sign(claims(f.unlock), &f.signer)
            .unwrap()
            .encode();
        // ops at 49..51, flags at 99.
        let mut ops = bytes.clone();
        ops[49] = 0x01;
        assert_eq!(UnlockToken::decode(&ops), Err(DecodeError::BadOperations));
        let mut none = bytes.clone();
        none[49] = 0;
        none[50] = 0;
        assert_eq!(UnlockToken::decode(&none), Err(DecodeError::BadOperations));
        let mut flags = bytes.clone();
        flags[99] = 0x03;
        assert_eq!(UnlockToken::decode(&flags), Err(DecodeError::UnknownFlags));
        let payload_len = bytes.len() - 65;
        let mut alg = bytes.clone();
        alg[payload_len] = 9;
        assert_eq!(
            UnlockToken::decode(&alg),
            Err(DecodeError::UnknownAlgorithm)
        );
        let mut uuid = bytes.clone();
        uuid[17 + 6] = 0x40;
        assert_eq!(UnlockToken::decode(&uuid), Err(DecodeError::BadUuid));
        let mut ts = bytes;
        ts[51..59].copy_from_slice(&i64::MAX.to_be_bytes());
        assert_eq!(UnlockToken::decode(&ts), Err(DecodeError::InvalidTimestamp));
        assert_eq!(
            UnlockToken::decode(&vec![0; MAX_TOKEN_LEN + 1]),
            Err(DecodeError::TooLong)
        );
        assert_eq!(
            UnlockToken::from_text(&"0".repeat(MAX_TEXT_LEN + 1)),
            Err(DecodeError::TooLong)
        );
        assert_eq!(UnlockToken::from_text("U*"), Err(DecodeError::Text));
    }

    #[test]
    fn operations_sets_are_non_empty_and_known() {
        assert!(Operations::new(&[]).is_none());
        assert!(Operations::from_bits(0x100).is_none());
        let all = Operations::new(Operation::ALL).unwrap();
        assert_eq!(all.bits(), 0xff);
        assert_eq!(all.iter().collect::<Vec<_>>(), Operation::ALL);
        let labels: std::collections::BTreeSet<_> =
            Operation::ALL.iter().map(|o| o.label()).collect();
        assert_eq!(labels.len(), Operation::ALL.len());
        assert_eq!(Operation::Stop.to_string(), "stop");
        for r in [
            Rejection::UnknownKey(Kid::from_bytes([0; 16])),
            Rejection::AlgorithmNotAccepted(SignatureAlgorithm::Ed25519),
            Rejection::KeyNotValid(Kid::from_bytes([0; 16]), TimeError::EmptyWindow),
            Rejection::BadSignature,
            Rejection::OtherDevice,
            Rejection::NotYetValid,
            Rejection::Expired,
        ] {
            assert!(!r.to_string().is_empty() && !r.label().is_empty());
        }
    }

    #[test]
    fn crockford_known_answers() {
        assert_eq!(crockford::encode(b""), "");
        assert_eq!(crockford::encode(b"f"), "CR");
        assert_eq!(crockford::encode(b"foobar"), "CSQPYRK1E8");
        assert_eq!(crockford::encode(&[0xff; 5]), "ZZZZZZZZ");
        assert_eq!(crockford::encode_grouped(&[0; 10]), "00000-00000-00000-0");
        assert_eq!(crockford::decode("CSQPYRK1E8").unwrap(), b"foobar");
        assert_eq!(crockford::decode("csqpy-rkie8").unwrap(), b"foobar");
        // Non-zero padding bits.
        assert!(crockford::decode("CS").is_none());
        assert!(crockford::decode("U").is_none());
    }

    #[test]
    fn operation_aliases_and_indices_round_trip() {
        assert_eq!(
            Operation::from_label("maintenance_mode"),
            Some(Operation::Maintenance)
        );
        assert_eq!(
            Operation::from_label("export_decrypted_policy_cache"),
            Some(Operation::ExportPolicy)
        );
        assert_eq!(
            Operation::from_label("collect_full_diagnostics"),
            Some(Operation::Diagnostics)
        );
        for op in Operation::ALL {
            assert_eq!(Operation::from_label(op.label()), Some(*op));
            assert_eq!(Operation::from_index(op.index()), Some(*op));
        }
        assert_eq!(Operation::from_index(8), None);
    }

    #[test]
    fn release_command_signs_verifies_and_is_domain_separated() {
        let mut signer = SoftwareSigner::new();
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let unlock_kid = signer.generate(KeyPurpose::UnlockToken, p384).unwrap();
        let now = Timestamp::from_unix_micros(1_795_478_400_000_000).unwrap();
        let validity = Validity::new(
            Timestamp::from_unix_micros(now.unix_micros() - DAY).unwrap(),
            Timestamp::from_unix_micros(now.unix_micros() + 30 * DAY).unwrap(),
        )
        .unwrap();
        let mut trust = TrustSet::new(1, now, &[p384]).unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_kid).unwrap(),
                    KeyPurpose::RootCa,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    p384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        let device = HostId(uuid(1));
        let tenant = TenantId(uuid(2));
        let claims = ReleaseClaims {
            kid: unlock_kid,
            device,
            tenant,
            issued_at: now,
            expires: Timestamp::from_unix_micros(now.unix_micros() + HOUR).unwrap(),
            nonce: [0x55; 16],
            issuer: uuid(9),
            reason: "Moved to unmanaged group".to_owned(),
        };
        let cmd = ReleaseCommand::sign(claims.clone(), &signer).unwrap();
        let bin = cmd.encode();
        assert_eq!(ReleaseCommand::decode(&bin).unwrap(), cmd);
        let text = cmd.to_text();
        assert_eq!(ReleaseCommand::from_text(&text).unwrap(), cmd);

        let verified = cmd
            .verify(&trust, device, tenant, now, SkewTolerance::DEFAULT)
            .unwrap();
        assert_eq!(verified, &claims);

        // Wrong device is rejected.
        assert_eq!(
            cmd.verify(
                &trust,
                HostId(uuid(99)),
                tenant,
                now,
                SkewTolerance::DEFAULT
            ),
            Err(Rejection::OtherDevice)
        );
        // Expired is rejected.
        assert_eq!(
            cmd.verify(
                &trust,
                device,
                tenant,
                Timestamp::from_unix_micros(now.unix_micros() + HOUR).unwrap(),
                SkewTolerance::DEFAULT
            ),
            Err(Rejection::Expired)
        );
        // Release command bytes cannot decode as UnlockToken.
        assert!(UnlockToken::decode(&bin).is_err());
    }

    proptest! {
        #[test]
        fn crockford_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let text = crockford::encode_grouped(&bytes);
            prop_assert_eq!(crockford::decode(&text).unwrap(), bytes);
        }

        #[test]
        fn decode_never_panics_and_is_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            if let Ok(t) = UnlockToken::decode(&bytes) {
                prop_assert_eq!(t.encode(), bytes);
            }
        }
    }
}
