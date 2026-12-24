//! Signed email approval links (#144).
//!
//! A link carries `base64url(claims) "." base64url(Ed25519 signature)`. The
//! claims bind the tenant, the request id **and revision**, the approver the
//! email was sent to, the action, the issue and expiry times, and a random
//! 256-bit nonce. The server keeps only the SHA-256 of each nonce, so a
//! database dump cannot mint or replay links.
//!
//! A link is never enough on its own:
//!
//! - Opening it (`inspect`) changes nothing, so mail link scanners are
//!   harmless.
//! - Redeeming it needs an authenticated console session **as the approver
//!   the link was issued to**. A forwarded link fails with 403 for anyone
//!   else, and the nonce is only consumed after that check, so a wrong user
//!   cannot burn the real approver's link.
//! - The nonce is single use, and the revision binding means any state
//!   change of the request invalidates every outstanding link.
//! - The decision itself still goes through the gateway, which re-checks
//!   permissions, separation of duties and dual control.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::gateway::ChannelOutcome;
use super::sha256_hex;
use crate::mgmt::tracked::{Part, TouchMap, Tracked, lock_tracked};

/// Default link lifetime: 15 minutes.
pub const DEFAULT_LINK_TTL_SECS: i64 = 15 * 60;
/// Shortest configurable link lifetime: 15 minutes.
pub const MIN_LINK_TTL_SECS: i64 = 15 * 60;
/// Longest configurable link lifetime: 7 days.
pub const MAX_LINK_TTL_SECS: i64 = 7 * 86_400;
/// Accepted clock skew on `iat`.
const SKEW_SECS: i64 = 300;
/// Largest token accepted, in bytes.
pub const MAX_TOKEN_LEN: usize = 2048;
/// Most outstanding nonces kept before expired ones are purged.
const PURGE_THRESHOLD: usize = 4096;
/// Domain separation prefix for signatures.
const SIGNING_CONTEXT: &str = "palisade.approval-channel.email-link.v1.";

/// The action a link performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkAction {
    /// Quick approve.
    Approve,
    /// Quick reject.
    Reject,
}

impl LinkAction {
    /// The gateway outcome.
    #[must_use]
    pub const fn outcome(self) -> ChannelOutcome {
        match self {
            Self::Approve => ChannelOutcome::Approve,
            Self::Reject => ChannelOutcome::Reject,
        }
    }
}

/// The signed claims of a link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkClaims {
    /// Format version (`1`).
    pub v: u8,
    /// Tenant id.
    pub tenant: String,
    /// Approval request id.
    pub request: String,
    /// Request revision when the link was issued.
    pub revision: u64,
    /// Palisade user id the link was issued to.
    pub approver: String,
    /// The action.
    pub action: LinkAction,
    /// Issued at, epoch seconds.
    pub iat: i64,
    /// Expires at, epoch seconds.
    pub exp: i64,
    /// 256-bit random nonce, base64url.
    pub nonce: String,
}

/// Why a link was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    /// Malformed or forged.
    Invalid,
    /// Expired or not yet valid.
    Expired,
    /// Issued to another approver.
    WrongApprover,
    /// Issued for another tenant.
    WrongTenant,
    /// Already used, or never issued by this server.
    AlreadyUsed,
    /// The approver's sign-in is older than the tenant allows.
    MfaTooOld,
    /// Key or random source failure.
    Internal(String),
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid approval link",
            Self::Expired => "approval link has expired",
            Self::WrongApprover => "approval link was issued to another approver",
            Self::WrongTenant => "approval link belongs to another tenant",
            Self::AlreadyUsed => "approval link was already used",
            Self::MfaTooOld => "recent sign-in required; re-authenticate and try again",
            Self::Internal(m) => m,
        })
    }
}

impl std::error::Error for LinkError {}

/// The links of one approver notification email. A link is present only
/// when the quick-decision offer allows that action for this approver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IssuedLinks {
    /// Approve link token.
    pub approve_token: Option<String>,
    /// Reject link token.
    pub reject_token: Option<String>,
    /// Confirmation page URL for approve. The token is in the URL fragment,
    /// which browsers never send to servers or in `Referer` headers.
    pub approve_url: Option<String>,
    /// Confirmation page URL for reject.
    pub reject_url: Option<String>,
    /// Console URL of the request.
    pub open_url: String,
    /// Expiry, epoch seconds.
    pub expires_at: i64,
}

/// The confirmation page URL for a token.
#[must_use]
pub fn confirm_url(console_base_url: &str, token: &str) -> String {
    format!("{console_base_url}/approvals/email-confirm#t={token}")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NonceEntry {
    request: String,
    exp: i64,
    used: bool,
}

/// Signs and redeems email links. Nonces are stored only as SHA-256.
#[derive(Default)]
pub struct EmailLinkRegistry {
    key: OnceLock<Ed25519KeyPair>,
    nonces: Tracked<TouchMap<String, NonceEntry>>,
}

impl std::fmt::Debug for EmailLinkRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailLinkRegistry")
            .field("outstanding", &lock_tracked(&self.nonces).len())
            .finish_non_exhaustive()
    }
}

impl EmailLinkRegistry {
    /// The stored state (ADR 0023). The signing key comes from
    /// [`Self::set_seed`].
    pub(crate) fn part(&self) -> Part<'_> {
        Part::touched("approval_link", &self.nonces, |s| s, |s| s, |_, _| None)
    }

    /// Signs with the key made from the installation's `seed`, unless a key
    /// was installed.
    ///
    /// # Errors
    ///
    /// [`LinkError::Internal`] when the seed is refused.
    pub(crate) fn set_seed(&self, seed: &[u8; 32]) -> Result<(), LinkError> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| LinkError::Internal("cannot load email link key".into()))?;
        let _ = self.key.set(key);
        Ok(())
    }

    /// Installs a PKCS#8 Ed25519 signing key (the server key store). Returns
    /// `false` if a key is already installed.
    ///
    /// # Errors
    ///
    /// [`LinkError::Internal`] when the key is not Ed25519 PKCS#8.
    pub fn install_key(&self, pkcs8: &[u8]) -> Result<bool, LinkError> {
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
            .map_err(|_| LinkError::Internal("email link key is not Ed25519 PKCS#8".into()))?;
        Ok(self.key.set(key).is_ok())
    }

    fn key(&self) -> Result<&Ed25519KeyPair, LinkError> {
        if let Some(k) = self.key.get() {
            return Ok(k);
        }
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| LinkError::Internal("cannot generate email link key".into()))?;
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| LinkError::Internal("cannot load email link key".into()))?;
        // A concurrent caller may have won; either key is fine.
        let _ = self.key.set(key);
        self.key
            .get()
            .ok_or_else(|| LinkError::Internal("email link key unavailable".into()))
    }

    /// The Ed25519 public key.
    ///
    /// # Errors
    ///
    /// [`LinkError::Internal`] when no key can be generated.
    pub fn public_key(&self) -> Result<Vec<u8>, LinkError> {
        Ok(self.key()?.public_key().as_ref().to_vec())
    }

    /// Issues one signed link and records its nonce digest.
    ///
    /// # Errors
    ///
    /// [`LinkError::Internal`] for an out-of-range lifetime or a failing
    /// random source.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &self,
        tenant: &str,
        request: &str,
        revision: u64,
        approver: &str,
        action: LinkAction,
        ttl_secs: i64,
        now_secs: i64,
    ) -> Result<String, LinkError> {
        if !(MIN_LINK_TTL_SECS..=MAX_LINK_TTL_SECS).contains(&ttl_secs) {
            return Err(LinkError::Internal("link lifetime out of range".into()));
        }
        let mut nonce = [0_u8; 32];
        crate::tls::fill_random(&mut nonce).map_err(LinkError::Internal)?;
        let claims = LinkClaims {
            v: 1,
            tenant: tenant.to_owned(),
            request: request.to_owned(),
            revision,
            approver: approver.to_owned(),
            action,
            iat: now_secs,
            exp: now_secs.saturating_add(ttl_secs),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        };
        let body = serde_json::to_vec(&claims)
            .map_err(|_| LinkError::Internal("cannot encode link claims".into()))?;
        let payload = URL_SAFE_NO_PAD.encode(body);
        let sig = self
            .key()?
            .sign(format!("{SIGNING_CONTEXT}{payload}").as_bytes());
        {
            let mut nonces = lock_tracked(&self.nonces);
            if nonces.len() >= PURGE_THRESHOLD {
                nonces.retain(|_, e| e.exp > now_secs);
            }
            nonces.insert(
                sha256_hex(claims.nonce.as_bytes()),
                NonceEntry {
                    request: claims.request.clone(),
                    exp: claims.exp,
                    used: false,
                },
            );
        }
        Ok(format!(
            "{payload}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }

    /// Verifies signature, version and lifetime without consuming anything.
    ///
    /// # Errors
    ///
    /// [`LinkError::Invalid`] or [`LinkError::Expired`].
    pub fn verify(&self, token: &str, now_secs: i64) -> Result<LinkClaims, LinkError> {
        if token.is_empty() || token.len() > MAX_TOKEN_LEN {
            return Err(LinkError::Invalid);
        }
        let (payload, sig) = token.split_once('.').ok_or(LinkError::Invalid)?;
        let sig = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| LinkError::Invalid)?;
        let public = self.public_key()?;
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(format!("{SIGNING_CONTEXT}{payload}").as_bytes(), &sig)
            .map_err(|_| LinkError::Invalid)?;
        let body = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| LinkError::Invalid)?;
        let claims: LinkClaims = serde_json::from_slice(&body).map_err(|_| LinkError::Invalid)?;
        if claims.v != 1 {
            return Err(LinkError::Invalid);
        }
        if now_secs >= claims.exp
            || claims.exp.saturating_sub(claims.iat) > MAX_LINK_TTL_SECS
            || now_secs < claims.iat.saturating_sub(SKEW_SECS)
        {
            return Err(LinkError::Expired);
        }
        Ok(claims)
    }

    /// Checks `token` for the signed-in user without consuming it (the
    /// confirmation page).
    ///
    /// # Errors
    ///
    /// Any [`LinkError`] except [`LinkError::MfaTooOld`].
    pub fn inspect(
        &self,
        token: &str,
        signed_in_user: &str,
        signed_in_tenant: &str,
        now_secs: i64,
    ) -> Result<LinkClaims, LinkError> {
        let claims = self.verify(token, now_secs)?;
        check_binding(&claims, signed_in_user, signed_in_tenant)?;
        match lock_tracked(&self.nonces).get(&sha256_hex(claims.nonce.as_bytes())) {
            Some(e) if !e.used => Ok(claims),
            _ => Err(LinkError::AlreadyUsed),
        }
    }

    /// Redeems `token` for the signed-in user: checks the signature, expiry,
    /// bound approver, tenant and sign-in age, then consumes the nonce.
    ///
    /// `auth_age_secs` is how long ago the user last signed in or stepped
    /// up; `max_auth_age_secs` is the tenant's limit, if any.
    ///
    /// # Errors
    ///
    /// Any [`LinkError`]. The nonce is consumed only after every other check
    /// has passed.
    pub fn redeem(
        &self,
        token: &str,
        signed_in_user: &str,
        signed_in_tenant: &str,
        auth_age_secs: i64,
        max_auth_age_secs: Option<i64>,
        now_secs: i64,
    ) -> Result<LinkClaims, LinkError> {
        let claims = self.verify(token, now_secs)?;
        check_binding(&claims, signed_in_user, signed_in_tenant)?;
        if max_auth_age_secs.is_some_and(|max| auth_age_secs > max) {
            return Err(LinkError::MfaTooOld);
        }
        let mut nonces = lock_tracked(&self.nonces);
        match nonces.get_mut(&sha256_hex(claims.nonce.as_bytes())) {
            Some(e) if !e.used => {
                e.used = true;
                Ok(claims)
            }
            _ => Err(LinkError::AlreadyUsed),
        }
    }

    /// Revokes every outstanding link for a request (for example when it is
    /// decided in the console). Links are also revision-bound, so this is
    /// defence in depth. Returns how many were revoked.
    pub fn revoke_request(&self, request_id: &str) -> usize {
        let mut nonces = lock_tracked(&self.nonces);
        let open: Vec<String> = nonces
            .iter()
            .filter(|(_, e)| e.request == request_id && !e.used)
            .map(|(k, _)| k.clone())
            .collect();
        for key in &open {
            if let Some(e) = nonces.get_mut(key) {
                e.used = true;
            }
        }
        open.len()
    }

    /// Number of stored nonce digests.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        lock_tracked(&self.nonces).len()
    }

    /// Whether any stored value contains `needle` (used by tests to prove
    /// raw nonces are never stored).
    #[cfg(test)]
    pub(crate) fn stores_raw(&self, needle: &str) -> bool {
        lock_tracked(&self.nonces)
            .keys()
            .any(|k| k.contains(needle))
    }
}

fn check_binding(claims: &LinkClaims, user: &str, tenant: &str) -> Result<(), LinkError> {
    if claims.approver != user {
        return Err(LinkError::WrongApprover);
    }
    if claims.tenant != tenant {
        return Err(LinkError::WrongTenant);
    }
    Ok(())
}

/// A short, non-reversible reference to a link for logs and audit records.
/// Never log the token itself.
#[must_use]
pub fn token_ref(token: &str) -> String {
    let digest = sha256_hex(token.as_bytes());
    format!("link:{}", &digest[..16])
}
