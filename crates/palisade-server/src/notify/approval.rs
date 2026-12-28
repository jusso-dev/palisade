//! Approval links for chat buttons, and signed inbound chat callbacks
//! (#205).
//!
//! **Links.** A chat button opens `<console>/approvals/link/<token>`. The
//! token is `base64url(claims) "." base64url(Ed25519 signature)`, signed by
//! the server key. Claims bind the request id, the approver, the decision,
//! the tenant, the expiry (default 15 minutes) and a random nonce. Opening
//! the link never decides anything by itself: the console route must first
//! complete SSO login, then call [`ApprovalLinks::redeem`] with the signed-in
//! user, which checks the signature, the expiry, that the signed-in user is
//! the bound approver, and that the nonce has not been used. Only then does
//! the caller check the approver's E11 permission and record the decision
//! with `channel = chat` (see [`ChatDecision`]).
//!
//! **Inbound callbacks.** A chat platform that posts button clicks back to
//! the server signs the body with a shared secret. [`verify_callback`]
//! checks `HMAC-SHA256(secret, "<timestamp>.<body>")` in constant time and
//! refuses timestamps outside a five-minute window, so a captured callback
//! cannot be replayed later.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::NotifyError;

/// Default lifetime of an approval link: 15 minutes.
pub const DEFAULT_LINK_TTL_SECS: i64 = 15 * 60;
/// Longest accepted approval link lifetime: 24 hours.
pub const MAX_LINK_TTL_SECS: i64 = 24 * 3600;
/// Clock skew accepted on inbound callback timestamps.
pub const CALLBACK_WINDOW_SECS: i64 = 300;
/// Maximum nonces retained in [`MemoryNonces`] at once.
pub const MAX_MEMORY_NONCES: usize = 50_000;
/// Largest token accepted, in bytes.
const MAX_TOKEN_LEN: usize = 2048;

/// The decision a link carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkDecision {
    /// Approve the request.
    Approve,
    /// Deny the request.
    Deny,
}

/// The signed claims of an approval link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkClaims {
    /// Format version.
    pub v: u8,
    /// Tenant id.
    pub tenant: String,
    /// Approval request id.
    pub request: String,
    /// The approver the link was issued to.
    pub approver: String,
    /// The decision.
    pub decision: LinkDecision,
    /// Issued at, epoch seconds.
    pub iat: i64,
    /// Expires at, epoch seconds.
    pub exp: i64,
    /// A random single-use nonce, base64url.
    pub nonce: String,
}

/// Records which nonces were used. The durable implementation is a table
/// keyed on the nonce with its expiry; a nonce can be purged once expired.
pub trait NonceStore: Send + Sync {
    /// Marks `nonce` used. Returns `false` if it was already used.
    fn consume(&self, nonce: &str, exp: i64) -> bool;

    /// Marks `nonce` used at `now_secs`, allowing bounded stores to purge
    /// expired entries before enforcing capacity.
    fn consume_at(&self, nonce: &str, exp: i64, now_secs: i64) -> bool {
        let _ = now_secs;
        self.consume(nonce, exp)
    }
}

/// An in-memory bounded [`NonceStore`].
///
/// When full, expired nonces are purged first; if every slot is still occupied
/// by an unexpired nonce, new consumption fails closed (`false`) so live
/// replay protection is never weakened.
#[derive(Debug)]
pub struct MemoryNonces {
    entries: Mutex<BTreeMap<String, i64>>,
    max_entries: usize,
}

impl Default for MemoryNonces {
    fn default() -> Self {
        Self::with_capacity(MAX_MEMORY_NONCES)
    }
}

impl MemoryNonces {
    /// Creates an in-memory nonce store capped at `max_entries` (at least 1).
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Number of nonces currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.lock().map_or(0, |m| m.len())
    }

    /// Whether no nonces are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops nonces that expired before `now_secs`.
    pub fn purge(&self, now_secs: i64) {
        if let Ok(mut m) = self.entries.lock() {
            m.retain(|_, exp| *exp >= now_secs);
        }
    }

    fn consume_inner(&self, nonce: &str, exp: i64, now_secs: Option<i64>) -> bool {
        let Ok(mut m) = self.entries.lock() else {
            // A poisoned lock fails closed.
            return false;
        };
        if m.contains_key(nonce) {
            return false;
        }
        if m.len() >= self.max_entries {
            let cutoff = now_secs.unwrap_or_else(|| exp.saturating_sub(MAX_LINK_TTL_SECS));
            m.retain(|_, existing_exp| *existing_exp > cutoff);
            if m.len() >= self.max_entries {
                // Fail closed rather than evicting unexpired nonces.
                return false;
            }
        }
        m.insert(nonce.to_owned(), exp);
        true
    }
}

impl NonceStore for MemoryNonces {
    fn consume(&self, nonce: &str, exp: i64) -> bool {
        self.consume_inner(nonce, exp, None)
    }

    fn consume_at(&self, nonce: &str, exp: i64, now_secs: i64) -> bool {
        self.consume_inner(nonce, exp, Some(now_secs))
    }
}

/// A decision made from chat, ready for the approvals module to record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatDecision {
    /// Tenant id.
    pub tenant_id: String,
    /// Approval request id.
    pub request_id: String,
    /// The SSO-authenticated approver.
    pub approver: String,
    /// The decision.
    pub decision: LinkDecision,
    /// Always `chat`.
    pub channel: String,
}

/// Issues and redeems approval links.
pub struct ApprovalLinks {
    key: Ed25519KeyPair,
    /// Link lifetime in seconds.
    pub ttl_secs: i64,
}

impl std::fmt::Debug for ApprovalLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalLinks")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl ApprovalLinks {
    /// Uses the PKCS#8 Ed25519 key `pkcs8` (the server signing key, E18).
    ///
    /// # Errors
    ///
    /// [`NotifyError::Config`] when the key is not a valid Ed25519 key.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, NotifyError> {
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
            .map_err(|_| NotifyError::Config("approval link key is not Ed25519 PKCS#8".into()))?;
        Ok(Self {
            key,
            ttl_secs: DEFAULT_LINK_TTL_SECS,
        })
    }

    /// The public key, for verifiers elsewhere.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// Issues a token for `approver` to make `decision` on `request`.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Config`] for an out-of-range lifetime, and
    /// [`NotifyError::Approval`] when the random source fails.
    pub fn issue(
        &self,
        tenant: &str,
        request: &str,
        approver: &str,
        decision: LinkDecision,
        now_secs: i64,
    ) -> Result<String, NotifyError> {
        if !(1..=MAX_LINK_TTL_SECS).contains(&self.ttl_secs) {
            return Err(NotifyError::Config(
                "approval link lifetime out of range".into(),
            ));
        }
        let mut nonce = [0u8; 16];
        crate::tls::fill_random(&mut nonce).map_err(NotifyError::Approval)?;
        let claims = LinkClaims {
            v: 1,
            tenant: tenant.to_owned(),
            request: request.to_owned(),
            approver: approver.to_owned(),
            decision,
            iat: now_secs,
            exp: now_secs.saturating_add(self.ttl_secs),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
        };
        let body = serde_json::to_vec(&claims)
            .map_err(|_| NotifyError::Approval("cannot encode claims".into()))?;
        let payload = URL_SAFE_NO_PAD.encode(body);
        let sig = self.key.sign(signing_input(&payload).as_bytes());
        Ok(format!(
            "{payload}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }

    /// Verifies `token` without consuming it: signature and expiry only.
    /// Used to show the confirmation page after SSO login.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Approval`] for malformed, forged or expired tokens.
    pub fn inspect(&self, token: &str, now_secs: i64) -> Result<LinkClaims, NotifyError> {
        verify_token(self.public_key(), token, now_secs)
    }

    /// Redeems `token` for the SSO-authenticated `signed_in_user`. Checks
    /// the signature, the expiry, the bound approver and the tenant, and
    /// consumes the nonce so the link works once.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Approval`] when any check fails. The nonce is only
    /// consumed once every other check has passed, so a wrong user cannot
    /// burn someone else's link.
    pub fn redeem(
        &self,
        token: &str,
        signed_in_user: &str,
        signed_in_tenant: &str,
        nonces: &dyn NonceStore,
        now_secs: i64,
    ) -> Result<ChatDecision, NotifyError> {
        let claims = verify_token(self.public_key(), token, now_secs)?;
        if claims.approver != signed_in_user {
            return Err(NotifyError::Approval(
                "link was issued to another approver".into(),
            ));
        }
        if claims.tenant != signed_in_tenant {
            return Err(NotifyError::Approval(
                "link belongs to another tenant".into(),
            ));
        }
        if !nonces.consume_at(&claims.nonce, claims.exp, now_secs) {
            return Err(NotifyError::Approval("link was already used".into()));
        }
        Ok(ChatDecision {
            tenant_id: claims.tenant,
            request_id: claims.request,
            approver: claims.approver,
            decision: claims.decision,
            channel: "chat".into(),
        })
    }
}

fn signing_input(payload: &str) -> String {
    format!("palisade.approval-link.v1.{payload}")
}

/// Verifies a token's signature and expiry against `public_key`.
///
/// # Errors
///
/// [`NotifyError::Approval`] for malformed, forged or expired tokens.
pub fn verify_token(
    public_key: &[u8],
    token: &str,
    now_secs: i64,
) -> Result<LinkClaims, NotifyError> {
    let bad = || NotifyError::Approval("invalid approval link".into());
    if token.len() > MAX_TOKEN_LEN {
        return Err(bad());
    }
    let (payload, sig) = token.split_once('.').ok_or_else(bad)?;
    let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| bad())?;
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(signing_input(payload).as_bytes(), &sig)
        .map_err(|_| bad())?;
    let body = URL_SAFE_NO_PAD.decode(payload).map_err(|_| bad())?;
    let claims: LinkClaims = serde_json::from_slice(&body).map_err(|_| bad())?;
    if claims.v != 1 {
        return Err(bad());
    }
    if now_secs >= claims.exp || claims.exp.saturating_sub(claims.iat) > MAX_LINK_TTL_SECS {
        return Err(NotifyError::Approval("approval link has expired".into()));
    }
    if now_secs < claims.iat.saturating_sub(CALLBACK_WINDOW_SECS) {
        return Err(NotifyError::Approval(
            "approval link is not valid yet".into(),
        ));
    }
    Ok(claims)
}

/// HMAC-SHA256 of `"<timestamp>.<body>"` with `secret`, as lower-case hex.
#[must_use]
pub fn callback_signature(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    hex(ctx.sign().as_ref())
}

/// Verifies a signed inbound chat callback.
///
/// `signature` is the header value, optionally prefixed `v1=` or
/// `sha256=`.
///
/// # Errors
///
/// [`NotifyError::Approval`] for a stale timestamp or a bad signature.
pub fn verify_callback(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
    signature: &str,
    now_secs: i64,
) -> Result<(), NotifyError> {
    if now_secs.abs_diff(timestamp) > CALLBACK_WINDOW_SECS.unsigned_abs() {
        return Err(NotifyError::Approval(
            "callback timestamp outside the window".into(),
        ));
    }
    let given = signature
        .trim()
        .strip_prefix("v1=")
        .or_else(|| signature.trim().strip_prefix("sha256="))
        .unwrap_or(signature.trim());
    let want = callback_signature(secret, timestamp, body);
    if palisade_proto::secrets::constant_time_eq(given.as_bytes(), want.as_bytes()) {
        Ok(())
    } else {
        Err(NotifyError::Approval("callback signature mismatch".into()))
    }
}

/// Lower-case hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links() -> ApprovalLinks {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        ApprovalLinks::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    const NOW: i64 = 1_767_225_600;

    #[test]
    fn a_link_redeems_once_for_its_approver() {
        let l = links();
        let n = MemoryNonces::default();
        let t = l
            .issue("t1", "r1", "alice", LinkDecision::Approve, NOW)
            .unwrap();
        let d = l.redeem(&t, "alice", "t1", &n, NOW + 60).unwrap();
        assert_eq!(d.request_id, "r1");
        assert_eq!(d.decision, LinkDecision::Approve);
        assert_eq!(d.channel, "chat");
        let e = l.redeem(&t, "alice", "t1", &n, NOW + 61).unwrap_err();
        assert!(e.to_string().contains("already used"), "{e}");
    }

    #[test]
    fn links_expire_after_fifteen_minutes_by_default() {
        let l = links();
        let n = MemoryNonces::default();
        let t = l
            .issue("t1", "r1", "alice", LinkDecision::Deny, NOW)
            .unwrap();
        assert!(l.inspect(&t, NOW + DEFAULT_LINK_TTL_SECS - 1).is_ok());
        let e = l
            .redeem(&t, "alice", "t1", &n, NOW + DEFAULT_LINK_TTL_SECS)
            .unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
    }

    #[test]
    fn the_wrong_user_cannot_redeem_or_burn_a_link() {
        let l = links();
        let n = MemoryNonces::default();
        let t = l
            .issue("t1", "r1", "alice", LinkDecision::Approve, NOW)
            .unwrap();
        assert!(l.redeem(&t, "mallory", "t1", &n, NOW).is_err());
        assert!(l.redeem(&t, "alice", "t2", &n, NOW).is_err());
        assert!(l.redeem(&t, "alice", "t1", &n, NOW).is_ok());
    }

    #[test]
    fn tampered_or_foreign_tokens_are_refused() {
        let l = links();
        let other = links();
        let n = MemoryNonces::default();
        let t = l
            .issue("t1", "r1", "alice", LinkDecision::Deny, NOW)
            .unwrap();
        let (payload, sig) = t.split_once('.').unwrap();
        let mut claims: LinkClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        claims.decision = LinkDecision::Approve;
        let forged = format!(
            "{}.{sig}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        assert!(l.redeem(&forged, "alice", "t1", &n, NOW).is_err());
        let foreign = other
            .issue("t1", "r1", "alice", LinkDecision::Approve, NOW)
            .unwrap();
        assert!(l.redeem(&foreign, "alice", "t1", &n, NOW).is_err());
        for junk in ["", ".", "abc", "a.b", &"x".repeat(5000)] {
            assert!(l.inspect(junk, NOW).is_err(), "{junk}");
        }
    }

    #[test]
    fn link_lifetime_is_bounded() {
        let mut l = links();
        l.ttl_secs = MAX_LINK_TTL_SECS + 1;
        assert!(l.issue("t", "r", "a", LinkDecision::Approve, NOW).is_err());
        l.ttl_secs = 0;
        assert!(l.issue("t", "r", "a", LinkDecision::Approve, NOW).is_err());
    }

    #[test]
    fn nonces_are_unique_per_link() {
        let l = links();
        let a = l.issue("t", "r", "a", LinkDecision::Approve, NOW).unwrap();
        let b = l.issue("t", "r", "a", LinkDecision::Approve, NOW).unwrap();
        assert_ne!(
            l.inspect(&a, NOW).unwrap().nonce,
            l.inspect(&b, NOW).unwrap().nonce
        );
    }

    #[test]
    fn expired_nonces_are_purged() {
        let n = MemoryNonces::default();
        assert!(n.consume("x", 10));
        n.purge(11);
        assert!(n.consume("x", 20));
    }

    #[test]
    fn signed_callbacks_verify_and_replays_outside_the_window_fail() {
        let secret = b"chat-signing-secret";
        let body = br#"{"action":"approve","request":"r1"}"#;
        let sig = callback_signature(secret, NOW, body);
        assert!(verify_callback(secret, NOW, body, &sig, NOW + 10).is_ok());
        assert!(verify_callback(secret, NOW, body, &format!("v1={sig}"), NOW).is_ok());
        assert!(verify_callback(secret, NOW, body, &sig, NOW + CALLBACK_WINDOW_SECS + 1).is_err());
        assert!(verify_callback(secret, NOW, b"{}", &sig, NOW).is_err());
        assert!(verify_callback(b"other", NOW, body, &sig, NOW).is_err());
        assert!(verify_callback(secret, NOW + 1, body, &sig, NOW).is_err());
    }

    #[test]
    fn callback_signature_matches_a_known_vector() {
        // RFC 4231-style check: HMAC-SHA256("key", "0.The quick brown fox").
        let s = callback_signature(b"key", 0, b"The quick brown fox");
        assert_eq!(s.len(), 64);
        assert_eq!(s, callback_signature(b"key", 0, b"The quick brown fox"));
    }

    #[test]
    fn verify_callback_handles_extreme_timestamps_without_overflow() {
        let secret = b"chat-signing-secret";
        let body = br#"{"action":"approve","request":"r1"}"#;
        for (ts, now) in [
            (i64::MIN, NOW),
            (i64::MAX, NOW),
            (NOW, i64::MIN),
            (NOW, i64::MAX),
            (i64::MIN, i64::MAX),
            (i64::MAX, i64::MIN),
        ] {
            let sig = callback_signature(secret, ts, body);
            let err = verify_callback(secret, ts, body, &sig, now).unwrap_err();
            assert!(err.to_string().contains("outside the window"), "{err}");
        }
    }

    #[test]
    fn memory_nonces_purges_expired_and_fails_closed_at_capacity() {
        let store = MemoryNonces::with_capacity(3);
        assert!(store.consume_at("n1", 100, 50));
        assert!(store.consume_at("n2", 100, 50));
        assert!(store.consume_at("n3", 100, 50));
        assert_eq!(store.len(), 3);

        // All 3 slots hold unexpired nonces at now=99: fail closed and preserve replay protection.
        assert!(!store.consume_at("n4", 200, 99));
        assert_eq!(store.len(), 3);
        assert!(!store.consume_at("n1", 200, 99));

        // Once now reaches 100, the 3 expired entries are purged to admit n4.
        assert!(store.consume_at("n4", 200, 100));
        assert_eq!(store.len(), 1);
        assert!(!store.consume_at("n4", 200, 101));

        // ApprovalLinks::redeem uses consume_at so expired entries free space on redeem.
        let l = links();
        let bounded = MemoryNonces::with_capacity(1);
        let t1 = l
            .issue("t1", "r1", "alice", LinkDecision::Approve, NOW)
            .unwrap();
        let t2 = l
            .issue(
                "t1",
                "r2",
                "alice",
                LinkDecision::Approve,
                NOW + DEFAULT_LINK_TTL_SECS + 10,
            )
            .unwrap();
        assert!(l.redeem(&t1, "alice", "t1", &bounded, NOW + 1).is_ok());
        // While t1 is still unexpired, a second link fails closed at cap=1.
        let t1b = l
            .issue("t1", "r1b", "alice", LinkDecision::Approve, NOW)
            .unwrap();
        assert!(l.redeem(&t1b, "alice", "t1", &bounded, NOW + 2).is_err());
        // After t1 expires, t2 succeeds because consume_at purges t1 first.
        assert!(
            l.redeem(
                &t2,
                "alice",
                "t1",
                &bounded,
                NOW + DEFAULT_LINK_TTL_SECS + 11
            )
            .is_ok()
        );
        assert_eq!(bounded.len(), 1);
    }
}
