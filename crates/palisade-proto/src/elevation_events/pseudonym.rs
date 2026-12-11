//! Keyed pseudonymisation for `audit_level=anonymous` (#162).
//!
//! Anonymous events lose `user.name`, `user.upn` and the justification, and
//! every remaining identifier (`user.sid`, `device.hostname`,
//! `session.client_ip`, `session.client_host`, `authoriser_sid`, `mfa.sub`
//! and a group change's member) is replaced with an HMAC-SHA256 pseudonym
//! under a per-tenant key. The same identifier always maps to the same
//! pseudonym within a tenant, so per-user and per-host counts stay exact,
//! but pseudonyms cannot be reversed or linked across tenants.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use ring::hmac;

use super::taxonomy::{AuditLevel, ElevationEvent};

/// The prefix every pseudonym starts with.
pub const PSEUDONYM_PREFIX: &str = "anon:";

/// How many bytes of the HMAC a pseudonym keeps (128 bits).
const PSEUDONYM_BYTES: usize = 16;

/// Shortest accepted tenant key.
pub const MIN_KEY_LEN: usize = 32;

/// The identifier class, mixed into the MAC so a user SID and a host name
/// with the same text never share a pseudonym.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifierClass {
    /// A user or group member SID, UPN or name.
    User,
    /// A device host name.
    Host,
    /// A client IP address.
    ClientIp,
    /// An MFA subject claim.
    MfaSubject,
}

impl IdentifierClass {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::User => b"palisade.elevation.user\0",
            Self::Host => b"palisade.elevation.host\0",
            Self::ClientIp => b"palisade.elevation.client_ip\0",
            Self::MfaSubject => b"palisade.elevation.mfa_sub\0",
        }
    }

    /// Canonical form, so case variants of one identifier share a pseudonym.
    fn canonical(self, value: &str) -> String {
        let v = value.trim();
        match self {
            Self::User | Self::Host => v.to_lowercase(),
            Self::ClientIp => v
                .parse::<std::net::IpAddr>()
                .map_or_else(|_| v.to_lowercase(), |ip| ip.to_string()),
            Self::MfaSubject => v.to_owned(),
        }
    }
}

/// Why a tenant key was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PseudonymKeyError {
    /// The key is shorter than [`MIN_KEY_LEN`] bytes.
    TooShort,
}

crate::impl_display_error!(PseudonymKeyError {
    PseudonymKeyError::TooShort => "pseudonym key must be at least 32 bytes",
});

/// A tenant's pseudonymisation key.
pub struct PseudonymKey {
    tenant_id: String,
    key: hmac::Key,
}

impl std::fmt::Debug for PseudonymKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PseudonymKey")
            .field("tenant_id", &self.tenant_id)
            .finish_non_exhaustive()
    }
}

impl PseudonymKey {
    /// A key for `tenant_id` from secret bytes held by the server.
    ///
    /// # Errors
    ///
    /// [`PseudonymKeyError::TooShort`] for keys under [`MIN_KEY_LEN`] bytes.
    pub fn new(tenant_id: impl Into<String>, secret: &[u8]) -> Result<Self, PseudonymKeyError> {
        if secret.len() < MIN_KEY_LEN {
            return Err(PseudonymKeyError::TooShort);
        }
        Ok(Self {
            tenant_id: tenant_id.into(),
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        })
    }

    /// The tenant the key belongs to.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// The pseudonym for one identifier.
    #[must_use]
    pub fn pseudonym(&self, class: IdentifierClass, value: &str) -> String {
        let mut ctx = hmac::Context::with_key(&self.key);
        ctx.update(class.label());
        ctx.update(self.tenant_id.as_bytes());
        ctx.update(b"\0");
        ctx.update(class.canonical(value).as_bytes());
        let tag = ctx.sign();
        let mut out = String::with_capacity(PSEUDONYM_PREFIX.len() + PSEUDONYM_BYTES * 2);
        out.push_str(PSEUDONYM_PREFIX);
        for b in tag.as_ref().iter().take(PSEUDONYM_BYTES) {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn replace(&self, class: IdentifierClass, slot: &mut Option<String>) {
        if let Some(v) = slot.as_deref()
            && !is_pseudonym(v)
        {
            *slot = Some(self.pseudonym(class, v));
        }
    }

    /// Applies `audit_level=anonymous` to an event: removes names, UPNs and
    /// the justification, and replaces the remaining identifiers with
    /// pseudonyms. Running it twice changes nothing.
    pub fn anonymise(&self, ev: &mut ElevationEvent) {
        ev.audit_level = AuditLevel::Anonymous;
        // A SID is the stable per-user key; fall back to the UPN or name so
        // events without a SID still count per user.
        if ev.user.sid.is_none() {
            ev.user.sid = ev.user.upn.clone().or_else(|| ev.user.name.clone());
        }
        ev.user.name = None;
        ev.user.upn = None;
        ev.justification = None;
        self.replace(IdentifierClass::User, &mut ev.user.sid);
        self.replace(IdentifierClass::User, &mut ev.authoriser_sid);
        self.replace(IdentifierClass::Host, &mut ev.device.hostname);
        self.replace(IdentifierClass::Host, &mut ev.session.client_host);
        self.replace(IdentifierClass::ClientIp, &mut ev.session.client_ip);
        if let Some(mfa) = &mut ev.mfa {
            self.replace(IdentifierClass::MfaSubject, &mut mfa.sub);
        }
        if let Some(g) = &mut ev.group {
            g.member_name = None;
            if !is_pseudonym(&g.member_sid) {
                g.member_sid = self.pseudonym(IdentifierClass::User, &g.member_sid);
            }
        }
    }

    /// Anonymises the event if its level is anonymous.
    pub fn apply(&self, ev: &mut ElevationEvent) {
        if ev.audit_level == AuditLevel::Anonymous {
            self.anonymise(ev);
        }
    }
}

/// Whether a value is a pseudonym this module produced.
#[must_use]
pub fn is_pseudonym(value: &str) -> bool {
    value.strip_prefix(PSEUDONYM_PREFIX).is_some_and(|h| {
        h.len() == PSEUDONYM_BYTES * 2 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}
