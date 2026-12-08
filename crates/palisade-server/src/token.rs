//! Admin API tokens (#227): issuance, hashed storage, constant-time
//! verification, expiry, last-used tracking, scopes and revocation.
//!
//! Full tokens (`pal_<env>_<8-char id>_<43-char base62>`) are returned once
//! in [`IssuedAdminToken`] and never stored. Only the SHA-256 digest and
//! non-secret metadata live in the [`TokenStore`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use palisade_proto::events::{Sha256Hex, TenantId, Timestamp};
use palisade_proto::secrets::token::{GeneratedToken, ParsedToken, TokenError};

use crate::secret::{REDACTED, Secret};

/// Parameters for issuing a new admin API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateTokenRequest {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Environment tag (for example `"prod"` or `"dev"`).
    pub env: String,
    /// Granted permission scopes (for example `["policy:read", "policy:write"]`).
    pub scopes: Vec<String>,
    /// Human-readable label shown in the console.
    pub description: String,
    /// Actor who created the token.
    pub created_by: String,
    /// Optional expiry timestamp. `None` means no expiry.
    pub expires_at: Option<Timestamp>,
}

/// Non-secret metadata for an admin API token, safe for UI display and logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminTokenSummary {
    /// 8-character token identifier.
    pub id: String,
    /// Non-secret prefix (`pal_<env>_<id>_`).
    pub prefix: String,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Granted permission scopes.
    pub scopes: Vec<String>,
    /// Human-readable description.
    pub description: String,
    /// Actor who created the token.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Optional expiry time.
    pub expires_at: Option<Timestamp>,
    /// Last successful authentication time, if any.
    pub last_used_at: Option<Timestamp>,
    /// Revocation time, if revoked.
    pub revoked_at: Option<Timestamp>,
}

/// Stored record for an admin API token: metadata plus its SHA-256 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminTokenRecord {
    /// Non-secret metadata.
    pub summary: AdminTokenSummary,
    /// SHA-256 digest of the full token string.
    pub hash: Sha256Hex,
}

/// Returned once when a token is issued. `Debug` never prints the secret.
pub struct IssuedAdminToken {
    /// Full token string, shown once to the caller and wiped on drop.
    pub token: Secret<String>,
    /// Non-secret metadata for display.
    pub summary: AdminTokenSummary,
}

impl fmt::Debug for IssuedAdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAdminToken")
            .field("token", &REDACTED)
            .field("summary", &self.summary)
            .finish()
    }
}

/// Identity established by a verified admin API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedToken {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Token ID.
    pub id: String,
    /// Non-secret display prefix.
    pub prefix: String,
    /// Authenticated principal who created / owns this token.
    pub created_by: String,
    /// Granted permission scopes.
    pub scopes: Vec<String>,
}

impl VerifiedToken {
    /// Whether this token carries `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Internal reason a token failed verification, for server audit logs.
/// HTTP callers always receive a uniform 401 so they cannot probe token IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyRejection {
    /// Missing or syntactically invalid `Authorization` header or token.
    Malformed,
    /// No matching token ID or the secret hash did not match.
    InvalidCredentials,
    /// The token was revoked.
    Revoked,
    /// The token has expired.
    Expired,
    /// The token is valid but does not carry the required scope.
    MissingScope,
}

impl fmt::Display for VerifyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed authorization token",
            Self::InvalidCredentials => "invalid admin token credentials",
            Self::Revoked => "admin token is revoked",
            Self::Expired => "admin token is expired",
            Self::MissingScope => "admin token lacks required scope",
        })
    }
}

impl std::error::Error for VerifyRejection {}

/// Storage seam for admin API tokens (#227).
pub trait TokenStore: Send + Sync + fmt::Debug {
    /// Generates and stores a new token, returning its secret once.
    ///
    /// # Errors
    ///
    /// [`TokenError`] if the environment tag is invalid or generation fails.
    fn issue(
        &self,
        req: CreateTokenRequest,
        now: Timestamp,
    ) -> Result<IssuedAdminToken, TokenError>;

    /// Verifies an HTTP `Authorization: Bearer <token>` header at `now`,
    /// optionally requiring `required_scope`, and updates `last_used_at` on
    /// success.
    ///
    /// # Errors
    ///
    /// [`VerifyRejection`] on malformed header, invalid credentials,
    /// revocation, expiry or missing scope.
    fn verify_authorization_header(
        &self,
        header: &str,
        required_scope: Option<&str>,
        now: Timestamp,
    ) -> Result<VerifiedToken, VerifyRejection>;

    /// Lists all non-secret token summaries for `tenant`.
    fn list(&self, tenant: TenantId) -> Vec<AdminTokenSummary>;

    /// Revokes token `id` belonging to `tenant` at `now`. Returns `true` if
    /// an active token was revoked.
    fn revoke(&self, tenant: TenantId, id: &str, now: Timestamp) -> bool;
}

/// In-memory [`TokenStore`] for development and tests.
#[derive(Debug, Default)]
pub struct MemoryTokenStore(Mutex<BTreeMap<String, AdminTokenRecord>>);

impl MemoryTokenStore {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, AdminTokenRecord>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Inserts a pre-hashed token record (for example, bootstrap operator
    /// tokens loaded from a restricted file at startup).
    pub fn insert_record(&self, record: AdminTokenRecord) {
        self.lock().insert(record.summary.id.clone(), record);
    }

    /// Returns the distinct tenant IDs referenced by loaded tokens.
    #[must_use]
    pub fn tenant_ids(&self) -> Vec<palisade_proto::events::Uuid7> {
        let mut seen = std::collections::BTreeSet::new();
        for rec in self.lock().values() {
            seen.insert(rec.summary.tenant.0);
        }
        seen.into_iter().collect()
    }

    /// Looks up the full stored record by ID (tests only).
    #[cfg(test)]
    fn record(&self, id: &str) -> Option<AdminTokenRecord> {
        self.lock().get(id).cloned()
    }
}

impl TokenStore for MemoryTokenStore {
    fn issue(
        &self,
        req: CreateTokenRequest,
        now: Timestamp,
    ) -> Result<IssuedAdminToken, TokenError> {
        let mut guard = self.lock();
        // Retry on the negligible chance of an 8-char base62 ID collision.
        let generated = loop {
            let candidate = GeneratedToken::generate(&req.env)?;
            if !guard.contains_key(&candidate.id) {
                break candidate;
            }
        };
        let summary = AdminTokenSummary {
            id: generated.id.clone(),
            prefix: generated.prefix.clone(),
            tenant: req.tenant,
            scopes: req.scopes,
            description: req.description,
            created_by: req.created_by,
            created_at: now,
            expires_at: req.expires_at,
            last_used_at: None,
            revoked_at: None,
        };
        let record = AdminTokenRecord {
            summary: summary.clone(),
            hash: generated.hash,
        };
        guard.insert(summary.id.clone(), record);
        // Move the secret string into `Secret<String>` without cloning.
        let mut raw = generated.into_secret();
        let owned = std::mem::take(&mut *raw);
        Ok(IssuedAdminToken {
            token: Secret::new(owned),
            summary,
        })
    }

    fn verify_authorization_header(
        &self,
        header: &str,
        required_scope: Option<&str>,
        now: Timestamp,
    ) -> Result<VerifiedToken, VerifyRejection> {
        let parsed = ParsedToken::parse_authorization_header(header)
            .map_err(|_| VerifyRejection::Malformed)?;
        let mut guard = self.lock();
        let record = guard
            .get_mut(parsed.id())
            .ok_or(VerifyRejection::InvalidCredentials)?;
        if !parsed.verify_hash(&record.hash) {
            return Err(VerifyRejection::InvalidCredentials);
        }
        if record.summary.revoked_at.is_some() {
            return Err(VerifyRejection::Revoked);
        }
        if record
            .summary
            .expires_at
            .is_some_and(|exp| now.unix_micros() >= exp.unix_micros())
        {
            return Err(VerifyRejection::Expired);
        }
        if let Some(scope) = required_scope
            && !record.summary.scopes.iter().any(|s| s == scope)
        {
            return Err(VerifyRejection::MissingScope);
        }
        record.summary.last_used_at = Some(now);
        Ok(VerifiedToken {
            tenant: record.summary.tenant,
            id: record.summary.id.clone(),
            prefix: record.summary.prefix.clone(),
            created_by: record.summary.created_by.clone(),
            scopes: record.summary.scopes.clone(),
        })
    }

    fn list(&self, tenant: TenantId) -> Vec<AdminTokenSummary> {
        self.lock()
            .values()
            .filter(|r| r.summary.tenant == tenant)
            .map(|r| r.summary.clone())
            .collect()
    }

    fn revoke(&self, tenant: TenantId, id: &str, now: Timestamp) -> bool {
        let mut guard = self.lock();
        let Some(record) = guard.get_mut(id) else {
            return false;
        };
        if record.summary.tenant != tenant || record.summary.revoked_at.is_some() {
            return false;
        }
        record.summary.revoked_at = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::redact_line;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    fn tenant(b: u8) -> TenantId {
        let mut bytes = [b; 16];
        bytes[6] = 0x70 | (b & 0x0f);
        bytes[8] = 0x80 | (b & 0x3f);
        TenantId(palisade_proto::events::Uuid7::from_bytes(bytes).unwrap())
    }

    #[test]
    fn issue_verify_tracks_last_used_and_revokes() {
        let store = MemoryTokenStore::default();
        let issued = store
            .issue(
                CreateTokenRequest {
                    tenant: tenant(1),
                    env: "prod".to_owned(),
                    scopes: vec!["policy:read".to_owned(), "policy:write".to_owned()],
                    description: "CI deploy token".to_owned(),
                    created_by: "admin@example.test".to_owned(),
                    expires_at: Some(ts(2_000)),
                },
                ts(1_000),
            )
            .unwrap();

        let header = format!("Bearer {}", issued.token.expose());
        let verified = store
            .verify_authorization_header(&header, Some("policy:write"), ts(1_500))
            .unwrap();
        assert_eq!(verified.tenant, tenant(1));
        assert_eq!(verified.id, issued.summary.id);
        assert!(verified.has_scope("policy:read"));
        assert!(!verified.has_scope("admin:all"));

        let listed = store.list(tenant(1));
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].last_used_at, Some(ts(1_500)));

        // Stored hash is not the plaintext token.
        let stored = store.record(&issued.summary.id).unwrap();
        assert_ne!(stored.hash.to_string(), *issued.token.expose());

        // Missing scope rejected.
        assert_eq!(
            store
                .verify_authorization_header(&header, Some("admin:all"), ts(1_600))
                .unwrap_err(),
            VerifyRejection::MissingScope
        );

        // Expired token rejected.
        assert_eq!(
            store
                .verify_authorization_header(&header, None, ts(2_000))
                .unwrap_err(),
            VerifyRejection::Expired
        );

        // Other tenant cannot revoke this token.
        assert!(!store.revoke(tenant(2), &issued.summary.id, ts(1_700)));
        assert!(store.list(tenant(2)).is_empty());

        // Owning tenant revokes it; revoked token fails closed even before expiry.
        assert!(store.revoke(tenant(1), &issued.summary.id, ts(1_700)));
        assert!(!store.revoke(tenant(1), &issued.summary.id, ts(1_701)));
        assert_eq!(
            store
                .verify_authorization_header(&header, None, ts(1_750))
                .unwrap_err(),
            VerifyRejection::Revoked
        );
    }

    #[test]
    fn canary_token_is_redacted_in_debug_and_logs() {
        let store = MemoryTokenStore::default();
        let issued = store
            .issue(
                CreateTokenRequest {
                    tenant: tenant(3),
                    env: "staging".to_owned(),
                    scopes: vec!["audit:read".to_owned()],
                    description: "Canary".to_owned(),
                    created_by: "ops".to_owned(),
                    expires_at: None,
                },
                ts(100),
            )
            .unwrap();

        let full = issued.token.expose().as_str();
        let secret_part = full.strip_prefix(&issued.summary.prefix).unwrap();

        // Debug output never contains the secret.
        let dbg = format!("{issued:?}");
        assert!(!dbg.contains(secret_part), "{dbg}");
        assert!(dbg.contains(REDACTED));

        // Log redaction strips the secret while preserving the non-secret prefix.
        let log_line = format!(r#"{{"msg":"saw token {full}","authorization":"Bearer {full}"}}"#);
        let redacted = redact_line(&log_line);
        assert!(!redacted.contains(secret_part), "{redacted}");
        assert!(redacted.contains(&issued.summary.prefix), "{redacted}");
    }
}
