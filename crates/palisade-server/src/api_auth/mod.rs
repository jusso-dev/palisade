//! API credentials: personal access tokens, API clients (service accounts)
//! with rotating secrets, OAuth2 client-credentials access tokens, scopes,
//! tenant bindings, lifecycle rules and per-credential rate limits (#187).
//!
//! - [`tokens`]: the `pal_<kind>_<base62>_<crc32>` format, offline checksum
//!   validation, the published secret-scanning regex, peppered hashing and
//!   redaction.
//! - [`oauth`]: Ed25519-signed JWT access tokens with a rotating `kid`,
//!   the JWKS document and `alg` pinning.
//! - [`ratelimit`]: token buckets per `(credential, endpoint class)`, a
//!   per-tenant ceiling and brute-force lockout for the token endpoint.
//! - [`routes`]: `/api/v1/oauth/token`, `/.well-known/jwks.json`,
//!   `/api/v1/me`, API client and PAT management, and the request middleware
//!   that applies IP allowlists, rate limits and `RateLimit-*` headers.
//!
//! Credential state lives in memory on each node. Secrets are stored as
//! keyed SHA-256 digests only and shown once, at creation.

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, hidden, part, part_value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{PoisonError, RwLock};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::mgmt::MgmtState;
use crate::mgmt::rbac::{PERMISSION_CATALOGUE, PermSet, PermissionDef, ScopeKind};
use crate::mgmt::tenants::ip_in_cidr;
use crate::secret::Secret;

pub mod oauth;
pub mod ratelimit;
pub mod routes;
pub mod tokens;

#[cfg(test)]
mod tests;

use oauth::JwtSigner;
use ratelimit::{BruteForceGuard, RateLimits, TokenBucketLimiter};
use tokens::{TokenFormatError, TokenHasher, TokenKind};

const DAY_SECS: i64 = 86_400;
/// Default PAT lifetime.
pub const PAT_DEFAULT_TTL_DAYS: i64 = 90;
/// Longest PAT lifetime.
pub const PAT_MAX_TTL_DAYS: i64 = 365;
/// Default inactivity expiry; `0` disables it.
pub const DEFAULT_INACTIVITY_EXPIRY_DAYS: u32 = 90;
/// Default secret rotation overlap (24 hours).
pub const DEFAULT_ROTATION_OVERLAP_SECS: i64 = DAY_SECS;
/// Longest secret rotation overlap (7 days).
pub const MAX_ROTATION_OVERLAP_SECS: i64 = 7 * DAY_SECS;
/// Days before expiry at which owners and tenant admins are warned.
pub const EXPIRY_WARNING_DAYS: [i64; 3] = [14, 7, 1];
/// Longest name or description accepted.
const MAX_TEXT: usize = 200;
/// Longest CIDR allowlist accepted.
const MAX_CIDRS: usize = 64;

/// High-privilege permissions never granted to a credential unless its
/// tenant enables it explicitly: tenant deletion, maintainer support-access
/// changes, override code issuance and re-identification of pseudonymised
/// data. Catalogue entries with `grantable_to_api == false` are restricted
/// as well.
pub const RESTRICTED_PERMISSIONS: &[&str] = &[
    "tenant.delete",
    "tenant.support_access_manage",
    "instance.support_access_operate",
    "override.generate",
    "override.generate_unscoped",
    "privacy.reidentify",
];

fn is_restricted(def: &PermissionDef) -> bool {
    !def.grantable_to_api || RESTRICTED_PERMISSIONS.contains(&def.id)
}

/// Every restricted permission.
#[must_use]
pub fn restricted_set() -> PermSet {
    let mut set = PermSet::empty();
    for def in PERMISSION_CATALOGUE.iter().filter(|d| is_restricted(d)) {
        set.insert_ordinal(def.ordinal);
    }
    set
}

pub(crate) fn without(set: PermSet, removed: PermSet) -> PermSet {
    let mut out = PermSet::empty();
    for def in PERMISSION_CATALOGUE {
        if set.contains_ordinal(def.ordinal) && !removed.contains_ordinal(def.ordinal) {
            out.insert_ordinal(def.ordinal);
        }
    }
    out
}

fn is_read_action(action: &str) -> bool {
    action.starts_with("view")
}

/// Expands scopes into permissions. A scope is a permission ID
/// (`policy.view`), `<resource>:read` (every view permission of that
/// resource family), `<resource>:full` (every permission of the family) or
/// `*:read`.
///
/// # Errors
///
/// The scopes that name no permission.
pub fn expand_scopes<S: AsRef<str>>(scopes: &[S]) -> Result<PermSet, Vec<String>> {
    let mut set = PermSet::empty();
    let mut unknown = Vec::new();
    for raw in scopes {
        let scope = raw.as_ref().trim();
        if let Some((resource, level)) = scope.split_once(':') {
            let read_only = match level {
                "read" => true,
                // `*:full` would be every permission; grant roles for that.
                "full" if resource != "*" => false,
                _ => {
                    unknown.push(scope.to_owned());
                    continue;
                }
            };
            let mut matched = false;
            for def in PERMISSION_CATALOGUE {
                let Some((family, action)) = def.id.split_once('.') else {
                    continue;
                };
                if (resource == "*" || resource == family) && (!read_only || is_read_action(action))
                {
                    set.insert_ordinal(def.ordinal);
                    matched = true;
                }
            }
            if !matched {
                unknown.push(scope.to_owned());
            }
        } else if !set.insert(scope) {
            unknown.push(scope.to_owned());
        }
    }
    if unknown.is_empty() {
        Ok(set)
    } else {
        Err(unknown)
    }
}

/// "Can't grant what you don't have": the requested permissions the granter
/// lacks, sorted.
#[must_use]
pub fn grant_ceiling_violations(requested: PermSet, granter: PermSet) -> Vec<&'static str> {
    requested.difference_names(&granter)
}

/// The restricted permissions in `requested`, unless the tenant allows
/// them.
#[must_use]
pub fn restricted_violations(requested: PermSet, tenant_allows: bool) -> Vec<&'static str> {
    if tenant_allows {
        return Vec::new();
    }
    requested.intersection(restricted_set()).to_names()
}

/// Whether `ip` passes every non-empty CIDR allowlist in `lists`.
#[must_use]
pub fn ip_allowed(ip: &str, lists: &[&[String]]) -> bool {
    let parsed = ip.parse::<IpAddr>().ok();
    lists
        .iter()
        .filter(|l| !l.is_empty())
        .all(|list| parsed.is_some_and(|addr| list.iter().any(|cidr| ip_in_cidr(addr, cidr))))
}

fn validate_cidrs(cidrs: &[String]) -> Result<(), String> {
    if cidrs.len() > MAX_CIDRS {
        return Err(format!("at most {MAX_CIDRS} CIDRs are allowed"));
    }
    for c in cidrs {
        let t = c.trim();
        let ok = match t.split_once('/') {
            Some((net, prefix)) => {
                let max = if net.contains(':') { 128 } else { 32 };
                net.parse::<IpAddr>().is_ok() && prefix.parse::<u32>().is_ok_and(|p| p <= max)
            }
            None => t.parse::<IpAddr>().is_ok(),
        };
        if !ok {
            return Err(format!("invalid CIDR '{t}'"));
        }
    }
    Ok(())
}

fn validate_text(field: &str, value: &str, required: bool) -> Result<String, String> {
    let v = value.trim();
    if required && v.is_empty() {
        return Err(format!("'{field}' is required"));
    }
    if v.chars().count() > MAX_TEXT || v.chars().any(char::is_control) {
        return Err(format!(
            "'{field}' must be at most {MAX_TEXT} characters without control characters"
        ));
    }
    Ok(v.to_owned())
}

/// Last-use record of a credential.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema, serde::Deserialize)]
pub struct Usage {
    /// Last successful use (epoch seconds).
    pub last_used_at: Option<i64>,
    /// Source IP of the last use.
    pub last_used_ip: Option<String>,
    /// User-Agent of the last use.
    pub last_used_user_agent: Option<String>,
    /// Successful uses.
    pub use_count: u64,
}

/// A tenant × role/scopes binding of an API client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CredentialBinding {
    /// Anchor tenant.
    pub tenant_id: String,
    /// Subtree behaviour.
    #[serde(default = "default_scope_kind")]
    pub scope_kind: ScopeKind,
    /// Role ID or name granted in that tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Explicit scopes granted in that tenant.
    #[serde(default)]
    pub scopes: Vec<String>,
}

const fn default_scope_kind() -> ScopeKind {
    ScopeKind::TenantOnly
}

fn binding_matches(b: &CredentialBinding, tenant: &str, ancestors: &BTreeSet<String>) -> bool {
    match b.scope_kind {
        ScopeKind::TenantOnly => b.tenant_id == tenant,
        ScopeKind::TenantAndDescendants => {
            b.tenant_id == tenant || ancestors.contains(&b.tenant_id)
        }
        ScopeKind::DescendantsOnly => b.tenant_id != tenant && ancestors.contains(&b.tenant_id),
    }
}

/// One secret of an API client. The digest is never serialised.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema, serde::Deserialize)]
pub struct ClientSecret {
    /// Secret ID (recorded as `token_id` in the audit log).
    pub id: String,
    /// Redacted form (`pal_svc_...abcd`).
    pub redacted: String,
    /// Creation time.
    pub created_at: i64,
    /// End of the rotation overlap, if rotated out.
    pub expires_at: Option<i64>,
    /// Revocation time.
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "hidden")]
    #[schemars(skip)]
    hash: [u8; 32],
}

impl ClientSecret {
    /// Whether this secret authenticates at `now`.
    #[must_use]
    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| now < e)
    }
}

/// An API client (service account): a non-human principal owned by a
/// tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema, serde::Deserialize)]
pub struct ApiClient {
    /// Client ID (the OAuth `client_id`).
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Owning user.
    pub owner_user_id: String,
    /// Contact for incidents.
    pub contact: String,
    /// Acceptable-use acknowledgement.
    pub aup_accepted: bool,
    /// Tenant bindings.
    pub bindings: Vec<CredentialBinding>,
    /// Secrets, newest first.
    pub secrets: Vec<ClientSecret>,
    /// Creation time.
    pub created_at: i64,
    /// Creator.
    pub created_by: String,
    /// Optional hard expiry.
    pub expires_at: Option<i64>,
    /// Inactivity expiry in days; `0` disables it.
    pub inactivity_expiry_days: u32,
    /// Disabled without deletion.
    pub disabled: bool,
    /// Access tokens issued before this time are refused.
    pub tokens_valid_after: i64,
    /// Caller CIDR allowlist; empty allows any.
    pub allowed_cidrs: Vec<String>,
    /// Required mTLS client certificate thumbprint (`x5t#S256`).
    pub cert_thumbprint: Option<String>,
    /// OAuth access token lifetime.
    pub token_ttl_secs: i64,
    /// Per-credential rate limit override.
    pub rate_limits: Option<RateLimits>,
    /// Last-use record.
    pub usage: Usage,
}

/// A personal access token: acts as its user, limited to its scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema, serde::Deserialize)]
pub struct PersonalToken {
    /// Token ID (recorded as `token_id` in the audit log).
    pub id: String,
    /// Owning user.
    pub user_id: String,
    /// Tenant the token acts in.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Selected scopes.
    pub scopes: Vec<String>,
    /// Redacted form (`pal_pat_...abcd`).
    pub redacted: String,
    /// Creation time.
    pub created_at: i64,
    /// Creator.
    pub created_by: String,
    /// Expiry (required for PATs).
    pub expires_at: i64,
    /// Inactivity expiry in days; `0` disables it.
    pub inactivity_expiry_days: u32,
    /// Revocation time.
    pub revoked_at: Option<i64>,
    /// Caller CIDR allowlist; empty allows any.
    pub allowed_cidrs: Vec<String>,
    /// Last-use record.
    pub usage: Usage,
    #[serde(default, skip_serializing_if = "hidden")]
    #[schemars(skip)]
    hash: [u8; 32],
}

/// Per-tenant API settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TenantApiSettings {
    /// `api.allowed_cidrs`: callers outside get 403 `ip-not-allowed`.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Allow [`RESTRICTED_PERMISSIONS`] on credentials.
    #[serde(default)]
    pub allow_restricted_permissions: bool,
    /// Tenant rate limits; defaults apply when absent.
    #[serde(default)]
    pub rate_limits: Option<RateLimits>,
}

/// Errors from credential management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiAuthError {
    /// No such credential in scope.
    NotFound,
    /// Invalid input.
    Validation(String),
    /// Grant ceiling or restricted permission violated.
    Forbidden(Vec<String>),
    /// CSPRNG failure.
    Internal(&'static str),
}

impl std::fmt::Display for ApiAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("credential not found"),
            Self::Validation(m) => f.write_str(m),
            Self::Forbidden(p) => write!(f, "cannot grant permissions: {}", p.join(", ")),
            Self::Internal(m) => f.write_str(m),
        }
    }
}

/// Input for [`ApiAuthStore::create_client`].
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct NewApiClient {
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Owning user; defaults to the creator.
    #[serde(default)]
    pub owner_user_id: Option<String>,
    /// Contact for incidents.
    #[serde(default)]
    pub contact: String,
    /// Acceptable-use acknowledgement; must be `true`.
    #[serde(default)]
    pub aup_accepted: bool,
    /// Tenant bindings.
    pub bindings: Vec<CredentialBinding>,
    /// Optional lifetime in days.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Inactivity expiry in days (default 90, `0` disables).
    #[serde(default)]
    pub inactivity_expiry_days: Option<u32>,
    /// Caller CIDR allowlist.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Required mTLS client certificate thumbprint (`x5t#S256`).
    #[serde(default)]
    pub cert_thumbprint: Option<String>,
    /// OAuth access token lifetime (300..=43200 seconds, default 3600).
    #[serde(default)]
    pub token_ttl_secs: Option<i64>,
}

/// Input for [`ApiAuthStore::create_pat`].
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct NewPersonalToken {
    /// Display name.
    pub name: String,
    /// Scopes.
    pub scopes: Vec<String>,
    /// Lifetime in days (default 90, max 365).
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Inactivity expiry in days (default 90, `0` disables).
    #[serde(default)]
    pub inactivity_expiry_days: Option<u32>,
    /// Caller CIDR allowlist.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
}

/// A credential due for an expiry warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ExpiryNotice {
    /// Credential ID.
    pub credential_id: String,
    /// `api_client` or `pat`.
    pub kind: &'static str,
    /// Tenant to notify the admins of.
    pub tenant_id: String,
    /// Owner to notify.
    pub owner_user_id: String,
    /// Expiry time.
    pub expires_at: i64,
    /// Warning stage (14, 7 or 1 days before).
    pub days_before: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
enum HashRef {
    ClientSecret { client_id: String },
    Pat { id: String },
}

#[derive(Debug, Default)]
struct Inner {
    clients: BTreeMap<String, ApiClient>,
    pats: BTreeMap<String, PersonalToken>,
    by_hash: BTreeMap<[u8; 32], HashRef>,
    revoked_jtis: BTreeMap<String, i64>,
    tenant_settings: BTreeMap<String, TenantApiSettings>,
    notified: BTreeSet<(String, i64)>,
}

/// A credential that matched a presented token.
#[derive(Debug, Clone)]
pub enum CredentialMatch {
    /// An API client secret.
    Client {
        /// The client.
        client: ApiClient,
        /// The matching secret ID.
        secret_id: String,
    },
    /// A personal access token.
    Pat(PersonalToken),
}

/// Credential store, signing keys and limiters.
#[derive(Debug)]
pub struct ApiAuthStore {
    inner: Tracked<Inner>,
    /// Keyed with a pepper of this process, until [`Self::set_pepper`].
    hasher: RwLock<TokenHasher>,
    /// OAuth access token signer.
    pub signer: JwtSigner,
    /// Per-credential and per-tenant token buckets.
    pub limiter: TokenBucketLimiter,
    /// Token endpoint brute-force guard.
    pub brute_force: BruteForceGuard,
}

impl Default for ApiAuthStore {
    fn default() -> Self {
        Self::new()
    }
}

fn inactive_since(created_at: i64, usage: &Usage, days: u32, now: i64) -> bool {
    days > 0 && now - usage.last_used_at.unwrap_or(created_at) > i64::from(days) * DAY_SECS
}

fn new_id() -> Result<String, ApiAuthError> {
    let b = crate::mgmt::auth::random_bytes::<16>().map_err(ApiAuthError::Internal)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

impl ApiAuthStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "api_client", clients, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.inner, "personal_token", pats, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.inner, "api_secret", by_hash, |_, _| None),
            part!(self.inner, "revoked_token", revoked_jtis, |_, _| None),
            part!(self.inner, "api_settings", tenant_settings, |k, _| Some(
                k.clone()
            )),
            part_value!(self.inner, "token_expiry_notice", notified),
            self.signer.part(),
        ]
    }

    /// A store with a random pepper and a fresh signing key.
    ///
    /// # Panics
    ///
    /// Only if the operating system CSPRNG fails.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn new() -> Self {
        Self::with_pepper(&crate::mgmt::auth::random_bytes::<32>().expect("OS CSPRNG unavailable"))
    }

    /// A store with `pepper` and a fresh signing key.
    ///
    /// # Panics
    ///
    /// Only if the operating system CSPRNG fails.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn with_pepper(pepper: &[u8]) -> Self {
        Self {
            inner: Tracked::new(Inner::default()),
            hasher: RwLock::new(TokenHasher::new(pepper)),
            signer: JwtSigner::generate(oauth::DEFAULT_ISSUER).expect("Ed25519 key generation"),
            limiter: TokenBucketLimiter::default(),
            brute_force: BruteForceGuard::default(),
        }
    }

    /// Hashes tokens with the pepper of the installation from now on. Hashes
    /// made with another pepper no longer match.
    pub fn set_pepper(&self, pepper: &[u8]) {
        *self.hasher.write().unwrap_or_else(PoisonError::into_inner) = TokenHasher::new(pepper);
    }

    fn hash(&self, token: &str) -> [u8; 32] {
        self.hasher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .hash(token)
    }

    fn lock(&self) -> TrackedGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The API settings of `tenant_id`.
    #[must_use]
    pub fn tenant_settings(&self, tenant_id: &str) -> TenantApiSettings {
        self.lock()
            .tenant_settings
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces the API settings of `tenant_id`.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::Validation`] for a bad CIDR.
    pub fn set_tenant_settings(
        &self,
        tenant_id: &str,
        settings: TenantApiSettings,
    ) -> Result<(), ApiAuthError> {
        validate_cidrs(&settings.allowed_cidrs).map_err(ApiAuthError::Validation)?;
        self.lock()
            .tenant_settings
            .insert(tenant_id.to_owned(), settings);
        Ok(())
    }

    fn issue_secret(
        &self,
        kind: TokenKind,
        now: i64,
    ) -> Result<(ClientSecret, Secret<String>), ApiAuthError> {
        let raw = tokens::generate(kind).map_err(ApiAuthError::Internal)?;
        let secret = ClientSecret {
            id: new_id()?,
            redacted: tokens::redact(raw.expose()),
            created_at: now,
            expires_at: None,
            revoked_at: None,
            hash: self.hash(raw.expose()),
        };
        Ok((secret, raw))
    }

    /// Creates an API client and its first secret. Permission checks (grant
    /// ceiling, restricted permissions, tenant scope) are the caller's.
    /// Returns the client, the secret (shown once) and warnings.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::Validation`] for invalid input.
    pub fn create_client(
        &self,
        tenant_id: &str,
        root_tenant: bool,
        req: NewApiClient,
        created_by: &str,
        now: i64,
    ) -> Result<(ApiClient, Secret<String>, Vec<String>), ApiAuthError> {
        let v = |r: Result<String, String>| r.map_err(ApiAuthError::Validation);
        let name = v(validate_text("name", &req.name, true))?;
        let description = v(validate_text("description", &req.description, false))?;
        let contact = v(validate_text("contact", &req.contact, false))?;
        if !req.aup_accepted {
            return Err(ApiAuthError::Validation(
                "the acceptable-use acknowledgement 'aup_accepted' must be true".to_owned(),
            ));
        }
        if req.bindings.is_empty() {
            return Err(ApiAuthError::Validation(
                "at least one binding is required".to_owned(),
            ));
        }
        for b in &req.bindings {
            if b.role.is_none() && b.scopes.is_empty() {
                return Err(ApiAuthError::Validation(
                    "each binding needs a role or scopes".to_owned(),
                ));
            }
            expand_scopes(&b.scopes).map_err(|u| {
                ApiAuthError::Validation(format!("unknown scopes: {}", u.join(", ")))
            })?;
        }
        validate_cidrs(&req.allowed_cidrs).map_err(ApiAuthError::Validation)?;
        let ttl = req
            .token_ttl_secs
            .unwrap_or(oauth::DEFAULT_ACCESS_TOKEN_TTL_SECS);
        if !(oauth::MIN_ACCESS_TOKEN_TTL_SECS..=oauth::MAX_ACCESS_TOKEN_TTL_SECS).contains(&ttl) {
            return Err(ApiAuthError::Validation(
                "'token_ttl_secs' must be between 300 and 43200".to_owned(),
            ));
        }
        let mut warnings = Vec::new();
        let expires_at = match req.expires_in_days {
            Some(d) if d <= 0 => {
                return Err(ApiAuthError::Validation(
                    "'expires_in_days' must be positive".to_owned(),
                ));
            }
            Some(d) => Some(now + d.saturating_mul(DAY_SECS)),
            None => {
                warnings.push("api client has no expiry; set 'expires_in_days'".to_owned());
                None
            }
        };
        let kind = if root_tenant {
            TokenKind::Ent
        } else {
            TokenKind::Svc
        };
        let (secret, raw) = self.issue_secret(kind, now)?;
        let client = ApiClient {
            id: new_id()?,
            tenant_id: tenant_id.to_owned(),
            name,
            description,
            owner_user_id: req.owner_user_id.unwrap_or_else(|| created_by.to_owned()),
            contact,
            aup_accepted: true,
            bindings: req.bindings,
            secrets: vec![secret],
            created_at: now,
            created_by: created_by.to_owned(),
            expires_at,
            inactivity_expiry_days: req
                .inactivity_expiry_days
                .unwrap_or(DEFAULT_INACTIVITY_EXPIRY_DAYS),
            disabled: false,
            tokens_valid_after: 0,
            allowed_cidrs: req.allowed_cidrs,
            cert_thumbprint: req.cert_thumbprint.filter(|t| !t.trim().is_empty()),
            token_ttl_secs: ttl,
            rate_limits: None,
            usage: Usage::default(),
        };
        let mut g = self.lock();
        for s in &client.secrets {
            g.by_hash.insert(
                s.hash,
                HashRef::ClientSecret {
                    client_id: client.id.clone(),
                },
            );
        }
        g.clients.insert(client.id.clone(), client.clone());
        Ok((client, raw, warnings))
    }

    /// The API client `id` owned by a tenant in `tenants`.
    #[must_use]
    pub fn get_client(&self, id: &str) -> Option<ApiClient> {
        self.lock().clients.get(id).cloned()
    }

    /// API clients owned by `tenant_id`.
    #[must_use]
    pub fn list_clients(&self, tenant_id: &str) -> Vec<ApiClient> {
        self.lock()
            .clients
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Issues a new secret for client `id`. Active older secrets stay valid
    /// for `overlap_secs` (default 24 h, max 7 days), then stop working.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::NotFound`] or [`ApiAuthError::Validation`].
    pub fn rotate_secret(
        &self,
        id: &str,
        overlap_secs: Option<i64>,
        now: i64,
    ) -> Result<(ClientSecret, Secret<String>), ApiAuthError> {
        let overlap = overlap_secs.unwrap_or(DEFAULT_ROTATION_OVERLAP_SECS);
        if !(0..=MAX_ROTATION_OVERLAP_SECS).contains(&overlap) {
            return Err(ApiAuthError::Validation(
                "'overlap_secs' must be between 0 and 604800".to_owned(),
            ));
        }
        let kind = {
            let g = self.lock();
            let c = g.clients.get(id).ok_or(ApiAuthError::NotFound)?;
            c.secrets.first().map_or(TokenKind::Svc, |s| {
                if s.redacted.starts_with("pal_ent_") {
                    TokenKind::Ent
                } else {
                    TokenKind::Svc
                }
            })
        };
        let (secret, raw) = self.issue_secret(kind, now)?;
        let mut g = self.lock();
        let c = g.clients.get_mut(id).ok_or(ApiAuthError::NotFound)?;
        let end = now + overlap;
        for s in &mut c.secrets {
            if s.is_active(now) {
                s.expires_at = Some(s.expires_at.map_or(end, |e| e.min(end)));
            }
        }
        // Keep the record short: drop secrets that ended more than the
        // longest overlap ago.
        c.secrets.retain(|s| {
            s.revoked_at
                .or(s.expires_at)
                .is_none_or(|t| now - t <= MAX_ROTATION_OVERLAP_SECS)
        });
        c.secrets.insert(0, secret.clone());
        let live: Vec<[u8; 32]> = c.secrets.iter().map(|s| s.hash).collect();
        let client_id = c.id.clone();
        g.by_hash.retain(|h, r| match r {
            HashRef::ClientSecret { client_id: cid } => cid != &client_id || live.contains(h),
            HashRef::Pat { .. } => true,
        });
        g.by_hash
            .insert(secret.hash, HashRef::ClientSecret { client_id });
        Ok((secret, raw))
    }

    /// Disables or enables client `id`. Disabling also invalidates every
    /// access token issued so far.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::NotFound`].
    pub fn set_client_disabled(
        &self,
        id: &str,
        disabled: bool,
        now: i64,
    ) -> Result<ApiClient, ApiAuthError> {
        let mut g = self.lock();
        let c = g.clients.get_mut(id).ok_or(ApiAuthError::NotFound)?;
        c.disabled = disabled;
        if disabled {
            c.tokens_valid_after = now + 1;
        }
        Ok(c.clone())
    }

    /// Deletes client `id` and its secrets.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::NotFound`].
    pub fn delete_client(&self, id: &str) -> Result<ApiClient, ApiAuthError> {
        let mut g = self.lock();
        let c = g.clients.remove(id).ok_or(ApiAuthError::NotFound)?;
        g.by_hash.retain(|_, r| match r {
            HashRef::ClientSecret { client_id } => client_id != id,
            HashRef::Pat { .. } => true,
        });
        Ok(c)
    }

    /// Creates a PAT for `user_id` in `tenant_id`. The caller checks the
    /// scopes against the user's permissions. Returns the token (shown once).
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::Validation`] for invalid input.
    pub fn create_pat(
        &self,
        user_id: &str,
        tenant_id: &str,
        req: NewPersonalToken,
        now: i64,
    ) -> Result<(PersonalToken, Secret<String>), ApiAuthError> {
        let name = validate_text("name", &req.name, true).map_err(ApiAuthError::Validation)?;
        if req.scopes.is_empty() {
            return Err(ApiAuthError::Validation(
                "at least one scope is required".to_owned(),
            ));
        }
        expand_scopes(&req.scopes)
            .map_err(|u| ApiAuthError::Validation(format!("unknown scopes: {}", u.join(", "))))?;
        validate_cidrs(&req.allowed_cidrs).map_err(ApiAuthError::Validation)?;
        let days = req.expires_in_days.unwrap_or(PAT_DEFAULT_TTL_DAYS);
        if !(1..=PAT_MAX_TTL_DAYS).contains(&days) {
            return Err(ApiAuthError::Validation(
                "'expires_in_days' must be between 1 and 365".to_owned(),
            ));
        }
        let raw = tokens::generate(TokenKind::Pat).map_err(ApiAuthError::Internal)?;
        let pat = PersonalToken {
            id: new_id()?,
            user_id: user_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            name,
            scopes: req.scopes,
            redacted: tokens::redact(raw.expose()),
            created_at: now,
            created_by: user_id.to_owned(),
            expires_at: now + days * DAY_SECS,
            inactivity_expiry_days: req
                .inactivity_expiry_days
                .unwrap_or(DEFAULT_INACTIVITY_EXPIRY_DAYS),
            revoked_at: None,
            allowed_cidrs: req.allowed_cidrs,
            usage: Usage::default(),
            hash: self.hash(raw.expose()),
        };
        let mut g = self.lock();
        g.by_hash
            .insert(pat.hash, HashRef::Pat { id: pat.id.clone() });
        g.pats.insert(pat.id.clone(), pat.clone());
        Ok((pat, raw))
    }

    /// PATs of `user_id`.
    #[must_use]
    pub fn list_pats(&self, user_id: &str) -> Vec<PersonalToken> {
        self.lock()
            .pats
            .values()
            .filter(|p| p.user_id == user_id)
            .cloned()
            .collect()
    }

    /// The person behind a principal ID: a PAT's user, or the ID itself for
    /// everything else. A PAT acts under its own ID, so checks that two
    /// decisions come from two people compare this instead.
    #[must_use]
    pub fn person_behind(&self, principal_id: &str) -> String {
        self.lock()
            .pats
            .get(principal_id)
            .map_or(principal_id, |p| p.user_id.as_str())
            .to_owned()
    }

    /// Revokes PAT `id` of `user_id`.
    ///
    /// # Errors
    ///
    /// [`ApiAuthError::NotFound`].
    pub fn revoke_pat(
        &self,
        user_id: &str,
        id: &str,
        now: i64,
    ) -> Result<PersonalToken, ApiAuthError> {
        let mut g = self.lock();
        let p = g
            .pats
            .get_mut(id)
            .filter(|p| p.user_id == user_id)
            .ok_or(ApiAuthError::NotFound)?;
        p.revoked_at.get_or_insert(now);
        Ok(p.clone())
    }

    /// Revokes every PAT of `user_id` (account disabled or deleted).
    pub fn revoke_user_pats(&self, user_id: &str, now: i64) -> usize {
        let mut g = self.lock();
        let mut n = 0;
        for p in g.pats.values_mut().filter(|p| p.user_id == user_id) {
            if p.revoked_at.is_none() {
                p.revoked_at = Some(now);
                n += 1;
            }
        }
        n
    }

    /// Adds access token `jti` (valid until `exp`) to the revocation list.
    pub fn revoke_jti(&self, jti: &str, exp: i64, now: i64) {
        let mut g = self.lock();
        g.revoked_jtis.retain(|_, e| *e > now);
        g.revoked_jtis.insert(jti.to_owned(), exp);
    }

    /// Whether access token `jti` is revoked.
    #[must_use]
    pub fn is_jti_revoked(&self, jti: &str) -> bool {
        self.lock().revoked_jtis.contains_key(jti)
    }

    /// Finds the credential `raw` belongs to and checks its own state
    /// (revoked, expired, disabled, inactive). Does not record use.
    ///
    /// # Errors
    ///
    /// [`CredentialError`] describing why it is unusable.
    pub fn lookup(&self, raw: &str, now: i64) -> Result<CredentialMatch, CredentialError> {
        match tokens::validate_offline(raw) {
            Ok(_) => {}
            Err(TokenFormatError::Malformed | TokenFormatError::BadChecksum) => {
                return Err(CredentialError::Invalid);
            }
        }
        let hash = self.hash(raw);
        let g = self.lock();
        let Some((stored, href)) = g.by_hash.get_key_value(&hash) else {
            return Err(CredentialError::Invalid);
        };
        if !palisade_proto::secrets::constant_time_eq(&hash, stored) {
            return Err(CredentialError::Invalid);
        }
        match href {
            HashRef::Pat { id } => {
                let p = g.pats.get(id).ok_or(CredentialError::Invalid)?;
                if p.revoked_at.is_some() {
                    return Err(CredentialError::Revoked);
                }
                if now >= p.expires_at
                    || inactive_since(p.created_at, &p.usage, p.inactivity_expiry_days, now)
                {
                    return Err(CredentialError::Expired);
                }
                Ok(CredentialMatch::Pat(p.clone()))
            }
            HashRef::ClientSecret { client_id } => {
                let c = g.clients.get(client_id).ok_or(CredentialError::Invalid)?;
                let s = c
                    .secrets
                    .iter()
                    .find(|s| s.hash == hash)
                    .ok_or(CredentialError::Invalid)?;
                if !s.is_active(now) {
                    return Err(CredentialError::Revoked);
                }
                check_client_state(c, now)?;
                Ok(CredentialMatch::Client {
                    client: c.clone(),
                    secret_id: s.id.clone(),
                })
            }
        }
    }

    /// Records a successful use of credential `id` (client or PAT ID).
    pub fn touch(&self, id: &str, ip: &str, user_agent: &str, now: i64) {
        let mut g = self.lock();
        let usage = if let Some(c) = g.clients.get_mut(id) {
            &mut c.usage
        } else if let Some(p) = g.pats.get_mut(id) {
            &mut p.usage
        } else {
            return;
        };
        usage.last_used_at = Some(now);
        usage.last_used_ip = Some(ip.to_owned());
        usage.last_used_user_agent = Some(user_agent.chars().take(MAX_TEXT).collect());
        usage.use_count = usage.use_count.saturating_add(1);
    }

    /// Credentials due for an expiry warning (T-14, T-7, T-1), each stage
    /// reported once. Call from the notification job.
    pub fn take_expiry_notices(&self, now: i64) -> Vec<ExpiryNotice> {
        let mut g = self.lock();
        let mut due = Vec::new();
        let candidates: Vec<(String, &'static str, String, String, i64)> = g
            .clients
            .values()
            .filter(|c| !c.disabled)
            .filter_map(|c| {
                c.expires_at.map(|e| {
                    (
                        c.id.clone(),
                        "api_client",
                        c.tenant_id.clone(),
                        c.owner_user_id.clone(),
                        e,
                    )
                })
            })
            .chain(g.pats.values().filter(|p| p.revoked_at.is_none()).map(|p| {
                (
                    p.id.clone(),
                    "pat",
                    p.tenant_id.clone(),
                    p.user_id.clone(),
                    p.expires_at,
                )
            }))
            .collect();
        for (id, kind, tenant_id, owner, exp) in candidates {
            if now >= exp {
                continue;
            }
            // The smallest stage already reached; larger skipped stages are
            // marked so a late run sends one warning, not several.
            let reached: Vec<i64> = EXPIRY_WARNING_DAYS
                .iter()
                .copied()
                .filter(|d| now >= exp - d * DAY_SECS)
                .collect();
            let Some(&stage) = reached.iter().min() else {
                continue;
            };
            let fresh = !g.notified.contains(&(id.clone(), stage));
            for d in &reached {
                g.notified.insert((id.clone(), *d));
            }
            if fresh {
                due.push(ExpiryNotice {
                    credential_id: id,
                    kind,
                    tenant_id,
                    owner_user_id: owner,
                    expires_at: exp,
                    days_before: stage,
                });
            }
        }
        due
    }

    /// Verifies a client ID and secret for the token endpoint.
    ///
    /// # Errors
    ///
    /// [`CredentialError`].
    pub fn authenticate_client(
        &self,
        client_id: &str,
        secret: &str,
        now: i64,
    ) -> Result<(ApiClient, String), CredentialError> {
        match self.lookup(secret, now)? {
            CredentialMatch::Client { client, secret_id } if client.id == client_id => {
                Ok((client, secret_id))
            }
            _ => Err(CredentialError::Invalid),
        }
    }
}

fn check_client_state(c: &ApiClient, now: i64) -> Result<(), CredentialError> {
    if c.disabled {
        return Err(CredentialError::Disabled);
    }
    if c.expires_at.is_some_and(|e| now >= e)
        || inactive_since(c.created_at, &c.usage, c.inactivity_expiry_days, now)
    {
        return Err(CredentialError::Expired);
    }
    Ok(())
}

/// Why a presented credential is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    /// Unknown, malformed or wrong token (401).
    Invalid,
    /// Expired or inactive too long (401).
    Expired,
    /// Credential disabled (401).
    Disabled,
    /// Secret, token or `jti` revoked, or the user disabled (401).
    Revoked,
    /// Caller IP outside an allowlist (403 `ip-not-allowed`).
    IpNotAllowed {
        /// Credential ID, for the audit record.
        credential_id: String,
        /// Tenant, for the audit record.
        tenant_id: String,
    },
    /// Certificate-bound token presented without the bound certificate (401).
    CertMismatch,
    /// The requested tenant is not bound to the credential (403).
    TenantNotBound,
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid credential",
            Self::Expired => "credential expired",
            Self::Disabled => "credential disabled",
            Self::Revoked => "credential revoked",
            Self::IpNotAllowed { .. } => "caller IP address is not allowed for this credential",
            Self::CertMismatch => {
                "credential is bound to a client certificate that was not presented"
            }
            Self::TenantNotBound => "credential has no binding for the requested tenant",
        })
    }
}

/// What a credential is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    /// Personal access token.
    Pat,
    /// API client secret used directly as a bearer token.
    ClientSecret,
    /// OAuth2 client-credentials access token.
    OauthAccessToken,
}

/// Request facts used to validate a credential.
#[derive(Debug, Clone, Copy)]
pub struct RequestFacts<'a> {
    /// Resolved client IP.
    pub ip: &'a str,
    /// User-Agent.
    pub user_agent: &'a str,
    /// `x5t#S256` of the client certificate, if one was presented.
    pub cert_thumbprint: Option<&'a str>,
    /// Requested tenant ID or slug (`Palisade-Tenant`).
    pub requested_tenant: Option<&'a str>,
    /// Current time (epoch seconds).
    pub now: i64,
}

/// A validated credential with its effective permissions.
#[derive(Debug, Clone)]
pub struct ResolvedCredential {
    /// Credential kind.
    pub kind: CredentialKind,
    /// Client or PAT ID (rate-limit and usage key).
    pub credential_id: String,
    /// Audit `token_id`: PAT ID, secret ID or `jti`.
    pub token_id: String,
    /// Acting principal ID: the PAT or client ID. A PAT does not take its
    /// user's ID, so per-object and cross-tenant checks that consult RBAC
    /// bindings by principal ID cannot reach beyond the token's scopes.
    pub actor_id: String,
    /// The user a PAT acts for.
    pub user_id: Option<String>,
    /// Display name.
    pub display: String,
    /// Tenant the request acts in.
    pub tenant_id: String,
    /// Effective permissions in that tenant.
    pub permissions: PermSet,
    /// Expiry of the credential or access token.
    pub expires_at: Option<i64>,
    /// Effective rate limits.
    pub limits: RateLimits,
    /// Where the limits came from: `credential`, `tenant` or `default`.
    pub tier: &'static str,
    /// Tenants the credential can act in.
    pub tenants: Vec<String>,
}

/// Whether `raw` is one of this module's credentials (rather than a legacy
/// admin token).
#[must_use]
pub fn is_api_credential(raw: &str) -> bool {
    tokens::validate_offline(raw) != Err(TokenFormatError::Malformed) || oauth::looks_like_jwt(raw)
}

/// Permissions of `client` in `tenant_id` from its bindings, minus restricted
/// permissions unless the tenant allows them.
#[must_use]
pub fn client_permissions(state: &MgmtState, client: &ApiClient, tenant_id: &str) -> PermSet {
    let ancestors = state.tenants.ancestors_of(tenant_id);
    let mut perms = PermSet::empty();
    for b in client
        .bindings
        .iter()
        .filter(|b| binding_matches(b, tenant_id, &ancestors))
    {
        if let Some(role) = b
            .role
            .as_deref()
            .and_then(|r| state.rbac.resolve_enabled_role(r, tenant_id, &ancestors))
        {
            perms = perms.union(role.perm_set());
        }
        if let Ok(set) = expand_scopes(&b.scopes) {
            perms = perms.union(set);
        }
    }
    mask_restricted(state, perms, tenant_id)
}

fn mask_restricted(state: &MgmtState, perms: PermSet, tenant_id: &str) -> PermSet {
    if state
        .api_auth
        .tenant_settings(tenant_id)
        .allow_restricted_permissions
    {
        perms
    } else {
        without(perms, restricted_set())
    }
}

/// Permissions of PAT `pat`: the user's tenant-wide permissions intersected
/// with the token's scopes. Object-scoped bindings are left out, because
/// token principals skip per-object checks.
#[must_use]
pub fn pat_permissions(state: &MgmtState, pat: &PersonalToken) -> PermSet {
    let ancestors = state.tenants.ancestors_of(&pat.tenant_id);
    let user = state.rbac.effective_tenant_permissions(
        &pat.user_id,
        &pat.tenant_id,
        &ancestors,
        state.now_secs(),
    );
    let scoped = expand_scopes(&pat.scopes).unwrap_or_default();
    mask_restricted(state, user.intersection(scoped), &pat.tenant_id)
}

fn limits_for(
    state: &MgmtState,
    own: Option<RateLimits>,
    tenant_id: &str,
) -> (RateLimits, &'static str) {
    if let Some(l) = own {
        return (l, "credential");
    }
    state
        .api_auth
        .tenant_settings(tenant_id)
        .rate_limits
        .map_or((RateLimits::default(), "default"), |l| (l, "tenant"))
}

pub(crate) fn check_ip(
    state: &MgmtState,
    own: &[String],
    id: &str,
    tenant_id: &str,
    ip: &str,
) -> Result<(), CredentialError> {
    let tenant = state.api_auth.tenant_settings(tenant_id).allowed_cidrs;
    if ip_allowed(ip, &[own, &tenant]) {
        Ok(())
    } else {
        Err(CredentialError::IpNotAllowed {
            credential_id: id.to_owned(),
            tenant_id: tenant_id.to_owned(),
        })
    }
}

pub(crate) fn check_cert(
    bound: Option<&str>,
    presented: Option<&str>,
) -> Result<(), CredentialError> {
    match bound {
        None => Ok(()),
        Some(b) => match presented {
            Some(p) if crate::mgmt::auth::ct_eq(b.as_bytes(), p.as_bytes()) => Ok(()),
            _ => Err(CredentialError::CertMismatch),
        },
    }
}

fn client_tenants(state: &MgmtState, client: &ApiClient) -> Vec<String> {
    let mut out = BTreeSet::new();
    for b in &client.bindings {
        match b.scope_kind {
            ScopeKind::TenantOnly => {
                out.insert(b.tenant_id.clone());
            }
            ScopeKind::TenantAndDescendants | ScopeKind::DescendantsOnly => {
                for t in state.tenants.list(Some(&b.tenant_id), true) {
                    if t.id != b.tenant_id || b.scope_kind == ScopeKind::TenantAndDescendants {
                        out.insert(t.id);
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Picks the tenant an API client acts in: the requested one, or its own
/// tenant, or its only bound tenant.
pub(crate) fn client_acting_tenant(
    state: &MgmtState,
    client: &ApiClient,
    requested: Option<&str>,
) -> Result<String, CredentialError> {
    let tenants = client_tenants(state, client);
    if let Some(req) = requested {
        let id = state
            .tenants
            .get(req)
            .map(|t| t.id)
            .ok_or(CredentialError::TenantNotBound)?;
        return if tenants.contains(&id) {
            Ok(id)
        } else {
            Err(CredentialError::TenantNotBound)
        };
    }
    if tenants.contains(&client.tenant_id) {
        return Ok(client.tenant_id.clone());
    }
    tenants
        .into_iter()
        .next()
        .ok_or(CredentialError::TenantNotBound)
}

/// Validates bearer credential `raw` for a request: format, hash, lifecycle,
/// user status (PATs), revocation list and issuance time (JWTs), tenant
/// binding, IP allowlists and certificate binding. Does not record use.
///
/// # Errors
///
/// [`CredentialError`].
pub fn resolve(
    state: &MgmtState,
    raw: &str,
    facts: &RequestFacts<'_>,
) -> Result<ResolvedCredential, CredentialError> {
    if oauth::looks_like_jwt(raw) {
        return resolve_jwt(state, raw, facts);
    }
    match state.api_auth.lookup(raw, facts.now)? {
        CredentialMatch::Pat(pat) => {
            let user = state
                .auth
                .get_user(&pat.user_id)
                .ok_or(CredentialError::Revoked)?;
            if user.status != crate::mgmt::auth::AccountStatus::Active
                || user.expires_at_secs.is_some_and(|e| facts.now >= e)
            {
                return Err(CredentialError::Revoked);
            }
            if let Some(req) = facts.requested_tenant
                && state.tenants.get(req).map(|t| t.id).as_deref() != Some(pat.tenant_id.as_str())
            {
                return Err(CredentialError::TenantNotBound);
            }
            check_ip(state, &pat.allowed_cidrs, &pat.id, &pat.tenant_id, facts.ip)?;
            let permissions = pat_permissions(state, &pat);
            if permissions.is_empty() {
                // The user lost the roles the token relied on.
                return Err(CredentialError::Revoked);
            }
            let (limits, tier) = limits_for(state, None, &pat.tenant_id);
            Ok(ResolvedCredential {
                kind: CredentialKind::Pat,
                credential_id: pat.id.clone(),
                token_id: pat.id.clone(),
                actor_id: pat.id.clone(),
                user_id: Some(pat.user_id.clone()),
                display: format!("{} ({})", user.display_name, pat.name),
                tenant_id: pat.tenant_id.clone(),
                permissions,
                expires_at: Some(pat.expires_at),
                limits,
                tier,
                tenants: vec![pat.tenant_id],
            })
        }
        CredentialMatch::Client { client, secret_id } => {
            let tenant_id = client_acting_tenant(state, &client, facts.requested_tenant)?;
            check_ip(
                state,
                &client.allowed_cidrs,
                &client.id,
                &tenant_id,
                facts.ip,
            )?;
            check_cert(client.cert_thumbprint.as_deref(), facts.cert_thumbprint)?;
            let (limits, tier) = limits_for(state, client.rate_limits, &tenant_id);
            Ok(ResolvedCredential {
                kind: CredentialKind::ClientSecret,
                credential_id: client.id.clone(),
                token_id: secret_id,
                actor_id: client.id.clone(),
                user_id: None,
                display: client.name.clone(),
                permissions: client_permissions(state, &client, &tenant_id),
                tenants: client_tenants(state, &client),
                tenant_id,
                expires_at: client.expires_at,
                limits,
                tier,
            })
        }
    }
}

fn resolve_jwt(
    state: &MgmtState,
    raw: &str,
    facts: &RequestFacts<'_>,
) -> Result<ResolvedCredential, CredentialError> {
    let claims = state
        .api_auth
        .signer
        .verify(raw, facts.now)
        .map_err(|e| match e {
            oauth::JwtError::Expired => CredentialError::Expired,
            _ => CredentialError::Invalid,
        })?;
    if state.api_auth.is_jti_revoked(&claims.jti) {
        return Err(CredentialError::Revoked);
    }
    let client = state
        .api_auth
        .get_client(&claims.sub)
        .ok_or(CredentialError::Revoked)?;
    check_client_state(&client, facts.now)?;
    if claims.iat < client.tokens_valid_after {
        return Err(CredentialError::Revoked);
    }
    if let Some(req) = facts.requested_tenant
        && state.tenants.get(req).map(|t| t.id).as_deref() != Some(claims.tenant.as_str())
    {
        return Err(CredentialError::TenantNotBound);
    }
    check_ip(
        state,
        &client.allowed_cidrs,
        &client.id,
        &claims.tenant,
        facts.ip,
    )?;
    check_cert(
        claims.cnf.as_ref().map(|c| c.x5t_s256.as_str()),
        facts.cert_thumbprint,
    )?;
    // The token's scopes, cut down to what the client holds now, so a
    // binding change takes effect before the token expires.
    let names: Vec<&str> = claims.scope.split_whitespace().collect();
    let scoped = expand_scopes(&names).unwrap_or_default();
    let permissions = scoped.intersection(client_permissions(state, &client, &claims.tenant));
    let (limits, tier) = limits_for(state, client.rate_limits, &claims.tenant);
    Ok(ResolvedCredential {
        kind: CredentialKind::OauthAccessToken,
        credential_id: client.id.clone(),
        token_id: claims.jti,
        actor_id: client.id.clone(),
        user_id: None,
        display: client.name.clone(),
        tenant_id: claims.tenant.clone(),
        permissions,
        expires_at: Some(claims.exp),
        limits,
        tier,
        tenants: vec![claims.tenant],
    })
}
