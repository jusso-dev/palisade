//! Directory and identity integration (#204): OIDC and SAML 2.0 console
//! single sign-on, SCIM 2.0 provisioning, LDAP / Active Directory
//! connection settings and synced directory data, and ordered group-to-role
//! mapping rules with a preview tool.
//!
//! Security model:
//! - IdP secrets (OIDC client secret, `private_key_jwt` key, SAML SP
//!   decryption key, LDAP bind password, SCIM bearer token) are referenced
//!   by name through the server secret resolver ([`crate::secret`], E18) and
//!   never stored or returned; API responses carry the reference name and a
//!   `configured` flag only. SCIM tokens are stored as SHA-256 hashes.
//! - OIDC issuers are pinned: discovery must echo the configured issuer
//!   exactly; outbound fetches are HTTPS-only and SSRF-guarded ([`net`]).
//! - SAML responses go through strict XML parsing, signature-wrapping
//!   defences, a replay cache, and IdP-initiated SSO is off by default
//!   ([`saml`]).
//! - Directory policy targeting uses SIDs, never names; agents never talk
//!   to the directory, and an unreachable directory never blocks endpoint
//!   decisions (data is cached and the last good sync is kept).

#![forbid(unsafe_code)]

pub mod der;
pub mod dsig;
pub mod net;
pub mod oidc;
pub mod routes;
pub mod saml;
pub mod scim;
pub mod xml;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::rbac::{BindingSource, RbacStore, RoleBinding, RoleScope, ScopeKind};

/// Most connections per tenant.
pub const MAX_CONNECTIONS_PER_TENANT: usize = 16;
/// Most role-mapping rules per tenant.
pub const MAX_RULES: usize = 500;
/// Most include/exclude targeting entries (#204: "such as 1,000 entries").
pub const MAX_TARGET_ENTRIES: usize = 1_000;
/// Pending SSO state lifetime.
pub const PENDING_TTL_SECS: i64 = 10 * 60;
const MAX_PENDING: usize = 10_000;

/// Identity-module error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Input failed validation.
    Validation(String),
    /// Object not found in the tenant.
    NotFound(String),
    /// Conflicting state (duplicate name, uniqueness).
    Conflict(String),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::NotFound(m) | Self::Conflict(m) => f.write_str(m),
        }
    }
}

fn invalid(msg: impl Into<String>) -> IdentityError {
    IdentityError::Validation(msg.into())
}

/// A reference to a secret held by the server secret resolver (E18). Only
/// the logical name is stored; the value is read at use time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRef {
    /// Uppercase logical secret name (resolved from `PALISADE_<NAME>_FILE`,
    /// `PALISADE_<NAME>` or the configured provider).
    pub name: String,
}

impl SecretRef {
    /// Validates the name shape (`[A-Z0-9_]{1,64}`).
    ///
    /// # Errors
    ///
    /// [`IdentityError::Validation`] for a malformed name.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(invalid("secret reference names must match [A-Z0-9_]{1,64}"));
        }
        Ok(())
    }
}

/// Resolves [`SecretRef`]s to bytes.
pub trait SecretResolver: Send + Sync + std::fmt::Debug {
    /// Loads the secret named `name`.
    fn resolve(&self, name: &str) -> Option<crate::secret::Secret<Vec<u8>>>;
}

/// Resolves secrets from `PALISADE_<NAME>_FILE` / `PALISADE_<NAME>`.
#[derive(Debug, Default)]
pub struct EnvSecretResolver;

impl SecretResolver for EnvSecretResolver {
    fn resolve(&self, name: &str) -> Option<crate::secret::Secret<Vec<u8>>> {
        let spec = crate::secret::SecretSpec {
            name,
            max_len: 64 * 1024,
            trim_trailing_newline: true,
        };
        crate::secret::resolve_secret(&spec, |k| std::env::var(k).ok(), None).ok()
    }
}

// ============================================================================
// Connection configuration
// ============================================================================

/// How the OIDC client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OidcClientAuthMethod {
    /// `client_secret_basic`.
    ClientSecretBasic,
    /// `private_key_jwt` (ES256).
    PrivateKeyJwt,
    /// Public client, PKCE only.
    None,
}

/// OIDC connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OidcSettings {
    /// Pinned issuer URL (`https://`).
    pub issuer: String,
    /// Client ID.
    pub client_id: String,
    /// Token endpoint authentication.
    pub client_auth: OidcClientAuthMethod,
    /// Client secret or private key reference (not needed for `none`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<SecretRef>,
    /// Redirect URI registered with the IdP.
    pub redirect_uri: String,
    /// Extra scopes (`openid` is always sent).
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Claim holding the email address.
    #[serde(default = "default_email_claim")]
    pub email_claim: String,
    /// Claim holding the display name.
    #[serde(default = "default_name_claim")]
    pub name_claim: String,
    /// Claim (dotted path allowed) holding group names.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// `acr_values` requested for step-up.
    #[serde(default)]
    pub step_up_acr_values: Vec<String>,
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["email".to_owned(), "profile".to_owned()]
}
fn default_email_claim() -> String {
    "email".to_owned()
}
fn default_name_claim() -> String {
    "name".to_owned()
}
fn default_groups_claim() -> String {
    "groups".to_owned()
}

/// SAML connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SamlSettings {
    /// IdP entity ID.
    pub idp_entity_id: String,
    /// IdP SSO URL (HTTP-Redirect binding).
    pub idp_sso_url: String,
    /// Optional IdP single logout URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idp_slo_url: Option<String>,
    /// IdP signing certificates (PEM or base64 DER). Several allow rollover.
    pub idp_signing_certs: Vec<String>,
    /// SP entity ID.
    pub sp_entity_id: String,
    /// SP ACS URL (HTTP-POST binding).
    pub acs_url: String,
    /// SP decryption key reference (RSA, PKCS#8/PKCS#1, PEM or DER), for
    /// encrypted assertions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sp_decryption_key_ref: Option<SecretRef>,
    /// Require encrypted assertions.
    #[serde(default)]
    pub require_encrypted_assertions: bool,
    /// Accept IdP-initiated (unsolicited) responses. Off by default.
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// Attribute holding the email address (default: the `NameID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_attribute: Option<String>,
    /// Attribute holding the display name.
    #[serde(default = "default_saml_name_attr")]
    pub name_attribute: String,
    /// Attribute holding group names.
    #[serde(default = "default_groups_claim")]
    pub groups_attribute: String,
}

fn default_saml_name_attr() -> String {
    "displayName".to_owned()
}

/// LDAP bind mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LdapBind {
    /// Simple bind with a service account.
    Simple {
        /// Bind DN or UPN.
        bind_dn: String,
        /// Password reference.
        password_ref: SecretRef,
    },
    /// Kerberos / GSSAPI (server is domain-joined).
    Kerberos,
    /// Anonymous (lab only).
    Anonymous,
}

/// LDAP / Active Directory connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LdapSettings {
    /// Server URLs (`ldaps://` preferred).
    pub urls: Vec<String>,
    /// Use StartTLS on `ldap://` URLs.
    #[serde(default)]
    pub start_tls: bool,
    /// Allow plain `ldap://` without TLS (lab only).
    #[serde(default)]
    pub allow_plaintext_lab: bool,
    /// Bind settings.
    pub bind: LdapBind,
    /// Search bases.
    pub base_dns: Vec<String>,
    /// User filter.
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    /// Group filter.
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    /// Computer filter.
    #[serde(default = "default_computer_filter")]
    pub computer_filter: String,
    /// Paged search page size (default 500).
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    /// Chase referrals.
    #[serde(default)]
    pub referral_chasing: bool,
    /// Query the global catalog.
    #[serde(default)]
    pub global_catalog: bool,
    /// Sync interval in minutes (default 60, 60..=1440).
    #[serde(default = "default_sync_interval")]
    pub sync_interval_mins: u32,
}

fn default_user_filter() -> String {
    "(&(objectCategory=person)(objectClass=user))".to_owned()
}
fn default_group_filter() -> String {
    "(objectClass=group)".to_owned()
}
fn default_computer_filter() -> String {
    "(objectClass=computer)".to_owned()
}
const fn default_page_size() -> u32 {
    500
}
const fn default_sync_interval() -> u32 {
    60
}

/// SCIM 2.0 provisioning settings (the bearer token is issued separately
/// and stored only as a hash; the connection's `enabled` flag gates it).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScimSettings {}

/// The protocol-specific part of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectionKind {
    /// OpenID Connect.
    Oidc(OidcSettings),
    /// SAML 2.0.
    Saml(SamlSettings),
    /// LDAP / Active Directory.
    Ldap(LdapSettings),
    /// SCIM 2.0 inbound provisioning only.
    Scim(ScimSettings),
}

impl ConnectionKind {
    /// Short kind label.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Oidc(_) => "oidc",
            Self::Saml(_) => "saml",
            Self::Ldap(_) => "ldap",
            Self::Scim(_) => "scim",
        }
    }
}

/// Create/update request for a connection.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionSpec {
    /// Display name.
    pub name: String,
    /// Enabled flag.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Create console users on first successful SSO login.
    #[serde(default)]
    pub jit_provisioning: bool,
    /// Hosts permitted to resolve to private addresses (on-premises IdPs).
    #[serde(default)]
    pub network_allowlist: Vec<String>,
    /// Protocol settings.
    #[serde(flatten)]
    pub kind: ConnectionKind,
}

const fn default_true() -> bool {
    true
}

/// A stored connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// Connection UUIDv7.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Enabled flag.
    pub enabled: bool,
    /// JIT user creation.
    pub jit_provisioning: bool,
    /// Private-address allowlist for outbound fetches.
    pub network_allowlist: Vec<String>,
    /// Protocol settings.
    pub kind: ConnectionKind,
    /// SHA-256 hex of the SCIM bearer token, if issued.
    pub scim_token_hash: Option<String>,
    /// Revision.
    pub revision: i64,
}

/// API view of a connection. Secret values never appear: secret references
/// are shown by name, and the SCIM token only as `scim_token_configured`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ConnectionView {
    /// Connection ID.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// Enabled flag.
    pub enabled: bool,
    /// JIT user creation.
    pub jit_provisioning: bool,
    /// Private-address allowlist.
    pub network_allowlist: Vec<String>,
    /// Protocol settings (secret refs by name only).
    #[serde(flatten)]
    pub kind: ConnectionKind,
    /// Whether a SCIM bearer token has been issued.
    pub scim_token_configured: bool,
    /// Revision.
    pub revision: i64,
}

impl Connection {
    /// The redacted API view.
    #[must_use]
    pub fn view(&self) -> ConnectionView {
        ConnectionView {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            name: self.name.clone(),
            enabled: self.enabled,
            jit_provisioning: self.jit_provisioning,
            network_allowlist: self.network_allowlist.clone(),
            kind: self.kind.clone(),
            scim_token_configured: self.scim_token_hash.is_some(),
            revision: self.revision,
        }
    }
}

fn check_https(name: &str, url: &str) -> Result<(), IdentityError> {
    oidc::https_host(url).map_err(|e| invalid(format!("{name}: {e}")))?;
    if url.len() > 2048 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(invalid(format!("{name}: invalid URL")));
    }
    Ok(())
}

fn check_text(name: &str, v: &str, max: usize) -> Result<(), IdentityError> {
    if v.trim().is_empty() || v.len() > max || v.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{name} must be 1..={max} printable characters"
        )));
    }
    Ok(())
}

/// Validates a connection spec (strict: HTTPS URLs, TLS for LDAP unless a
/// lab flag is set, secret refs for confidential clients, parseable and
/// currently valid SAML certificates).
///
/// # Errors
///
/// [`IdentityError::Validation`] naming the first problem.
pub fn validate_spec(spec: &ConnectionSpec, now: i64) -> Result<(), IdentityError> {
    super::api::validate_display_name(&spec.name).map_err(invalid)?;
    if spec.network_allowlist.len() > 32 {
        return Err(invalid("network_allowlist holds at most 32 hosts"));
    }
    for h in &spec.network_allowlist {
        check_text("network_allowlist entry", h, 253)?;
        if h.contains(['/', ':', '@', ' ']) && h.parse::<std::net::IpAddr>().is_err() {
            return Err(invalid(
                "network_allowlist entries are bare host names or IPs",
            ));
        }
    }
    match &spec.kind {
        ConnectionKind::Oidc(o) => {
            check_https("issuer", &o.issuer)?;
            check_https("redirect_uri", &o.redirect_uri)?;
            check_text("client_id", &o.client_id, 256)?;
            match (o.client_auth, &o.client_secret_ref) {
                (OidcClientAuthMethod::None, None) => {}
                (OidcClientAuthMethod::None, Some(_)) => {
                    return Err(invalid("public clients must not reference a client secret"));
                }
                (_, Some(r)) => r.validate()?,
                (_, None) => {
                    return Err(invalid(
                        "confidential clients need client_secret_ref (the secret is never stored in configuration)",
                    ));
                }
            }
            if o.scopes.len() > 20 || o.scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
                return Err(invalid("scopes must be up to 20 single tokens"));
            }
            for c in [&o.email_claim, &o.name_claim, &o.groups_claim] {
                check_text("claim name", c, 128)?;
            }
        }
        ConnectionKind::Saml(s) => {
            check_text("idp_entity_id", &s.idp_entity_id, 1024)?;
            check_text("sp_entity_id", &s.sp_entity_id, 1024)?;
            check_https("idp_sso_url", &s.idp_sso_url)?;
            check_https("acs_url", &s.acs_url)?;
            if let Some(u) = &s.idp_slo_url {
                check_https("idp_slo_url", u)?;
            }
            if s.idp_signing_certs.is_empty() || s.idp_signing_certs.len() > 4 {
                return Err(invalid("SAML needs 1..=4 IdP signing certificates"));
            }
            saml::idp_keys(&s.idp_signing_certs, now).map_err(|e| invalid(e.0))?;
            if let Some(r) = &s.sp_decryption_key_ref {
                r.validate()?;
            } else if s.require_encrypted_assertions {
                return Err(invalid(
                    "require_encrypted_assertions needs sp_decryption_key_ref",
                ));
            }
        }
        ConnectionKind::Ldap(l) => {
            if l.urls.is_empty() || l.urls.len() > 8 {
                return Err(invalid("LDAP needs 1..=8 server URLs"));
            }
            for u in &l.urls {
                let secure = u.starts_with("ldaps://");
                let plain = u.starts_with("ldap://");
                if !secure && !plain {
                    return Err(invalid("LDAP URLs must use ldaps:// or ldap://"));
                }
                if plain && !l.start_tls && !l.allow_plaintext_lab {
                    return Err(invalid(
                        "plain ldap:// needs start_tls, or allow_plaintext_lab for lab use",
                    ));
                }
                check_text("LDAP URL", u, 512)?;
            }
            match &l.bind {
                LdapBind::Simple {
                    bind_dn,
                    password_ref,
                } => {
                    check_text("bind_dn", bind_dn, 512)?;
                    password_ref.validate()?;
                }
                LdapBind::Anonymous if !l.allow_plaintext_lab => {
                    return Err(invalid(
                        "anonymous bind is only allowed with allow_plaintext_lab",
                    ));
                }
                LdapBind::Anonymous | LdapBind::Kerberos => {}
            }
            if l.base_dns.is_empty() || l.base_dns.len() > 16 {
                return Err(invalid("LDAP needs 1..=16 base DNs"));
            }
            for b in &l.base_dns {
                check_text("base DN", b, 512)?;
            }
            for f in [&l.user_filter, &l.group_filter, &l.computer_filter] {
                check_text("LDAP filter", f, 1024)?;
                if !(f.starts_with('(') && f.ends_with(')')) {
                    return Err(invalid("LDAP filters must be parenthesised"));
                }
            }
            if !(1..=1000).contains(&l.page_size) {
                return Err(invalid("page_size must be 1..=1000"));
            }
            if !(60..=1440).contains(&l.sync_interval_mins) {
                return Err(invalid("sync_interval_mins must be 60..=1440"));
            }
        }
        ConnectionKind::Scim(_) => {}
    }
    Ok(())
}

// ============================================================================
// Role mapping
// ============================================================================

/// Where a role-mapping rule's input comes from.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MappingSource {
    /// A synced LDAP group (matched by SID or DN).
    LdapGroup,
    /// An OIDC ID token claim.
    OidcClaim,
    /// A SAML attribute.
    SamlAttribute,
    /// A SCIM-provisioned group (matched by display name or ID).
    ScimGroup,
}

/// How a rule's `value` is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    /// Exact (case-insensitive for group names, exact for SIDs).
    Equals,
    /// Prefix.
    StartsWith,
    /// Suffix (e.g. an email domain).
    EndsWith,
}

/// What a rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RuleMatch {
    /// Claim or attribute name (for `oidc_claim` / `saml_attribute`); unused
    /// for group sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// Comparison.
    #[serde(default = "default_match_op")]
    pub op: MatchOp,
    /// Value to compare (a group name, DN, SID or claim value).
    pub value: String,
}

const fn default_match_op() -> MatchOp {
    MatchOp::Equals
}

/// Rule scope: which tenant and (optionally) which computer groups the
/// granted roles apply to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MappingScope {
    /// Tenant scope kind.
    #[serde(default = "default_scope_kind")]
    pub scope_kind: ScopeKind,
    /// Optional computer group restriction.
    #[serde(default)]
    pub group_ids: Vec<String>,
}

const fn default_scope_kind() -> ScopeKind {
    ScopeKind::TenantOnly
}

impl Default for MappingScope {
    fn default() -> Self {
        Self {
            scope_kind: ScopeKind::TenantOnly,
            group_ids: Vec::new(),
        }
    }
}

/// One ordered mapping rule. All matching rules apply (union) until a
/// matching `exclusive` rule stops processing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MappingRule {
    /// Rule ID (assigned by the server).
    #[serde(default)]
    pub id: String,
    /// Input source.
    pub source: MappingSource,
    /// Restrict to one connection (`None` = any connection of this source).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    /// Match condition.
    #[serde(rename = "match")]
    pub matcher: RuleMatch,
    /// Roles granted (IDs or names).
    pub roles: Vec<String>,
    /// Scope of the grant.
    #[serde(default)]
    pub scope: MappingScope,
    /// Stop processing after this rule matches.
    #[serde(default)]
    pub exclusive: bool,
}

/// The facts about one user that rules evaluate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MappingInput {
    /// Connection the facts came from.
    #[serde(default)]
    pub connection_id: Option<String>,
    /// Synced LDAP group SIDs and DNs (nested membership already expanded).
    #[serde(default)]
    pub ldap_groups: Vec<String>,
    /// OIDC claims (name to values).
    #[serde(default)]
    pub oidc_claims: BTreeMap<String, Vec<String>>,
    /// SAML attributes (name to values).
    #[serde(default)]
    pub saml_attributes: BTreeMap<String, Vec<String>>,
    /// SCIM group display names and IDs.
    #[serde(default)]
    pub scim_groups: Vec<String>,
}

/// One granted role from mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MappedGrant {
    /// Role ID or name.
    pub role: String,
    /// Scope.
    pub scope: MappingScope,
    /// Rule that granted it.
    pub rule_id: String,
}

/// Result of evaluating mapping rules ("what roles would user X get?").
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MappingOutcome {
    /// Matched rule IDs in evaluation order.
    pub matched_rules: Vec<String>,
    /// Granted roles (deduplicated, in first-grant order).
    pub grants: Vec<MappedGrant>,
    /// Exclusive rule that stopped processing, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_by: Option<String>,
}

fn matches_value(op: MatchOp, have: &str, want: &str, case_sensitive: bool) -> bool {
    let (h, w) = if case_sensitive {
        (have.to_owned(), want.to_owned())
    } else {
        (have.to_lowercase(), want.to_lowercase())
    };
    match op {
        MatchOp::Equals => h == w,
        MatchOp::StartsWith => h.starts_with(&w),
        MatchOp::EndsWith => h.ends_with(&w),
    }
}

/// Whether `v` is a well-formed string SID (`S-1-...`).
#[must_use]
pub fn is_sid(v: &str) -> bool {
    v.starts_with("S-1-")
        && v[4..]
            .split('-')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Evaluates `rules` in order against `input`.
#[must_use]
pub fn evaluate_rules(rules: &[MappingRule], input: &MappingInput) -> MappingOutcome {
    let mut out = MappingOutcome::default();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for rule in rules {
        if let (Some(want), Some(have)) = (&rule.connection_id, &input.connection_id)
            && want != have
        {
            continue;
        }
        let m = &rule.matcher;
        let hit = match rule.source {
            MappingSource::LdapGroup => {
                // SIDs compare exactly (stable identity); DNs and names are
                // case-insensitive.
                let sid = is_sid(&m.value);
                input
                    .ldap_groups
                    .iter()
                    .any(|g| matches_value(m.op, g, &m.value, sid))
            }
            MappingSource::ScimGroup => input
                .scim_groups
                .iter()
                .any(|g| matches_value(m.op, g, &m.value, false)),
            MappingSource::OidcClaim | MappingSource::SamlAttribute => {
                let map = if rule.source == MappingSource::OidcClaim {
                    &input.oidc_claims
                } else {
                    &input.saml_attributes
                };
                let claim = m.claim.as_deref().unwrap_or("groups");
                map.get(claim)
                    .is_some_and(|vals| vals.iter().any(|v| matches_value(m.op, v, &m.value, true)))
            }
        };
        if !hit {
            continue;
        }
        out.matched_rules.push(rule.id.clone());
        for role in &rule.roles {
            let key = (
                role.to_lowercase(),
                serde_json::to_string(&rule.scope).unwrap_or_default(),
            );
            if seen.insert(key) {
                out.grants.push(MappedGrant {
                    role: role.clone(),
                    scope: rule.scope.clone(),
                    rule_id: rule.id.clone(),
                });
            }
        }
        if rule.exclusive {
            out.stopped_by = Some(rule.id.clone());
            break;
        }
    }
    out
}

/// Validates rules: known sources, sensible match values, existing roles.
///
/// # Errors
///
/// [`IdentityError::Validation`] naming the first bad rule.
pub fn validate_rules(
    rules: &[MappingRule],
    role_exists: impl Fn(&str) -> bool,
) -> Result<(), IdentityError> {
    if rules.len() > MAX_RULES {
        return Err(invalid(format!("at most {MAX_RULES} rules are allowed")));
    }
    for (i, r) in rules.iter().enumerate() {
        check_text(&format!("rule {i} match value"), &r.matcher.value, 1024)?;
        if let Some(c) = &r.matcher.claim {
            check_text(&format!("rule {i} claim"), c, 128)?;
        }
        if matches!(
            r.source,
            MappingSource::LdapGroup | MappingSource::ScimGroup
        ) && r.matcher.claim.is_some()
        {
            return Err(invalid(format!(
                "rule {i}: group sources do not take a claim"
            )));
        }
        if r.source == MappingSource::LdapGroup
            && r.matcher.value.starts_with("S-1-")
            && (!is_sid(&r.matcher.value) || r.matcher.op != MatchOp::Equals)
        {
            return Err(invalid(format!(
                "rule {i}: SID matches must be exact and well-formed"
            )));
        }
        if r.roles.is_empty() || r.roles.len() > 32 {
            return Err(invalid(format!("rule {i}: 1..=32 roles are required")));
        }
        for role in &r.roles {
            if !role_exists(role) {
                return Err(invalid(format!("rule {i}: unknown role '{role}'")));
            }
        }
        if r.scope.group_ids.len() > MAX_TARGET_ENTRIES {
            return Err(invalid(format!("rule {i}: too many group IDs")));
        }
    }
    Ok(())
}

/// Builds [`BindingSource::Idp`] / [`BindingSource::Scim`] role bindings
/// for `principal_id` in `tenant_id` from a mapping outcome.
#[must_use]
pub fn grants_to_bindings(
    outcome: &MappingOutcome,
    principal_id: &str,
    tenant_id: &str,
    source: BindingSource,
    mut next_id: impl FnMut() -> String,
    now: i64,
) -> Vec<RoleBinding> {
    outcome
        .grants
        .iter()
        .map(|g| RoleBinding {
            id: next_id(),
            principal_id: principal_id.to_owned(),
            role_id: g.role.clone(),
            scope: RoleScope {
                tenant_id: tenant_id.to_owned(),
                scope_kind: g.scope.scope_kind,
                group_ids: g.scope.group_ids.clone(),
                policy_ids: Vec::new(),
                rule_group_ids: Vec::new(),
            },
            valid_from_secs: now,
            valid_until_secs: None,
            source,
            granted_by: Some(format!("role-mapping:{}", g.rule_id)),
        })
        .collect()
}

// ============================================================================
// SSO policy
// ============================================================================

/// Console SSO policy for a tenant (#204). This is a view over the
/// authoritative [`super::tenants::TenantSettings`], so there is one source
/// of truth for login policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SsoPolicy {
    /// Local logins disabled except break-glass accounts.
    pub sso_required: bool,
    /// Allowed email domains for SSO users (empty = any).
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    /// Idle timeout minutes.
    pub idle_timeout_mins: i64,
    /// Absolute timeout minutes (default 720 = 12 h).
    pub absolute_timeout_mins: i64,
    /// End the session when the client IP changes.
    #[serde(default)]
    pub bind_session_to_ip: bool,
    /// Local accounts require TOTP.
    #[serde(default)]
    pub local_mfa_required: bool,
}

impl SsoPolicy {
    /// Reads the policy from tenant settings.
    #[must_use]
    pub fn from_settings(s: &super::tenants::TenantSettings) -> Self {
        Self {
            sso_required: s.sso_only,
            allowed_email_domains: s.domains.clone(),
            idle_timeout_mins: s.idle_timeout_mins,
            absolute_timeout_mins: s.absolute_timeout_mins,
            bind_session_to_ip: s.session_bind_ip != super::auth::SessionIpBinding::Off,
            local_mfa_required: s.mfa_required,
        }
    }

    /// Writes the policy into tenant settings.
    pub fn apply_to(&self, s: &mut super::tenants::TenantSettings) {
        s.sso_only = self.sso_required;
        s.domains.clone_from(&self.allowed_email_domains);
        s.idle_timeout_mins = self.idle_timeout_mins;
        s.absolute_timeout_mins = self.absolute_timeout_mins;
        // Keep a stricter existing mode (Subnet or Exact) when binding stays on.
        if !self.bind_session_to_ip {
            s.session_bind_ip = super::auth::SessionIpBinding::Off;
        } else if s.session_bind_ip == super::auth::SessionIpBinding::Off {
            s.session_bind_ip = super::auth::SessionIpBinding::Exact;
        }
        s.mfa_required = self.local_mfa_required;
    }

    /// Validates ranges.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Validation`] naming the first problem.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if !(5..=480).contains(&self.idle_timeout_mins) {
            return Err(invalid("idle_timeout_mins must be 5..=480"));
        }
        if !(self.idle_timeout_mins..=24 * 60).contains(&self.absolute_timeout_mins) {
            return Err(invalid("absolute_timeout_mins must be idle..=1440"));
        }
        if self.allowed_email_domains.len() > 50 {
            return Err(invalid("at most 50 allowed email domains"));
        }
        for d in &self.allowed_email_domains {
            if d.is_empty() || d.len() > 253 || d.contains(['@', ' ', '/']) || !d.contains('.') {
                return Err(invalid(format!("'{d}' is not a valid email domain")));
            }
        }
        Ok(())
    }

    /// Whether `email`'s domain is allowed.
    #[must_use]
    pub fn email_allowed(&self, email: &str) -> bool {
        if self.allowed_email_domains.is_empty() {
            return true;
        }
        let Some((local, domain)) = email.rsplit_once('@') else {
            return false;
        };
        !local.is_empty()
            && self
                .allowed_email_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(domain))
    }
}

// ============================================================================
// Directory data (LDAP sync results)
// ============================================================================

/// A synced directory user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DirectoryUser {
    /// `objectSid` (string form) — the stable identity.
    pub sid: String,
    /// `sAMAccountName`.
    pub sam_account_name: String,
    /// `userPrincipalName`.
    #[serde(default)]
    pub upn: Option<String>,
    /// `mail`.
    #[serde(default)]
    pub mail: Option<String>,
    /// `displayName`.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Account enabled.
    pub enabled: bool,
    /// `lastLogonTimestamp` (Unix seconds).
    #[serde(default)]
    pub last_logon_secs: Option<i64>,
    /// `adminCount` = 1.
    #[serde(default)]
    pub admin_count: bool,
    /// `pwdLastSet` (Unix seconds).
    #[serde(default)]
    pub pwd_last_set_secs: Option<i64>,
    /// `accountExpires` (Unix seconds; `None` = never).
    #[serde(default)]
    pub account_expires_secs: Option<i64>,
    /// Direct group SIDs.
    #[serde(default)]
    pub member_of: Vec<String>,
}

/// A synced directory group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DirectoryGroup {
    /// `objectSid`.
    pub sid: String,
    /// Name (display only).
    pub name: String,
    /// Distinguished name.
    pub dn: String,
    /// Direct parent group SIDs (for nested expansion).
    #[serde(default)]
    pub member_of: Vec<String>,
}

/// A synced directory computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DirectoryComputer {
    /// `objectSid`.
    pub sid: String,
    /// `dNSHostName`.
    pub dns_host_name: String,
    /// Organisational unit DN.
    pub ou: String,
    /// Direct group SIDs.
    #[serde(default)]
    pub member_of: Vec<String>,
}

/// A batch of synced objects (full or delta).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DirectorySnapshot {
    /// Users.
    #[serde(default)]
    pub users: Vec<DirectoryUser>,
    /// Groups.
    #[serde(default)]
    pub groups: Vec<DirectoryGroup>,
    /// Computers.
    #[serde(default)]
    pub computers: Vec<DirectoryComputer>,
    /// Highest `uSNChanged` seen (delta watermark).
    #[serde(default)]
    pub high_usn: Option<u64>,
    /// When true, objects absent from the snapshot are removed.
    #[serde(default)]
    pub full: bool,
}

/// Sync status for a connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SyncStatus {
    /// Last successful sync (Unix seconds).
    #[serde(default)]
    pub last_success_secs: Option<i64>,
    /// Last failure (Unix seconds) and message.
    #[serde(default)]
    pub last_failure: Option<(i64, String)>,
    /// Delta watermark.
    #[serde(default)]
    pub high_usn: Option<u64>,
    /// Object counts.
    pub users: usize,
    /// Group count.
    pub groups: usize,
    /// Computer count.
    pub computers: usize,
}

#[derive(Debug, Default, Clone)]
struct DirectoryData {
    users: BTreeMap<String, DirectoryUser>,
    groups: BTreeMap<String, DirectoryGroup>,
    computers: BTreeMap<String, DirectoryComputer>,
    status: SyncStatus,
}

/// A privileged-account finding for the reporting feed (#210, ISM-1647/1648).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PrivilegedFinding {
    /// User SID.
    pub sid: String,
    /// `sAMAccountName`.
    pub sam_account_name: String,
    /// Reasons (`mail_set`, `no_expiry`, `inactive_45d`, `not_revalidated_12m`).
    pub reasons: Vec<String>,
}

/// Expands `start` group SIDs to all transitively containing groups
/// (`LDAP_MATCHING_RULE_IN_CHAIN` semantics), cycle-safe.
fn expand_groups(groups: &BTreeMap<String, DirectoryGroup>, start: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack: Vec<String> = start.to_vec();
    while let Some(g) = stack.pop() {
        if out.len() > 100_000 || !out.insert(g.clone()) {
            continue;
        }
        if let Some(gr) = groups.get(&g) {
            stack.extend(gr.member_of.iter().cloned());
        }
    }
    out
}

// ============================================================================
// SCIM data
// ============================================================================

/// A SCIM-provisioned group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScimGroup {
    /// Server-assigned ID.
    pub id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// Connection ID.
    pub connection_id: String,
    /// `displayName`.
    pub display_name: String,
    /// `externalId`.
    #[serde(default)]
    pub external_id: Option<String>,
    /// Member user IDs.
    pub members: BTreeSet<String>,
    /// Version counter (ETag).
    pub version: i64,
}

/// SCIM extras for a console user (beyond [`super::auth::UserAccount`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScimUserMeta {
    /// Connection ID that provisioned the user.
    pub connection_id: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// Given name.
    pub given_name: Option<String>,
    /// Family name.
    pub family_name: Option<String>,
    /// Created (Unix seconds).
    pub created: i64,
    /// Last modified (Unix seconds).
    pub modified: i64,
}

// ============================================================================
// Store
// ============================================================================

#[derive(Debug, Default)]
struct Inner {
    connections: BTreeMap<String, Connection>,
    rules: BTreeMap<String, Vec<MappingRule>>,
    directory: BTreeMap<String, DirectoryData>,
    scim_groups: BTreeMap<String, ScimGroup>,
    scim_users: BTreeMap<String, ScimUserMeta>,
    /// External identity link: (connection, subject) -> user ID.
    links: BTreeMap<(String, String), String>,
    pending: BTreeMap<String, oidc::PendingAuth>,
    oidc_cache: BTreeMap<String, (i64, oidc::ProviderMetadata, oidc::Jwks)>,
}

/// Thread-safe identity store.
#[derive(Debug)]
pub struct IdentityStore {
    inner: Mutex<Inner>,
    /// SAML assertion replay cache.
    pub replay: saml::ReplayCache,
    /// Outbound HTTPS client.
    pub fetch: Arc<dyn net::HttpsFetch>,
    /// Secret resolver.
    pub secrets: Arc<dyn SecretResolver>,
}

impl Default for IdentityStore {
    fn default() -> Self {
        Self::new(Arc::new(net::HyperFetch), Arc::new(EnvSecretResolver))
    }
}

impl IdentityStore {
    /// A store using `fetch` and `secrets`.
    #[must_use]
    pub fn new(fetch: Arc<dyn net::HttpsFetch>, secrets: Arc<dyn SecretResolver>) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            replay: saml::ReplayCache::default(),
            fetch,
            secrets,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lists connections in a tenant.
    #[must_use]
    pub fn list_connections(&self, tenant_id: &str) -> Vec<Connection> {
        self.lock()
            .connections
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// One connection, scoped to its tenant.
    #[must_use]
    pub fn get_connection(&self, tenant_id: &str, id: &str) -> Option<Connection> {
        self.lock()
            .connections
            .get(id)
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
    }

    /// One connection by ID regardless of tenant (for unauthenticated SSO
    /// callbacks, which carry the connection in the URL).
    #[must_use]
    pub fn connection_by_id(&self, id: &str) -> Option<Connection> {
        self.lock().connections.get(id).cloned()
    }

    /// Creates a connection.
    ///
    /// # Errors
    ///
    /// [`IdentityError`] on validation failure or limits.
    pub fn create_connection(
        &self,
        id: String,
        tenant_id: &str,
        spec: ConnectionSpec,
        now: i64,
    ) -> Result<Connection, IdentityError> {
        validate_spec(&spec, now)?;
        let mut g = self.lock();
        let existing: Vec<&Connection> = g
            .connections
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .collect();
        if existing.len() >= MAX_CONNECTIONS_PER_TENANT {
            return Err(invalid("too many identity connections in this tenant"));
        }
        if existing
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(spec.name.trim()))
        {
            return Err(IdentityError::Conflict(
                "a connection with this name exists".to_owned(),
            ));
        }
        let c = Connection {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            name: spec.name.trim().to_owned(),
            enabled: spec.enabled,
            jit_provisioning: spec.jit_provisioning,
            network_allowlist: spec.network_allowlist,
            kind: spec.kind,
            scim_token_hash: None,
            revision: 1,
        };
        g.connections.insert(id, c.clone());
        Ok(c)
    }

    /// Replaces a connection's settings (kind must not change).
    ///
    /// # Errors
    ///
    /// [`IdentityError`] on validation failure or a kind change.
    pub fn update_connection(
        &self,
        tenant_id: &str,
        id: &str,
        spec: ConnectionSpec,
        now: i64,
    ) -> Result<(Connection, Connection), IdentityError> {
        validate_spec(&spec, now)?;
        let mut g = self.lock();
        let c = g
            .connections
            .get_mut(id)
            .filter(|c| c.tenant_id == tenant_id)
            .ok_or_else(|| IdentityError::NotFound("connection not found".to_owned()))?;
        if c.kind.label() != spec.kind.label() {
            return Err(invalid("a connection's kind cannot change"));
        }
        let before = c.clone();
        c.name = spec.name.trim().to_owned();
        c.enabled = spec.enabled;
        c.jit_provisioning = spec.jit_provisioning;
        c.network_allowlist = spec.network_allowlist;
        c.kind = spec.kind;
        c.revision += 1;
        let after = c.clone();
        g.oidc_cache.remove(id);
        Ok((before, after))
    }

    /// Deletes a connection and its directory data, links, SCIM groups and
    /// pending flows.
    pub fn delete_connection(&self, tenant_id: &str, id: &str) -> Option<Connection> {
        let mut g = self.lock();
        if !g
            .connections
            .get(id)
            .is_some_and(|c| c.tenant_id == tenant_id)
        {
            return None;
        }
        let removed = g.connections.remove(id);
        g.directory.remove(id);
        g.oidc_cache.remove(id);
        g.links.retain(|(c, _), _| c != id);
        g.scim_groups.retain(|_, sg| sg.connection_id != id);
        g.pending.retain(|_, p| p.connection_id != id);
        removed
    }

    /// Stores the hash of a newly issued SCIM bearer token.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NotFound`] for an unknown connection.
    pub fn set_scim_token_hash(
        &self,
        tenant_id: &str,
        id: &str,
        hash: String,
    ) -> Result<(), IdentityError> {
        let mut g = self.lock();
        let c = g
            .connections
            .get_mut(id)
            .filter(|c| c.tenant_id == tenant_id)
            .ok_or_else(|| IdentityError::NotFound("connection not found".to_owned()))?;
        c.scim_token_hash = Some(hash);
        c.revision += 1;
        Ok(())
    }

    /// Finds the enabled connection whose SCIM token hash matches
    /// `token_hash` (constant-time comparison against every candidate).
    #[must_use]
    pub fn connection_for_scim_token(&self, token_hash: &str) -> Option<Connection> {
        let g = self.lock();
        let mut found = None;
        // Every candidate is compared (constant time per hash) before
        // choosing, so timing does not reveal which connection matched.
        for c in g.connections.values() {
            if let Some(h) = &c.scim_token_hash
                && super::auth::ct_eq(h.as_bytes(), token_hash.as_bytes())
                && c.enabled
                && found.is_none()
            {
                found = Some(c.clone());
            }
        }
        found
    }

    /// Mapping rules for a tenant.
    #[must_use]
    pub fn rules(&self, tenant_id: &str) -> Vec<MappingRule> {
        self.lock()
            .rules
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces mapping rules, returning the previous list.
    pub fn replace_rules(&self, tenant_id: &str, rules: Vec<MappingRule>) -> Vec<MappingRule> {
        self.lock()
            .rules
            .insert(tenant_id.to_owned(), rules)
            .unwrap_or_default()
    }

    /// Applies an LDAP sync batch. On a full snapshot, absent objects are
    /// removed; on a delta, objects are upserted. The previous data is kept
    /// on failure (see [`Self::record_sync_failure`]).
    pub fn apply_directory_snapshot(
        &self,
        connection_id: &str,
        snap: DirectorySnapshot,
        now: i64,
    ) -> SyncStatus {
        let mut g = self.lock();
        let d = g.directory.entry(connection_id.to_owned()).or_default();
        if snap.full {
            d.users.clear();
            d.groups.clear();
            d.computers.clear();
        }
        for u in snap.users {
            d.users.insert(u.sid.clone(), u);
        }
        for gr in snap.groups {
            d.groups.insert(gr.sid.clone(), gr);
        }
        for c in snap.computers {
            d.computers.insert(c.sid.clone(), c);
        }
        d.status.last_success_secs = Some(now);
        if snap.high_usn.is_some() {
            d.status.high_usn = snap.high_usn;
        }
        d.status.users = d.users.len();
        d.status.groups = d.groups.len();
        d.status.computers = d.computers.len();
        d.status.clone()
    }

    /// Records a sync failure without discarding cached data.
    pub fn record_sync_failure(&self, connection_id: &str, message: &str, now: i64) -> SyncStatus {
        let mut g = self.lock();
        let d = g.directory.entry(connection_id.to_owned()).or_default();
        d.status.last_failure = Some((now, message.chars().take(256).collect()));
        d.status.clone()
    }

    /// Sync status.
    #[must_use]
    pub fn sync_status(&self, connection_id: &str) -> SyncStatus {
        self.lock()
            .directory
            .get(connection_id)
            .map(|d| d.status.clone())
            .unwrap_or_default()
    }

    /// Directory users of a connection.
    #[must_use]
    pub fn directory_users(&self, connection_id: &str) -> Vec<DirectoryUser> {
        self.lock()
            .directory
            .get(connection_id)
            .map(|d| d.users.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Directory groups of a connection.
    #[must_use]
    pub fn directory_groups(&self, connection_id: &str) -> Vec<DirectoryGroup> {
        self.lock()
            .directory
            .get(connection_id)
            .map(|d| d.groups.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Directory computers of a connection.
    #[must_use]
    pub fn directory_computers(&self, connection_id: &str) -> Vec<DirectoryComputer> {
        self.lock()
            .directory
            .get(connection_id)
            .map(|d| d.computers.values().cloned().collect())
            .unwrap_or_default()
    }

    /// All group SIDs a directory user or computer (by SID) belongs to,
    /// including nested groups. Returns `None` for an unknown SID.
    #[must_use]
    pub fn effective_group_sids(&self, connection_id: &str, sid: &str) -> Option<BTreeSet<String>> {
        let g = self.lock();
        let d = g.directory.get(connection_id)?;
        let direct = d
            .users
            .get(sid)
            .map(|u| u.member_of.clone())
            .or_else(|| d.computers.get(sid).map(|c| c.member_of.clone()))?;
        Some(expand_groups(&d.groups, &direct))
    }

    /// Group SIDs plus DNs for a directory user found by UPN, mail or
    /// `sAMAccountName` (for role mapping of LDAP-sourced rules).
    #[must_use]
    pub fn ldap_groups_for_login(&self, tenant_id: &str, login: &str) -> Vec<String> {
        let g = self.lock();
        let login_l = login.to_lowercase();
        let mut out = BTreeSet::new();
        for (cid, d) in &g.directory {
            if !g
                .connections
                .get(cid)
                .is_some_and(|c| c.tenant_id == tenant_id && c.enabled)
            {
                continue;
            }
            for u in d.users.values() {
                let hit = u
                    .upn
                    .as_deref()
                    .is_some_and(|x| x.to_lowercase() == login_l)
                    || u.mail
                        .as_deref()
                        .is_some_and(|x| x.to_lowercase() == login_l)
                    || u.sam_account_name.to_lowercase() == login_l;
                if hit && u.enabled {
                    for sid in expand_groups(&d.groups, &u.member_of) {
                        if let Some(gr) = d.groups.get(&sid) {
                            out.insert(gr.dn.clone());
                        }
                        out.insert(sid);
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    /// Privileged-account reporting feed (#210): `adminCount=1` accounts
    /// with mail set, no expiry, inactive for 45 days or more, or whose
    /// password has not been reset (revalidated) in 12 months.
    #[must_use]
    pub fn privileged_findings(&self, connection_id: &str, now: i64) -> Vec<PrivilegedFinding> {
        const DAY: i64 = 86_400;
        let g = self.lock();
        let Some(d) = g.directory.get(connection_id) else {
            return Vec::new();
        };
        d.users
            .values()
            .filter(|u| u.admin_count && u.enabled)
            .filter_map(|u| {
                let mut reasons = Vec::new();
                if u.mail.as_deref().is_some_and(|m| !m.is_empty()) {
                    reasons.push("mail_set".to_owned());
                }
                if u.account_expires_secs.is_none() {
                    reasons.push("no_expiry".to_owned());
                }
                if u.last_logon_secs.is_none_or(|t| now - t >= 45 * DAY) {
                    reasons.push("inactive_45d".to_owned());
                }
                if u.pwd_last_set_secs.is_none_or(|t| now - t >= 365 * DAY) {
                    reasons.push("not_revalidated_12m".to_owned());
                }
                (!reasons.is_empty()).then(|| PrivilegedFinding {
                    sid: u.sid.clone(),
                    sam_account_name: u.sam_account_name.clone(),
                    reasons,
                })
            })
            .collect()
    }

    /// Links an external subject to a console user.
    pub fn link(&self, connection_id: &str, subject: &str, user_id: &str) {
        self.lock().links.insert(
            (connection_id.to_owned(), subject.to_owned()),
            user_id.to_owned(),
        );
    }

    /// The console user linked to an external subject.
    #[must_use]
    pub fn linked_user(&self, connection_id: &str, subject: &str) -> Option<String> {
        self.lock()
            .links
            .get(&(connection_id.to_owned(), subject.to_owned()))
            .cloned()
    }

    /// Stores pending SSO state under `key`.
    ///
    /// # Errors
    ///
    /// [`IdentityError::Conflict`] when too many flows are pending.
    pub fn put_pending(
        &self,
        key: String,
        p: oidc::PendingAuth,
        now: i64,
    ) -> Result<(), IdentityError> {
        let mut g = self.lock();
        g.pending
            .retain(|_, v| now - v.created_at < PENDING_TTL_SECS);
        if g.pending.len() >= MAX_PENDING {
            return Err(IdentityError::Conflict(
                "too many pending sign-ins; try again shortly".to_owned(),
            ));
        }
        g.pending.insert(key, p);
        Ok(())
    }

    /// Removes and returns pending state (single use), if still fresh.
    pub fn take_pending(&self, key: &str, now: i64) -> Option<oidc::PendingAuth> {
        let mut g = self.lock();
        g.pending
            .remove(key)
            .filter(|p| now - p.created_at < PENDING_TTL_SECS)
    }

    /// Cached OIDC discovery + JWKS for a connection.
    #[must_use]
    pub fn cached_oidc(
        &self,
        connection_id: &str,
        now: i64,
    ) -> Option<(oidc::ProviderMetadata, oidc::Jwks)> {
        self.lock()
            .oidc_cache
            .get(connection_id)
            .filter(|(t, _, _)| now - t < 3600)
            .map(|(_, m, j)| (m.clone(), j.clone()))
    }

    /// Caches OIDC discovery + JWKS.
    pub fn cache_oidc(
        &self,
        connection_id: &str,
        now: i64,
        m: oidc::ProviderMetadata,
        j: oidc::Jwks,
    ) {
        self.lock()
            .oidc_cache
            .insert(connection_id.to_owned(), (now, m, j));
    }

    /// Drops cached OIDC data (e.g. on an unknown `kid`, for key rollover).
    pub fn invalidate_oidc(&self, connection_id: &str) {
        self.lock().oidc_cache.remove(connection_id);
    }

    // ---- SCIM ----

    /// SCIM metadata for a user.
    #[must_use]
    pub fn scim_user_meta(&self, user_id: &str) -> Option<ScimUserMeta> {
        self.lock().scim_users.get(user_id).cloned()
    }

    /// Sets SCIM metadata for a user.
    pub fn set_scim_user_meta(&self, user_id: &str, meta: ScimUserMeta) {
        self.lock().scim_users.insert(user_id.to_owned(), meta);
    }

    /// Removes a SCIM user (metadata, links and group memberships).
    pub fn remove_scim_user(&self, user_id: &str) {
        let mut g = self.lock();
        g.scim_users.remove(user_id);
        g.links.retain(|_, u| u != user_id);
        for sg in g.scim_groups.values_mut() {
            if sg.members.remove(user_id) {
                sg.version += 1;
            }
        }
    }

    /// SCIM users provisioned by a connection.
    #[must_use]
    pub fn scim_user_ids(&self, connection_id: &str) -> Vec<String> {
        self.lock()
            .scim_users
            .iter()
            .filter(|(_, m)| m.connection_id == connection_id)
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// SCIM groups of a connection.
    #[must_use]
    pub fn scim_groups(&self, connection_id: &str) -> Vec<ScimGroup> {
        self.lock()
            .scim_groups
            .values()
            .filter(|g| g.connection_id == connection_id)
            .cloned()
            .collect()
    }

    /// One SCIM group.
    #[must_use]
    pub fn scim_group(&self, connection_id: &str, id: &str) -> Option<ScimGroup> {
        self.lock()
            .scim_groups
            .get(id)
            .filter(|g| g.connection_id == connection_id)
            .cloned()
    }

    /// Inserts or replaces a SCIM group.
    pub fn put_scim_group(&self, g: ScimGroup) {
        self.lock().scim_groups.insert(g.id.clone(), g);
    }

    /// Deletes a SCIM group.
    pub fn delete_scim_group(&self, connection_id: &str, id: &str) -> Option<ScimGroup> {
        let mut g = self.lock();
        if !g
            .scim_groups
            .get(id)
            .is_some_and(|x| x.connection_id == connection_id)
        {
            return None;
        }
        g.scim_groups.remove(id)
    }

    /// SCIM group names and IDs that `user_id` belongs to, in `tenant_id`.
    #[must_use]
    pub fn scim_groups_for_user(&self, tenant_id: &str, user_id: &str) -> Vec<String> {
        let g = self.lock();
        let mut out = Vec::new();
        for sg in g.scim_groups.values() {
            if sg.tenant_id == tenant_id && sg.members.contains(user_id) {
                out.push(sg.display_name.clone());
                out.push(sg.id.clone());
            }
        }
        out
    }

    /// Approver groups for E11 approval routing: SCIM group ID to member
    /// user IDs.
    #[must_use]
    pub fn approver_group_members(
        &self,
        tenant_id: &str,
        group_id_or_name: &str,
    ) -> BTreeSet<String> {
        self.lock()
            .scim_groups
            .values()
            .filter(|g| {
                g.tenant_id == tenant_id
                    && (g.id == group_id_or_name
                        || g.display_name.eq_ignore_ascii_case(group_id_or_name))
            })
            .flat_map(|g| g.members.iter().cloned())
            .collect()
    }
}

/// Whose directory-managed bindings [`apply_mapping`] recomputes.
#[derive(Debug, Clone, Copy)]
pub struct MappingTarget<'a> {
    /// Tenant ID.
    pub tenant_id: &'a str,
    /// Ancestors of `tenant_id` (for shared role visibility).
    pub tenant_ancestors: &'a BTreeSet<String>,
    /// Console user ID.
    pub user_id: &'a str,
    /// Binding source to replace (`Idp` or `Scim`).
    pub source: BindingSource,
    /// Grant time (Unix seconds).
    pub now: i64,
}

/// Recomputes and stores directory-managed role bindings for a user from
/// the tenant's rules. Returns the outcome and the stored bindings.
///
/// # Errors
///
/// An RBAC error message when a mapped role cannot be bound.
pub fn apply_mapping(
    store: &IdentityStore,
    rbac: &RbacStore,
    target: MappingTarget<'_>,
    input: &MappingInput,
    next_id: impl FnMut() -> String,
) -> Result<(MappingOutcome, Vec<RoleBinding>), String> {
    let rules = store.rules(target.tenant_id);
    let outcome = evaluate_rules(&rules, input);
    let bindings = grants_to_bindings(
        &outcome,
        target.user_id,
        target.tenant_id,
        target.source,
        next_id,
        target.now,
    );
    let stored = rbac
        .replace_managed_bindings(
            target.user_id,
            target.tenant_id,
            target.source,
            bindings,
            target.tenant_ancestors,
        )
        .map_err(|e| e.to_string())?;
    Ok((outcome, stored))
}

#[cfg(test)]
mod tests;
