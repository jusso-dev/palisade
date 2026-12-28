//! The webhook subscription model, validation and store (#188).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Sealed, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::signer::{DEFAULT_ROTATION_OVERLAP_SECS, SigningKeys};
use super::ssrf::SsrfPolicy;
use super::template::{EscapeContext, Template, builtin};
use crate::mgmt::pql;
use crate::secret::{REDACTED, Secret};

/// The default number of webhooks one tenant may have.
pub const DEFAULT_MAX_PER_TENANT: usize = 25;
/// The default request timeout, in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// The longest request timeout, in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// The shortest request timeout, in milliseconds.
pub const MIN_TIMEOUT_MS: u64 = 1_000;
/// The default per-destination rate limit, in requests per second.
pub const DEFAULT_MAX_RPS: u32 = 10;
/// The highest per-destination rate limit, in requests per second.
pub const MAX_RPS_LIMIT: u32 = 100;
/// The most custom headers on one webhook.
pub const MAX_HEADERS: usize = 20;
/// The most event type patterns on one webhook.
pub const MAX_EVENT_TYPES: usize = 64;
/// The longest filter expression, in bytes.
pub const MAX_FILTER_LEN: usize = 2048;
/// Auto-pause after this many consecutive failed deliveries.
pub const DEFAULT_PAUSE_AFTER_FAILURES: u32 = 50;
/// Auto-pause after failing continuously for this long, in seconds.
pub const DEFAULT_PAUSE_AFTER_SECS: i64 = 72 * 60 * 60;

/// The event catalogue (#188). `ping` is the test event.
pub const EVENT_TYPES: &[&str] = &[
    "ping",
    "approval.requested",
    "approval.updated",
    "approval.approved",
    "approval.denied",
    "approval.escalated",
    "approval.expired",
    "approval.self_approved",
    "exception.created",
    "exception.expiring",
    "exception.expired",
    "override.issued",
    "override.used",
    "override.revoked",
    "maintenance.started",
    "maintenance.ended",
    "policy.changed",
    "policy.version_published",
    "policy.deployed",
    "deployment.ring_advanced",
    "deployment.failed",
    "deployment.completed",
    "policy.rolled_back",
    "computer.enrolled",
    "computer.offline",
    "computer.stale",
    "computer.mode_changed",
    "computer.tamper_alert",
    "computer.policy_out_of_date",
    "blocklist.updated",
    "apiclient.expiring",
    "apiclient.created",
    "user.role_changed",
    "gitops.sync_succeeded",
    "gitops.sync_failed",
    "gitops.drift_detected",
    "import.completed",
    "export.completed",
    "simulation.completed",
    "execution.blocked",
];

/// Whether `pattern` (`*`, `prefix.*` or an exact type) matches
/// `event_type`.
#[must_use]
pub fn event_type_matches(pattern: &str, event_type: &str) -> bool {
    if pattern == "*" {
        return event_type != "ping";
    }
    match pattern.strip_suffix(".*") {
        Some(prefix) => event_type
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.')),
        None => pattern == event_type,
    }
}

fn validate_event_pattern(pattern: &str) -> Result<(), String> {
    if pattern == "*" {
        return Ok(());
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        let known = EVENT_TYPES
            .iter()
            .any(|t| t.strip_prefix(prefix).is_some_and(|r| r.starts_with('.')));
        return if known {
            Ok(())
        } else {
            Err(format!(
                "event type pattern `{pattern}` matches no event type"
            ))
        };
    }
    if EVENT_TYPES.contains(&pattern) {
        Ok(())
    } else {
        Err(format!("unknown event type `{pattern}`"))
    }
}

/// The payload format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebhookFormat {
    /// The Palisade JSON envelope.
    #[default]
    #[serde(rename = "palisade.v1")]
    PalisadeV1,
    /// A CloudEvents 1.0 structured-mode JSON event.
    #[serde(rename = "cloudevents.v1")]
    CloudEventsV1,
    /// A custom body from [`WebhookInput::template`].
    #[serde(rename = "template")]
    Template,
}

/// Which computers' events a webhook receives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookScope {
    /// Group ids; when non-empty, only events for computers in one of these
    /// groups (or for these computers) match.
    #[serde(default)]
    pub group_ids: Vec<String>,
    /// Computer ids; when non-empty, only events for these computers (or
    /// these groups) match.
    #[serde(default)]
    pub computer_ids: Vec<String>,
    /// Also receive events of descendant tenants.
    #[serde(default)]
    pub include_child_tenants: bool,
}

/// Destination authentication, as submitted. Secret fields that are absent
/// or `"[REDACTED]"` on update keep their stored value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum AuthInput {
    /// No authentication.
    #[default]
    None,
    /// `Authorization: Bearer <token>`.
    Bearer {
        /// The token.
        #[serde(default)]
        token: Option<String>,
    },
    /// HTTP Basic.
    Basic {
        /// The user name.
        username: String,
        /// The password.
        #[serde(default)]
        password: Option<String>,
    },
    /// A static header carrying a secret value.
    Header {
        /// The header name.
        name: String,
        /// The header value.
        #[serde(default)]
        value: Option<String>,
    },
    /// OAuth2 client credentials; tokens are cached until they expire.
    Oauth2Cc {
        /// The token endpoint (https).
        token_url: String,
        /// The client id.
        client_id: String,
        /// The client secret.
        #[serde(default)]
        client_secret: Option<String>,
        /// The scope to request.
        #[serde(default)]
        scope: Option<String>,
        /// The audience to request.
        #[serde(default)]
        audience: Option<String>,
    },
}

/// Destination authentication, as stored.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WebhookAuth {
    /// No authentication.
    None,
    /// Bearer token.
    Bearer {
        /// The token.
        token: StoredSecret,
    },
    /// HTTP Basic.
    Basic {
        /// The user name.
        username: String,
        /// The password.
        password: StoredSecret,
    },
    /// A static header.
    Header {
        /// The header name.
        name: String,
        /// The header value.
        value: StoredSecret,
    },
    /// OAuth2 client credentials.
    Oauth2Cc {
        /// The token endpoint.
        token_url: String,
        /// The client id.
        client_id: String,
        /// The client secret.
        client_secret: StoredSecret,
        /// The scope.
        scope: Option<String>,
        /// The audience.
        audience: Option<String>,
    },
}

impl WebhookAuth {
    /// The mode name.
    #[must_use]
    pub const fn mode(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer { .. } => "bearer",
            Self::Basic { .. } => "basic",
            Self::Header { .. } => "header",
            Self::Oauth2Cc { .. } => "oauth2_cc",
        }
    }

    /// The redacted view returned by the API.
    #[must_use]
    pub fn view(&self) -> Value {
        match self {
            Self::None => json!({ "mode": "none" }),
            Self::Bearer { .. } => json!({ "mode": "bearer", "token": REDACTED }),
            Self::Basic { username, .. } => {
                json!({ "mode": "basic", "username": username, "password": REDACTED })
            }
            Self::Header { name, .. } => {
                json!({ "mode": "header", "name": name, "value": REDACTED })
            }
            Self::Oauth2Cc {
                token_url,
                client_id,
                scope,
                audience,
                ..
            } => json!({
                "mode": "oauth2_cc",
                "token_url": token_url,
                "client_id": client_id,
                "client_secret": REDACTED,
                "scope": scope,
                "audience": audience,
            }),
        }
    }

    /// The header name that carries a credential, for log redaction.
    #[must_use]
    pub fn credential_header(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Bearer { .. } | Self::Basic { .. } | Self::Oauth2Cc { .. } => {
                Some("Authorization")
            }
            Self::Header { name, .. } => Some(name),
        }
    }
}

/// A secret held by the webhook store. Debug and the API never show it.
///
/// The in-memory store keeps it in a zeroized buffer; a persistent store
/// seals it with the server's envelope encryption before writing.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct StoredSecret(Sealed<String>);

impl StoredSecret {
    /// Wraps `value`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(Sealed(Secret::new(value)))
    }

    /// The value. Keep the borrow short and never log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl Clone for StoredSecret {
    fn clone(&self) -> Self {
        Self::new(self.expose().to_owned())
    }
}

impl PartialEq for StoredSecret {
    fn eq(&self, other: &Self) -> bool {
        palisade_proto::secrets::constant_time_eq(
            self.expose().as_bytes(),
            other.expose().as_bytes(),
        )
    }
}

impl Eq for StoredSecret {}

impl std::fmt::Debug for StoredSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

/// A create or replace request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookInput {
    /// A friendly name, unique in the tenant.
    pub name: String,
    /// The destination URL.
    pub url: String,
    /// Whether deliveries are made.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Event type patterns: exact types, `prefix.*` or `*`.
    pub event_types: Vec<String>,
    /// Which computers' events match.
    #[serde(default)]
    pub scope: WebhookScope,
    /// An optional query-language filter over the event data, for example
    /// `group.name = "Finance" and file.signed = false`.
    #[serde(default)]
    pub filter: Option<String>,
    /// The payload format.
    #[serde(default)]
    pub format: WebhookFormat,
    /// The body template for [`WebhookFormat::Template`]: source text, or
    /// `builtin:<name>`.
    #[serde(default)]
    pub template: Option<String>,
    /// The `Content-Type`; defaults to the format's.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Extra request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Destination authentication.
    #[serde(default)]
    pub auth: AuthInput,
    /// Request timeout in milliseconds (default 10 000, max 30 000).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Per-destination rate limit in requests per second (default 10).
    #[serde(default)]
    pub max_rps: Option<u32>,
    /// Deliver serially, blocking on a failing delivery.
    #[serde(default)]
    pub ordered: bool,
}

const fn default_true() -> bool {
    true
}

/// Why a webhook was paused automatically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct PauseInfo {
    /// When, in unix seconds.
    pub at: i64,
    /// Why.
    pub reason: String,
}

/// Delivery health counters, used by the circuit breaker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct WebhookHealth {
    /// Failed deliveries since the last success.
    pub consecutive_failures: u32,
    /// When the current run of failures began, in unix seconds.
    pub failing_since: Option<i64>,
    /// The last successful delivery, in unix seconds.
    pub last_success_at: Option<i64>,
    /// The last error, redacted.
    pub last_error: Option<String>,
    /// Set when the circuit breaker paused the webhook.
    pub paused: Option<PauseInfo>,
}

/// A stored webhook subscription.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Webhook {
    /// The id.
    pub id: String,
    /// The owning tenant.
    pub tenant_id: String,
    /// The name.
    pub name: String,
    /// The destination URL.
    pub url: String,
    /// Whether deliveries are made.
    pub enabled: bool,
    /// Event type patterns.
    pub event_types: Vec<String>,
    /// Scope.
    pub scope: WebhookScope,
    /// The filter source.
    pub filter: Option<String>,
    /// The parsed filter.
    #[serde(skip)]
    pub filter_expr: Option<pql::Expr>,
    /// The payload format.
    pub format: WebhookFormat,
    /// The template source.
    pub template: Option<String>,
    /// The compiled template.
    #[serde(skip)]
    pub compiled: Option<Template>,
    /// The `Content-Type`.
    pub content_type: String,
    /// Extra headers.
    pub headers: BTreeMap<String, String>,
    /// Destination authentication.
    pub auth: WebhookAuth,
    /// Request timeout in milliseconds.
    pub timeout_ms: u64,
    /// Rate limit in requests per second.
    pub max_rps: u32,
    /// Serial delivery.
    pub ordered: bool,
    /// Who created it.
    pub created_by: String,
    /// When, in unix seconds.
    pub created_at: i64,
    /// Last change, in unix seconds.
    pub updated_at: i64,
    /// Bumped on every change.
    pub revision: u64,
    /// The next envelope sequence number.
    pub next_sequence: u64,
    /// Delivery health.
    pub health: WebhookHealth,
}

/// Validation failures, reported as one message per problem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError(pub Vec<String>);

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join("; "))
    }
}

impl std::error::Error for ValidationError {}

/// Store-level errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// No such webhook in the tenant.
    NotFound,
    /// The input is invalid.
    Invalid(ValidationError),
    /// The tenant has reached its webhook limit.
    LimitReached(usize),
    /// Another webhook in the tenant has the same name.
    Conflict(String),
    /// Generating an id or secret failed.
    Internal(String),
}

/// Settings that the server administrator, not a tenant, controls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookSettings {
    /// Webhooks per tenant.
    pub max_per_tenant: usize,
    /// Tenants allowed plain `http://` destinations (lab use only).
    pub allow_http_tenants: BTreeSet<String>,
    /// The destination policy and its allowlist.
    pub ssrf: SsrfPolicy,
    /// Auto-pause after this many consecutive failures.
    pub pause_after_failures: u32,
    /// Auto-pause after failing for this long, in seconds.
    pub pause_after_secs: i64,
    /// How long a rotated-out secret stays valid, in seconds.
    pub rotation_overlap_secs: i64,
}

impl Default for WebhookSettings {
    fn default() -> Self {
        Self {
            max_per_tenant: DEFAULT_MAX_PER_TENANT,
            allow_http_tenants: BTreeSet::new(),
            ssrf: SsrfPolicy::default(),
            pause_after_failures: DEFAULT_PAUSE_AFTER_FAILURES,
            pause_after_secs: DEFAULT_PAUSE_AFTER_SECS,
            rotation_overlap_secs: DEFAULT_ROTATION_OVERLAP_SECS,
        }
    }
}

impl WebhookSettings {
    /// Whether `tenant` may use `http://` destinations.
    #[must_use]
    pub fn allows_http(&self, tenant: &str) -> bool {
        self.allow_http_tenants.contains(tenant)
    }
}

/// Header names a webhook may not set itself.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "user-agent",
    "authorization",
    "palisade-webhook-id",
    "palisade-webhook-timestamp",
    "x-palisade-signature",
];

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_header_value(value: &str) -> bool {
    value.len() <= 4096 && !value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
}

/// The validated, normalised form of a [`WebhookInput`].
pub(crate) struct Normalised {
    pub name: String,
    pub url: String,
    pub event_types: Vec<String>,
    pub filter_expr: Option<pql::Expr>,
    pub compiled: Option<Template>,
    pub template: Option<String>,
    pub content_type: String,
    pub timeout_ms: u64,
    pub max_rps: u32,
}

/// Validates `input`, filling defaults. `existing` carries the previous URL
/// and auth so an update may keep stored write-only secrets only while the
/// target origin (scheme, host and port) is unchanged.
///
/// # Errors
///
/// A [`ValidationError`] listing every problem.
pub(crate) fn validate(
    input: &WebhookInput,
    tenant: &str,
    settings: &WebhookSettings,
    existing: Option<(&str, &WebhookAuth)>,
) -> Result<(Normalised, WebhookAuth), ValidationError> {
    let mut errs = Vec::new();
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        errs.push("name must be 1 to 100 characters without control characters".to_owned());
    }
    let url = input.url.trim().to_owned();
    let parsed_url = match settings
        .ssrf
        .validate_url(&url, settings.allows_http(tenant))
    {
        Ok(u) => Some(u),
        Err(e) => {
            errs.push(format!("url: {}", e.message));
            None
        }
    };
    let mut event_types = Vec::new();
    if input.event_types.is_empty() {
        errs.push("event_types must not be empty".to_owned());
    }
    if input.event_types.len() > MAX_EVENT_TYPES {
        errs.push(format!("at most {MAX_EVENT_TYPES} event types"));
    }
    for t in &input.event_types {
        let t = t.trim();
        match validate_event_pattern(t) {
            Ok(()) if !event_types.iter().any(|e| e == t) => event_types.push(t.to_owned()),
            Ok(()) => {}
            Err(e) => errs.push(e),
        }
    }
    let filter_expr = match input.filter.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(f) if f.len() > MAX_FILTER_LEN => {
            errs.push(format!("filter is longer than {MAX_FILTER_LEN} bytes"));
            None
        }
        Some(f) => match pql::parse(f) {
            Ok(q) if !q.pipes.is_empty() => {
                errs.push("filter must not contain `|` stages".to_owned());
                None
            }
            Ok(q) => q.filter,
            Err(e) => {
                errs.push(format!("filter: {e}"));
                None
            }
        },
    };
    let default_ct = match input.format {
        WebhookFormat::CloudEventsV1 => "application/cloudevents+json",
        _ => "application/json",
    };
    let (template, mut content_type) = match (input.format, input.template.as_deref()) {
        (WebhookFormat::Template, None) => {
            errs.push("format `template` needs a template".to_owned());
            (None, default_ct.to_owned())
        }
        (WebhookFormat::Template, Some(t)) => match t.strip_prefix("builtin:") {
            Some(b) => match builtin(b) {
                Some(bt) => (Some(bt.body.to_owned()), bt.content_type.to_owned()),
                None => {
                    errs.push(format!("unknown built-in template `{b}`"));
                    (None, default_ct.to_owned())
                }
            },
            None => (Some(t.to_owned()), default_ct.to_owned()),
        },
        (_, Some(_)) => {
            errs.push("template is only used with format `template`".to_owned());
            (None, default_ct.to_owned())
        }
        (_, None) => (None, default_ct.to_owned()),
    };
    if let Some(ct) = input.content_type.as_deref().map(str::trim) {
        if ct.is_empty() || !valid_header_value(ct) || ct.len() > 128 {
            errs.push("content_type is invalid".to_owned());
        } else {
            content_type = ct.to_owned();
        }
    }
    let compiled = template.as_deref().and_then(|t| {
        Template::compile(t, EscapeContext::for_content_type(&content_type))
            .map_err(|e| errs.push(format!("template: {e}")))
            .ok()
    });
    if input.headers.len() > MAX_HEADERS {
        errs.push(format!("at most {MAX_HEADERS} headers"));
    }
    for (k, v) in &input.headers {
        if !valid_header_name(k) {
            errs.push(format!("header name `{k}` is invalid"));
        } else if RESERVED_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            errs.push(format!("header `{k}` is set by the server"));
        }
        if !valid_header_value(v) {
            errs.push(format!("header `{k}` has an invalid value"));
        }
    }
    let timeout_ms = input.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        errs.push(format!(
            "timeout_ms must be {MIN_TIMEOUT_MS} to {MAX_TIMEOUT_MS}"
        ));
    }
    let max_rps = input.max_rps.unwrap_or(DEFAULT_MAX_RPS);
    if !(1..=MAX_RPS_LIMIT).contains(&max_rps) {
        errs.push(format!("max_rps must be 1 to {MAX_RPS_LIMIT}"));
    }
    let url_origin_same =
        existing.is_some_and(|(old_url, _)| urls_share_origin(old_url, parsed_url.as_ref()));
    let existing_auth = existing.map(|(_, a)| a);
    let auth = match build_auth(&input.auth, existing_auth, url_origin_same, settings) {
        Ok(a) => Some(a),
        Err(e) => {
            errs.extend(e);
            None
        }
    };
    if let Some(a) = &auth
        && let Some(h) = a.credential_header()
        && input.headers.keys().any(|k| k.eq_ignore_ascii_case(h))
    {
        errs.push(format!("header `{h}` is set by the auth mode"));
    }
    match auth {
        Some(auth) if errs.is_empty() => Ok((
            Normalised {
                name,
                url,
                event_types,
                filter_expr,
                compiled,
                template,
                content_type,
                timeout_ms,
                max_rps,
            },
            auth,
        )),
        _ => Err(ValidationError(errs)),
    }
}

fn same_origin(a: &crate::notify::egress::ParsedUrl, b: &crate::notify::egress::ParsedUrl) -> bool {
    a.https == b.https && a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port
}

fn urls_share_origin(old_raw: &str, new_parsed: Option<&crate::notify::egress::ParsedUrl>) -> bool {
    let Some(new_url) = new_parsed else {
        return false;
    };
    let Ok(old_url) = crate::notify::egress::parse_url(old_raw.trim(), true) else {
        return false;
    };
    same_origin(&old_url, new_url)
}

fn keep_or_new(
    given: Option<&String>,
    stored: Option<&StoredSecret>,
    what: &str,
    origin_changed: bool,
    errs: &mut Vec<String>,
) -> StoredSecret {
    match given.map(|s| s.as_str()) {
        Some(v) if v != REDACTED && !v.is_empty() => {
            if !valid_header_value(v) {
                errs.push(format!("{what} has invalid characters"));
            }
            StoredSecret::new(v.to_owned())
        }
        _ => stored.cloned().unwrap_or_else(|| {
            if origin_changed {
                errs.push(format!(
                    "{what} must be re-entered when changing endpoint origin"
                ));
            } else {
                errs.push(format!("{what} is required"));
            }
            StoredSecret::new(String::new())
        }),
    }
}

fn build_auth(
    input: &AuthInput,
    existing: Option<&WebhookAuth>,
    url_origin_same: bool,
    settings: &WebhookSettings,
) -> Result<WebhookAuth, Vec<String>> {
    let mut errs = Vec::new();
    let auth = match input {
        AuthInput::None => WebhookAuth::None,
        AuthInput::Bearer { token } => {
            let (stored, origin_changed) = match existing {
                Some(WebhookAuth::Bearer { token }) if url_origin_same => (Some(token), false),
                Some(WebhookAuth::Bearer { .. }) => (None, true),
                _ => (None, false),
            };
            WebhookAuth::Bearer {
                token: keep_or_new(
                    token.as_ref(),
                    stored,
                    "auth.token",
                    origin_changed,
                    &mut errs,
                ),
            }
        }
        AuthInput::Basic { username, password } => {
            if username.is_empty() || username.contains(':') || !valid_header_value(username) {
                errs.push("auth.username is invalid".to_owned());
            }
            let (stored, origin_changed) = match existing {
                Some(WebhookAuth::Basic { password, .. }) if url_origin_same => {
                    (Some(password), false)
                }
                Some(WebhookAuth::Basic { .. }) => (None, true),
                _ => (None, false),
            };
            WebhookAuth::Basic {
                username: username.clone(),
                password: keep_or_new(
                    password.as_ref(),
                    stored,
                    "auth.password",
                    origin_changed,
                    &mut errs,
                ),
            }
        }
        AuthInput::Header { name, value } => {
            if !valid_header_name(name)
                || RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str())
            {
                errs.push("auth.name is not a usable header name".to_owned());
            }
            let (stored, origin_changed) = match existing {
                Some(WebhookAuth::Header { value, .. }) if url_origin_same => (Some(value), false),
                Some(WebhookAuth::Header { .. }) => (None, true),
                _ => (None, false),
            };
            WebhookAuth::Header {
                name: name.clone(),
                value: keep_or_new(
                    value.as_ref(),
                    stored,
                    "auth.value",
                    origin_changed,
                    &mut errs,
                ),
            }
        }
        AuthInput::Oauth2Cc {
            token_url,
            client_id,
            client_secret,
            scope,
            audience,
        } => {
            let parsed_token_url = match settings.ssrf.validate_url(token_url, false) {
                Ok(u) => Some(u),
                Err(e) => {
                    errs.push(format!("auth.token_url: {}", e.message));
                    None
                }
            };
            if client_id.is_empty() || client_id.len() > 256 {
                errs.push("auth.client_id is required".to_owned());
            }
            let (stored, origin_changed) = match existing {
                Some(WebhookAuth::Oauth2Cc {
                    token_url: old_token_url,
                    client_secret,
                    ..
                }) => {
                    let token_origin_same =
                        urls_share_origin(old_token_url, parsed_token_url.as_ref());
                    if url_origin_same && token_origin_same {
                        (Some(client_secret), false)
                    } else {
                        (None, true)
                    }
                }
                _ => (None, false),
            };
            WebhookAuth::Oauth2Cc {
                token_url: token_url.trim().to_owned(),
                client_id: client_id.clone(),
                client_secret: keep_or_new(
                    client_secret.as_ref(),
                    stored,
                    "auth.client_secret",
                    origin_changed,
                    &mut errs,
                ),
                scope: scope.clone().filter(|s| !s.is_empty()),
                audience: audience.clone().filter(|s| !s.is_empty()),
            }
        }
    };
    if errs.is_empty() { Ok(auth) } else { Err(errs) }
}

/// The URL with its query string redacted, for API views and logs: query
/// parameters often carry tokens.
#[must_use]
pub fn redact_url(url: &str) -> String {
    match url.split_once('?') {
        Some((base, _)) => format!("{base}?{REDACTED}"),
        None => url.to_owned(),
    }
}

/// Header values in a view: sensitive-looking names are redacted.
#[must_use]
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(k, v)| {
            let v = if crate::redact::is_sensitive_name(k) {
                REDACTED.to_owned()
            } else {
                v.clone()
            };
            (k.clone(), v)
        })
        .collect()
}

impl Webhook {
    /// The API view: secrets redacted, the signing secret never included.
    #[must_use]
    pub fn view(&self, keys: Option<&SigningKeys>, now_secs: i64) -> Value {
        json!({
            "id": self.id,
            "tenant_id": self.tenant_id,
            "name": self.name,
            "url": redact_url(&self.url),
            "enabled": self.enabled,
            "event_types": self.event_types,
            "scope": self.scope,
            "filter": self.filter,
            "format": self.format,
            "template": self.template,
            "content_type": self.content_type,
            "headers": redact_headers(&self.headers),
            "auth": self.auth.view(),
            "secret": REDACTED,
            "secret_rotation_ends_at": keys.and_then(|k| k.previous_expires_at(now_secs)),
            "timeout_ms": self.timeout_ms,
            "max_rps": self.max_rps,
            "ordered": self.ordered,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "revision": self.revision,
            "health": self.health,
        })
    }

    /// Whether this webhook subscribes to `event_type`.
    #[must_use]
    pub fn wants_type(&self, event_type: &str) -> bool {
        self.event_types
            .iter()
            .any(|p| event_type_matches(p, event_type))
    }

    /// Whether the event's computer and groups are in scope. Tenant scope
    /// is checked by the caller.
    #[must_use]
    pub fn in_scope(&self, computer_id: Option<&str>, group_ids: &[String]) -> bool {
        let s = &self.scope;
        if s.group_ids.is_empty() && s.computer_ids.is_empty() {
            return true;
        }
        computer_id.is_some_and(|c| s.computer_ids.iter().any(|x| x == c))
            || group_ids.iter().any(|g| s.group_ids.contains(g))
    }

    /// Whether the filter (if any) accepts `data`, with `type` and
    /// `tenant_id` also visible.
    #[must_use]
    pub fn filter_accepts(&self, event_type: &str, tenant: &str, data: &Value, now: i64) -> bool {
        let Some(expr) = &self.filter_expr else {
            return true;
        };
        let mut record = match data {
            Value::Object(m) => m.clone(),
            _ => Map::new(),
        };
        record
            .entry("type")
            .or_insert_with(|| Value::String(event_type.to_owned()));
        record
            .entry("tenant_id")
            .or_insert_with(|| Value::String(tenant.to_owned()));
        pql::eval_expr(expr, &record, now)
    }
}

/// A webhook and its signing keys.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(try_from = "StoredEntry")]
struct Entry {
    hook: Webhook,
    keys: SigningKeys,
}

/// An [`Entry`] as read from storage, before its filter and template are
/// compiled again.
#[derive(serde::Deserialize)]
struct StoredEntry {
    hook: Webhook,
    keys: SigningKeys,
}

impl TryFrom<StoredEntry> for Entry {
    type Error = String;

    /// Fails if the filter or template no longer compiles: without its
    /// filter, a webhook would send events it must not.
    fn try_from(StoredEntry { mut hook, keys }: StoredEntry) -> Result<Self, String> {
        if let Some(filter) = &hook.filter {
            let query = pql::parse(filter).map_err(|e| format!("webhook filter: {e}"))?;
            hook.filter_expr = query.filter;
        }
        if let Some(template) = &hook.template {
            let context = EscapeContext::for_content_type(&hook.content_type);
            hook.compiled = Some(
                Template::compile(template, context)
                    .map_err(|e| format!("webhook template: {e}"))?,
            );
        }
        Ok(Self { hook, keys })
    }
}

/// The in-memory webhook store, keyed by tenant then id.
#[derive(Default)]
pub struct WebhookStore {
    inner: Tracked<BTreeMap<String, BTreeMap<String, Entry>>>,
}

impl std::fmt::Debug for WebhookStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookStore").finish_non_exhaustive()
    }
}

/// The result of creating a webhook or rotating its secret: the only time
/// the signing secret is shown.
pub struct Issued {
    /// The webhook.
    pub hook: Webhook,
    /// The new signing secret.
    pub secret: Secret<String>,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("id", &self.hook.id)
            .finish_non_exhaustive()
    }
}

impl WebhookStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.inner, "webhook", self, |k, _| Some(k.clone()))]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, BTreeMap<String, Entry>>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Creates a webhook with a fresh signing secret.
    ///
    /// # Errors
    ///
    /// [`StoreError`] for invalid input, the tenant limit and duplicate names.
    pub fn create(
        &self,
        tenant: &str,
        id: String,
        input: &WebhookInput,
        created_by: &str,
        settings: &WebhookSettings,
        now: i64,
    ) -> Result<Issued, StoreError> {
        let (n, auth) = validate(input, tenant, settings, None).map_err(StoreError::Invalid)?;
        let secret =
            super::signer::generate_secret().map_err(|e| StoreError::Internal(e.into()))?;
        let mut guard = self.lock();
        let hooks = guard.entry(tenant.to_owned()).or_default();
        if hooks.len() >= settings.max_per_tenant {
            return Err(StoreError::LimitReached(settings.max_per_tenant));
        }
        if hooks
            .values()
            .any(|e| e.hook.name.eq_ignore_ascii_case(&n.name))
        {
            return Err(StoreError::Conflict(n.name));
        }
        let hook = Webhook {
            id: id.clone(),
            tenant_id: tenant.to_owned(),
            name: n.name,
            url: n.url,
            enabled: input.enabled,
            event_types: n.event_types,
            scope: input.scope.clone(),
            filter: input.filter.clone().filter(|f| !f.trim().is_empty()),
            filter_expr: n.filter_expr,
            format: input.format,
            template: n.template,
            compiled: n.compiled,
            content_type: n.content_type,
            headers: input.headers.clone(),
            auth,
            timeout_ms: n.timeout_ms,
            max_rps: n.max_rps,
            ordered: input.ordered,
            created_by: created_by.to_owned(),
            created_at: now,
            updated_at: now,
            revision: 1,
            next_sequence: 1,
            health: WebhookHealth::default(),
        };
        let keys = SigningKeys::new(Secret::new(secret.expose().clone()));
        hooks.insert(
            id,
            Entry {
                hook: hook.clone(),
                keys,
            },
        );
        Ok(Issued { hook, secret })
    }

    /// Replaces a webhook's settings. Secrets not resubmitted are kept.
    /// Re-enabling clears an automatic pause.
    ///
    /// # Errors
    ///
    /// [`StoreError`] for unknown ids, invalid input and duplicate names.
    pub fn update(
        &self,
        tenant: &str,
        id: &str,
        input: &WebhookInput,
        settings: &WebhookSettings,
        now: i64,
    ) -> Result<Webhook, StoreError> {
        let mut guard = self.lock();
        let hooks = guard.get_mut(tenant).ok_or(StoreError::NotFound)?;
        let existing = hooks.get(id).ok_or(StoreError::NotFound)?;
        let (n, auth) = validate(
            input,
            tenant,
            settings,
            Some((&existing.hook.url, &existing.hook.auth)),
        )
        .map_err(StoreError::Invalid)?;
        if hooks
            .values()
            .any(|e| e.hook.id != id && e.hook.name.eq_ignore_ascii_case(&n.name))
        {
            return Err(StoreError::Conflict(n.name));
        }
        let entry = hooks.get_mut(id).ok_or(StoreError::NotFound)?;
        let h = &mut entry.hook;
        if input.enabled && !h.enabled {
            h.health = WebhookHealth::default();
        }
        h.name = n.name;
        h.url = n.url;
        h.enabled = input.enabled;
        h.event_types = n.event_types;
        h.scope = input.scope.clone();
        h.filter = input.filter.clone().filter(|f| !f.trim().is_empty());
        h.filter_expr = n.filter_expr;
        h.format = input.format;
        h.template = n.template;
        h.compiled = n.compiled;
        h.content_type = n.content_type;
        h.headers = input.headers.clone();
        h.auth = auth;
        h.timeout_ms = n.timeout_ms;
        h.max_rps = n.max_rps;
        h.ordered = input.ordered;
        h.updated_at = now;
        h.revision += 1;
        Ok(h.clone())
    }

    /// Deletes a webhook.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`].
    pub fn delete(&self, tenant: &str, id: &str) -> Result<Webhook, StoreError> {
        self.lock()
            .get_mut(tenant)
            .and_then(|h| h.remove(id))
            .map(|e| e.hook)
            .ok_or(StoreError::NotFound)
    }

    /// One webhook.
    #[must_use]
    pub fn get(&self, tenant: &str, id: &str) -> Option<Webhook> {
        self.lock()
            .get(tenant)
            .and_then(|h| h.get(id))
            .map(|e| e.hook.clone())
    }

    /// One webhook's API view.
    #[must_use]
    pub fn view(&self, tenant: &str, id: &str, now: i64) -> Option<Value> {
        self.lock()
            .get(tenant)
            .and_then(|h| h.get(id))
            .map(|e| e.hook.view(Some(&e.keys), now))
    }

    /// A tenant's webhooks, as API views, by name.
    #[must_use]
    pub fn list_views(&self, tenant: &str, now: i64) -> Vec<Value> {
        let guard = self.lock();
        let mut out: Vec<(String, Value)> = guard
            .get(tenant)
            .map(|h| {
                h.values()
                    .map(|e| {
                        (
                            e.hook.name.to_ascii_lowercase(),
                            e.hook.view(Some(&e.keys), now),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.into_iter().map(|(_, v)| v).collect()
    }

    /// Every enabled webhook, across tenants.
    #[must_use]
    pub fn enabled(&self) -> Vec<Webhook> {
        self.lock()
            .values()
            .flat_map(|h| h.values())
            .filter(|e| e.hook.enabled)
            .map(|e| e.hook.clone())
            .collect()
    }

    /// Rotates the signing secret, keeping the old one valid for
    /// `overlap_secs`.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`], or [`StoreError::Internal`] when the CSPRNG
    /// fails.
    pub fn rotate_secret(
        &self,
        tenant: &str,
        id: &str,
        now: i64,
        overlap_secs: i64,
    ) -> Result<Issued, StoreError> {
        let secret =
            super::signer::generate_secret().map_err(|e| StoreError::Internal(e.into()))?;
        let mut guard = self.lock();
        let entry = guard
            .get_mut(tenant)
            .and_then(|h| h.get_mut(id))
            .ok_or(StoreError::NotFound)?;
        entry
            .keys
            .rotate(Secret::new(secret.expose().clone()), now, overlap_secs);
        entry.hook.updated_at = now;
        entry.hook.revision += 1;
        Ok(Issued {
            hook: entry.hook.clone(),
            secret,
        })
    }

    /// The `X-Palisade-Signature` value for a delivery.
    #[must_use]
    pub fn sign(
        &self,
        tenant: &str,
        id: &str,
        event_id: &str,
        now: i64,
        body: &[u8],
    ) -> Option<String> {
        self.lock()
            .get(tenant)
            .and_then(|h| h.get(id))
            .map(|e| e.keys.header(event_id, now, body))
    }

    /// Takes the next envelope sequence number.
    #[must_use]
    pub fn next_sequence(&self, tenant: &str, id: &str) -> Option<u64> {
        let mut guard = self.lock();
        let h = &mut guard.get_mut(tenant)?.get_mut(id)?.hook;
        let seq = h.next_sequence;
        h.next_sequence += 1;
        Some(seq)
    }

    /// Records a delivered event.
    pub fn record_success(&self, tenant: &str, id: &str, now: i64) {
        if let Some(e) = self.lock().get_mut(tenant).and_then(|h| h.get_mut(id)) {
            let h = &mut e.hook.health;
            h.consecutive_failures = 0;
            h.failing_since = None;
            h.last_success_at = Some(now);
            h.last_error = None;
        }
    }

    /// Records a failed event (retries exhausted or a permanent failure)
    /// and pauses the webhook when the circuit breaker trips. Returns
    /// whether it was paused by this call.
    pub fn record_failure(
        &self,
        tenant: &str,
        id: &str,
        error: &str,
        now: i64,
        settings: &WebhookSettings,
    ) -> bool {
        let mut guard = self.lock();
        let Some(e) = guard.get_mut(tenant).and_then(|h| h.get_mut(id)) else {
            return false;
        };
        let h = &mut e.hook.health;
        h.consecutive_failures = h.consecutive_failures.saturating_add(1);
        let since = *h.failing_since.get_or_insert(now);
        h.last_error = Some(error.to_owned());
        let trip = h.consecutive_failures >= settings.pause_after_failures
            || now - since >= settings.pause_after_secs;
        if trip && e.hook.enabled {
            e.hook.enabled = false;
            h.paused = Some(PauseInfo {
                at: now,
                reason: format!(
                    "paused after {} consecutive failed deliveries since {since}",
                    h.consecutive_failures
                ),
            });
            return true;
        }
        false
    }
}
