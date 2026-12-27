//! The data-driven ITSM connector definition (#203).
//!
//! A connector is data, not code: an [`ItsmConnector`] names a base URL, an
//! authentication method, request templates for creating, updating, reading
//! (and optionally searching and commenting on) tickets, JSONPath response
//! extractors, a map from the ticketing tool's states to Palisade's
//! [`MappedState`], and options for ticket-driven approvals. Definitions are
//! read from YAML or JSON ([`parse_definition`]), checked by
//! [`ItsmConnector::compile`], and can be exercised without any network
//! traffic by [`CompiledConnector::dry_run`].
//!
//! Request templates use the webhook template engine
//! ([`crate::webhooks::template`]): `{{data.file.sha256}}`-style field
//! references and the `%%Field%%` placeholders, with `json`, `urlencode` and
//! `truncate(n)` filters. The fields available under `data` are described
//! by [`TicketContext`]. Paths are form-encoded, header values must stay on
//! one line, and JSON bodies must render to valid JSON.
//!
//! Credentials are never part of a definition: the `*_ref` fields name
//! secrets that are resolved at send time.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::jsonpath::JsonPath;
use crate::notify::egress::ParsedUrl;
use crate::webhooks::ssrf::SsrfPolicy;
use crate::webhooks::template::{EscapeContext, Template, TemplateError};

/// The largest definition source, in bytes.
pub const MAX_DEFINITION_BYTES: usize = 128 * 1024;
/// The default polling interval, in seconds.
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 60;
/// The shortest allowed polling interval, in seconds.
pub const MIN_POLL_INTERVAL_SECS: u64 = 10;
/// The longest allowed polling interval, in seconds (one day).
pub const MAX_POLL_INTERVAL_SECS: u64 = 86_400;
/// The default per-request timeout, in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;
/// The longest allowed per-request timeout, in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 60;
/// The most `state_map` entries.
pub const MAX_STATE_MAP_ENTRIES: usize = 256;
/// The most headers per request template.
pub const MAX_TEMPLATE_HEADERS: usize = 32;
/// The most custom fields in `field_map.custom`.
pub const MAX_CUSTOM_FIELDS: usize = 32;
/// The default inbound signature header.
pub const DEFAULT_SIGNATURE_HEADER: &str = "X-Palisade-Signature";
/// The default inbound replay window, in seconds.
pub const DEFAULT_INBOUND_TOLERANCE_SECS: i64 = 5 * 60;

/// Headers a template may not set: the transport and the `auth` block own
/// them.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "authorization",
    "proxy-authorization",
    "cookie",
];

// ---------------------------------------------------------------------------
// Definition
// ---------------------------------------------------------------------------

/// A ticketing connector, stored as data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ItsmConnector {
    /// Stable identifier: 1 to 64 lowercase letters, digits, `-` or `_`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Free-form description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Whether triggers and polling use this connector.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The API root, for example `https://itsm.example.com/api`. HTTPS only.
    pub base_url: String,
    /// How requests authenticate.
    pub auth: ConnectorAuth,
    /// Creates a ticket.
    pub create: RequestTemplate,
    /// Updates a ticket (decision, approver, expiry, state).
    pub update: RequestTemplate,
    /// Reads one ticket by id or reference.
    pub get: RequestTemplate,
    /// Finds a ticket by the correlation id, so a retried create never
    /// makes a duplicate when the tool has no idempotency key support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<RequestTemplate>,
    /// Adds a comment to a ticket (for comment sync).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<RequestTemplate>,
    /// Where the ticket id, number, URL and state are in responses.
    pub response: ResponseMap,
    /// Maps the tool's ticket states (compared without case) to Palisade
    /// states. Unmapped states count as `pending`.
    pub state_map: BTreeMap<String, MappedState>,
    /// Where decision details are in a ticket read.
    #[serde(default)]
    pub field_map: FieldMap,
    /// Seconds between polls for open tickets.
    #[serde(
        default = "default_poll_interval",
        alias = "poll_interval",
        rename = "poll_interval_secs"
    )]
    pub poll_interval_secs: u64,
    /// Per-request timeout, in seconds.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// The idempotency-key request header the tool honours on create, if
    /// any (for example `Idempotency-Key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_header: Option<String>,
    /// The events that create or update tickets through this connector.
    #[serde(default)]
    pub triggers: BTreeSet<TriggerKind>,
    /// Whether ticket state decides linked approval requests.
    #[serde(default)]
    pub ticket_driven_approvals: bool,
    /// Whether comments are synchronised in both directions.
    #[serde(default)]
    pub comment_sync: bool,
    /// Ticket states (compared without case) that make a ticket reference
    /// acceptable for `require_ticket` checks. Empty accepts any state
    /// except those mapped to `denied` or `cancelled`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_reference_states: Vec<String>,
    /// Accepts signed state-change callbacks from the tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_inbound: Option<InboundWebhook>,
    /// Tickets created before this RFC 3339 instant never drive decisions.
    /// Needs `field_map.created_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_created_at: Option<String>,
    /// The service account recorded as approver of record for
    /// ticket-driven decisions, next to the ticket approver's identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representative_service_user: Option<String>,
}

const fn yes() -> bool {
    true
}

const fn default_poll_interval() -> u64 {
    DEFAULT_POLL_INTERVAL_SECS
}

const fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// How a connector authenticates. Every `*_ref` names a secret; values
/// never appear in a definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectorAuth {
    /// HTTP basic authentication.
    Basic {
        /// The user name.
        username: String,
        /// The password secret.
        password_ref: String,
    },
    /// A static bearer token.
    Bearer {
        /// The token secret.
        token_ref: String,
    },
    /// OAuth 2.0 client credentials grant.
    Oauth2Cc {
        /// The token endpoint (HTTPS).
        token_url: String,
        /// The client id.
        client_id: String,
        /// The client secret.
        client_secret_ref: String,
        /// The requested scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
    /// OAuth 2.0 authorisation code grant for a representative service
    /// user: the stored refresh token is exchanged for access tokens.
    Oauth2AuthCode {
        /// The token endpoint (HTTPS).
        token_url: String,
        /// The client id.
        client_id: String,
        /// The client secret.
        client_secret_ref: String,
        /// The service user's refresh token.
        refresh_token_ref: String,
        /// The service user the refresh token belongs to.
        service_user: String,
        /// The requested scope.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
    /// An API key in a request header.
    ApiKeyHeader {
        /// The header name.
        header: String,
        /// The key secret.
        key_ref: String,
        /// Text before the key, for example `Token `.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// Mutual TLS with a client certificate.
    Mtls {
        /// The PEM certificate chain secret.
        cert_ref: String,
        /// The PEM private key secret.
        private_key_ref: String,
    },
}

impl ConnectorAuth {
    /// The method name as written in definitions.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Basic { .. } => "basic",
            Self::Bearer { .. } => "bearer",
            Self::Oauth2Cc { .. } => "oauth2_cc",
            Self::Oauth2AuthCode { .. } => "oauth2_auth_code",
            Self::ApiKeyHeader { .. } => "api_key_header",
            Self::Mtls { .. } => "mtls",
        }
    }

    /// Every secret name this method reads.
    #[must_use]
    pub fn secret_refs(&self) -> Vec<&str> {
        match self {
            Self::Basic { password_ref, .. } => vec![password_ref],
            Self::Bearer { token_ref } => vec![token_ref],
            Self::Oauth2Cc {
                client_secret_ref, ..
            } => vec![client_secret_ref],
            Self::Oauth2AuthCode {
                client_secret_ref,
                refresh_token_ref,
                ..
            } => vec![client_secret_ref, refresh_token_ref],
            Self::ApiKeyHeader { key_ref, .. } => vec![key_ref],
            Self::Mtls {
                cert_ref,
                private_key_ref,
            } => vec![cert_ref, private_key_ref],
        }
    }
}

/// An HTTP method a template may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl HttpMethod {
    /// The method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

fn default_content_type() -> String {
    "application/json".to_owned()
}

/// One request: method, path below `base_url`, headers and body, all
/// templated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestTemplate {
    /// The method.
    pub method: HttpMethod,
    /// The path and query below `base_url`; must start with `/`. Values are
    /// form-encoded.
    pub path: String,
    /// Extra headers. Values are inserted as they are and must stay on one
    /// line.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// The body template. Not allowed for `GET` and `DELETE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The body's content type, which also selects the escaping.
    #[serde(default = "default_content_type")]
    pub content_type: String,
}

/// JSONPath extractors for a ticket in a create, update or get response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResponseMap {
    /// The ticket id (required).
    pub id: JsonPath,
    /// The human ticket number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<JsonPath>,
    /// A browser URL for the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<JsonPath>,
    /// The ticket state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JsonPath>,
    /// The ticket id in a `search` response (for example
    /// `$.result[0].id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_id: Option<JsonPath>,
}

/// JSONPath extractors for decision details in a ticket read.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldMap {
    /// The approver's identity (user name or email).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<JsonPath>,
    /// The approved duration: seconds, or a number with an `s`, `m`, `h` or
    /// `d` suffix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<JsonPath>,
    /// The approved scope (`computer`, `computers`, `computer_group`,
    /// `tenant` or `global`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<JsonPath>,
    /// When the ticket was created (RFC 3339 or Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<JsonPath>,
    /// The array of ticket comments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<JsonPath>,
    /// A comment's id, relative to one element of `comments`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_id: Option<JsonPath>,
    /// A comment's text, relative to one element of `comments`. Without
    /// it, string elements are the text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_text: Option<JsonPath>,
    /// Further fields copied onto the ticket link, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, JsonPath>,
}

/// Palisade's view of a ticket state.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MappedState {
    /// No decision yet.
    Pending,
    /// Approved or fulfilled: the grant trigger.
    Approved,
    /// Denied or rejected.
    Denied,
    /// Cancelled or withdrawn.
    Cancelled,
}

impl MappedState {
    /// Whether no further decision can follow.
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// An event that creates or updates tickets.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    /// An approval request was created.
    ApprovalCreated,
    /// An approval request was decided in Palisade.
    ApprovalDecided,
    /// An alert was created (the alert rule `create_ticket` action).
    AlertCreated,
    /// An incident was created.
    IncidentCreated,
    /// A maintenance window opened.
    MaintenanceWindowOpened,
    /// A one-time password window opened.
    OtpWindowOpened,
    /// An exception is approaching expiry and needs review.
    ExceptionExpiring,
}

impl TriggerKind {
    /// Every trigger.
    pub const ALL: &'static [Self] = &[
        Self::ApprovalCreated,
        Self::ApprovalDecided,
        Self::AlertCreated,
        Self::IncidentCreated,
        Self::MaintenanceWindowOpened,
        Self::OtpWindowOpened,
        Self::ExceptionExpiring,
    ];

    /// The event type passed to templates as `{{type}}`.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::ApprovalCreated => "itsm.approval.created",
            Self::ApprovalDecided => "itsm.approval.decided",
            Self::AlertCreated => "itsm.alert.created",
            Self::IncidentCreated => "itsm.incident.created",
            Self::MaintenanceWindowOpened => "itsm.maintenance_window.opened",
            Self::OtpWindowOpened => "itsm.otp_window.opened",
            Self::ExceptionExpiring => "itsm.exception.expiring",
        }
    }

    /// Whether this trigger updates an existing ticket (creating one first
    /// when none is linked) rather than opening a new one.
    #[must_use]
    pub const fn is_update(self) -> bool {
        matches!(self, Self::ApprovalDecided)
    }
}

/// How inbound callbacks are signed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignatureScheme {
    /// Palisade's webhook scheme: `t=<unix>,v1=<hex>` over
    /// `{id}.{timestamp}.{body}`, with the id in `Palisade-Webhook-Id`.
    #[default]
    PalisadeV1,
    /// `hex(HMAC-SHA256(secret, body))`, optionally prefixed `sha256=`.
    /// It has no timestamp, so repeated bodies are refused for the replay
    /// window.
    HexBody,
}

fn default_signature_header() -> String {
    DEFAULT_SIGNATURE_HEADER.to_owned()
}

const fn default_tolerance() -> i64 {
    DEFAULT_INBOUND_TOLERANCE_SECS
}

/// Signed state-change callbacks from the tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InboundWebhook {
    /// The HMAC secret.
    pub secret_ref: String,
    /// The signature scheme.
    #[serde(default)]
    pub scheme: SignatureScheme,
    /// The header carrying the signature.
    #[serde(default = "default_signature_header")]
    pub signature_header: String,
    /// The ticket id in the callback body.
    pub ticket_id: JsonPath,
    /// The ticket state in the callback body. Without it, the ticket is
    /// read with `get` to learn its state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<JsonPath>,
    /// The replay window, in seconds.
    #[serde(default = "default_tolerance")]
    pub tolerance_secs: i64,
}

// ---------------------------------------------------------------------------
// Template data
// ---------------------------------------------------------------------------

/// The fields request templates read under `data`. Every field is optional;
/// a missing value renders as an empty string (or `null` with `| json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TicketContext {
    /// The Palisade object the ticket belongs to (`approval`, `alert`, ...).
    pub object_kind: String,
    /// The Palisade object id.
    pub object_id: String,
    /// The approval request id, when there is one.
    pub request_id: Option<String>,
    /// The approval request number.
    pub request_number: Option<String>,
    /// Who asked.
    pub requestor: Person,
    /// The device.
    pub computer: Computer,
    /// The signed-in user on the device.
    pub user: Person,
    /// The file.
    pub file: FileFacts,
    /// The parent process.
    pub parent: FileFacts,
    /// The requester's justification.
    pub justification: Option<String>,
    /// Same as `justification`, for the `%%Reason%%` placeholder.
    pub reason: Option<String>,
    /// What was requested.
    pub requested: RequestedGrant,
    /// The policy that applied.
    pub policy: PolicyFacts,
    /// The kind of action (`execute`, `elevate`, `install`, ...).
    pub action_type: Option<String>,
    /// The object's status in Palisade.
    pub status: Option<String>,
    /// The Palisade decision, on `approval_decided`.
    pub decision: Option<Decision>,
    /// Alert or incident details.
    pub alert: Option<Value>,
    /// Maintenance or one-time password window details.
    pub window: Option<Value>,
    /// Exception review details.
    pub exception: Option<Value>,
    /// The linked ticket (filled by the engine).
    pub ticket: TicketRef,
    /// The comment being sent, for the `comment` template.
    pub comment: Option<String>,
    /// The correlation id the engine stamps on every ticket.
    pub correlation_id: String,
    /// The idempotency key for create (filled by the engine).
    pub idempotency_key: String,
    /// A console deep link to the object.
    pub console_url: Option<String>,
}

/// A person.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Person {
    /// The account name.
    pub name: Option<String>,
    /// The email address.
    pub email: Option<String>,
    /// The user principal name.
    pub upn: Option<String>,
    /// The display name.
    pub display_name: Option<String>,
}

/// A device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Computer {
    /// The computer id.
    pub id: Option<String>,
    /// The host name.
    pub hostname: Option<String>,
    /// The computer group id.
    pub group_id: Option<String>,
}

/// File facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FileFacts {
    /// The full path.
    pub path: Option<String>,
    /// The file name.
    pub name: Option<String>,
    /// SHA-256, hex.
    pub sha256: Option<String>,
    /// SHA-1, hex.
    pub sha1: Option<String>,
    /// The signing publisher.
    pub publisher: Option<String>,
    /// The product name.
    pub product: Option<String>,
    /// The file version.
    pub version: Option<String>,
}

/// The requested grant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RequestedGrant {
    /// The requested scope.
    pub scope: Option<GrantScope>,
    /// The requested duration, in seconds (`None` is permanent).
    pub duration_secs: Option<u64>,
}

/// Policy facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyFacts {
    /// The policy id.
    pub id: Option<String>,
    /// The policy name.
    pub name: Option<String>,
    /// The policy version.
    pub version: Option<String>,
}

/// A Palisade decision written to the ticket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Decision {
    /// `approved`, `denied` or `cancelled`.
    pub outcome: String,
    /// The approver.
    pub approver: Option<String>,
    /// When the grant expires (RFC 3339).
    pub expires_at: Option<String>,
    /// The decision comment.
    pub comment: Option<String>,
    /// The granted scope.
    pub scope: Option<GrantScope>,
    /// The granted duration, in seconds.
    pub duration_secs: Option<u64>,
}

/// The linked ticket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TicketRef {
    /// The tool's ticket id.
    pub id: Option<String>,
    /// The ticket number.
    pub number: Option<String>,
    /// The ticket URL.
    pub url: Option<String>,
}

/// How widely a grant applies, narrowest first.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// The requesting computer only.
    Computer,
    /// The computers in the aggregated request.
    Computers,
    /// A computer group.
    ComputerGroup,
    /// The tenant.
    Tenant,
    /// Every tenant.
    Global,
}

impl GrantScope {
    /// Reads a scope name written by a ticketing tool (case, spaces and
    /// `-` are ignored).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm: String = raw
            .trim()
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '_'))
            .flat_map(char::to_lowercase)
            .collect();
        Some(match norm.as_str() {
            "computer" | "device" | "host" => Self::Computer,
            "computers" | "devices" | "hosts" => Self::Computers,
            "computergroup" | "group" => Self::ComputerGroup,
            "tenant" => Self::Tenant,
            "global" => Self::Global,
            _ => return None,
        })
    }
}

/// Builds the template envelope for `ctx`.
#[must_use]
pub fn envelope(
    tenant_id: &str,
    trigger: TriggerKind,
    ctx: &TicketContext,
    occurred_at: &str,
    sequence: u64,
) -> Value {
    let data = serde_json::to_value(ctx).unwrap_or(Value::Null);
    json!({
        "id": ctx.correlation_id,
        "type": trigger.event_type(),
        "spec_version": "1.0",
        "tenant_id": tenant_id,
        "occurred_at": occurred_at,
        "sequence": sequence,
        "data": data,
        "links": { "console": ctx.console_url },
    })
}

// ---------------------------------------------------------------------------
// Validation and compilation
// ---------------------------------------------------------------------------

/// One problem in a definition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ValidationIssue {
    /// Where, as a dotted path (`create.body`, `auth.token_url`).
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl std::fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

fn issue(path: impl Into<String>, message: impl Into<String>) -> ValidationIssue {
    ValidationIssue {
        path: path.into(),
        message: message.into(),
    }
}

/// Reads a definition from YAML or JSON.
///
/// # Errors
///
/// One [`ValidationIssue`] when the text is too large, unreadable, or does
/// not match the schema. Call [`ItsmConnector::compile`] for the semantic
/// checks.
pub fn parse_definition(text: &str) -> Result<ItsmConnector, Vec<ValidationIssue>> {
    if text.len() > MAX_DEFINITION_BYTES {
        return Err(vec![issue(
            "$",
            format!("a definition is at most {MAX_DEFINITION_BYTES} bytes"),
        )]);
    }
    let limits = palisade_policy::dsl::Limits {
        max_bytes: MAX_DEFINITION_BYTES,
        max_depth: 16,
        max_nodes: 20_000,
        max_lookahead: 32 * 1024,
    };
    let value = palisade_policy::dsl::to_json_value(text, &limits)
        .map_err(|e| vec![issue("$", e.to_string())])?;
    serde_json::from_value(value).map_err(|e| vec![issue("$", e.to_string())])
}

/// A compiled request template.
#[derive(Clone, Debug)]
pub struct CompiledRequest {
    method: HttpMethod,
    path: Template,
    headers: Vec<(String, Template)>,
    body: Option<Template>,
    content_type: String,
}

/// A rendered request, before authentication is added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RenderedRequest {
    /// The method.
    pub method: HttpMethod,
    /// The full URL.
    pub url: String,
    /// The headers, including `Content-Type` when there is a body.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Option<String>,
}

impl CompiledRequest {
    /// The method.
    #[must_use]
    pub const fn method(&self) -> HttpMethod {
        self.method
    }

    /// Renders against `envelope`, below `base_url`.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] when a template fails or a header value would span
    /// lines.
    pub fn render(
        &self,
        base_url: &str,
        envelope: &Value,
    ) -> Result<RenderedRequest, TemplateError> {
        let path = self.path.render(envelope)?;
        if !path.starts_with('/') || path.contains(['\r', '\n', ' ', '#']) {
            return Err(TemplateError::InvalidOutput(
                "the path must start with `/` and contain no spaces or fragments".to_owned(),
            ));
        }
        let mut headers = Vec::with_capacity(self.headers.len() + 1);
        for (name, tpl) in &self.headers {
            let value = tpl.render(envelope)?;
            if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(TemplateError::InvalidOutput(format!(
                    "header `{name}` would span lines"
                )));
            }
            headers.push((name.clone(), value));
        }
        let body = match &self.body {
            Some(tpl) => {
                headers.push(("Content-Type".to_owned(), self.content_type.clone()));
                Some(tpl.render(envelope)?)
            }
            None => None,
        };
        Ok(RenderedRequest {
            method: self.method,
            url: format!("{}{path}", base_url.trim_end_matches('/')),
            headers,
            body,
        })
    }
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether `name` is a usable secret name: 1 to 64 ASCII letters, digits,
/// `.`, `_` or `-`.
#[must_use]
pub fn valid_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn compile_request(
    path: &str,
    t: &RequestTemplate,
    issues: &mut Vec<ValidationIssue>,
) -> Option<CompiledRequest> {
    let before = issues.len();
    if !t.path.starts_with('/') {
        issues.push(issue(format!("{path}.path"), "must start with `/`"));
    }
    let compiled_path = Template::compile(&t.path, EscapeContext::Form)
        .map_err(|e| issues.push(issue(format!("{path}.path"), e.to_string())))
        .ok();
    if t.headers.len() > MAX_TEMPLATE_HEADERS {
        issues.push(issue(
            format!("{path}.headers"),
            format!("at most {MAX_TEMPLATE_HEADERS} headers"),
        ));
    }
    let mut headers = Vec::new();
    for (name, value) in &t.headers {
        let hp = format!("{path}.headers.{name}");
        if !valid_token(name) {
            issues.push(issue(&hp, "not a valid header name"));
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) || lower == "content-type" {
            issues.push(issue(
                &hp,
                "this header is set by the connector and cannot be templated",
            ));
            continue;
        }
        match Template::compile(value, EscapeContext::Text) {
            Ok(tpl) => headers.push((name.clone(), tpl)),
            Err(e) => issues.push(issue(&hp, e.to_string())),
        }
    }
    let body = match (&t.body, t.method) {
        (Some(_), HttpMethod::Get | HttpMethod::Delete) => {
            issues.push(issue(
                format!("{path}.body"),
                "GET and DELETE requests cannot have a body",
            ));
            None
        }
        (Some(src), _) => {
            if t.content_type.trim().is_empty()
                || t.content_type.contains(['\r', '\n'])
                || t.content_type.len() > 128
            {
                issues.push(issue(
                    format!("{path}.content_type"),
                    "invalid content type",
                ));
            }
            Template::compile(src, EscapeContext::for_content_type(&t.content_type))
                .map_err(|e| issues.push(issue(format!("{path}.body"), e.to_string())))
                .ok()
        }
        (None, _) => None,
    };
    if issues.len() > before {
        return None;
    }
    Some(CompiledRequest {
        method: t.method,
        path: compiled_path?,
        headers,
        body,
        content_type: t.content_type.clone(),
    })
}

/// A validated connector with its templates compiled.
#[derive(Clone, Debug)]
pub struct CompiledConnector {
    def: ItsmConnector,
    base: ParsedUrl,
    create: CompiledRequest,
    update: CompiledRequest,
    get: CompiledRequest,
    search: Option<CompiledRequest>,
    comment: Option<CompiledRequest>,
    cutoff_secs: Option<i64>,
}

/// Stored as its definition (ADR 0023).
impl Serialize for CompiledConnector {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.def.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CompiledConnector {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ItsmConnector::deserialize(deserializer)?
            .compile(&SsrfPolicy::default())
            .map_err(|issues| {
                let what: Vec<&str> = issues.iter().map(|i| i.path.as_str()).collect();
                serde::de::Error::custom(format!("invalid connector: {}", what.join(", ")))
            })
    }
}

/// The operations a connector performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Create a ticket.
    Create,
    /// Update a ticket.
    Update,
    /// Read a ticket.
    Get,
    /// Find a ticket by correlation id.
    Search,
    /// Add a comment.
    Comment,
}

impl ItsmConnector {
    /// Checks the definition and compiles its templates. `ssrf` decides
    /// which hosts may be reached.
    ///
    /// # Errors
    ///
    /// Every [`ValidationIssue`] found.
    pub fn compile(&self, ssrf: &SsrfPolicy) -> Result<CompiledConnector, Vec<ValidationIssue>> {
        let mut issues = Vec::new();
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            issues.push(issue("id", "1 to 64 lowercase letters, digits, `-` or `_`"));
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 128 {
            issues.push(issue("name", "1 to 128 characters"));
        }
        if self.description.chars().count() > 2_000 {
            issues.push(issue("description", "at most 2000 characters"));
        }
        let base = match ssrf.validate_url(&self.base_url, false) {
            Ok(u) if u.path_and_query.contains('?') => {
                issues.push(issue("base_url", "must not have a query string"));
                Some(u)
            }
            Ok(u) => Some(u),
            Err(e) => {
                issues.push(issue("base_url", e.message));
                None
            }
        };
        self.check_auth(ssrf, &mut issues);
        let create = compile_request("create", &self.create, &mut issues);
        let update = compile_request("update", &self.update, &mut issues);
        let get = compile_request("get", &self.get, &mut issues);
        if self.get.method != HttpMethod::Get {
            issues.push(issue("get.method", "must be GET"));
        }
        let search = self
            .search
            .as_ref()
            .and_then(|t| compile_request("search", t, &mut issues));
        if self.search.is_none() && self.idempotency_header.is_none() {
            issues.push(issue(
                "search",
                "define a `search` request or an `idempotency_header` so a retried create never makes a second ticket",
            ));
        }
        if self.search.is_some() && self.response.search_id.is_none() {
            issues.push(issue(
                "response.search_id",
                "required when a `search` request is defined",
            ));
        }
        let comment = self
            .comment
            .as_ref()
            .and_then(|t| compile_request("comment", t, &mut issues));
        if self.comment_sync && self.comment.is_none() {
            issues.push(issue("comment", "required when `comment_sync` is on"));
        }
        if self.comment_sync && self.field_map.comments.is_none() {
            issues.push(issue(
                "field_map.comments",
                "required when `comment_sync` is on",
            ));
        }
        if self.state_map.is_empty() {
            issues.push(issue("state_map", "map at least one ticket state"));
        }
        if self.state_map.len() > MAX_STATE_MAP_ENTRIES {
            issues.push(issue(
                "state_map",
                format!("at most {MAX_STATE_MAP_ENTRIES} states"),
            ));
        }
        let mut seen = BTreeSet::new();
        for key in self.state_map.keys() {
            let norm = key.trim().to_lowercase();
            if norm.is_empty() || key.chars().count() > 128 {
                issues.push(issue(
                    format!("state_map.{key}"),
                    "state names are 1 to 128 characters",
                ));
            }
            if !seen.insert(norm) {
                issues.push(issue(
                    format!("state_map.{key}"),
                    "duplicate state (names are compared without case)",
                ));
            }
        }
        if !(MIN_POLL_INTERVAL_SECS..=MAX_POLL_INTERVAL_SECS).contains(&self.poll_interval_secs) {
            issues.push(issue(
                "poll_interval_secs",
                format!("{MIN_POLL_INTERVAL_SECS} to {MAX_POLL_INTERVAL_SECS} seconds"),
            ));
        }
        if !(1..=MAX_TIMEOUT_SECS).contains(&self.timeout_secs) {
            issues.push(issue(
                "timeout_secs",
                format!("1 to {MAX_TIMEOUT_SECS} seconds"),
            ));
        }
        if let Some(h) = &self.idempotency_header {
            let lower = h.to_ascii_lowercase();
            if !valid_token(h) || RESERVED_HEADERS.contains(&lower.as_str()) {
                issues.push(issue("idempotency_header", "not a usable header name"));
            }
        }
        if self.ticket_driven_approvals {
            if self.response.state.is_none() {
                issues.push(issue(
                    "response.state",
                    "required for ticket-driven approvals",
                ));
            }
            if !self.state_map.values().any(|s| *s == MappedState::Approved) {
                issues.push(issue(
                    "state_map",
                    "ticket-driven approvals need a state mapped to `approved`",
                ));
            }
            if self.field_map.approver.is_none() {
                issues.push(issue(
                    "field_map.approver",
                    "required for ticket-driven approvals so separation of duties can be verified",
                ));
            }
            match self.representative_service_user.as_deref().map(str::trim) {
                Some(u) if !u.is_empty() && u.chars().count() <= 256 => {}
                _ => issues.push(issue(
                    "representative_service_user",
                    "required for ticket-driven approvals (1 to 256 characters)",
                )),
            }
        }
        for s in &self.allowed_reference_states {
            if s.trim().is_empty() || s.chars().count() > 128 {
                issues.push(issue(
                    "allowed_reference_states",
                    "state names are 1 to 128 characters",
                ));
            }
        }
        if self.field_map.custom.len() > MAX_CUSTOM_FIELDS {
            issues.push(issue(
                "field_map.custom",
                format!("at most {MAX_CUSTOM_FIELDS} fields"),
            ));
        }
        let cutoff_secs = match &self.cutoff_created_at {
            Some(raw) => {
                if self.field_map.created_at.is_none() {
                    issues.push(issue(
                        "field_map.created_at",
                        "required when `cutoff_created_at` is set",
                    ));
                }
                match raw.parse::<jiff::Timestamp>() {
                    Ok(t) => Some(t.as_second()),
                    Err(e) => {
                        issues.push(issue("cutoff_created_at", format!("not RFC 3339: {e}")));
                        None
                    }
                }
            }
            None => None,
        };
        if let Some(w) = &self.webhook_inbound {
            if !valid_secret_name(&w.secret_ref) {
                issues.push(issue("webhook_inbound.secret_ref", "invalid secret name"));
            }
            if !valid_token(&w.signature_header) {
                issues.push(issue(
                    "webhook_inbound.signature_header",
                    "not a valid header name",
                ));
            }
            if !(30..=3_600).contains(&w.tolerance_secs) {
                issues.push(issue(
                    "webhook_inbound.tolerance_secs",
                    "30 to 3600 seconds",
                ));
            }
        }
        if !issues.is_empty() {
            return Err(issues);
        }
        match (base, create, update, get) {
            (Some(base), Some(create), Some(update), Some(get)) => Ok(CompiledConnector {
                def: self.clone(),
                base,
                create,
                update,
                get,
                search,
                comment,
                cutoff_secs,
            }),
            _ => Err(vec![issue("$", "the definition did not compile")]),
        }
    }

    fn check_auth(&self, ssrf: &SsrfPolicy, issues: &mut Vec<ValidationIssue>) {
        for r in self.auth.secret_refs() {
            if !valid_secret_name(r) {
                issues.push(issue(
                    "auth",
                    format!("`{r}` is not a valid secret name (1 to 64 of A-Z a-z 0-9 . _ -)"),
                ));
            }
        }
        match &self.auth {
            ConnectorAuth::Basic { username, .. } => {
                if username.is_empty() || username.contains(':') || username.len() > 256 {
                    issues.push(issue("auth.username", "1 to 256 characters without `:`"));
                }
            }
            ConnectorAuth::Oauth2Cc {
                token_url,
                client_id,
                scope,
                ..
            }
            | ConnectorAuth::Oauth2AuthCode {
                token_url,
                client_id,
                scope,
                ..
            } => {
                if let Err(e) = ssrf.validate_url(token_url, false) {
                    issues.push(issue("auth.token_url", e.message));
                }
                if client_id.trim().is_empty() || client_id.len() > 256 {
                    issues.push(issue("auth.client_id", "1 to 256 characters"));
                }
                if scope.as_ref().is_some_and(|s| s.len() > 1_024) {
                    issues.push(issue("auth.scope", "at most 1024 characters"));
                }
                if let ConnectorAuth::Oauth2AuthCode { service_user, .. } = &self.auth
                    && (service_user.trim().is_empty() || service_user.len() > 256)
                {
                    issues.push(issue("auth.service_user", "1 to 256 characters"));
                }
            }
            ConnectorAuth::ApiKeyHeader { header, prefix, .. } => {
                let lower = header.to_ascii_lowercase();
                if !valid_token(header)
                    || (RESERVED_HEADERS.contains(&lower.as_str()) && lower != "authorization")
                {
                    issues.push(issue("auth.header", "not a usable header name"));
                }
                if prefix
                    .as_ref()
                    .is_some_and(|p| p.len() > 64 || p.contains(['\r', '\n']))
                {
                    issues.push(issue("auth.prefix", "at most 64 characters on one line"));
                }
            }
            ConnectorAuth::Bearer { .. } | ConnectorAuth::Mtls { .. } => {}
        }
    }
}

/// What a response says about a ticket.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TicketSnapshot {
    /// The ticket id.
    pub id: Option<String>,
    /// The ticket number.
    pub number: Option<String>,
    /// The ticket URL.
    pub url: Option<String>,
    /// The raw state.
    pub state: Option<String>,
    /// The mapped state (`pending` when unmapped or missing).
    pub mapped_state: Option<MappedState>,
    /// The approver identity.
    pub approver: Option<String>,
    /// The approved duration, in seconds.
    pub duration_secs: Option<u64>,
    /// The raw duration text when it could not be read.
    pub duration_raw: Option<String>,
    /// The approved scope.
    pub scope: Option<GrantScope>,
    /// The raw scope text when it is not a known scope.
    pub scope_raw: Option<String>,
    /// When the ticket was created, in Unix seconds.
    pub created_at_secs: Option<i64>,
    /// Custom fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, String>,
    /// Comments: `(id, text)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<(String, String)>,
}

/// Reads a duration: seconds as a number, or digits with an optional `s`,
/// `m`, `h` or `d` suffix. Durations above ten years are refused.
#[must_use]
pub fn parse_duration_secs(v: &Value) -> Option<u64> {
    const MAX: u64 = 10 * 365 * 86_400;
    let secs = match v {
        Value::Number(n) => n.as_u64()?,
        Value::String(s) => {
            let s = s.trim().to_ascii_lowercase();
            let (digits, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
                Some((i, _)) => s.split_at(i),
                None => (s.as_str(), ""),
            };
            if digits.is_empty() || digits.len() > 12 {
                return None;
            }
            let n: u64 = digits.parse().ok()?;
            let mult = match unit.trim() {
                "" | "s" | "sec" | "secs" | "seconds" => 1,
                "m" | "min" | "mins" | "minutes" => 60,
                "h" | "hr" | "hrs" | "hours" => 3_600,
                "d" | "day" | "days" => 86_400,
                _ => return None,
            };
            n.checked_mul(mult)?
        }
        _ => return None,
    };
    (secs <= MAX).then_some(secs)
}

fn parse_timestamp_secs(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => {
            let s = s.trim();
            if let Ok(t) = s.parse::<jiff::Timestamp>() {
                return Some(t.as_second());
            }
            // `YYYY-MM-DD HH:MM:SS`, read as UTC.
            if let Ok(dt) = s.parse::<jiff::civil::DateTime>() {
                return jiff::tz::TimeZone::UTC
                    .to_timestamp(dt)
                    .ok()
                    .map(jiff::Timestamp::as_second);
            }
            s.parse::<i64>().ok()
        }
        _ => None,
    }
}

impl CompiledConnector {
    /// The definition.
    #[must_use]
    pub const fn definition(&self) -> &ItsmConnector {
        &self.def
    }

    /// The parsed base URL.
    #[must_use]
    pub const fn base(&self) -> &ParsedUrl {
        &self.base
    }

    /// The cutoff, in Unix seconds.
    #[must_use]
    pub const fn cutoff_secs(&self) -> Option<i64> {
        self.cutoff_secs
    }

    /// The compiled template for `op`, if defined.
    #[must_use]
    pub const fn request(&self, op: Operation) -> Option<&CompiledRequest> {
        match op {
            Operation::Create => Some(&self.create),
            Operation::Update => Some(&self.update),
            Operation::Get => Some(&self.get),
            Operation::Search => self.search.as_ref(),
            Operation::Comment => self.comment.as_ref(),
        }
    }

    /// Maps a raw ticket state (compared without case and surrounding
    /// space). Unmapped states are `pending`.
    #[must_use]
    pub fn map_state(&self, raw: &str) -> MappedState {
        let raw = raw.trim();
        self.def
            .state_map
            .iter()
            .find(|(k, _)| k.trim().to_lowercase() == raw.to_lowercase())
            .map_or(MappedState::Pending, |(_, v)| *v)
    }

    /// Whether `state` is acceptable for a ticket reference.
    #[must_use]
    pub fn reference_state_allowed(&self, state: Option<&str>) -> bool {
        if self.def.allowed_reference_states.is_empty() {
            return state.is_none_or(|s| {
                !matches!(
                    self.map_state(s),
                    MappedState::Denied | MappedState::Cancelled
                )
            });
        }
        state.is_some_and(|s| {
            let s = s.trim().to_lowercase();
            self.def
                .allowed_reference_states
                .iter()
                .any(|a| a.trim().to_lowercase() == s)
        })
    }

    /// Extracts what `body` says about a ticket.
    #[must_use]
    pub fn extract(&self, body: &Value) -> TicketSnapshot {
        let r = &self.def.response;
        let f = &self.def.field_map;
        let text = |p: &Option<JsonPath>| p.as_ref().and_then(|p| p.select_text(body));
        let state = text(&r.state);
        let duration = f.duration.as_ref().and_then(|p| p.select(body));
        let duration_secs = duration.and_then(parse_duration_secs);
        let scope_text = text(&f.scope);
        let scope = scope_text.as_deref().and_then(GrantScope::parse);
        let mut custom = BTreeMap::new();
        for (k, p) in &f.custom {
            if let Some(v) = p.select_text(body) {
                custom.insert(k.clone(), v.chars().take(1_024).collect());
            }
        }
        let mut comments = Vec::new();
        if let Some(Value::Array(items)) = f.comments.as_ref().and_then(|p| p.select(body)) {
            for (i, item) in items.iter().take(200).enumerate() {
                let txt = match &f.comment_text {
                    Some(p) => p.select_text(item),
                    None => item.as_str().map(str::to_owned),
                };
                let Some(txt) = txt else { continue };
                let id = f
                    .comment_id
                    .as_ref()
                    .and_then(|p| p.select_text(item))
                    .unwrap_or_else(|| format!("#{i}"));
                comments.push((id, txt.chars().take(4_000).collect()));
            }
        }
        TicketSnapshot {
            id: r.id.select_text(body),
            number: text(&r.number),
            url: text(&r.url),
            mapped_state: state.as_deref().map(|s| self.map_state(s)),
            state,
            approver: text(&f.approver).map(|a| a.chars().take(256).collect()),
            duration_secs,
            duration_raw: if duration_secs.is_none() {
                duration.map(ToString::to_string)
            } else {
                None
            },
            scope,
            scope_raw: if scope.is_none() { scope_text } else { None },
            created_at_secs: f
                .created_at
                .as_ref()
                .and_then(|p| p.select(body))
                .and_then(parse_timestamp_secs),
            custom,
            comments,
        }
    }

    /// The ticket id in a `search` response.
    #[must_use]
    pub fn extract_search_id(&self, body: &Value) -> Option<String> {
        self.def
            .response
            .search_id
            .as_ref()
            .and_then(|p| p.select_text(body))
    }

    /// Renders every defined request against `ctx` without sending
    /// anything, and, when `sample_response` is given, shows what would be
    /// extracted from it. Authentication appears as a redacted header.
    #[must_use]
    pub fn dry_run(
        &self,
        tenant_id: &str,
        ctx: &TicketContext,
        sample_response: Option<&Value>,
    ) -> DryRunReport {
        let env_for = |trigger| envelope(tenant_id, trigger, ctx, "2026-01-01T00:00:00Z", 1);
        let mut requests = Vec::new();
        let mut errors = Vec::new();
        let ops = [
            (Operation::Create, TriggerKind::ApprovalCreated),
            (Operation::Update, TriggerKind::ApprovalDecided),
            (Operation::Get, TriggerKind::ApprovalCreated),
            (Operation::Search, TriggerKind::ApprovalCreated),
            (Operation::Comment, TriggerKind::ApprovalCreated),
        ];
        for (op, trigger) in ops {
            let Some(tpl) = self.request(op) else {
                continue;
            };
            match tpl.render(&self.def.base_url, &env_for(trigger)) {
                Ok(mut req) => {
                    if let Some(h) = auth_preview_header(&self.def.auth) {
                        req.headers.push(h);
                    }
                    if op == Operation::Create
                        && let Some(h) = &self.def.idempotency_header
                    {
                        req.headers.push((h.clone(), ctx.idempotency_key.clone()));
                    }
                    requests.push(DryRunRequest {
                        operation: op,
                        request: req,
                    });
                }
                Err(e) => errors.push(issue(format!("{op:?}").to_lowercase(), e.to_string())),
            }
        }
        DryRunReport {
            connector_id: self.def.id.clone(),
            auth: self.def.auth.kind(),
            requests,
            errors,
            extracted: sample_response.map(|v| self.extract(v)),
        }
    }
}

fn auth_preview_header(auth: &ConnectorAuth) -> Option<(String, String)> {
    let redacted = crate::secret::REDACTED;
    match auth {
        ConnectorAuth::Basic { .. } => Some(("Authorization".into(), format!("Basic {redacted}"))),
        ConnectorAuth::Bearer { .. }
        | ConnectorAuth::Oauth2Cc { .. }
        | ConnectorAuth::Oauth2AuthCode { .. } => {
            Some(("Authorization".into(), format!("Bearer {redacted}")))
        }
        ConnectorAuth::ApiKeyHeader { header, prefix, .. } => Some((
            header.clone(),
            format!("{}{redacted}", prefix.as_deref().unwrap_or_default()),
        )),
        ConnectorAuth::Mtls { .. } => None,
    }
}

/// One rendered request in a dry run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DryRunRequest {
    /// The operation.
    pub operation: Operation,
    /// The request.
    pub request: RenderedRequest,
}

/// The result of [`CompiledConnector::dry_run`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DryRunReport {
    /// The connector.
    pub connector_id: String,
    /// The authentication method.
    pub auth: &'static str,
    /// The rendered requests.
    pub requests: Vec<DryRunRequest>,
    /// Templates that failed to render.
    pub errors: Vec<ValidationIssue>,
    /// What the sample response yields.
    pub extracted: Option<TicketSnapshot>,
}

/// Renders the stored definition as a JSON object with an empty map in
/// place of missing optional sections, for API responses.
#[must_use]
pub fn definition_view(def: &ItsmConnector) -> Value {
    let mut v = serde_json::to_value(def).unwrap_or(Value::Object(Map::new()));
    if let Value::Object(m) = &mut v {
        m.insert("auth_type".to_owned(), json!(def.auth.kind()));
    }
    v
}
