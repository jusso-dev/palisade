//! The generic ITSM ticketing engine (#203).
//!
//! [`ItsmService`] keeps each tenant's connectors and ticket links, and
//! drives every connector through the same REST path:
//!
//! - **Triggers** ([`ItsmService::on_trigger`]) create a ticket for an
//!   approval request, alert, incident, maintenance or one-time password
//!   window, or exception review, and update it when an approval is
//!   decided in Palisade.
//! - **Idempotency**: every Palisade object has at most one ticket per
//!   connector. The link (with the external id) is reserved before the
//!   create is sent, the create carries a stable idempotency key (in the
//!   connector's idempotency header when it has one, and always as
//!   `data.idempotency_key` and `data.correlation_id`), and a retry after
//!   an unknown outcome first searches by correlation id. Retries never
//!   make a second ticket.
//! - **Ticket-driven approvals**: [`ItsmService::poll`] reads open tickets
//!   and [`ItsmService::inbound`] accepts HMAC-signed callbacks. A ticket
//!   in a state mapped to `approved`, `denied` or `cancelled` decides the
//!   linked approval request, unless it was created before the
//!   connector's cutoff. The mapped duration and scope may narrow or match
//!   the request but never widen it ([`narrow_grant`]); a widening ticket
//!   is refused and flagged. The representative service user is the
//!   approver of record, together with the ticket approver. A decision
//!   refused for a reason that can be repaired, such as an expired service
//!   user, is read and tried again with backoff.
//! - **Comment sync**: new ticket comments are copied to the request notes
//!   and Palisade notes are posted to the ticket, each exactly once.
//! - **Errors** are recorded on the link (`sync_error`, attempt count and
//!   next retry with backoff) and raised as `itsm.sync_failed` live events.
//!
//! Network access goes through [`HttpTransport`] to addresses that passed
//! the SSRF policy, so tests run against a scripted mock and production
//! uses the shared hyper client. Secrets are read through
//! [`SecretResolver`] at send time.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::connector::{
    CompiledConnector, Decision, GrantScope, ItsmConnector, MappedState, Operation,
    RenderedRequest, SignatureScheme, TicketContext, TicketSnapshot, TriggerKind, ValidationIssue,
    envelope,
};
use super::validation::ItsmSettings;
use crate::mgmt::tracked::{Part, Tenants, TouchCell, TouchMap, Tracked, key_text, lock_tracked};
use crate::notify::channels::{HttpRequest, HttpResponse, HttpTransport};
use crate::notify::egress::{CheckedTarget, ParsedUrl, Resolver};
use crate::notify::{NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;
use crate::webhooks::ssrf::SsrfPolicy;

/// The most connectors per tenant.
pub const MAX_CONNECTORS_PER_TENANT: usize = 32;
/// The most ticket links kept per tenant.
pub const MAX_LINKS_PER_TENANT: usize = 100_000;
/// Backoff between sync retries, in seconds; the last value repeats.
pub const RETRY_BACKOFF_SECS: [i64; 6] = [30, 60, 300, 900, 3_600, 21_600];
/// The most consecutive failures before a link stops retrying on its own.
pub const MAX_SYNC_ATTEMPTS: u32 = 12;
/// The most inbound callback ids remembered for replay protection.
const MAX_SEEN_INBOUND: usize = 10_000;
/// The longest refresh of an OAuth access token kept, in seconds.
const MAX_TOKEN_CACHE_SECS: i64 = 3_600;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Engine errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItsmError {
    /// No such connector or link.
    NotFound(String),
    /// The definition is invalid.
    Invalid(Vec<ValidationIssue>),
    /// A connector with that id exists.
    Conflict(String),
    /// Too many connectors or links.
    LimitReached(String),
    /// The connector is disabled or lacks what the operation needs.
    Unsupported(String),
    /// No network is attached.
    Unavailable,
    /// A request failed. `retryable` says whether a retry may succeed.
    Remote {
        /// What failed, without secrets or URLs.
        message: String,
        /// Whether a later attempt may succeed.
        retryable: bool,
    },
    /// An inbound callback failed verification.
    Signature(String),
    /// The ITSM has no such ticket.
    TicketNotFound,
}

impl std::fmt::Display for ItsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Invalid(v) => {
                let parts: Vec<String> = v.iter().map(ToString::to_string).collect();
                write!(f, "invalid connector: {}", parts.join("; "))
            }
            Self::Conflict(id) => write!(f, "a connector with id `{id}` exists"),
            Self::LimitReached(m) => write!(f, "limit reached: {m}"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::Unavailable => f.write_str("no ITSM network transport is attached"),
            Self::Remote { message, .. } => write!(f, "ITSM request failed: {message}"),
            Self::Signature(m) => write!(f, "inbound signature rejected: {m}"),
            Self::TicketNotFound => f.write_str("the ITSM has no such ticket"),
        }
    }
}

impl std::error::Error for ItsmError {}

impl ItsmError {
    /// Whether a later attempt may succeed.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Remote {
                retryable: true,
                ..
            } | Self::Unavailable
        )
    }
}

fn remote(e: &NotifyError) -> ItsmError {
    ItsmError::Remote {
        message: e.to_string(),
        retryable: e.is_retryable(),
    }
}

// ---------------------------------------------------------------------------
// Ticket links
// ---------------------------------------------------------------------------

/// The kind of Palisade object a ticket belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// An approval request.
    Approval,
    /// An alert.
    Alert,
    /// An incident.
    Incident,
    /// A maintenance window.
    MaintenanceWindow,
    /// A one-time password window.
    OtpWindow,
    /// An exception under review.
    Exception,
}

impl ObjectKind {
    /// The kind for a trigger.
    #[must_use]
    pub const fn for_trigger(t: TriggerKind) -> Self {
        match t {
            TriggerKind::ApprovalCreated | TriggerKind::ApprovalDecided => Self::Approval,
            TriggerKind::AlertCreated => Self::Alert,
            TriggerKind::IncidentCreated => Self::Incident,
            TriggerKind::MaintenanceWindowOpened => Self::MaintenanceWindow,
            TriggerKind::OtpWindowOpened => Self::OtpWindow,
            TriggerKind::ExceptionExpiring => Self::Exception,
        }
    }

    /// The name used in ids and templates.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Alert => "alert",
            Self::Incident => "incident",
            Self::MaintenanceWindow => "maintenance_window",
            Self::OtpWindow => "otp_window",
            Self::Exception => "exception",
        }
    }
}

/// How far a link has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    /// Reserved; the create has been sent or is about to be, and its
    /// outcome is not yet known.
    Creating,
    /// The ticket exists and is open.
    Open,
    /// The ticket reached a final mapped state.
    Closed,
}

/// The requested grant a ticket may narrow but never widen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantBounds {
    /// The requested scope (`None`: computer only).
    pub scope: Option<GrantScope>,
    /// The requested duration in seconds (`None`: permanent).
    pub duration_secs: Option<u64>,
}

/// The grant a ticket decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveGrant {
    /// The scope.
    pub scope: GrantScope,
    /// The duration in seconds (`None`: permanent).
    pub duration_secs: Option<u64>,
}

/// Why a ticket's grant was refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WideningRefused {
    /// What would have widened.
    pub reason: String,
}

/// Applies the **scope non-widening invariant**: the ticket's mapped scope
/// and duration may narrow or match the request, never widen it. Missing
/// ticket values keep the requested ones.
///
/// # Errors
///
/// [`WideningRefused`] when the ticket asks for a wider scope, a longer
/// duration, a permanent grant for a time-boxed request, or a value that
/// could not be read.
pub fn narrow_grant(
    requested: GrantBounds,
    ticket: &TicketSnapshot,
) -> Result<EffectiveGrant, WideningRefused> {
    let req_scope = requested.scope.unwrap_or(GrantScope::Computer);
    if let Some(raw) = &ticket.scope_raw {
        return Err(WideningRefused {
            reason: format!("ticket scope `{raw}` is not a known scope"),
        });
    }
    if let Some(raw) = &ticket.duration_raw {
        return Err(WideningRefused {
            reason: format!("ticket duration {raw} could not be read"),
        });
    }
    let scope = match ticket.scope {
        Some(s) if s > req_scope => {
            return Err(WideningRefused {
                reason: format!("ticket scope {s:?} is wider than the requested {req_scope:?}"),
            });
        }
        Some(s) => s,
        None => req_scope,
    };
    let duration_secs = match (requested.duration_secs, ticket.duration_secs) {
        (Some(req), Some(t)) if t > req => {
            return Err(WideningRefused {
                reason: format!("ticket duration {t}s exceeds the requested {req}s"),
            });
        }
        (_, Some(0)) => {
            return Err(WideningRefused {
                reason: "ticket duration is zero".to_owned(),
            });
        }
        (_, Some(t)) => Some(t),
        (req, None) => req,
    };
    Ok(EffectiveGrant {
        scope,
        duration_secs,
    })
}

/// A ticket decision that Palisade refused and will try again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedDecision {
    /// What the ticket decided.
    pub outcome: MappedState,
    /// Why it was refused.
    pub reason: String,
    /// How often in a row it was refused for this reason.
    pub attempts: u32,
}

/// A Palisade object's ticket on one connector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketLink {
    /// The tenant.
    pub tenant_id: String,
    /// The connector.
    pub connector_id: String,
    /// The object kind.
    pub object_kind: ObjectKind,
    /// The object id.
    pub object_id: String,
    /// The correlation id stamped on the ticket.
    pub correlation_id: String,
    /// The idempotency key sent on create.
    pub idempotency_key: String,
    /// The external ticket id, once known.
    pub external_id: Option<String>,
    /// The ticket number.
    pub number: Option<String>,
    /// The ticket URL.
    pub url: Option<String>,
    /// The raw ticket state last seen.
    pub state: Option<String>,
    /// The mapped state last seen.
    pub mapped_state: MappedState,
    /// The link status.
    pub status: LinkStatus,
    /// Create attempts sent.
    pub create_attempts: u32,
    /// The requested grant bounds (approvals).
    pub requested: GrantBounds,
    /// The grant the ticket decided, once applied.
    pub effective_grant: Option<EffectiveGrant>,
    /// The ticket approver from the mapped field.
    pub ticket_approver: Option<String>,
    /// The approver of record (the representative service user).
    pub approver_of_record: Option<String>,
    /// The decision that has been applied, so it is applied once.
    pub decision_applied: Option<MappedState>,
    /// Why a ticket decision was not applied (cutoff, widening, ...).
    pub decision_blocked: Option<String>,
    /// The refusal behind `decision_blocked`, if the decision is tried again.
    #[serde(default)]
    pub decision_refused: Option<RefusedDecision>,
    /// The last sync error, shown on the object.
    pub sync_error: Option<String>,
    /// Consecutive failed syncs.
    pub sync_attempts: u32,
    /// When to retry, in Unix seconds.
    pub next_retry_at: Option<i64>,
    /// When the link was last polled, in Unix seconds.
    pub last_polled_at: Option<i64>,
    /// Ticket comment ids already copied to Palisade.
    pub synced_ticket_comments: BTreeSet<String>,
    /// Palisade note ids already posted to the ticket.
    pub synced_local_comments: BTreeSet<String>,
    /// Digests of the text Palisade posted, so the ticket's copy of a
    /// Palisade note is not imported back.
    #[serde(default, skip_serializing)]
    pub posted_comment_digests: BTreeSet<String>,
    /// Notes copied from the ticket: `(comment id, text)`.
    pub imported_comments: Vec<(String, String)>,
    /// The template data the ticket was first requested with, so a retried
    /// create sends the same ticket body.
    #[serde(default, skip_serializing)]
    pub create_context: Option<Box<TicketContext>>,
    /// When the link was made, in Unix seconds.
    pub created_at: i64,
    /// When the link last changed, in Unix seconds.
    pub updated_at: i64,
}

fn link_key(connector_id: &str, kind: ObjectKind, object_id: &str) -> String {
    format!("{connector_id}\u{1f}{}\u{1f}{object_id}", kind.as_str())
}

fn comment_digest(text: &str) -> String {
    hex(&Sha256::digest(text.trim().as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The correlation id for an object: stable across retries and restarts.
#[must_use]
pub fn correlation_id(tenant_id: &str, connector_id: &str, kind: ObjectKind, id: &str) -> String {
    let mut h = Sha256::new();
    for part in [tenant_id, connector_id, kind.as_str(), id] {
        h.update(part.as_bytes());
        h.update([0x1f]);
    }
    format!("pal-{}", &hex(&h.finalize())[..32])
}

// ---------------------------------------------------------------------------
// Network and secrets
// ---------------------------------------------------------------------------

/// Builds the server secret name (without the `PALISADE_` prefix) for an ITSM
/// connector secret belonging to `tenant_id`: `ITSM_<TENANT>_<NAME>`.
///
/// `<TENANT>` is `tenant_id` with hyphens removed, uppercased, and restricted
/// to 1–64 ASCII alphanumeric characters (no underscores), so the boundary
/// between the tenant segment and `<NAME>` is unambiguous and a tenant
/// administrator can never reach server configuration secrets
/// (`DATABASE__PASSWORD`, `MANAGEMENT__KEK`, `TLS__KEY`), IdP secrets
/// (`IDP_...`), or another tenant's ITSM secrets.
#[must_use]
pub fn scoped_secret_name(tenant_id: &str, secret_name: &str) -> Option<String> {
    let tenant: String = tenant_id
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if tenant.is_empty() || tenant.len() > 64 || !tenant.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    if !super::connector::valid_secret_name(secret_name) {
        return None;
    }
    let name: String = secret_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    Some(format!("ITSM_{tenant}_{name}"))
}

/// Resolves tenant-scoped ITSM secrets from the environment: for tenant
/// `tenant-a`, `itsm.table.password` is read from
/// `PALISADE_ITSM_TENANTA_ITSM_TABLE_PASSWORD` (or `..._FILE`).
///
/// Unscoped [`SecretResolver::resolve`] calls always fail closed so this
/// resolver can never be used to read arbitrary `PALISADE_*` server secrets.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvSecrets;

impl EnvSecrets {
    /// Resolves `secret` for `tenant_id` using the supplied environment lookup.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Secret`] when `tenant_id` or `secret.name` is invalid, or
    /// when the scoped variable is missing, ambiguous or unreadable.
    pub fn resolve_with_env(
        tenant_id: &str,
        secret: &SecretRef,
        env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Secret<String>, NotifyError> {
        let Some(name) = scoped_secret_name(tenant_id, &secret.name) else {
            return Err(NotifyError::Secret(secret.name.clone()));
        };
        let spec = crate::secret::SecretSpec {
            name: &name,
            max_len: 64 * 1024,
            trim_trailing_newline: true,
        };
        crate::secret::resolve_secret_string(&spec, env, None)
            .map_err(|_| NotifyError::Secret(secret.name.clone()))
    }
}

impl SecretResolver for EnvSecrets {
    fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
        // Fail closed when called without a tenant scope: never permit reading
        // unscoped `PALISADE_*` process secrets (T-integ-07).
        Err(NotifyError::Secret(secret.name.clone()))
    }

    fn resolve_for_tenant(
        &self,
        tenant_id: &str,
        secret: &SecretRef,
    ) -> Result<Secret<String>, NotifyError> {
        Self::resolve_with_env(tenant_id, secret, |k| std::env::var(k).ok())
    }
}

/// The attached network.
struct Network {
    transport: Arc<dyn HttpTransport>,
    resolver: Arc<dyn Resolver>,
    secrets: Arc<dyn SecretResolver>,
    /// Builds a transport presenting a client certificate, for `mtls`.
    mtls: Option<Arc<dyn MtlsTransportFactory>>,
}

/// Builds transports that present a client certificate.
pub trait MtlsTransportFactory: Send + Sync {
    /// A transport presenting `cert_pem` and `key_pem`.
    ///
    /// # Errors
    ///
    /// A message when the certificate or key cannot be used.
    fn build(&self, cert_pem: &str, key_pem: &str) -> Result<Arc<dyn HttpTransport>, String>;
}

/// The production [`MtlsTransportFactory`]: TLS 1.2+ with the OS roots.
#[derive(Debug, Default, Clone, Copy)]
pub struct HyperMtlsFactory;

impl MtlsTransportFactory for HyperMtlsFactory {
    fn build(&self, cert_pem: &str, key_pem: &str) -> Result<Arc<dyn HttpTransport>, String> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .map_err(|_| "the client certificate is not valid PEM".to_owned())?;
        if certs.is_empty() {
            return Err("the client certificate secret holds no certificate".to_owned());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|_| "the client key is not a valid PEM private key".to_owned())?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err("no trusted roots for ITSM TLS".to_owned());
        }
        let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS policy rejected: {e}"))?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("the client certificate was refused: {e}"))?;
        Ok(Arc::new(crate::notify::channels::HyperTransport::new(
            Arc::new(crate::notify::channels::TcpConnector::default()),
            Arc::new(config),
        )))
    }
}

#[derive(Clone)]
struct CachedToken {
    value: Arc<Secret<String>>,
    expires_at: i64,
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

#[derive(Default)]
struct TenantItsm {
    connectors: TouchMap<String, CompiledConnector>,
    links: TouchMap<String, TicketLink>,
    /// Palisade notes per object key waiting to be posted.
    outbound_comments: TouchMap<String, Vec<(String, String)>>,
    /// Decisions waiting to be applied to approvals by the caller, by link.
    decisions: TouchMap<String, TicketDecision>,
    /// Per-connector poll guard (concurrency 1) of this process.
    polling: BTreeSet<String>,
    /// Which server may poll a connector now, by connector.
    leases: TouchMap<String, PollLease>,
    /// Inbound callback ids seen, with when.
    seen_inbound: TouchMap<String, i64>,
    /// Ticket reference and post-request URL settings.
    settings: TouchCell<ItsmSettings>,
}

/// A server's claim on polling a connector.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PollLease {
    holder: String,
    until: i64,
}

/// How long one poll may take before another server may start one.
const POLL_LEASE_SECS: i64 = 15 * 60;

/// A decision a ticket made about an approval request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketDecision {
    /// The tenant.
    pub tenant_id: String,
    /// The connector.
    pub connector_id: String,
    /// The approval request.
    pub request_id: String,
    /// The mapped decision.
    pub outcome: MappedState,
    /// The narrowed grant, for `approved`.
    pub grant: Option<EffectiveGrant>,
    /// The ticket approver from the mapped field.
    pub ticket_approver: Option<String>,
    /// The approver of record.
    pub approver_of_record: String,
    /// The ticket.
    pub ticket_id: String,
    /// The ticket number.
    pub ticket_number: Option<String>,
}

/// The result of syncing one link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SyncOutcome {
    /// The link after the sync.
    pub link: TicketLink,
    /// A decision to apply, if the ticket made one.
    pub decision: Option<TicketDecision>,
}

/// Counts from one poll.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PollReport {
    /// Links read.
    pub polled: usize,
    /// Links that failed.
    pub failed: usize,
    /// Decisions found.
    pub decisions: Vec<TicketDecision>,
    /// Whether the poll was skipped because one is already running.
    pub skipped: bool,
}

/// The ITSM service shared by the routes and background jobs.
///
/// Its state is stored (ADR 0023), except the access tokens, which are
/// fetched again.
pub struct ItsmService {
    tenants: Tracked<BTreeMap<String, TenantItsm>>,
    net: OnceLock<Network>,
    ssrf: RwLock<SsrfPolicy>,
    tokens: Mutex<BTreeMap<String, CachedToken>>,
}

impl std::fmt::Debug for ItsmService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItsmService")
            .field("network", &self.net.get().is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ItsmService {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs `f` on one tenant's state, creating it first. Only configuration
/// writes create tenants. `f` never waits, so tenants hardly block each other.
fn with_tenant_mut<R>(svc: &ItsmService, tenant: &str, f: impl FnOnce(&mut TenantItsm) -> R) -> R {
    f(lock_tracked(&svc.tenants)
        .entry(tenant.to_owned())
        .or_default())
}

/// Runs `f` on an existing tenant's state; a tenant with no ITSM state
/// gives `R::default()` and is not created, so unauthenticated callers
/// cannot grow the map.
fn with_tenant<R: Default>(
    svc: &ItsmService,
    tenant: &str,
    f: impl FnOnce(&mut TenantItsm) -> R,
) -> R {
    lock_tracked(&svc.tenants)
        .get_mut(tenant)
        .map_or_else(R::default, f)
}

fn backoff(attempts: u32) -> i64 {
    let idx = usize::try_from(attempts.saturating_sub(1))
        .unwrap_or(usize::MAX)
        .min(RETRY_BACKOFF_SECS.len() - 1);
    RETRY_BACKOFF_SECS[idx]
}

impl ItsmService {
    /// An empty service with no network.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tenants: Tracked::default(),
            net: OnceLock::new(),
            ssrf: RwLock::new(SsrfPolicy::default()),
            tokens: Mutex::new(BTreeMap::new()),
        }
    }

    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        let tenants = || Tenants {
            store: &self.tenants,
            make: Box::new(TenantItsm::default),
            loaded: |_| {},
        };
        vec![
            Part::per_tenant(
                "itsm_connector",
                tenants(),
                |t| &t.connectors,
                |t| &mut t.connectors,
            ),
            Part::per_tenant("itsm_link", tenants(), |t| &t.links, |t| &mut t.links),
            Part::per_tenant(
                "itsm_comment",
                tenants(),
                |t| &t.outbound_comments,
                |t| &mut t.outbound_comments,
            ),
            Part::per_tenant(
                "itsm_decision",
                tenants(),
                |t| &t.decisions,
                |t| &mut t.decisions,
            ),
            Part::per_tenant("itsm_poll", tenants(), |t| &t.leases, |t| &mut t.leases),
            Part::per_tenant(
                "itsm_callback",
                tenants(),
                |t| &t.seen_inbound,
                |t| &mut t.seen_inbound,
            ),
            Part::tenant_cell(
                "itsm_settings",
                tenants(),
                |t| &t.settings,
                |t| &mut t.settings,
            ),
        ]
    }

    /// Whether [`Self::poll`] has a ticket to read or create.
    #[must_use]
    pub(crate) fn poll_due(&self, tenant: &str, connector_id: &str, now: i64) -> bool {
        let Some(conn) = self.connector(tenant, connector_id) else {
            return false;
        };
        let interval = poll_interval(&conn);
        with_tenant(self, tenant, |t| {
            t.links.values().any(|l| {
                l.connector_id == connector_id
                    && (l.is_read_due(now, interval, false) || l.is_create_due(now, false))
            })
        })
    }

    /// Lets the server doing `holder` poll a connector, unless another one is
    /// polling it. Call it in a change.
    pub(crate) fn claim_poll(
        &self,
        tenant: &str,
        connector_id: &str,
        holder: &str,
        now: i64,
    ) -> bool {
        with_tenant(self, tenant, |t| {
            if !t.connectors.contains_key(connector_id)
                || t.leases.get(connector_id).is_some_and(|l| l.until > now)
            {
                return false;
            }
            let lease = PollLease {
                holder: holder.to_owned(),
                until: now + POLL_LEASE_SECS,
            };
            t.leases.insert(connector_id.to_owned(), lease);
            true
        })
    }

    /// Ends `holder`'s claim.
    pub(crate) fn release_poll(&self, tenant: &str, connector_id: &str, holder: &str) {
        with_tenant(self, tenant, |t| {
            if t.leases
                .get(connector_id)
                .is_some_and(|l| l.holder == holder)
            {
                t.leases.remove(connector_id);
            }
        });
    }

    /// Attaches the network. Returns `false` if one was attached already.
    pub fn attach_network(
        &self,
        transport: Arc<dyn HttpTransport>,
        resolver: Arc<dyn Resolver>,
        secrets: Arc<dyn SecretResolver>,
        mtls: Option<Arc<dyn MtlsTransportFactory>>,
    ) -> bool {
        self.net
            .set(Network {
                transport,
                resolver,
                secrets,
                mtls,
            })
            .is_ok()
    }

    /// Whether a network is attached.
    #[must_use]
    pub fn can_send(&self) -> bool {
        self.net.get().is_some()
    }

    /// Replaces the destination policy.
    pub fn set_ssrf_policy(&self, policy: SsrfPolicy) {
        *self.ssrf.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }

    /// The destination policy.
    #[must_use]
    pub fn ssrf_policy(&self) -> SsrfPolicy {
        self.ssrf
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    // ------------------------------------------------------------ connectors

    /// Validates `def` without storing it.
    ///
    /// # Errors
    ///
    /// [`ItsmError::Invalid`] with every issue.
    pub fn validate(&self, def: &ItsmConnector) -> Result<CompiledConnector, ItsmError> {
        def.compile(&self.ssrf_policy()).map_err(ItsmError::Invalid)
    }

    /// Adds a connector.
    ///
    /// # Errors
    ///
    /// [`ItsmError::Invalid`], [`ItsmError::Conflict`] or
    /// [`ItsmError::LimitReached`].
    pub fn create_connector(&self, tenant: &str, def: ItsmConnector) -> Result<(), ItsmError> {
        let compiled = self.validate(&def)?;
        with_tenant_mut(self, tenant, |t| {
            if t.connectors.contains_key(&def.id) {
                return Err(ItsmError::Conflict(def.id.clone()));
            }
            if t.connectors.len() >= MAX_CONNECTORS_PER_TENANT {
                return Err(ItsmError::LimitReached(format!(
                    "a tenant may have at most {MAX_CONNECTORS_PER_TENANT} connectors"
                )));
            }
            t.connectors.insert(def.id.clone(), compiled);
            Ok(())
        })
    }

    /// Replaces a connector. Its id cannot change.
    ///
    /// # Errors
    ///
    /// [`ItsmError::NotFound`] or [`ItsmError::Invalid`].
    pub fn replace_connector(
        &self,
        tenant: &str,
        id: &str,
        def: ItsmConnector,
    ) -> Result<(), ItsmError> {
        if def.id != id {
            return Err(ItsmError::Invalid(vec![ValidationIssue {
                path: "id".to_owned(),
                message: "the id in the body must match the URL".to_owned(),
            }]));
        }
        let compiled = self.validate(&def)?;
        with_tenant_mut(self, tenant, |t| match t.connectors.get_mut(id) {
            Some(slot) => {
                *slot = compiled;
                Ok(())
            }
            None => Err(ItsmError::NotFound(format!("connector `{id}`"))),
        })?;
        self.forget_token(tenant, id);
        Ok(())
    }

    /// Deletes a connector. Its links are kept for the record.
    ///
    /// # Errors
    ///
    /// [`ItsmError::NotFound`].
    pub fn delete_connector(&self, tenant: &str, id: &str) -> Result<(), ItsmError> {
        with_tenant_mut(self, tenant, |t| {
            t.connectors
                .remove(id)
                .map(|_| ())
                .ok_or_else(|| ItsmError::NotFound(format!("connector `{id}`")))
        })?;
        self.forget_token(tenant, id);
        Ok(())
    }

    /// One connector.
    #[must_use]
    pub fn connector(&self, tenant: &str, id: &str) -> Option<CompiledConnector> {
        with_tenant(self, tenant, |t| t.connectors.get(id).cloned())
    }

    /// Every connector, by id.
    #[must_use]
    pub fn connectors(&self, tenant: &str) -> Vec<CompiledConnector> {
        with_tenant(self, tenant, |t| t.connectors.values().cloned().collect())
    }

    /// The tenant's ticket settings.
    #[must_use]
    pub fn settings(&self, tenant: &str) -> ItsmSettings {
        with_tenant(self, tenant, |t| ItsmSettings::clone(&t.settings))
    }

    /// Replaces the tenant's ticket settings.
    ///
    /// # Errors
    ///
    /// [`ItsmError::Invalid`] when they do not validate.
    pub fn set_settings(&self, tenant: &str, settings: ItsmSettings) -> Result<(), ItsmError> {
        settings.validate().map_err(|message| {
            ItsmError::Invalid(vec![ValidationIssue {
                path: "settings".to_owned(),
                message,
            }])
        })?;
        with_tenant_mut(self, tenant, |t| *t.settings = settings);
        Ok(())
    }

    /// The tenants with ITSM state.
    #[must_use]
    pub fn tenant_ids(&self) -> Vec<String> {
        lock_tracked(&self.tenants).keys().cloned().collect()
    }

    // ----------------------------------------------------------------- links

    /// The link for an object on a connector.
    #[must_use]
    pub fn link(
        &self,
        tenant: &str,
        connector_id: &str,
        kind: ObjectKind,
        object_id: &str,
    ) -> Option<TicketLink> {
        with_tenant(self, tenant, |t| {
            t.links
                .get(&link_key(connector_id, kind, object_id))
                .cloned()
        })
    }

    /// Every link for an object, across connectors.
    #[must_use]
    pub fn links_for(&self, tenant: &str, kind: ObjectKind, object_id: &str) -> Vec<TicketLink> {
        with_tenant(self, tenant, |t| {
            t.links
                .values()
                .filter(|l| l.object_kind == kind && l.object_id == object_id)
                .cloned()
                .collect()
        })
    }

    /// Every link, optionally only those with a sync error.
    #[must_use]
    pub fn links(&self, tenant: &str, failed_only: bool) -> Vec<TicketLink> {
        with_tenant(self, tenant, |t| {
            t.links
                .values()
                .filter(|l| !failed_only || l.sync_error.is_some())
                .cloned()
                .collect()
        })
    }

    /// Queues a Palisade note for posting to the object's tickets on
    /// connectors with comment sync on. Posting the same `note_id` twice
    /// has no effect.
    pub fn add_local_comment(
        &self,
        tenant: &str,
        kind: ObjectKind,
        object_id: &str,
        note_id: &str,
        text: &str,
    ) {
        with_tenant(self, tenant, |t| {
            let keys: Vec<String> = t
                .links
                .iter()
                .filter(|(_, l)| {
                    l.object_kind == kind
                        && l.object_id == object_id
                        && !l.synced_local_comments.contains(note_id)
                        && t.connectors
                            .get(&l.connector_id)
                            .is_some_and(|c| c.definition().comment_sync)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                let q = t.outbound_comments.or_default(k);
                if !q.iter().any(|(id, _)| id == note_id) {
                    q.push((note_id.to_owned(), text.chars().take(4_000).collect()));
                }
            }
        });
    }

    /// Takes the ticket decisions found since the last call.
    pub fn take_decisions(&self, tenant: &str) -> Vec<TicketDecision> {
        with_tenant(self, tenant, |t| {
            let keys: Vec<String> = t.decisions.keys().cloned().collect();
            keys.iter().filter_map(|k| t.decisions.remove(k)).collect()
        })
    }

    /// Whether decisions wait to be applied.
    #[must_use]
    pub(crate) fn has_decisions(&self, tenant: &str) -> bool {
        with_tenant(self, tenant, |t| !t.decisions.is_empty())
    }

    /// Records that a decision was applied to the approval (or refused for
    /// good by the approval workflow, with `error`).
    pub fn mark_decision_applied(
        &self,
        tenant: &str,
        connector_id: &str,
        request_id: &str,
        error: Option<String>,
        now: i64,
    ) {
        with_tenant(self, tenant, |t| {
            if let Some(l) =
                t.links
                    .get_mut(&link_key(connector_id, ObjectKind::Approval, request_id))
            {
                if let Some(e) = error {
                    l.decision_blocked = Some(e);
                }
                l.decision_refused = None;
                l.updated_at = now;
            }
        });
    }

    /// Takes back a decision that was refused for a reason that can be
    /// repaired, so a later poll reads the ticket and decides again. The wait
    /// grows while the reason stays the same; a forced poll does not wait.
    ///
    /// Returns whether this refusal is a new one, which is worth recording.
    pub(crate) fn refuse_decision(
        &self,
        tenant: &str,
        d: &TicketDecision,
        reason: &str,
        now: i64,
    ) -> bool {
        with_tenant(self, tenant, |t| {
            let key = link_key(&d.connector_id, ObjectKind::Approval, &d.request_id);
            let Some(l) = t.links.get_mut(&key) else {
                return true;
            };
            let refused_before = l
                .decision_refused
                .as_ref()
                .filter(|r| r.outcome == d.outcome && r.reason == reason)
                .map_or(0, |r| r.attempts);
            let attempts = refused_before.saturating_add(1);
            l.decision_refused = Some(RefusedDecision {
                outcome: d.outcome,
                reason: reason.to_owned(),
                attempts,
            });
            l.decision_blocked = Some(reason.to_owned());
            l.decision_applied = None;
            l.effective_grant = None;
            l.approver_of_record = None;
            l.status = LinkStatus::Open;
            l.next_retry_at = Some(now.saturating_add(backoff(attempts)));
            l.updated_at = now;
            refused_before == 0
        })
    }

    fn forget_token(&self, tenant: &str, connector_id: &str) {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&format!("{tenant}\u{1f}{connector_id}"));
    }

    // -------------------------------------------------------------- triggers

    /// Handles a trigger for every enabled connector that subscribes to
    /// it. Returns the resulting links; failures are recorded on them.
    pub async fn on_trigger(
        &self,
        tenant: &str,
        trigger: TriggerKind,
        ctx: &TicketContext,
        now: i64,
    ) -> Vec<Result<TicketLink, ItsmError>> {
        let ids: Vec<String> = self
            .connectors(tenant)
            .into_iter()
            .filter(|c| c.definition().enabled && c.definition().triggers.contains(&trigger))
            .map(|c| c.definition().id.clone())
            .collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(self.dispatch(tenant, &id, trigger, ctx, now).await);
        }
        out
    }

    /// Handles one trigger on one connector: creates the object's ticket if
    /// it has none, otherwise (for update triggers) updates it.
    ///
    /// # Errors
    ///
    /// [`ItsmError`]; network failures are also recorded on the link.
    pub async fn dispatch(
        &self,
        tenant: &str,
        connector_id: &str,
        trigger: TriggerKind,
        ctx: &TicketContext,
        now: i64,
    ) -> Result<TicketLink, ItsmError> {
        let conn = self
            .connector(tenant, connector_id)
            .ok_or_else(|| ItsmError::NotFound(format!("connector `{connector_id}`")))?;
        let kind = ObjectKind::for_trigger(trigger);
        let existing = self.link(tenant, connector_id, kind, &ctx.object_id);
        let link = match existing {
            Some(l) if l.external_id.is_some() => l,
            _ => self.ensure_ticket(tenant, &conn, trigger, ctx, now).await?,
        };
        if trigger.is_update() {
            return self
                .update_ticket(tenant, &conn, trigger, ctx, link, now)
                .await;
        }
        Ok(link)
    }

    /// Creates the object's ticket exactly once. A link is reserved first;
    /// when a previous create's outcome is unknown, the ticket is searched
    /// for by correlation id before a create is sent again, and every
    /// create carries the same idempotency key.
    async fn ensure_ticket(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        trigger: TriggerKind,
        ctx: &TicketContext,
        now: i64,
    ) -> Result<TicketLink, ItsmError> {
        let def = conn.definition();
        let kind = ObjectKind::for_trigger(trigger);
        let key = link_key(&def.id, kind, &ctx.object_id);
        let correlation = correlation_id(tenant, &def.id, kind, &ctx.object_id);
        let reserved = with_tenant_mut(self, tenant, |t| {
            if let Some(l) = t.links.get(&key) {
                return Ok(l.clone());
            }
            if t.links.len() >= MAX_LINKS_PER_TENANT {
                return Err(ItsmError::LimitReached(format!(
                    "a tenant may have at most {MAX_LINKS_PER_TENANT} ticket links"
                )));
            }
            let link = TicketLink {
                tenant_id: tenant.to_owned(),
                connector_id: def.id.clone(),
                object_kind: kind,
                object_id: ctx.object_id.clone(),
                idempotency_key: correlation.clone(),
                correlation_id: correlation.clone(),
                external_id: None,
                number: None,
                url: None,
                state: None,
                mapped_state: MappedState::Pending,
                status: LinkStatus::Creating,
                create_attempts: 0,
                requested: GrantBounds {
                    scope: ctx.requested.scope,
                    duration_secs: ctx.requested.duration_secs,
                },
                effective_grant: None,
                ticket_approver: None,
                approver_of_record: None,
                decision_applied: None,
                decision_blocked: None,
                decision_refused: None,
                sync_error: None,
                sync_attempts: 0,
                next_retry_at: None,
                last_polled_at: None,
                synced_ticket_comments: BTreeSet::new(),
                synced_local_comments: BTreeSet::new(),
                posted_comment_digests: BTreeSet::new(),
                imported_comments: Vec::new(),
                create_context: Some(Box::new(ctx.clone())),
                created_at: now,
                updated_at: now,
            };
            t.links.insert(key.clone(), link.clone());
            Ok(link)
        })?;
        if reserved.external_id.is_some() {
            return Ok(reserved);
        }
        let mut ctx = ctx.clone();
        ctx.correlation_id.clone_from(&reserved.correlation_id);
        ctx.idempotency_key.clone_from(&reserved.idempotency_key);

        // A previous create may have reached the tool. Look before sending
        // another one when the tool cannot deduplicate by itself.
        if reserved.create_attempts > 0
            && def.idempotency_header.is_none()
            && conn.request(Operation::Search).is_some()
        {
            match self.search(tenant, conn, trigger, &ctx, now).await {
                Ok(Some(found)) => return self.record_created(tenant, &key, &found, now),
                Ok(None) => {}
                Err(e) => {
                    self.record_failure(tenant, &key, &e, now);
                    return Err(e);
                }
            }
        }

        with_tenant(self, tenant, |t| {
            if let Some(l) = t.links.get_mut(&key) {
                l.create_attempts = l.create_attempts.saturating_add(1);
            }
        });
        let result = self
            .send(tenant, conn, Operation::Create, trigger, &ctx, now)
            .await;
        match result {
            Ok(body) => {
                let snap = conn.extract(&body);
                if snap.id.is_none() {
                    let e = ItsmError::Remote {
                        message: format!(
                            "the create response has no ticket id at `{}`",
                            def.response.id.as_str()
                        ),
                        retryable: false,
                    };
                    self.record_failure(tenant, &key, &e, now);
                    return Err(e);
                }
                self.record_created(tenant, &key, &snap, now)
            }
            Err(e) => {
                self.record_failure(tenant, &key, &e, now);
                Err(e)
            }
        }
    }

    async fn search(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        trigger: TriggerKind,
        ctx: &TicketContext,
        now: i64,
    ) -> Result<Option<TicketSnapshot>, ItsmError> {
        let body = self
            .send(tenant, conn, Operation::Search, trigger, ctx, now)
            .await?;
        let Some(id) = conn.extract_search_id(&body) else {
            return Ok(None);
        };
        // Read it to learn the number, URL and state.
        let mut c = ctx.clone();
        c.ticket.id = Some(id.clone());
        let mut snap = match self
            .send(tenant, conn, Operation::Get, trigger, &c, now)
            .await
        {
            Ok(body) => conn.extract(&body),
            Err(_) => TicketSnapshot::default(),
        };
        snap.id.get_or_insert(id);
        Ok(Some(snap))
    }

    fn record_created(
        &self,
        tenant: &str,
        key: &str,
        snap: &TicketSnapshot,
        now: i64,
    ) -> Result<TicketLink, ItsmError> {
        with_tenant(self, tenant, |t| {
            let l = t.links.get_mut(key)?;
            l.external_id.clone_from(&snap.id);
            l.number = snap.number.clone().or_else(|| l.number.take());
            l.url = snap.url.clone().or_else(|| l.url.take());
            if snap.state.is_some() {
                l.state.clone_from(&snap.state);
            }
            l.mapped_state = snap.mapped_state.unwrap_or(MappedState::Pending);
            l.status = LinkStatus::Open;
            l.sync_error = None;
            l.sync_attempts = 0;
            l.next_retry_at = None;
            l.updated_at = now;
            Some(l.clone())
        })
        .ok_or_else(|| ItsmError::NotFound("ticket link".to_owned()))
    }

    fn record_failure(&self, tenant: &str, key: &str, e: &ItsmError, now: i64) {
        with_tenant(self, tenant, |t| {
            if let Some(l) = t.links.get_mut(key) {
                l.sync_attempts = l.sync_attempts.saturating_add(1);
                l.sync_error = Some(e.to_string());
                l.next_retry_at = (e.is_retryable() && l.sync_attempts < MAX_SYNC_ATTEMPTS)
                    .then(|| now + backoff(l.sync_attempts));
                l.updated_at = now;
            }
        });
    }

    async fn update_ticket(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        trigger: TriggerKind,
        ctx: &TicketContext,
        link: TicketLink,
        now: i64,
    ) -> Result<TicketLink, ItsmError> {
        let key = link_key(&link.connector_id, link.object_kind, &link.object_id);
        let mut c = ctx.clone();
        c.ticket.id.clone_from(&link.external_id);
        c.ticket.number.clone_from(&link.number);
        c.ticket.url.clone_from(&link.url);
        c.correlation_id.clone_from(&link.correlation_id);
        c.idempotency_key.clone_from(&link.idempotency_key);
        match self
            .send(tenant, conn, Operation::Update, trigger, &c, now)
            .await
        {
            Ok(_) => Ok(with_tenant(self, tenant, |t| {
                let l = t.links.get_mut(&key)?;
                l.sync_error = None;
                l.sync_attempts = 0;
                l.next_retry_at = None;
                l.updated_at = now;
                Some(l.clone())
            })
            .unwrap_or(link)),
            Err(e) => {
                self.record_failure(tenant, &key, &e, now);
                Err(e)
            }
        }
    }

    // --------------------------------------------------------------- polling

    /// Reads every open ticket on `connector_id` that is due (never polled
    /// within the poll interval, and not waiting for a retry) and records
    /// what changed. Only one poll per connector runs at a time.
    ///
    /// # Errors
    ///
    /// [`ItsmError::NotFound`] for an unknown connector.
    pub async fn poll(
        &self,
        tenant: &str,
        connector_id: &str,
        now: i64,
        force: bool,
    ) -> Result<PollReport, ItsmError> {
        let conn = self
            .connector(tenant, connector_id)
            .ok_or_else(|| ItsmError::NotFound(format!("connector `{connector_id}`")))?;
        let interval = poll_interval(&conn);
        let started = with_tenant(self, tenant, |t| t.polling.insert(connector_id.to_owned()));
        // Released on every exit, including when the caller drops the future.
        let _guard = started.then(|| PollGuard {
            svc: self,
            tenant,
            connector_id,
        });
        if !started {
            return Ok(PollReport {
                skipped: true,
                ..PollReport::default()
            });
        }
        let due: Vec<TicketLink> = with_tenant(self, tenant, |t| {
            t.links
                .values()
                .filter(|l| l.connector_id == connector_id && l.is_read_due(now, interval, force))
                .cloned()
                .collect()
        });
        let mut report = PollReport::default();
        for link in due {
            report.polled += 1;
            match self.sync_link(tenant, &conn, link, None, now).await {
                Ok(SyncOutcome {
                    decision: Some(d), ..
                }) => report.decisions.push(d),
                Ok(_) => {}
                Err(_) => report.failed += 1,
            }
        }
        // Creates whose outcome is unknown are retried here too.
        let pending: Vec<TicketLink> = with_tenant(self, tenant, |t| {
            t.links
                .values()
                .filter(|l| l.connector_id == connector_id && l.is_create_due(now, force))
                .cloned()
                .collect()
        });
        for link in pending {
            let ctx = link
                .create_context
                .as_deref()
                .cloned()
                .unwrap_or_else(|| TicketContext {
                    object_kind: link.object_kind.as_str().to_owned(),
                    object_id: link.object_id.clone(),
                    ..TicketContext::default()
                });
            let trigger = match link.object_kind {
                ObjectKind::Approval => TriggerKind::ApprovalCreated,
                ObjectKind::Alert => TriggerKind::AlertCreated,
                ObjectKind::Incident => TriggerKind::IncidentCreated,
                ObjectKind::MaintenanceWindow => TriggerKind::MaintenanceWindowOpened,
                ObjectKind::OtpWindow => TriggerKind::OtpWindowOpened,
                ObjectKind::Exception => TriggerKind::ExceptionExpiring,
            };
            report.polled += 1;
            if self
                .ensure_ticket(tenant, &conn, trigger, &ctx, now)
                .await
                .is_err()
            {
                report.failed += 1;
            }
        }
        Ok(report)
    }

    /// Reads one link's ticket (unless `known` already says what it is)
    /// and records state, comments and any decision.
    ///
    /// # Errors
    ///
    /// [`ItsmError`]; failures are also recorded on the link.
    pub async fn sync_link(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        link: TicketLink,
        known: Option<TicketSnapshot>,
        now: i64,
    ) -> Result<SyncOutcome, ItsmError> {
        let key = link_key(&link.connector_id, link.object_kind, &link.object_id);
        let def = conn.definition();
        let mut ctx = TicketContext {
            object_kind: link.object_kind.as_str().to_owned(),
            object_id: link.object_id.clone(),
            correlation_id: link.correlation_id.clone(),
            idempotency_key: link.idempotency_key.clone(),
            ..TicketContext::default()
        };
        ctx.ticket.id.clone_from(&link.external_id);
        ctx.ticket.number.clone_from(&link.number);
        let snap = match known {
            Some(s) => s,
            None => match self
                .send(
                    tenant,
                    conn,
                    Operation::Get,
                    TriggerKind::ApprovalCreated,
                    &ctx,
                    now,
                )
                .await
            {
                Ok(body) => conn.extract(&body),
                Err(e) => {
                    self.record_failure(tenant, &key, &e, now);
                    return Err(e);
                }
            },
        };

        // Post queued Palisade notes before importing ticket comments.
        if def.comment_sync {
            let queued = with_tenant(self, tenant, |t| {
                t.outbound_comments.get(&key).cloned().unwrap_or_default()
            });
            for (note_id, text) in queued {
                let digest = comment_digest(&text);
                let mut c = ctx.clone();
                c.comment = Some(text);
                match self
                    .send(
                        tenant,
                        conn,
                        Operation::Comment,
                        TriggerKind::ApprovalCreated,
                        &c,
                        now,
                    )
                    .await
                {
                    Ok(_) => with_tenant(self, tenant, |t| {
                        let left = t.outbound_comments.get_mut(&key).map(|q| {
                            q.retain(|(id, _)| id != &note_id);
                            q.len()
                        });
                        if left == Some(0) {
                            t.outbound_comments.remove(&key);
                        }
                        if let Some(l) = t.links.get_mut(&key) {
                            l.synced_local_comments.insert(note_id.clone());
                            l.posted_comment_digests.insert(digest.clone());
                        }
                    }),
                    Err(e) => {
                        self.record_failure(tenant, &key, &e, now);
                        return Err(e);
                    }
                }
            }
        }

        let outcome = with_tenant(self, tenant, |t| {
            let l = t.links.get_mut(&key)?;
            l.last_polled_at = Some(now);
            l.updated_at = now;
            l.sync_error = None;
            l.sync_attempts = 0;
            l.next_retry_at = None;
            if let Some(n) = &snap.number {
                l.number = Some(n.clone());
            }
            if let Some(u) = &snap.url {
                l.url = Some(u.clone());
            }
            if snap.state.is_some() {
                l.state.clone_from(&snap.state);
            }
            let mapped = snap
                .state
                .as_deref()
                .map_or(l.mapped_state, |s| conn.map_state(s));
            l.mapped_state = mapped;
            if def.field_map.approver.is_some() || snap.approver.is_some() {
                l.ticket_approver.clone_from(&snap.approver);
            }
            if def.comment_sync {
                for (id, text) in &snap.comments {
                    // Skip echoes of notes Palisade posted itself.
                    let echo = l.posted_comment_digests.contains(&comment_digest(text));
                    if l.synced_ticket_comments.insert(id.clone()) && !echo {
                        l.imported_comments.push((id.clone(), text.clone()));
                    }
                }
            }
            let decision = decide(def, conn.cutoff_secs(), l, &snap);
            if mapped.is_final()
                && (l.object_kind != ObjectKind::Approval || !def.ticket_driven_approvals)
            {
                l.status = LinkStatus::Closed;
            }
            if let Some(d) = &decision {
                l.decision_applied = Some(d.outcome);
                l.effective_grant = d.grant;
                l.approver_of_record = Some(d.approver_of_record.clone());
                l.status = LinkStatus::Closed;
                t.decisions.insert(key.clone(), d.clone());
            }
            Some(SyncOutcome {
                link: l.clone(),
                decision,
            })
        });
        outcome.ok_or_else(|| ItsmError::NotFound("ticket link".to_owned()))
    }

    // --------------------------------------------------------------- inbound

    /// Verifies and applies a signed callback for `connector_id`.
    ///
    /// # Errors
    ///
    /// [`ItsmError::Signature`] when verification fails,
    /// [`ItsmError::Unsupported`] when the connector takes no callbacks,
    /// and [`ItsmError::NotFound`] when no link has the ticket.
    pub async fn inbound(
        &self,
        tenant: &str,
        connector_id: &str,
        headers: &[(String, String)],
        body: &[u8],
        now: i64,
    ) -> Result<SyncOutcome, ItsmError> {
        let conn = self
            .connector(tenant, connector_id)
            .ok_or_else(|| ItsmError::NotFound(format!("connector `{connector_id}`")))?;
        let def = conn.definition();
        let Some(cfg) = def.webhook_inbound.as_ref() else {
            return Err(ItsmError::Unsupported(
                "this connector does not accept callbacks".to_owned(),
            ));
        };
        let net = self.net.get().ok_or(ItsmError::Unavailable)?;
        let secret = net
            .secrets
            .resolve_for_tenant(tenant, &SecretRef::new(cfg.secret_ref.clone()))
            .map_err(|_| ItsmError::Signature("the signing secret is unavailable".to_owned()))?;
        let header = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let sig = header(&cfg.signature_header)
            .ok_or_else(|| ItsmError::Signature("missing signature header".to_owned()))?;
        let replay_key = match cfg.scheme {
            SignatureScheme::PalisadeV1 => {
                let id = header(crate::webhooks::signer::ID_HEADER)
                    .ok_or_else(|| ItsmError::Signature("missing callback id header".to_owned()))?;
                crate::webhooks::signer::verify(
                    sig,
                    id,
                    body,
                    &[secret.expose().as_bytes()],
                    now,
                    cfg.tolerance_secs,
                )
                .map_err(|e| ItsmError::Signature(e.to_string()))?;
                format!("id:{id}")
            }
            SignatureScheme::HexBody => {
                verify_hex_body(sig, body, secret.expose().as_bytes())?;
                format!("body:{}", hex(&Sha256::digest(body)))
            }
        };
        drop(secret);
        // Replay protection: each callback (or body) is accepted once per
        // window.
        let fresh = with_tenant(self, tenant, |t| {
            let horizon = now - cfg.tolerance_secs.max(DEFAULT_REPLAY_FLOOR);
            t.seen_inbound.retain(|_, at| *at >= horizon);
            let k = format!("{connector_id}\u{1f}{}", key_text(&replay_key));
            if t.seen_inbound.contains_key(&k) || t.seen_inbound.len() >= MAX_SEEN_INBOUND {
                return false;
            }
            t.seen_inbound.insert(k, now);
            true
        });
        if !fresh {
            return Err(ItsmError::Signature("callback already received".to_owned()));
        }
        let payload: Value = serde_json::from_slice(body)
            .map_err(|_| ItsmError::Signature("the body is not JSON".to_owned()))?;
        let ticket_id = cfg.ticket_id.select_text(&payload).ok_or_else(|| {
            ItsmError::NotFound(format!("no ticket id at `{}`", cfg.ticket_id.as_str()))
        })?;
        let link = with_tenant(self, tenant, |t| {
            t.links
                .values()
                .find(|l| {
                    l.connector_id == connector_id && l.external_id.as_deref() == Some(&ticket_id)
                })
                .cloned()
        })
        .ok_or_else(|| ItsmError::NotFound(format!("no link for ticket `{ticket_id}`")))?;
        // The callback is only a hint: the authoritative state, approver,
        // duration and scope are read from the ticket itself unless the
        // callback carries the state and no decision fields are mapped.
        let known = match cfg.state.as_ref().and_then(|p| p.select_text(&payload)) {
            Some(state) if !needs_full_read(def) => Some(TicketSnapshot {
                id: Some(ticket_id),
                mapped_state: Some(conn.map_state(&state)),
                state: Some(state),
                ..TicketSnapshot::default()
            }),
            _ => None,
        };
        self.sync_link(tenant, &conn, link, known, now).await
    }

    // ------------------------------------------------------------ references

    /// Reads a ticket by reference (id or number) for validation.
    ///
    /// # Errors
    ///
    /// [`ItsmError`]; a `404` is `Ok(None)`.
    pub async fn lookup_reference(
        &self,
        tenant: &str,
        connector_id: &str,
        reference: &str,
        now: i64,
    ) -> Result<Option<TicketSnapshot>, ItsmError> {
        let conn = self
            .connector(tenant, connector_id)
            .ok_or_else(|| ItsmError::NotFound(format!("connector `{connector_id}`")))?;
        let mut ctx = TicketContext::default();
        ctx.ticket.id = Some(reference.to_owned());
        ctx.ticket.number = Some(reference.to_owned());
        match self
            .send(
                tenant,
                &conn,
                Operation::Get,
                TriggerKind::ApprovalCreated,
                &ctx,
                now,
            )
            .await
        {
            Ok(body) => Ok(Some(conn.extract(&body))),
            Err(ItsmError::TicketNotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------- transport

    async fn send(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        op: Operation,
        trigger: TriggerKind,
        ctx: &TicketContext,
        now: i64,
    ) -> Result<Value, ItsmError> {
        let def = conn.definition();
        let tpl = conn.request(op).ok_or_else(|| {
            ItsmError::Unsupported(format!("the connector defines no `{op:?}` request"))
        })?;
        let occurred =
            jiff::Timestamp::from_second(now).map_or_else(|_| now.to_string(), |t| t.to_string());
        let env = envelope(tenant, trigger, ctx, &occurred, 1);
        let rendered = tpl
            .render(&def.base_url, &env)
            .map_err(|e| ItsmError::Remote {
                message: e.to_string(),
                retryable: false,
            })?;
        let net = self.net.get().ok_or(ItsmError::Unavailable)?;
        let mut headers = rendered.headers.clone();
        if op == Operation::Create
            && let Some(h) = &def.idempotency_header
        {
            headers.push((h.clone(), ctx.idempotency_key.clone()));
        }
        let transport = self.authorise(tenant, conn, net, &mut headers, now).await?;
        let resp = self
            .exchange(
                net,
                transport.as_ref(),
                &rendered,
                headers,
                def.timeout_secs,
            )
            .await?;
        match resp.status {
            200..=299 => {}
            404 if matches!(op, Operation::Get | Operation::Search) => {
                return Err(ItsmError::TicketNotFound);
            }
            401 | 403 => {
                // A stale cached token is the usual cause; fetch a new one
                // next time.
                self.forget_token(tenant, &def.id);
                return Err(ItsmError::Remote {
                    message: format!("{op:?} answered {}", resp.status),
                    retryable: true,
                });
            }
            s => {
                return Err(ItsmError::Remote {
                    message: format!("{op:?} answered {s}"),
                    retryable: matches!(s, 408 | 425 | 429 | 500..=599),
                });
            }
        }
        if resp.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&resp.body).map_err(|_| ItsmError::Remote {
            message: format!("{op:?} response is not JSON"),
            retryable: false,
        })
    }

    async fn exchange(
        &self,
        net: &Network,
        transport: &dyn HttpTransport,
        req: &RenderedRequest,
        headers: Vec<(String, String)>,
        timeout_secs: u64,
    ) -> Result<HttpResponse, ItsmError> {
        let (url, target) = self.check(net, &req.url).await?;
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map_or_else(|| "application/json".to_owned(), |(_, v)| v.clone());
        let headers: Vec<(String, String)> = headers
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type"))
            .chain(std::iter::once((
                "Accept".to_owned(),
                "application/json".to_owned(),
            )))
            .collect();
        let method = hyper::Method::from_bytes(req.method.as_str().as_bytes())
            .map_err(|_| ItsmError::Unsupported("method".to_owned()))?;
        let fut = transport.send(HttpRequest {
            method,
            url,
            target,
            headers,
            content_type,
            body: req.body.clone().unwrap_or_default().into_bytes(),
        });
        let timeout = std::time::Duration::from_secs(timeout_secs.max(1));
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(remote(&e)),
            Err(_) => Err(ItsmError::Remote {
                message: "the request timed out".to_owned(),
                retryable: true,
            }),
        }
    }

    async fn check(
        &self,
        net: &Network,
        raw: &str,
    ) -> Result<(ParsedUrl, CheckedTarget), ItsmError> {
        let policy = self.ssrf_policy();
        policy
            .check(raw, false, net.resolver.as_ref())
            .await
            .map_err(|e| ItsmError::Remote {
                message: e.message,
                retryable: e.retryable,
            })
    }

    fn secret(&self, tenant: &str, net: &Network, name: &str) -> Result<Secret<String>, ItsmError> {
        net.secrets
            .resolve_for_tenant(tenant, &SecretRef::new(name))
            .map_err(|e| ItsmError::Remote {
                message: e.to_string(),
                retryable: false,
            })
    }

    /// Adds authentication to `headers` and returns the transport to use.
    async fn authorise(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        net: &Network,
        headers: &mut Vec<(String, String)>,
        now: i64,
    ) -> Result<Arc<dyn HttpTransport>, ItsmError> {
        use super::connector::ConnectorAuth as A;
        let def = conn.definition();
        match &def.auth {
            A::Basic {
                username,
                password_ref,
            } => {
                let pw = self.secret(tenant, net, password_ref)?;
                let raw = Secret::new(format!("{username}:{}", pw.expose()));
                headers.push((
                    "Authorization".to_owned(),
                    format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode(raw.expose())
                    ),
                ));
            }
            A::Bearer { token_ref } => {
                let tok = self.secret(tenant, net, token_ref)?;
                headers.push((
                    "Authorization".to_owned(),
                    format!("Bearer {}", tok.expose()),
                ));
            }
            A::ApiKeyHeader {
                header,
                key_ref,
                prefix,
            } => {
                let key = self.secret(tenant, net, key_ref)?;
                headers.push((
                    header.clone(),
                    format!("{}{}", prefix.as_deref().unwrap_or_default(), key.expose()),
                ));
            }
            A::Oauth2Cc { .. } | A::Oauth2AuthCode { .. } => {
                let tok = self.access_token(tenant, conn, net, now).await?;
                headers.push((
                    "Authorization".to_owned(),
                    format!("Bearer {}", tok.expose()),
                ));
            }
            A::Mtls {
                cert_ref,
                private_key_ref,
            } => {
                let factory = net.mtls.as_ref().ok_or_else(|| {
                    ItsmError::Unsupported("mutual TLS is not available".to_owned())
                })?;
                let cert = self.secret(tenant, net, cert_ref)?;
                let key = self.secret(tenant, net, private_key_ref)?;
                return factory
                    .build(cert.expose(), key.expose())
                    .map_err(|message| ItsmError::Remote {
                        message,
                        retryable: false,
                    });
            }
        }
        Ok(Arc::clone(&net.transport))
    }

    async fn access_token(
        &self,
        tenant: &str,
        conn: &CompiledConnector,
        net: &Network,
        now: i64,
    ) -> Result<Arc<Secret<String>>, ItsmError> {
        use super::connector::ConnectorAuth as A;
        let def = conn.definition();
        let cache_key = format!("{tenant}\u{1f}{}", def.id);
        if let Some(t) = self
            .tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cache_key)
            .filter(|t| t.expires_at > now)
        {
            return Ok(Arc::clone(&t.value));
        }
        let (token_url, client_id, secret_ref, scope, refresh_ref) = match &def.auth {
            A::Oauth2Cc {
                token_url,
                client_id,
                client_secret_ref,
                scope,
            } => (token_url, client_id, client_secret_ref, scope, None),
            A::Oauth2AuthCode {
                token_url,
                client_id,
                client_secret_ref,
                refresh_token_ref,
                scope,
                ..
            } => (
                token_url,
                client_id,
                client_secret_ref,
                scope,
                Some(refresh_token_ref),
            ),
            _ => return Err(ItsmError::Unsupported("not an OAuth connector".to_owned())),
        };
        let client_secret = self.secret(tenant, net, secret_ref)?;
        let refresh = match refresh_ref {
            Some(r) => Some(self.secret(tenant, net, r)?),
            None => None,
        };
        let body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            match &refresh {
                Some(token) => {
                    form.append_pair("grant_type", "refresh_token");
                    form.append_pair("refresh_token", token.expose());
                }
                None => {
                    form.append_pair("grant_type", "client_credentials");
                }
            }
            if let Some(s) = scope {
                form.append_pair("scope", s);
            }
            Secret::new(form.finish())
        };
        drop(refresh);
        let basic = Secret::new(format!(
            "{}:{}",
            form_urlencoded::byte_serialize(client_id.as_bytes()).collect::<String>(),
            form_urlencoded::byte_serialize(client_secret.expose().as_bytes()).collect::<String>()
        ));
        let req = RenderedRequest {
            method: super::connector::HttpMethod::Post,
            url: token_url.clone(),
            headers: Vec::new(),
            body: Some(body.expose().clone()),
        };
        let headers = vec![
            (
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ),
            (
                "Authorization".to_owned(),
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(basic.expose())
                ),
            ),
        ];
        let resp = self
            .exchange(net, net.transport.as_ref(), &req, headers, def.timeout_secs)
            .await?;
        if !(200..=299).contains(&resp.status) {
            return Err(ItsmError::Remote {
                message: format!("the token endpoint answered {}", resp.status),
                retryable: resp.status >= 500 || resp.status == 429,
            });
        }
        let v: Value = serde_json::from_slice(&resp.body).map_err(|_| ItsmError::Remote {
            message: "the token response is not JSON".to_owned(),
            retryable: false,
        })?;
        let token = v
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ItsmError::Remote {
                message: "the token response has no access_token".to_owned(),
                retryable: false,
            })?;
        let ttl = v
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(300)
            .clamp(0, MAX_TOKEN_CACHE_SECS);
        let value = Arc::new(Secret::new(token.to_owned()));
        // Refresh a minute early.
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                cache_key,
                CachedToken {
                    value: Arc::clone(&value),
                    expires_at: now + (ttl - 60).max(0),
                },
            );
        Ok(value)
    }
}

fn poll_interval(conn: &CompiledConnector) -> i64 {
    i64::try_from(conn.definition().poll_interval_secs).unwrap_or(i64::MAX)
}

impl TicketLink {
    /// Whether a poll should read the ticket.
    fn is_read_due(&self, now: i64, interval: i64, force: bool) -> bool {
        self.external_id.is_some()
            && (self.status == LinkStatus::Open
                || (self.object_kind == ObjectKind::Approval
                    && self.decision_applied.is_none()
                    && self.mapped_state.is_final()))
            && (force
                || (self.next_retry_at.is_none_or(|r| r <= now)
                    && self
                        .last_polled_at
                        .is_none_or(|p| now.saturating_sub(p) >= interval)))
    }

    /// Whether a poll should try again to create the ticket.
    fn is_create_due(&self, now: i64, force: bool) -> bool {
        self.status == LinkStatus::Creating
            && (force || self.next_retry_at.is_some_and(|r| r <= now))
    }
}

/// Clears a connector's poll flag when dropped.
struct PollGuard<'a> {
    svc: &'a ItsmService,
    tenant: &'a str,
    connector_id: &'a str,
}

impl Drop for PollGuard<'_> {
    fn drop(&mut self) {
        with_tenant(self.svc, self.tenant, |t| {
            t.polling.remove(self.connector_id)
        });
    }
}

/// Replay entries are kept at least this long, in seconds.
const DEFAULT_REPLAY_FLOOR: i64 = 300;

fn needs_full_read(def: &ItsmConnector) -> bool {
    def.ticket_driven_approvals || def.comment_sync
}

fn verify_hex_body(sig: &str, body: &[u8], secret: &[u8]) -> Result<(), ItsmError> {
    let sig = sig.trim();
    let sig = sig.strip_prefix("sha256=").unwrap_or(sig);
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let want = hex(ring::hmac::sign(&key, body).as_ref());
    if palisade_proto::secrets::constant_time_eq(
        sig.to_ascii_lowercase().as_bytes(),
        want.as_bytes(),
    ) {
        Ok(())
    } else {
        Err(ItsmError::Signature("signature mismatch".to_owned()))
    }
}

/// Decides whether a ticket read settles the linked approval.
fn decide(
    def: &ItsmConnector,
    cutoff: Option<i64>,
    link: &mut TicketLink,
    snap: &TicketSnapshot,
) -> Option<TicketDecision> {
    if !def.ticket_driven_approvals
        || link.object_kind != ObjectKind::Approval
        || link.decision_applied.is_some()
    {
        return None;
    }
    let outcome = snap
        .state
        .as_deref()
        .map(|_| snap.mapped_state.unwrap_or(MappedState::Pending))
        .unwrap_or(link.mapped_state);
    if !outcome.is_final() {
        return None;
    }
    if let Some(cut) = cutoff {
        match snap.created_at_secs {
            Some(created) if created >= cut => {}
            Some(_) => {
                link.decision_blocked =
                    Some("the ticket was created before the connector cutoff".to_owned());
                return None;
            }
            None => {
                link.decision_blocked = Some(
                    "the ticket creation time is unknown, so the cutoff cannot be checked"
                        .to_owned(),
                );
                return None;
            }
        }
    }
    let ticket_approver = snap
        .approver
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_owned);
    if outcome == MappedState::Approved && ticket_approver.is_none() {
        link.decision_blocked = Some(
            "refused: ticket approver identity is missing, so separation of duties cannot be verified"
                .to_owned(),
        );
        return None;
    }
    let grant = if outcome == MappedState::Approved {
        match narrow_grant(link.requested, snap) {
            Ok(g) => Some(g),
            Err(w) => {
                link.decision_blocked = Some(format!("refused: {}", w.reason));
                return None;
            }
        }
    } else {
        None
    };
    link.decision_blocked = None;
    Some(TicketDecision {
        tenant_id: link.tenant_id.clone(),
        connector_id: link.connector_id.clone(),
        request_id: link.object_id.clone(),
        outcome,
        grant,
        ticket_approver,
        approver_of_record: def
            .representative_service_user
            .clone()
            .unwrap_or_else(|| format!("itsm:{}", def.id)),
        ticket_id: link.external_id.clone().unwrap_or_default(),
        ticket_number: link.number.clone(),
    })
}

/// Builds the decision written to a ticket on `approval_decided`.
#[must_use]
pub fn decision_context(
    outcome: &str,
    approver: Option<String>,
    expires_at: Option<String>,
    comment: Option<String>,
    grant: Option<EffectiveGrant>,
) -> Decision {
    Decision {
        outcome: outcome.to_owned(),
        approver,
        expires_at,
        comment,
        scope: grant.map(|g| g.scope),
        duration_secs: grant.and_then(|g| g.duration_secs),
    }
}

/// A JSON view of a link for the API, with the ticket evidence.
#[must_use]
pub fn link_view(l: &TicketLink) -> Value {
    json!({
        "connector_id": l.connector_id,
        "object_kind": l.object_kind,
        "object_id": l.object_id,
        "correlation_id": l.correlation_id,
        "external_id": l.external_id,
        "number": l.number,
        "url": l.url,
        "state": l.state,
        "mapped_state": l.mapped_state,
        "status": l.status,
        "create_attempts": l.create_attempts,
        "requested": l.requested,
        "effective_grant": l.effective_grant,
        "ticket_approver": l.ticket_approver,
        "approver_of_record": l.approver_of_record,
        "decision_applied": l.decision_applied,
        "decision_blocked": l.decision_blocked,
        "sync_error": l.sync_error,
        "sync_failed": l.sync_error.is_some(),
        "sync_attempts": l.sync_attempts,
        "next_retry_at": l.next_retry_at,
        "last_polled_at": l.last_polled_at,
        "imported_comments": l.imported_comments,
    })
}
