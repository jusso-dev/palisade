//! M3 Server Management Core (#126-#135, #138, #185, #202, #228, #229).
//!
//! Provides the management control plane on the `Admin` listener:
//! - [`auth`]: Argon2id local accounts, RFC 6238 TOTP MFA, recovery codes,
//!   256-bit hashed sessions, CSRF double-submit protection, lockout throttling,
//!   and unified principal resolution (session cookie OR API bearer token).
//! - [`rbac`]: Granular ~200-permission catalogue, 10 built-in roles, scoped
//!   bindings, grant-ceiling guard, separation of duties, field redaction, and
//!   permission explainer.
//! - [`audit`]: Append-only RFC 8785 canonical JSON SHA-256 hash-chained admin
//!   audit log + chain verifier.
//! - [`pql`]: Hand-written Pratt-parser Palisade Query Language compiling to
//!   both an in-memory evaluator/aggregator and injection-proof parameterised SQL.
//! - [`tenants`]: Multi-tenant hierarchy, template cloning, impersonation, and
//!   support-access dial.
//! - [`groups`]: Computer group hierarchy, ordered dynamic assignment rules
//!   with move preview, and effective policy (RSoP) summary.
//! - [`policy_lifecycle`]: Policy drafts, checkout locking with heartbeat,
//!   two-person review, immutable content-addressed revisions, semantic rule-ID
//!   diff (JSON + Markdown), forward-only rollback, recycle bin, and reusable
//!   rule groups with cycle detection.
//! - [`deploy`]: Staged rollout rings, deploy queue, deterministic canary
//!   selection, health & block-delta gates with auto-rollback, and emergency
//!   lockdown/restore.
//! - [`api`] & [`routes`]: HMAC-signed cursor pagination, ETag/If-Match
//!   concurrency, Idempotency-Key store, 207 batching, async jobs, OpenAPI 3.1,
//!   security headers, rate limiting, SSRF guard, privacy export/delete +
//!   legal holds, server health indicators, and tamper-evident event search.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, OnceLock};

use palisade_proto::events::Uuid7;
use palisade_proto::pki::{Clock, SystemClock};
use sqlx::types::Uuid;

use crate::db::{Database, DbError, TenantScope};
use crate::health::Health;
use crate::token::{MemoryTokenStore, TokenStore};

pub mod api;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod deploy;
pub mod fleet;
pub mod groups;
pub mod identity;
pub mod m2_controls;
pub mod osquery;
pub mod persist;
pub mod policy_lifecycle;
pub mod pql;
pub mod rbac;
pub mod routes;
pub mod syslog_output;
pub mod tenants;
pub mod tracked;
pub(crate) mod vault;

#[cfg(test)]
mod restart_tests;

/// Bounded tenant-scoped live update event broadcast over `/api/v1/stream` (#136).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct LiveEvent {
    /// Unique event identifier (UUIDv7).
    pub id: String,
    /// Owning tenant ID (SSE subscribers only receive events matching their acting tenant).
    pub tenant_id: String,
    /// Dotted event type (`approval.created`, `approval.updated`, `deploy.started`, etc.).
    pub event_type: String,
    /// Structured JSON payload.
    pub payload: serde_json::Value,
    /// RFC 3339 UTC timestamp.
    pub timestamp: String,
}

/// Shared state backing all M3 management core routes and CLI operations.
#[derive(Clone)]
pub struct MgmtState {
    /// Authentication, MFA, sessions, and lockout store.
    pub auth: Arc<auth::AuthStore>,
    /// RBAC roles and scoped role bindings.
    pub rbac: Arc<rbac::RbacStore>,
    /// Append-only hash-chained admin audit log.
    pub audit: Arc<audit::AuditLog>,
    /// Multi-tenant hierarchy store.
    pub tenants: Arc<tenants::TenantStore>,
    /// Computer groups, assignment rules, and computers.
    pub groups: Arc<groups::GroupStore>,
    /// Policy lifecycle, drafts, locks, reviews, revisions, and rule groups.
    pub policies: Arc<policy_lifecycle::PolicyStore>,
    /// Staged deployments, rings, and emergency lockdowns.
    pub deploy: Arc<deploy::DeployStore>,
    /// Approval queue, Challenge/Response log, and armed install sessions (#121, #123, #139-#142).
    pub approvals: Arc<approvals::ApprovalStore>,
    /// M2 server controls: override codes, maintenance windows, exceptions, updaters, branding, messages.
    pub m2_controls: Arc<m2_controls::M2ControlsStore>,
    /// Optional osquery companion store (server-side only, #370).
    pub osquery: Arc<osquery::OsqueryStore>,
    /// Ruleset governance: campaigns, attestations and settings (#211).
    pub governance: Arc<crate::governance::GovernanceStore>,
    /// Directory and identity integration: SSO, SCIM, LDAP data, role mapping (#204).
    pub identity: Arc<identity::IdentityStore>,
    /// Bounded broadcast channel for `/api/v1/stream` Server-Sent Events (#136).
    pub events_tx: tokio::sync::broadcast::Sender<LiveEvent>,
    /// Async background job queue.
    pub jobs: Arc<api::JobStore>,
    /// 24h `Idempotency-Key` store.
    pub idempotency: Arc<api::IdempotencyStore>,
    /// Legal hold store.
    pub legal_holds: Arc<api::LegalHoldStore>,
    /// Tamper-evident execution event store & saved searches.
    pub events: Arc<api::EventSearchStore>,
    /// HMAC-SHA256 pagination cursor signer.
    pub cursor_signer: api::CursorSigner,
    /// Per-IP / route-class rate limiter.
    pub rate_limiter: Arc<api::RateLimiter>,
    /// Existing admin API bearer token store (for unified principal auth).
    pub api_tokens: Arc<dyn TokenStore>,
    /// Random keys the installation makes once and every server shares, by
    /// purpose.
    pub installation_keys: Arc<tracked::Tracked<BTreeMap<String, tracked::StoredKey>>>,
    /// Muted server health indicators (`indicator_id -> reason`).
    pub muted_health: Arc<tracked::Tracked<BTreeMap<String, String>>>,
    /// Process health handle for `/api/v1/health/server` (attachable once
    /// `Server::start()` returns `running.health()`).
    pub process_health: Arc<OnceLock<Arc<Health>>>,
    /// Optional Postgres runtime database pool for persistent writes.
    pub database: Option<Database>,
    /// Keeps every store in the database (ADR 0023), once
    /// [`MgmtState::attach_persistence`] ran.
    pub(crate) persistence: Option<Arc<persist::Persistence>>,
    /// The enrolled devices, once [`MgmtState::attach_fleet`] ran.
    pub(crate) fleet: Arc<OnceLock<Arc<fleet::FleetLink>>>,
    /// Serializes emergency lockdown activation/restore across `deploy` + `groups`.
    pub lockdown_lock: Arc<Mutex<()>>,
    /// Serializes legal-hold creation and privacy deletion checks atomically.
    pub privacy_lock: Arc<Mutex<()>>,
    /// Explicitly trusted reverse-proxy CIDRs allowed to supply `X-Forwarded-For`.
    pub trusted_proxies: Arc<Vec<String>>,
    /// Root tenant ID.
    pub root_tenant_id: Uuid7,
    /// Injectable clock for deterministic time in tests.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// Outbound syslog forwarding (#198), once attached: admin audit records
    /// are forwarded as they are appended, and `/api/v1/integrations/syslog`
    /// reports on it.
    pub syslog_output: Arc<OnceLock<Arc<crate::forward::Forwarder>>>,
    /// Assessor evidence packs and manual attestations (#216).
    pub evidence: Arc<crate::compliance::evidence::EvidenceStore>,
    /// API clients, personal access tokens, OAuth signing keys and
    /// per-credential rate limits (#187).
    pub api_auth: Arc<crate::api_auth::ApiAuthStore>,
    /// Outbound webhook subscriptions, delivery queue and log (#188).
    pub webhooks: Arc<crate::webhooks::WebhookService>,
    /// SIEM checkpoint pull streams, bulk export jobs and push destination
    /// metrics (#199).
    pub siem_export: Arc<crate::siem_export::SiemExportStore>,
    /// Alert and response rules engine, alerts and incidents (#201).
    pub alerting: Arc<crate::alerting::AlertingService>,
    /// JIT per-process elevation grants, auto-approval, and opt-in
    /// compatibility modes (#158).
    pub elevation_jit: Arc<crate::elevation_jit::ElevationJitStore>,
    /// Offline challenge/response elevation generator, keys, and reconciliation (#159).
    pub elevation_cr: Arc<crate::elevation_cr::ElevationCrStore>,
    /// Admin-rights discovery, privilege monitoring, local-admin inventory,
    /// and elevation rule recommendations (#160).
    pub privilege_discovery: Arc<crate::privilege_discovery::PrivilegeDiscoveryStore>,
    /// Hash-chained elevation event log, analytics and reports (#162).
    pub elevation_audit: Arc<crate::elevation_audit::ElevationAuditService>,
    /// Multi-channel approvals: email links, mobile web app, team-chat
    /// cards and the inbound approval webhook (#144).
    pub approval_channels: Arc<crate::approval_channels::ApprovalChannelService>,
    /// Self-service application catalogue, seats and logs (#145).
    pub self_service: Arc<crate::self_service::SelfServiceStore>,
    /// ITSM ticketing connectors, ticket links and ticket-driven
    /// approvals (#203).
    pub itsm: Arc<crate::itsm::ItsmService>,
    /// Developer device profiles and audited developer mode sessions (#163).
    pub dev_mode: Arc<crate::dev_mode::DevModeStore>,
    /// Internal code-signing CA, RFC 3161 TSA, signing job service and trust
    /// rule generator (#166).
    pub signing_ca: Arc<crate::signing_ca::SigningCaService>,
    /// CI build signing, OIDC federation, provenance and release rings (#167).
    pub ci_signing: Arc<crate::ci_signing::CiSigningStore>,
    /// Developer workstation exemptions register, review campaigns and E17
    /// developer evidence (#172).
    pub dev_exceptions: Arc<crate::dev_exceptions::DevExceptionService>,
    /// REST resource coverage catalogue store (#186).
    pub api_catalogue: Arc<crate::api_catalogue::ApiCatalogueStore>,
    /// Static policy linter summaries per published revision and audited
    /// publish overrides for E17 evidence (#191).
    pub policy_lint: Arc<crate::policy_lint::PolicyLintStore>,
    /// Policy simulation jobs (7-day retention) and rollout-gate checks (#192).
    pub policy_sim: Arc<crate::policy_sim::SimulationStore>,
    /// Server-side GitOps pull-mode sync, console locking, drift and webhooks (#193).
    pub gitops: Arc<crate::gitops::GitOpsService>,
    /// Tenant-isolated OTLP/OpenTelemetry exporter service (#200).
    pub otlp_export: Arc<crate::otlp_export::OtlpExportService>,
}

/// What is still in memory only. The server logs it at start-up.
///
/// These are copies of events that the enrolment service stores.
pub const NOT_STORED_YET: &[&str] =
    &["the SIEM stream of execution events, and telemetry waiting to be sent"];

impl std::fmt::Debug for MgmtState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MgmtState")
            .field("root_tenant_id", &self.root_tenant_id)
            .field("has_database", &self.database.is_some())
            .finish()
    }
}

impl MgmtState {
    /// Creates a new management state seeded with a root tenant and its
    /// built-in computer groups.
    #[must_use]
    pub fn new(
        argon2_params: auth::Argon2Params,
        api_tokens: Arc<dyn TokenStore>,
        database: Option<Database>,
        process_health: Option<Arc<Health>>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let now_ms = clock_millis(clock.as_ref());
        let root_id = api::new_uuid7(now_ms);
        let tenants = Arc::new(tenants::TenantStore::default());
        let root = tenants.ensure_root(root_id, "root", "Palisade Root");
        let groups = Arc::new(groups::GroupStore::default());
        groups.seed_builtins_for_tenant(
            &root.id,
            [
                api::new_uuid7(now_ms + 1),
                api::new_uuid7(now_ms + 2),
                api::new_uuid7(now_ms + 3),
                api::new_uuid7(now_ms + 4),
                api::new_uuid7(now_ms + 5),
            ],
        );

        let health_cell = Arc::new(OnceLock::new());
        if let Some(h) = process_health {
            let _ = health_cell.set(h);
        }

        let m2_controls = Arc::new(m2_controls::M2ControlsStore::default());
        m2_controls.seed_defaults_for_tenant(&root.id, (now_ms / 1000).cast_signed());
        let (events_tx, _) = tokio::sync::broadcast::channel(256);
        let webhooks = Arc::new(crate::webhooks::WebhookService::new(Arc::clone(&tenants)));

        let signing_ca = if argon2_params.memory_kib <= 1024 {
            Arc::new(crate::signing_ca::SigningCaService::for_tests())
        } else {
            Arc::new(crate::signing_ca::SigningCaService::default())
        };

        Self {
            auth: Arc::new(auth::AuthStore::with_params(argon2_params)),
            rbac: Arc::new(rbac::RbacStore::default()),
            audit: Arc::new(audit::AuditLog::default()),
            tenants,
            groups,
            policies: Arc::new(policy_lifecycle::PolicyStore::default()),
            deploy: Arc::new(deploy::DeployStore::default()),
            approvals: Arc::new(approvals::ApprovalStore::default()),
            m2_controls,
            osquery: Arc::new(osquery::OsqueryStore::default()),
            governance: Arc::new(crate::governance::GovernanceStore::default()),
            identity: Arc::new(identity::IdentityStore::default()),
            events_tx,
            jobs: Arc::new(api::JobStore::default()),
            idempotency: Arc::new(api::IdempotencyStore::default()),
            legal_holds: Arc::new(api::LegalHoldStore::default()),
            events: Arc::new(api::EventSearchStore::default()),
            cursor_signer: api::CursorSigner::random(),
            rate_limiter: Arc::new(api::RateLimiter::default()),
            api_tokens,
            installation_keys: Arc::default(),
            muted_health: Arc::new(tracked::Tracked::new(BTreeMap::new())),
            process_health: health_cell,
            database,
            persistence: None,
            fleet: Arc::new(OnceLock::new()),
            lockdown_lock: Arc::new(Mutex::new(())),
            privacy_lock: Arc::new(Mutex::new(())),
            trusted_proxies: Arc::new(Vec::new()),
            root_tenant_id: root_id,
            clock,
            syslog_output: Arc::new(OnceLock::new()),
            evidence: Arc::new(crate::compliance::evidence::EvidenceStore::default()),
            api_auth: Arc::new(crate::api_auth::ApiAuthStore::new()),
            webhooks,
            siem_export: Arc::new(new_siem_export_store()),
            alerting: Arc::new(crate::alerting::AlertingService::default()),
            elevation_jit: Arc::new(crate::elevation_jit::ElevationJitStore::default()),
            elevation_cr: Arc::new(crate::elevation_cr::ElevationCrStore::default()),
            privilege_discovery: Arc::new(
                crate::privilege_discovery::PrivilegeDiscoveryStore::default(),
            ),
            elevation_audit: Arc::new(crate::elevation_audit::ElevationAuditService::default()),
            approval_channels: Arc::new(crate::approval_channels::ApprovalChannelService::default()),
            self_service: Arc::new(crate::self_service::SelfServiceStore::default()),
            itsm: Arc::new(crate::itsm::ItsmService::new()),
            dev_mode: Arc::new(crate::dev_mode::DevModeStore::default()),
            signing_ca,
            ci_signing: Arc::new(crate::ci_signing::CiSigningStore::default()),
            dev_exceptions: Arc::new(crate::dev_exceptions::DevExceptionService::default()),
            api_catalogue: Arc::new(crate::api_catalogue::ApiCatalogueStore::default()),
            policy_lint: Arc::new(crate::policy_lint::PolicyLintStore::default()),
            policy_sim: Arc::new(crate::policy_sim::SimulationStore::default()),
            gitops: Arc::new(crate::gitops::GitOpsService::default()),
            otlp_export: if argon2_params.memory_kib <= 1024 {
                Arc::new(crate::otlp_export::OtlpExportService::default())
            } else {
                Arc::new(crate::otlp_export::OtlpExportService::production())
            },
        }
    }

    /// Stores an execution event for search (#202), appends it to the
    /// tenant's SIEM pull stream (#199), and queues it for server-mode OTLP
    /// export (#200) when configured.
    pub fn ingest_event(&self, tenant_id: &str, event: serde_json::Map<String, serde_json::Value>) {
        let now_ms = i64::try_from(clock_millis(self.clock.as_ref())).unwrap_or(i64::MAX);
        if let Ok(canonical) = serde_json::from_value::<palisade_proto::events::Event>(
            serde_json::Value::Object(event.clone()),
        ) {
            let _ = self.otlp_export.enqueue_event(tenant_id, canonical);
        }
        self.siem_export
            .ingest_event(tenant_id, now_ms, event.clone());
        self.events.ingest(tenant_id, event);
    }

    /// Passes on an event that an agent uploaded and the database now holds:
    /// to alerting, the tenant's SIEM pull stream and the OTLP export.
    pub(crate) fn agent_event(&self, tenant_id: &str, event: &palisade_proto::events::Event) {
        let now_ms = i64::try_from(clock_millis(self.clock.as_ref())).unwrap_or(i64::MAX);
        let Ok(serde_json::Value::Object(map)) = serde_json::to_value(event) else {
            return;
        };
        let _ = self.otlp_export.enqueue_event(tenant_id, event.clone());
        self.siem_export
            .ingest_event(tenant_id, now_ms, map.clone());
        self.alerting
            .ingest(tenant_id, &serde_json::Value::Object(map), now_ms / 1000);
    }

    /// Attaches the outbound syslog forwarder (#198). Returns `false` if one
    /// was attached already.
    pub fn attach_syslog_output(&self, forwarder: Arc<crate::forward::Forwarder>) -> bool {
        self.syslog_output.set(forwarder).is_ok()
    }

    /// Attaches the live process [`Health`] handle (returned by
    /// `RunningServer::health()`) so `/api/v1/health/server` reports live
    /// database and NTP clock status.
    pub fn attach_process_health(&self, health: Arc<Health>) {
        let _ = self.process_health.set(health);
    }

    /// Returns the attached live process [`Health`] handle, if any.
    #[must_use]
    pub fn process_health(&self) -> Option<&Arc<Health>> {
        self.process_health.get()
    }

    /// Creates a default production management state using system clock and
    /// standard Argon2id parameters.
    #[must_use]
    pub fn production(
        api_tokens: Arc<dyn TokenStore>,
        database: Option<Database>,
        process_health: Option<Arc<Health>>,
    ) -> Self {
        Self::new(
            auth::Argon2Params::default(),
            api_tokens,
            database,
            process_health,
            Arc::new(SystemClock),
        )
    }

    /// Creates a fast test management state with lightweight Argon2id params.
    #[must_use]
    pub fn for_tests() -> Self {
        Self::new(
            auth::Argon2Params::for_tests(),
            Arc::new(MemoryTokenStore::default()),
            None,
            None,
            Arc::new(SystemClock),
        )
    }

    /// Current Unix timestamp in seconds from `self.clock`.
    #[must_use]
    pub fn now_secs(&self) -> i64 {
        self.clock.now().unix_micros() / 1_000_000
    }

    /// Current RFC 3339 UTC timestamp string.
    #[must_use]
    pub fn now_rfc3339(&self) -> String {
        let secs = self.now_secs();
        jiff::Timestamp::from_second(secs)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
    }

    /// Generates a fresh UUIDv7 from `self.clock`, propagating CSPRNG errors.
    pub fn try_next_id(&self) -> Result<Uuid7, &'static str> {
        api::try_new_uuid7(clock_millis(self.clock.as_ref()))
    }

    /// Generates a fresh UUIDv7 from `self.clock`.
    #[must_use]
    pub fn next_id(&self) -> Uuid7 {
        api::new_uuid7(clock_millis(self.clock.as_ref()))
    }

    /// Publishes a tenant-scoped live update event to active `/api/v1/stream`
    /// SSE subscribers. Non-blocking; if no subscriber is attached, the event
    /// is dropped silently.
    pub fn publish_live_event(
        &self,
        tenant_id: &str,
        event_type: impl Into<String>,
        payload: serde_json::Value,
    ) {
        let event_type = event_type.into();
        self.webhooks.publish_live(
            tenant_id,
            &event_type,
            &payload,
            self.clock.now().unix_micros() / 1000,
        );
        let ev = LiveEvent {
            id: self.next_id().to_string(),
            tenant_id: tenant_id.to_owned(),
            event_type,
            payload,
            timestamp: self.now_rfc3339(),
        };
        if let Some(ev) = persist::defer_event(ev) {
            let _ = self.events_tx.send(ev);
        }
    }

    /// Subscribes to live update events broadcast by this server instance.
    #[must_use]
    pub fn subscribe_live_events(&self) -> tokio::sync::broadcast::Receiver<LiveEvent> {
        self.events_tx.subscribe()
    }

    /// Appends an entry to the authoritative audit log. When Postgres is
    /// attached, commits to Postgres first and propagates persistence errors
    /// (mirroring the committed entry's authoritative sequence and hash into
    /// memory); otherwise appends to the in-memory log.
    pub async fn record_audit(
        &self,
        record: audit::NewAuditRecord,
    ) -> Result<audit::AuditEntry, DbError> {
        let id = self.try_next_id().map_err(|e| DbError(e.to_owned()))?;
        let occurred_at = self.now_rfc3339();
        if let Some(persistence) = &self.persistence {
            // Inside a change, the record is only known to be kept when the
            // change commits; `persist::layer` forwards it then.
            let deferred = persist::in_change();
            let committed =
                persist::record_audit(self, persistence, record, id, occurred_at).await?;
            if !deferred {
                self.audit_committed(&committed);
            }
            Ok(committed)
        } else if let Some(db) = &self.database {
            let tenant_uuid = Uuid::from_bytes(*record.tenant_id.as_bytes());
            let mut tx = db.tenant_tx(&TenantScope::one(tenant_uuid)).await?;
            let committed = audit::pg_append_audit(&mut tx, record, id, occurred_at).await?;
            tx.commit().await?;
            self.audit_committed(&committed);
            Ok(committed)
        } else {
            let entry = self.audit.append(record, id, occurred_at);
            self.forward_audit(&entry);
            Ok(entry)
        }
    }

    fn audit_committed(&self, entry: &audit::AuditEntry) {
        self.audit.mirror_committed(entry.clone());
        self.forward_audit(entry);
    }

    fn forward_audit(&self, entry: &audit::AuditEntry) {
        let now_ms = i64::try_from(clock_millis(self.clock.as_ref())).unwrap_or(i64::MAX);
        // With a database, the SIEM streams read the audit log itself.
        if self.persistence.is_none() {
            self.siem_export.ingest_audit(entry, now_ms);
        }
        if let Some(fwd) = self.syslog_output.get() {
            fwd.offer_audit(entry);
        }
    }

    /// Every kind of stored state (ADR 0023). `every_field_is_classified`
    /// fails for a field of [`MgmtState`] that is neither here nor listed as
    /// not stored.
    pub(crate) fn parts(&self) -> Vec<tracked::Part<'_>> {
        let mut parts = Vec::new();
        parts.extend(self.tenants.parts());
        parts.extend(self.auth.parts());
        parts.extend(self.rbac.parts());
        parts.extend(self.groups.parts());
        parts.extend(self.policies.parts());
        parts.extend(self.deploy.parts());
        parts.extend(self.approvals.parts());
        parts.extend(self.m2_controls.parts());
        parts.extend(self.jobs.parts());
        parts.extend(self.idempotency.parts());
        parts.extend(self.legal_holds.parts());
        parts.extend(self.events.parts());
        parts.extend(self.identity.parts());
        parts.extend(self.api_auth.parts());
        parts.extend(self.osquery.parts());
        parts.extend(self.governance.parts());
        parts.extend(self.evidence.parts());
        parts.extend(self.elevation_jit.parts());
        parts.extend(self.elevation_cr.parts());
        parts.extend(self.privilege_discovery.parts());
        parts.extend(self.approval_channels.parts());
        parts.extend(self.dev_mode.parts());
        parts.extend(self.ci_signing.parts());
        parts.extend(self.api_catalogue.parts());
        parts.extend(self.policy_lint.parts());
        parts.extend(self.policy_sim.parts());
        parts.extend(self.gitops.parts());
        parts.extend(self.webhooks.store.parts());
        parts.extend(self.alerting.parts());
        parts.extend(self.elevation_audit.parts());
        parts.extend(self.itsm.parts());
        parts.extend(self.otlp_export.parts());
        parts.extend(self.siem_export.parts());
        parts.extend(self.signing_ca.parts());
        parts.push(tracked::part!(
            self.installation_keys,
            "installation_key",
            self,
            |_, _| None
        ));
        parts.extend(self.dev_exceptions.store.parts());
        parts.extend(self.dev_exceptions.campaigns.parts());
        parts.extend(self.self_service.parts());
        parts.push(tracked::part!(self.muted_health, "muted_health", self, |_, _| None).readable());
        parts
    }

    /// Every stored object as this server would write it, for tests that
    /// compare two servers.
    #[doc(hidden)]
    pub fn stored_objects(&self) -> Result<BTreeMap<(String, String), Vec<u8>>, String> {
        let mut out = BTreeMap::new();
        for part in self.parts() {
            for row in part.objects.export()?.1 {
                out.insert((part.kind.to_owned(), row.key), row.body);
            }
        }
        Ok(out)
    }

    /// Makes the keys this installation does not have yet and hands them to the
    /// stores that use them. Runs under the lock that orders changes, so two
    /// servers that start together end with the same keys.
    fn create_missing_keys(&self) -> Result<(), String> {
        let key = |purpose: &str| -> Result<zeroize::Zeroizing<[u8; 32]>, &'static str> {
            let mut keys = tracked::lock_tracked(&self.installation_keys);
            if let Some(key) = keys.get(purpose) {
                return Ok(key.0.clone());
            }
            let fresh = zeroize::Zeroizing::new(auth::random_bytes::<32>()?);
            keys.insert(purpose.to_owned(), tracked::StoredKey(fresh.clone()));
            Ok(fresh)
        };
        let pepper = key("api_token_pepper")?;
        let siem = key("siem_export")?;
        let links = key("approval_link")?;
        self.api_auth.set_pepper(pepper.as_slice());
        self.api_auth.signer.ensure_key()?;
        self.ci_signing
            .ensure_provenance_signer()
            .map_err(|e| e.to_string())?;
        self.siem_export.set_key(&siem)?;
        self.approval_channels
            .email
            .set_seed(&links)
            .map_err(|e| e.to_string())
    }

    /// Work that another server or an earlier run of this one left behind.
    /// Runs after every background save.
    async fn resume_background_work(&self) {
        crate::siem_export::run_exports(self).await;
    }

    /// Creates the built-in groups and message templates of a tenant that
    /// has none.
    fn seed_tenant_defaults(&self, tenant_id: &str) {
        if !self.groups.list_groups(tenant_id).is_empty() {
            return;
        }
        let now_ms = clock_millis(self.clock.as_ref());
        self.groups.seed_builtins_for_tenant(
            tenant_id,
            [
                api::new_uuid7(now_ms + 1),
                api::new_uuid7(now_ms + 2),
                api::new_uuid7(now_ms + 3),
                api::new_uuid7(now_ms + 4),
                api::new_uuid7(now_ms + 5),
            ],
        );
        self.m2_controls
            .seed_defaults_for_tenant(tenant_id, (now_ms / 1000).cast_signed());
    }

    /// Takes over the tenant, accounts, roles and bindings that
    /// `palisade-server create-admin` or an earlier release wrote to their
    /// own tables, except those in `known`: objects already stored as
    /// management state, deleted ones included.
    async fn take_over_rows(
        &self,
        tx: &mut crate::db::TenantTx,
        tenant_uuid: Uuid,
        known: &BTreeSet<(String, String)>,
    ) -> Result<(), DbError> {
        let is_new = |kind: &str, id: Uuid| !known.contains(&(kind.to_owned(), id.to_string()));
        {
            let tenant_row: Option<HydratedTenantRow> = sqlx::query_as(
                "SELECT id, parent_id, kind::text AS kind, slug, display_name,
                        status::text AS status, settings::text AS settings, revision
                 FROM palisade.tenant
                 WHERE id = $1",
            )
            .bind(tenant_uuid)
            .fetch_optional(tx.conn())
            .await?;

            if let Some(row) = tenant_row.filter(|r| is_new(persist::TENANT_KIND, r.id)) {
                let kind = match row.kind.as_str() {
                    "root" => tenants::TenantKind::Root,
                    "template" => tenants::TenantKind::Template,
                    _ => tenants::TenantKind::Organisation,
                };
                let status = match row.status.as_str() {
                    "suspended" => tenants::TenantStatus::Suspended,
                    "deleting" => tenants::TenantStatus::Deleting,
                    _ => tenants::TenantStatus::Active,
                };
                let settings = stored_settings(&row.settings)?;
                let tenant_id_str = row.id.to_string();
                let tenant = tenants::Tenant {
                    id: tenant_id_str.clone(),
                    parent_id: row.parent_id.map(|p| p.to_string()),
                    kind,
                    slug: row.slug,
                    display_name: row.display_name,
                    status,
                    cloned_from_template: None,
                    settings,
                    revision: row.revision,
                };
                self.tenants.upsert_hydrated(tenant);
            }

            let user_rows: Vec<HydratedUserRow> = sqlx::query_as(
                "SELECT id, tenant_id, username, username_norm, email, display_name,
                        password_hash, status, is_break_glass, is_instance_operator,
                        force_password_change, password_history::text AS password_history,
                        EXTRACT(EPOCH FROM last_login_at)::bigint AS last_login_secs,
                        EXTRACT(EPOCH FROM expires_at)::bigint AS expires_at_secs,
                        revision
                 FROM palisade.user_account
                 WHERE tenant_id = $1",
            )
            .bind(tenant_uuid)
            .fetch_all(tx.conn())
            .await?;

            for row in user_rows.into_iter().filter(|r| is_new("user", r.id)) {
                let status = match row.status.as_str() {
                    "disabled" => auth::AccountStatus::Disabled,
                    "locked" => auth::AccountStatus::Locked,
                    _ => auth::AccountStatus::Active,
                };
                let password_history = stored_list(&row.password_history, "password_history")?;
                self.auth.upsert_hydrated_user(auth::UserAccount {
                    id: row.id.to_string(),
                    tenant_id: row.tenant_id.to_string(),
                    username: row.username,
                    username_norm: row.username_norm,
                    email: row.email,
                    display_name: row.display_name,
                    password_hash: row.password_hash,
                    status,
                    is_break_glass: row.is_break_glass,
                    is_instance_operator: row.is_instance_operator,
                    force_password_change: row.force_password_change,
                    password_history,
                    last_login_secs: row.last_login_secs,
                    expires_at_secs: row.expires_at_secs,
                    revision: row.revision,
                });
            }

            let role_rows: Vec<HydratedRoleRow> = sqlx::query_as(
                "SELECT id, tenant_id, name, description, kind,
                        permissions::text AS permissions, shareable, enabled,
                        lock_policy_assignment, revision
                 FROM palisade.rbac_role
                 WHERE tenant_id = $1 AND deleted_at IS NULL",
            )
            .bind(tenant_uuid)
            .fetch_all(tx.conn())
            .await?;

            // Built-in roles are not stored as state, so theirs load every time.
            for row in role_rows
                .into_iter()
                .filter(|r| r.kind == "builtin" || is_new("role", r.id))
            {
                let kind = match row.kind.as_str() {
                    "builtin" => rbac::RoleKind::Builtin,
                    "shared" => rbac::RoleKind::Shared,
                    _ => rbac::RoleKind::Custom,
                };
                let permissions = stored_list(&row.permissions, "permissions")?;
                self.rbac.upsert_hydrated_role(rbac::Role {
                    id: row.id.to_string(),
                    tenant_id: row.tenant_id.to_string(),
                    name: row.name,
                    description: row.description,
                    kind,
                    permissions,
                    shareable: row.shareable,
                    enabled: row.enabled,
                    lock_policy_assignment: row.lock_policy_assignment,
                    revision: row.revision,
                });
            }

            let binding_rows: Vec<HydratedBindingRow> = sqlx::query_as(
                "SELECT id, tenant_id, principal_id, role_id, scope_kind,
                        group_ids::text AS group_ids, policy_ids::text AS policy_ids,
                        rule_group_ids::text AS rule_group_ids,
                        EXTRACT(EPOCH FROM valid_from)::bigint AS valid_from_secs,
                        EXTRACT(EPOCH FROM valid_until)::bigint AS valid_until_secs,
                        source, granted_by
                 FROM palisade.rbac_role_binding
                 WHERE tenant_id = $1",
            )
            .bind(tenant_uuid)
            .fetch_all(tx.conn())
            .await?;

            for row in binding_rows
                .into_iter()
                .filter(|r| is_new("role_binding", r.id))
            {
                let scope_kind = match row.scope_kind.as_str() {
                    "tenant_and_descendants" => rbac::ScopeKind::TenantAndDescendants,
                    "descendants_only" => rbac::ScopeKind::DescendantsOnly,
                    _ => rbac::ScopeKind::TenantOnly,
                };
                let source = match row.source.as_str() {
                    "idp" => rbac::BindingSource::Idp,
                    "scim" => rbac::BindingSource::Scim,
                    _ => rbac::BindingSource::Manual,
                };
                let group_ids = stored_list(&row.group_ids, "group_ids")?;
                let policy_ids = stored_list(&row.policy_ids, "policy_ids")?;
                let rule_group_ids = stored_list(&row.rule_group_ids, "rule_group_ids")?;
                self.rbac.upsert_hydrated_binding(rbac::RoleBinding {
                    id: row.id.to_string(),
                    principal_id: row.principal_id.to_string(),
                    role_id: row.role_id.to_string(),
                    scope: rbac::RoleScope {
                        tenant_id: row.tenant_id.to_string(),
                        scope_kind,
                        group_ids,
                        policy_ids,
                        rule_group_ids,
                    },
                    valid_from_secs: row.valid_from_secs,
                    valid_until_secs: row.valid_until_secs,
                    source,
                    granted_by: row.granted_by.map(|g| g.to_string()),
                });
            }
        }
        Ok(())
    }
}

/// Reads a stored settings document. One that does not parse is an error:
/// the defaults would drop the tenant's network allowlist.
fn stored_settings(text: &str) -> Result<tenants::TenantSettings, DbError> {
    if text == "{}" {
        return Ok(tenants::TenantSettings::default());
    }
    serde_json::from_str(text)
        .map_err(|e| DbError(format!("stored tenant settings do not parse: {e}")))
}

/// Reads a stored list. One that does not parse is an error: an empty scope
/// list means "everything".
fn stored_list(text: &str, what: &str) -> Result<Vec<String>, DbError> {
    serde_json::from_str(text).map_err(|e| DbError(format!("stored {what} does not parse: {e}")))
}

#[derive(sqlx::FromRow)]
struct HydratedTenantRow {
    id: Uuid,
    parent_id: Option<Uuid>,
    kind: String,
    slug: String,
    display_name: String,
    status: String,
    settings: String,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct HydratedUserRow {
    id: Uuid,
    tenant_id: Uuid,
    username: String,
    username_norm: String,
    email: String,
    display_name: String,
    password_hash: String,
    status: String,
    is_break_glass: bool,
    is_instance_operator: bool,
    force_password_change: bool,
    password_history: String,
    last_login_secs: Option<i64>,
    expires_at_secs: Option<i64>,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct HydratedRoleRow {
    id: Uuid,
    tenant_id: Uuid,
    name: String,
    description: String,
    kind: String,
    permissions: String,
    shareable: bool,
    enabled: bool,
    lock_policy_assignment: bool,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct HydratedBindingRow {
    id: Uuid,
    tenant_id: Uuid,
    principal_id: Uuid,
    role_id: Uuid,
    scope_kind: String,
    group_ids: String,
    policy_ids: String,
    rule_group_ids: String,
    valid_from_secs: i64,
    valid_until_secs: Option<i64>,
    source: String,
    granted_by: Option<Uuid>,
}

/// A SIEM export store keyed from fresh random bytes. Checkpoints stay
/// valid for the life of the process.
#[allow(clippy::expect_used)]
fn new_siem_export_store() -> crate::siem_export::SiemExportStore {
    let key = auth::random_bytes::<32>().unwrap_or([0x5a; 32]);
    crate::siem_export::SiemExportStore::with_key(&key)
        .expect("AES-256-GCM accepts every 32-byte key")
}

fn clock_millis(clock: &dyn Clock) -> u64 {
    let micros = clock.now().unix_micros();
    u64::try_from(micros.max(0) / 1000).unwrap_or(0)
}

/// The root tenant, if the installation has one.
///
/// # Errors
///
/// If the database cannot be read.
pub async fn pg_root_tenant(db: &Database) -> Result<Option<Uuid7>, DbError> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM palisade.tenant_index")
        .fetch_all(db.pool())
        .await?;
    let mut tx = db.tenant_tx(&TenantScope::new(ids)?).await?;
    let root: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM palisade.tenant WHERE kind = 'root'")
            .fetch_optional(tx.conn())
            .await?;
    tx.commit().await?;
    Ok(root.and_then(|id| Uuid7::from_bytes(*id.as_bytes())))
}

/// Inserts a break-glass local Super Admin user into Postgres (for
/// `palisade-server create-admin`) and writes a `critical` audit record inside
/// the same tenant-scoped transaction (#130, #132).
pub async fn pg_create_break_glass_admin(
    db: &Database,
    tenant_id: Uuid7,
    username: &str,
    email: &str,
    display_name: &str,
    password: &str,
    now_secs: i64,
) -> Result<(Uuid7, audit::AuditEntry), DbError> {
    auth::validate_password_policy(password, auth::MIN_PASSWORD_LEN)
        .map_err(|e| DbError(e.to_string()))?;
    let hash = auth::hash_password(password, auth::Argon2Params::default())
        .map_err(|e| DbError(e.to_owned()))?;
    let now_ms = u64::try_from(now_secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1000);
    let user_id = api::try_new_uuid7(now_ms).map_err(|e| DbError(e.to_owned()))?;
    let role_id = api::try_new_uuid7(now_ms + 1).map_err(|e| DbError(e.to_owned()))?;
    let binding_id = api::try_new_uuid7(now_ms + 2).map_err(|e| DbError(e.to_owned()))?;
    let audit_id = api::try_new_uuid7(now_ms + 3).map_err(|e| DbError(e.to_owned()))?;
    let occurred_at = jiff::Timestamp::from_second(now_secs)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());

    let tenant_uuid = Uuid::from_bytes(*tenant_id.as_bytes());
    let user_uuid = Uuid::from_bytes(*user_id.as_bytes());
    let role_uuid = Uuid::from_bytes(*role_id.as_bytes());
    let binding_uuid = Uuid::from_bytes(*binding_id.as_bytes());
    let username_norm = username.trim().to_ascii_lowercase();

    let mut tx = db.tenant_tx(&TenantScope::one(tenant_uuid)).await?;
    // On a new installation this administrator's tenant is the root tenant,
    // and nothing else has made it.
    sqlx::query(
        "INSERT INTO palisade.tenant (id, kind, slug, display_name)
         SELECT $1, 'root', 'root', 'Palisade Root'
         WHERE NOT EXISTS (SELECT 1 FROM palisade.tenant_index)",
    )
    .bind(tenant_uuid)
    .execute(tx.conn())
    .await?;
    let known: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM palisade.tenant_index WHERE id = $1")
            .bind(tenant_uuid)
            .fetch_optional(tx.conn())
            .await?;
    if known.is_none() {
        return Err(DbError(format!(
            "tenant {tenant_id} does not exist, and this installation already has tenants; \
             use the ID of one of them"
        )));
    }
    sqlx::query(
        "INSERT INTO palisade.user_account
            (id, tenant_id, username, username_norm, email, display_name, password_hash, is_break_glass)
         VALUES ($1, $2, $3, $4, $5, $6, $7, true)",
    )
    .bind(user_uuid)
    .bind(tenant_uuid)
    .bind(username.trim())
    .bind(&username_norm)
    .bind(email.trim())
    .bind(display_name.trim())
    .bind(&hash)
    .execute(tx.conn())
    .await?;

    // Ensure Super Admin role exists in tenant and bind it.
    let sa_perms = rbac::builtin_roles()
        .into_iter()
        .find(|r| r.name == "Super Admin")
        .map(|r| r.permissions)
        .unwrap_or_default();
    let perms_json = serde_json::to_string(&sa_perms).unwrap_or_else(|_| "[]".to_owned());

    let existing_role: Option<(Uuid, String, bool, bool, String)> = sqlx::query_as(
        "SELECT id, kind, enabled, deleted_at IS NOT NULL, permissions::text
         FROM palisade.rbac_role
         WHERE tenant_id = $1 AND name = 'Super Admin'",
    )
    .bind(tenant_uuid)
    .fetch_optional(tx.conn())
    .await?;

    let final_role_uuid = match existing_role {
        Some((r, kind, enabled, is_deleted, perms_text)) => {
            if kind != "builtin" || !enabled || is_deleted {
                return Err(DbError(
                    "existing 'Super Admin' role is disabled, deleted, or not built-in; refusing bootstrap"
                        .to_owned(),
                ));
            }
            let existing_perms: BTreeSet<String> = serde_json::from_str::<Vec<String>>(&perms_text)
                .map(|v| v.into_iter().collect())
                .map_err(|e| {
                    DbError(format!(
                        "invalid permissions on existing Super Admin role: {e}"
                    ))
                })?;
            if !sa_perms.iter().all(|p| existing_perms.contains(p)) {
                return Err(DbError(
                    "existing 'Super Admin' role is missing required Super Admin permissions; refusing bootstrap"
                        .to_owned(),
                ));
            }
            r
        }
        None => {
            sqlx::query(
                "INSERT INTO palisade.rbac_role (id, tenant_id, name, description, kind, permissions, shareable)
                 VALUES ($1, $2, 'Super Admin', 'Break-glass Super Admin', 'builtin', $3::text::jsonb, true)",
            )
            .bind(role_uuid)
            .bind(tenant_uuid)
            .bind(&perms_json)
            .execute(tx.conn())
            .await?;
            role_uuid
        }
    };

    sqlx::query(
        "INSERT INTO palisade.rbac_role_binding
            (id, tenant_id, principal_id, principal_kind, role_id, scope_kind, source)
         VALUES ($1, $2, $3, 'user', $4, 'tenant_and_descendants', 'manual')",
    )
    .bind(binding_uuid)
    .bind(tenant_uuid)
    .bind(user_uuid)
    .bind(final_role_uuid)
    .execute(tx.conn())
    .await?;

    let audit_entry = audit::pg_append_audit(
        &mut tx,
        audit::NewAuditRecord {
            tenant_id,
            on_behalf_of_tenant: None,
            actor_id: "cli:create-admin".to_owned(),
            actor_kind: audit::ActorKind::User,
            actor_display: "palisade-server create-admin".to_owned(),
            auth_method: audit::AuthMethod::System,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "palisade-server-cli".to_owned(),
            channel: audit::AuditChannel::Cli,
            action: "auth.break_glass_admin_created".to_owned(),
            category: audit::AuditCategory::Auth,
            outcome: audit::AuditOutcome::Success,
            severity: audit::AuditSeverity::Critical,
            target_type: "user_account".to_owned(),
            target_id: user_id.to_string(),
            target_display: username.trim().to_owned(),
            before: None,
            after: Some(serde_json::json!({
                "id": user_id.to_string(),
                "username": username.trim(),
                "email": email.trim(),
                "is_break_glass": true,
            })),
            reason: Some("Break-glass Super Admin bootstrap".to_owned()),
            ticket_ref: None,
            request_id: "cli-create-admin".to_owned(),
            correlation_id: None,
        },
        audit_id,
        occurred_at,
    )
    .await?;

    tx.commit().await?;
    Ok((user_id, audit_entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new store must be made durable, or be listed here with a reason.
    #[test]
    fn every_field_is_classified() {
        // Read from elsewhere, or right to lose at a restart.
        const NOT_STATE: &[&str] = &[
            "api_tokens", // from the token file
            "audit",      // palisade.admin_audit
            "clock",
            "cursor_signer", // a page cursor lasts minutes
            "database",
            "events_tx", // live updates
            "fleet",     // the enrolment tables
            "lockdown_lock",
            "persistence",
            "privacy_lock",
            "process_health",
            "rate_limiter",
            "root_tenant_id", // the root among the stored tenants
            "syslog_output",
            "trusted_proxies",
        ];
        // A Windows checkout can have CRLF line ends.
        let source = include_str!("mod.rs").replace("\r\n", "\n");
        let body = |start: &str| {
            let from = source.split_once(start).unwrap().1;
            from.split_once("\n}\n").unwrap().0.to_owned()
        };
        let stored = body("fn parts(&self)");
        let stored = stored.split_once("\n    }\n").unwrap().0;
        let mut unclassified = Vec::new();
        for line in body("pub struct MgmtState {").lines() {
            let Some((name, _)) = line
                .trim()
                .strip_prefix("pub ")
                .or_else(|| line.trim().strip_prefix("pub(crate) "))
                .and_then(|l| l.split_once(':'))
            else {
                continue;
            };
            if !NOT_STATE.contains(&name) && !stored.contains(&format!("self.{name}")) {
                unclassified.push(name.to_owned());
            }
        }
        assert!(unclassified.is_empty(), "not stored: {unclassified:?}");
    }

    /// A store can be stored and still keep something to itself. Whatever a
    /// store holds behind a lock is either a `Tracked` that `parts()` lists
    /// or is named here with a reason.
    #[test]
    fn every_lock_in_a_store_is_classified() {
        const NOT_STORED: &[(&str, &str, &str)] = &[
            (
                "alerting/mod.rs",
                "pending_audits",
                "written before the request ends",
            ),
            (
                "api_auth/mod.rs",
                "hasher",
                "keyed from `installation_keys`",
            ),
            ("api_auth/ratelimit.rs", "buckets", "rate limit"),
            ("api_auth/ratelimit.rs", "state", "rate limit"),
            (
                "approval_channels/email_links.rs",
                "key",
                "made from `installation_keys`",
            ),
            ("compliance/evidence.rs", "signer", "from the configuration"),
            (
                "elevation_audit/store.rs",
                "tenants",
                "palisade.elevation_event",
            ),
            ("gitops/store.rs", "commits", "fetched again"),
            ("gitops/store.rs", "fetcher", "set by the program"),
            ("gitops/store.rs", "verifier", "set by the program"),
            ("itsm/engine.rs", "net", "set by the program"),
            ("itsm/engine.rs", "ssrf", "set by the program"),
            ("itsm/engine.rs", "tokens", "fetched again"),
            ("mgmt/api.rs", "buckets", "rate limit"),
            ("mgmt/api.rs", "events", "a window of palisade.agent_event"),
            ("mgmt/audit.rs", "chains", "palisade.admin_audit"),
            ("mgmt/audit.rs", "recent", "verified again"),
            ("mgmt/fleet/mod.rs", "failed", "tried again"),
            ("mgmt/osquery/mod.rs", "imports", "set by the program"),
            ("mgmt/osquery/mod.rs", "logs", "a bounded debugging history"),
            ("otlp_export/exporter.rs", "deliveries", "a test transport"),
            ("otlp_export/exporter.rs", "next_error", "a test transport"),
            (
                "otlp_export/exporter.rs",
                "tenants",
                "listed in `NOT_STORED_YET`",
            ),
            ("self_service/licence.rs", "pools", "stored with its owner"),
            (
                "siem_export/bulk_export.rs",
                "signing_key",
                "made from `installation_keys`",
            ),
            ("siem_export/dcr.rs", "cache", "fetched again"),
            (
                "siem_export/mod.rs",
                "codec",
                "made from `installation_keys`",
            ),
            (
                "siem_export/mod.rs",
                "destinations",
                "counters of this process",
            ),
            (
                "siem_export/mod.rs",
                "logs",
                "palisade.admin_audit; events: `NOT_STORED_YET`",
            ),
            (
                "siem_export/mod.rs",
                "pending_exports",
                "palisade.mgmt_blob",
            ),
            (
                "siem_export/object_store.rs",
                "buffers",
                "uploaded in batches",
            ),
            ("signing_ca/kms.rs", "keys", "a simulated module"),
            ("signing_ca/kms.rs", "meta", "held by the module or service"),
            ("signing_ca/service.rs", "rate_config", "set by the program"),
            ("webhooks/delivery.rs", "buckets", "rate limit"),
            ("webhooks/delivery.rs", "inner", "palisade.webhook_delivery"),
            ("webhooks/delivery.rs", "net", "set by the program"),
            ("webhooks/delivery.rs", "settings", "set by the program"),
            ("webhooks/delivery.rs", "tokens", "fetched again"),
            (
                "webhooks/delivery.rs",
                "unsaved",
                "written by the next save",
            ),
            ("webhooks/delivery.rs", "vault", "set by the program"),
        ];
        // The modules whose stores `MgmtState` holds.
        const STORES: &[&str] = &[
            "alerting",
            "api_auth",
            "api_catalogue",
            "approval_channels",
            "ci_signing",
            "compliance",
            "dev_exceptions",
            "dev_mode",
            "elevation_audit",
            "elevation_cr",
            "elevation_jit",
            "gitops",
            "governance",
            "itsm",
            "mgmt",
            "otlp_export",
            "policy_lint",
            "policy_sim",
            "privilege_discovery",
            "self_service",
            "siem_export",
            "signing_ca",
            "webhooks",
        ];
        fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap();
                if path.is_dir() && name != "tests" {
                    sources(&path, out);
                } else if name.ends_with(".rs") && !name.contains("test") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        for store in STORES {
            sources(&root.join(store), &mut files);
        }
        // The storage layer itself, and the fields of `MgmtState`, which the
        // test above covers.
        let skip = [
            "mgmt/mod.rs",
            "mgmt/persist.rs",
            "mgmt/tracked.rs",
            "mgmt/identity/net.rs",
        ];
        let mut found = BTreeSet::new();
        for file in files {
            let name = file.strip_prefix(&root).unwrap();
            let name = name.to_str().unwrap().replace('\\', "/");
            if skip.contains(&name.as_str()) {
                continue;
            }
            for line in std::fs::read_to_string(&file).unwrap().lines() {
                let field = line.trim();
                let field = field.strip_prefix("pub ").unwrap_or(field);
                let Some((field, kind)) = field.split_once(": ") else {
                    continue;
                };
                let is_field = kind.ends_with(',')
                    && field.chars().all(|c| c.is_ascii_lowercase() || c == '_');
                if is_field
                    && ["Mutex<", "RwLock<", "OnceLock<", "StdMutex<"]
                        .iter()
                        .any(|lock| kind.starts_with(lock))
                {
                    found.insert((name.clone(), field.to_owned()));
                }
            }
        }
        let known: BTreeSet<(String, String)> = NOT_STORED
            .iter()
            .map(|(file, field, _)| ((*file).to_owned(), (*field).to_owned()))
            .collect();
        let new: Vec<_> = found.difference(&known).collect();
        assert!(new.is_empty(), "neither stored nor explained: {new:?}");
        let gone: Vec<_> = known.difference(&found).collect();
        assert!(gone.is_empty(), "explained but not there: {gone:?}");
    }

    #[test]
    fn kinds_are_unique_and_every_object_reads_back() {
        let state = MgmtState::for_tests();
        let kinds: Vec<&str> = state.parts().iter().map(|p| p.kind).collect();
        let distinct: BTreeSet<&str> = kinds.iter().copied().collect();
        assert_eq!(kinds.len(), distinct.len());
        let before = state.stored_objects().unwrap();
        assert!(!before.is_empty());
        let copy = MgmtState::for_tests();
        for part in state.parts() {
            let rows = part.objects.export().unwrap().1;
            let rows = rows.into_iter().map(|r| (r.key, Some(r.body))).collect();
            let into = copy.parts().into_iter().find(|p| p.kind == part.kind);
            into.unwrap().objects.replace(rows).unwrap();
        }
        assert_eq!(copy.stored_objects().unwrap(), before);
    }

    #[test]
    fn hydrated_root_tenant_user_and_rbac_can_authenticate_and_authorize() {
        let mut state = MgmtState::for_tests();
        let persisted_root = state.next_id();
        assert_ne!(state.root_tenant_id, persisted_root);

        state.tenants.upsert_hydrated(tenants::Tenant {
            id: persisted_root.to_string(),
            parent_id: None,
            kind: tenants::TenantKind::Root,
            slug: "root".to_owned(),
            display_name: "Persisted Root".to_owned(),
            status: tenants::TenantStatus::Active,
            cloned_from_template: None,
            settings: tenants::TenantSettings::default(),
            revision: 1,
        });
        state.root_tenant_id = persisted_root;

        assert_eq!(
            state.tenants.get("root").map(|t| t.id),
            Some(persisted_root.to_string())
        );

        let user_id = state.next_id();
        let role_id = state.next_id();
        let binding_id = state.next_id();
        let hash = auth::hash_password(
            "correct-horse-battery-staple-99",
            auth::Argon2Params::for_tests(),
        )
        .expect("hash password");
        state.auth.upsert_hydrated_user(auth::UserAccount {
            id: user_id.to_string(),
            tenant_id: persisted_root.to_string(),
            username: "e2e-admin".to_owned(),
            username_norm: "e2e-admin".to_owned(),
            email: "e2e-admin@palisade.test".to_owned(),
            display_name: "E2E Admin".to_owned(),
            password_hash: hash,
            status: auth::AccountStatus::Active,
            is_break_glass: true,
            is_instance_operator: false,
            force_password_change: false,
            password_history: Vec::new(),
            last_login_secs: None,
            expires_at_secs: None,
            revision: 1,
        });
        let sa_perms = rbac::builtin_roles()
            .into_iter()
            .find(|r| r.name == "Super Admin")
            .map(|r| r.permissions)
            .unwrap_or_default();
        state.rbac.upsert_hydrated_role(rbac::Role {
            id: role_id.to_string(),
            tenant_id: persisted_root.to_string(),
            name: "Super Admin".to_owned(),
            description: "Break-glass Super Admin".to_owned(),
            kind: rbac::RoleKind::Builtin,
            permissions: sa_perms,
            shareable: true,
            enabled: true,
            lock_policy_assignment: false,
            revision: 1,
        });
        state.rbac.upsert_hydrated_binding(rbac::RoleBinding {
            id: binding_id.to_string(),
            principal_id: user_id.to_string(),
            role_id: role_id.to_string(),
            scope: rbac::RoleScope {
                tenant_id: persisted_root.to_string(),
                scope_kind: rbac::ScopeKind::TenantAndDescendants,
                group_ids: Vec::new(),
                policy_ids: Vec::new(),
                rule_group_ids: Vec::new(),
            },
            valid_from_secs: 0,
            valid_until_secs: None,
            source: rbac::BindingSource::Manual,
            granted_by: None,
        });

        let sess_id = state.next_id();
        let now_secs = state.now_secs();
        let (user, _issued) = state
            .auth
            .login_with_policy(
                &persisted_root.to_string(),
                "e2e-admin",
                "correct-horse-battery-staple-99",
                None,
                "127.0.0.1",
                "test-agent",
                false,
                false,
                1800,
                3600,
                sess_id,
                now_secs,
            )
            .expect("hydrated break-glass admin must log in");
        assert_eq!(user.id, user_id.to_string());

        let perms = state.rbac.effective_permissions(
            &user.id,
            &persisted_root.to_string(),
            &BTreeSet::new(),
            now_secs,
        );
        assert!(perms.contains("policy.publish"));
        assert!(perms.contains("user.invite"));
    }

    #[test]
    fn create_missing_keys_initializes_and_preserves_ci_provenance_signer() {
        let a = MgmtState::for_tests();
        a.create_missing_keys().unwrap();
        let key_id_a = a.ci_signing.provenance_key_id();
        assert!(!key_id_a.is_empty());

        let b = MgmtState::for_tests();
        for part in a.parts() {
            let rows = part
                .objects
                .export()
                .unwrap()
                .1
                .into_iter()
                .map(|r| (r.key, Some(r.body)))
                .collect();
            let into = b.parts().into_iter().find(|p| p.kind == part.kind).unwrap();
            into.objects.replace(rows).unwrap();
        }
        b.create_missing_keys().unwrap();
        assert_eq!(b.ci_signing.provenance_key_id(), key_id_a);
        assert_eq!(b.stored_objects().unwrap(), a.stored_objects().unwrap());
    }
}
