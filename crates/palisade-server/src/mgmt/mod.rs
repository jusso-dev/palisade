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
pub mod groups;
pub mod m2_controls;
pub mod osquery;
pub mod policy_lifecycle;
pub mod pql;
pub mod rbac;
pub mod routes;
pub mod tenants;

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
    /// Muted server health indicators (`indicator_id -> reason`).
    pub muted_health: Arc<Mutex<BTreeMap<String, String>>>,
    /// Process health handle for `/api/v1/health/server` (attachable once
    /// `Server::start()` returns `running.health()`).
    pub process_health: Arc<OnceLock<Arc<Health>>>,
    /// Optional Postgres runtime database pool for persistent writes.
    pub database: Option<Database>,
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
}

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
            events_tx,
            jobs: Arc::new(api::JobStore::default()),
            idempotency: Arc::new(api::IdempotencyStore::default()),
            legal_holds: Arc::new(api::LegalHoldStore::default()),
            events: Arc::new(api::EventSearchStore::default()),
            cursor_signer: api::CursorSigner::random(),
            rate_limiter: Arc::new(api::RateLimiter::default()),
            api_tokens,
            muted_health: Arc::new(Mutex::new(BTreeMap::new())),
            process_health: health_cell,
            database,
            lockdown_lock: Arc::new(Mutex::new(())),
            privacy_lock: Arc::new(Mutex::new(())),
            trusted_proxies: Arc::new(Vec::new()),
            root_tenant_id: root_id,
            clock,
        }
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
        let ev = LiveEvent {
            id: self.next_id().to_string(),
            tenant_id: tenant_id.to_owned(),
            event_type: event_type.into(),
            payload,
            timestamp: self.now_rfc3339(),
        };
        let _ = self.events_tx.send(ev);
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
        if let Some(db) = &self.database {
            let tenant_uuid = Uuid::from_bytes(*record.tenant_id.as_bytes());
            let mut tx = db.tenant_tx(&TenantScope::one(tenant_uuid)).await?;
            let committed = audit::pg_append_audit(&mut tx, record, id, occurred_at).await?;
            tx.commit().await?;
            self.audit.mirror_committed(committed.clone());
            Ok(committed)
        } else {
            Ok(self.audit.append(record, id, occurred_at))
        }
    }
}

fn clock_millis(clock: &dyn Clock) -> u64 {
    let micros = clock.now().unix_micros();
    u64::try_from(micros.max(0) / 1000).unwrap_or(0)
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
