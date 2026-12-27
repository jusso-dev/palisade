//! M2 server-side management controls and console customisation routes:
//! - `/api/v1/override-codes` (#120): HKDF+HOTP 10-digit offline override codes
//! - `/api/v1/windows` (#122): maintenance/update/learning windows + RRULE active evaluation
//! - `/api/v1/exceptions` (#124, #125): governed exception register with blocklist-always-wins guard
//! - `/api/v1/updaters` (#119): signer-anchored updater catalogue definitions
//! - `/api/v1/branding` (#148): tenant branding with WCAG 2.1/2.2 AA contrast validation
//! - `/api/v1/messages` (#147): custom block/prompt dialog templates with template linting

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, StoredKey, Tracked, part};
use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_console::branding::BrandingConfig;
use palisade_console::messages::{LintSeverity, MessageTemplate, MessageType, lint_template};
use palisade_policy::exceptions::register::{
    ExceptionKind, ExceptionStatus, MAX_REVIEW_HORIZON_SECS, RiskLevel,
};
use palisade_policy::exceptions::windows::{
    DEFAULT_RRULE_HORIZON_DAYS, MaintenanceWindow, TicketRequirement, WindowKind, WindowSchedule,
    WindowStatus,
};
use palisade_policy::model::Timestamp;
use palisade_proto::pki::otp::{
    CodeFormat, DEFAULT_DURATION_SLOTS, DurationSlots, OtpCode, OverrideMode, TenantOverrideKey,
    derive_endpoint_key,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::MgmtState;
use super::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use super::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body,
    forbidden_missing_perm, next_id_or_500, parse_query_map, problem_resp,
};

/// Maximum length for purpose/justification strings.
const MAX_TEXT_LEN: usize = 1024;

/// Default unused OTP code validity window (24 hours per #120).
const DEFAULT_OTP_VALIDITY_SECS: i64 = 24 * 3_600;

/// Status of an issued offline override code (#120).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideCodeStatus {
    /// Issued and awaiting offline entry on the endpoint.
    AwaitingUse,
    /// Active on the endpoint.
    Active,
    /// Session ended normally.
    Ended,
    /// Code expired unused.
    ExpiredUnused,
    /// Revoked server-side, pending agent check-in.
    RevokedPendingCheckin,
    /// Revoked and confirmed ended.
    Revoked,
}

/// Stored metadata for one issued offline override code (#120).
/// Plaintext OTP digits are NEVER persisted after issuance.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OverrideCodeGrantRecord {
    /// Grant identifier (UUIDv7).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Target endpoint ID.
    pub endpoint_id: String,
    /// Monotonically increasing HOTP counter for `(tenant_id, endpoint_id)`.
    pub counter: u64,
    /// Override mode (`audit`, `learning`, `install`).
    pub mode: OverrideMode,
    /// Configured duration slot in minutes.
    pub duration_minutes: u32,
    /// Mandatory recorded purpose.
    pub purpose: String,
    /// Optional change/incident ticket reference.
    pub ticket_ref: Option<String>,
    /// Issuing operator ID.
    pub issuer_id: String,
    /// Current lifecycle status.
    pub status: OverrideCodeStatus,
    /// Unix timestamp (seconds UTC) when issued.
    pub issued_at_unix_secs: i64,
    /// Unix timestamp (seconds UTC) when the unused code expires.
    pub expires_at_unix_secs: i64,
    /// Revoking operator ID, if revoked.
    pub revoked_by: Option<String>,
}

/// Stored maintenance window record bound to one tenant (#122).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MaintenanceWindowRecord {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Human-readable display name.
    pub name: String,
    /// Validated `palisade-policy` maintenance window specification.
    pub window: MaintenanceWindow,
    /// Actor who ended the window early, if applicable.
    pub ended_by: Option<String>,
    /// Reason recorded when ended early.
    pub end_reason: Option<String>,
}

/// Governed policy exception register record (#124, #125).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyExceptionRecord {
    /// Exception ID (UUIDv7).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Relaxation kind.
    pub kind: ExceptionKind,
    /// Target object reference (e.g. rule ID, path wildcard, process name).
    pub object_ref: String,
    /// Scope description (endpoints/groups).
    pub scope: Value,
    /// Mandatory business justification.
    pub justification: String,
    /// Compensating controls list.
    pub compensating_controls: Vec<String>,
    /// Risk rating before compensating controls.
    pub risk_before: RiskLevel,
    /// Residual risk rating after compensating controls.
    pub risk_after: RiskLevel,
    /// Optional caveats.
    pub caveats: Option<String>,
    /// Accountable owner ID.
    pub owner_id: String,
    /// Approving authority ID.
    pub approved_by: Option<String>,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Creation timestamp (Unix seconds UTC).
    pub created_at_unix_secs: i64,
    /// Optional hard expiry (Unix seconds UTC).
    pub expires_at_unix_secs: Option<i64>,
    /// Mandatory next review deadline (<= 365 days from creation/approval).
    pub next_review_at_unix_secs: i64,
    /// Current lifecycle status.
    pub status: ExceptionStatus,
    /// Extra definition payload (e.g. path exclusion flags, kill-switch module).
    pub definition: Value,
    /// Structured compensating controls with lifetime and review date (#211).
    #[serde(default)]
    pub compensating_control_details: Vec<CompensatingControl>,
    /// Who accepted the residual risk (needs `risk.accept`, #211).
    #[serde(default)]
    pub accepted_by: Option<String>,
    /// When the residual risk was accepted (Unix seconds UTC).
    #[serde(default)]
    pub accepted_at_unix_secs: Option<i64>,
}

/// A compensating control with its lifetime and review date (#211, E8 exceptions process).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompensatingControl {
    /// What the control is.
    pub description: String,
    /// How long the control is expected to stay in place, in days (1..=365).
    pub lifetime_days: u32,
    /// When the control is next reviewed (Unix seconds UTC, within 365 days).
    pub review_date_secs: i64,
}

impl PolicyExceptionRecord {
    /// The lifecycle status at `now`: an active exception past `expires_at`
    /// is expired, so the grant stops applying even before the sweep runs (#211).
    #[must_use]
    pub fn effective_status(&self, now: i64) -> ExceptionStatus {
        match self.status {
            ExceptionStatus::Active | ExceptionStatus::Expiring
                if self.expires_at_unix_secs.is_some_and(|at| at <= now) =>
            {
                ExceptionStatus::Expired
            }
            other => other,
        }
    }
}

/// Approved updater catalogue entry (#119).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdaterEntryRecord {
    /// Entry ID (UUIDv7 or stable built-in ID).
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Stable slug (`os-servicing-stack`, `dotnet-runtime-servicing`, ...).
    pub slug: String,
    /// Display name shown in the console.
    pub display_name: String,
    /// Generic vendor display label.
    pub vendor_display: String,
    /// Category (`os`, `runtime`, `browser`, `office`, `security`, etc.).
    pub category: String,
    /// Semver version string.
    pub version: String,
    /// Whether this updater is enabled for the tenant.
    pub enabled: bool,
    /// Whether this entry was cloned as a custom tenant updater.
    pub custom_clone: bool,
    /// Mandatory signer/publisher or hash anchor (path-only entries are rejected).
    pub signer_anchor: String,
    /// Optional risk note shown to admins.
    pub risk_note: Option<String>,
    /// Component definitions (installer designations, created-by rules, allow rules).
    pub components: Vec<Value>,
}

/// Stored tenant message/dialog template (#147).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TenantMessageTemplate {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Validated `palisade-console` message template.
    pub template: MessageTemplate,
    /// Last updating actor ID.
    pub updated_by: String,
    /// Last updated timestamp (Unix seconds UTC).
    pub updated_at_unix_secs: i64,
}

/// In-memory tenant-scoped store backing M2 controls, branding, and messages.
#[derive(Debug, Default)]
pub struct M2ControlsStore {
    override_keys: Tracked<BTreeMap<String, StoredKey>>,
    override_counters: Tracked<BTreeMap<(String, String), u64>>,
    override_grants: Tracked<BTreeMap<String, OverrideCodeGrantRecord>>,
    windows: Tracked<BTreeMap<String, MaintenanceWindowRecord>>,
    exceptions: Tracked<BTreeMap<String, PolicyExceptionRecord>>,
    updaters: Tracked<BTreeMap<String, UpdaterEntryRecord>>,
    branding: Tracked<BTreeMap<String, BrandingConfig>>,
    messages: Tracked<BTreeMap<String, TenantMessageTemplate>>,
}

impl M2ControlsStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.override_keys, "override_key", self, |k, _| Some(
                k.clone()
            )),
            part!(
                self.override_counters,
                "override_counter",
                self,
                |(tenant, _), _| Some(tenant.clone())
            )
            .readable(),
            part!(self.override_grants, "override_grant", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.windows, "maintenance_window", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.exceptions, "exception", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.updaters, "updater", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.branding, "branding", self, |k, _| Some(k.clone())).readable(),
            part!(self.messages, "message_template", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    /// Seeds built-in default updater catalogue entries and default block/prompt
    /// message templates for `tenant_id`.
    pub fn seed_defaults_for_tenant(&self, tenant_id: &str, now_secs: i64) {
        let mut updaters = self.updaters.lock().unwrap_or_else(|e| e.into_inner());
        let defaults = [
            (
                "os-servicing-stack",
                "OS Servicing Stack & TrustedInstaller",
                "OS Vendor",
                "os",
                "1.0.0",
                true,
                "CN=OS Servicing Publisher, O=OS Vendor",
                None,
            ),
            (
                "dotnet-runtime-servicing",
                ".NET Runtime & NGEN Servicing",
                "OS Vendor",
                "runtime",
                "1.0.0",
                true,
                "CN=Runtime Servicing Publisher, O=OS Vendor",
                None,
            ),
            (
                "builtin-antimalware-defs",
                "Built-in Antimalware Engine & Definitions",
                "OS Vendor",
                "security",
                "1.0.0",
                true,
                "CN=Antimalware Component Publisher, O=OS Vendor",
                None,
            ),
            (
                "browser-auto-updater",
                "Enterprise Browser Self-Updater",
                "Browser Vendor",
                "browser",
                "1.0.0",
                false,
                "CN=Enterprise Browser Updater CA",
                Some("Prefer machine-wide MSI deployment over per-user updater".to_owned()),
            ),
        ];
        for (idx, (slug, name, vendor, cat, ver, enabled, signer, risk)) in
            defaults.into_iter().enumerate()
        {
            let id = format!("{tenant_id}:updater:{idx}");
            updaters.entry(id.clone()).or_insert(UpdaterEntryRecord {
                id,
                tenant_id: tenant_id.to_owned(),
                slug: slug.to_owned(),
                display_name: name.to_owned(),
                vendor_display: vendor.to_owned(),
                category: cat.to_owned(),
                version: ver.to_owned(),
                enabled,
                custom_clone: false,
                signer_anchor: signer.to_owned(),
                risk_note: risk,
                components: vec![json!({ "kind": "installer_designation", "signer": signer })],
            });
        }
        drop(updaters);

        let mut msgs = self.messages.lock().unwrap_or_else(|e| e.into_inner());
        for kind in [
            MessageType::Block,
            MessageType::Prompt,
            MessageType::RequestForm,
            MessageType::OfflineOverridePrompt,
        ] {
            let mut tpl = MessageTemplate::builtin_default(kind);
            tpl.id = format!("{tenant_id}:msg:{}", kind.as_str());
            tpl.tenant_id = tenant_id.to_owned();
            msgs.entry(tpl.id.clone()).or_insert(TenantMessageTemplate {
                tenant_id: tenant_id.to_owned(),
                template: tpl,
                updated_by: "system".to_owned(),
                updated_at_unix_secs: now_secs,
            });
        }
    }

    /// Returns (or generates) the tenant's 256-bit `TenantOverrideKey` (#120).
    pub fn tenant_override_key(&self, tenant_id: &str) -> Result<TenantOverrideKey, &'static str> {
        let mut guard = self.override_keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(tenant_id) {
            return Ok(TenantOverrideKey::from_bytes(*existing.0));
        }
        let mut raw = [0u8; 32];
        crate::tls::fill_random(&mut raw).map_err(|_| "OS CSPRNG unavailable for OTP key")?;
        let key = TenantOverrideKey::from_bytes(raw);
        guard.insert(tenant_id.to_owned(), StoredKey(raw.into()));
        Ok(key)
    }

    /// Installs a deterministic tenant OTP key (useful for tests & KMS bootstrap).
    pub fn set_tenant_override_key(&self, tenant_id: &str, key: TenantOverrideKey) {
        self.override_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant_id.to_owned(), StoredKey((*key.as_bytes()).into()));
    }

    /// Allocates the next monotonic HOTP counter for `(tenant_id, endpoint_id)`.
    pub fn next_override_counter(&self, tenant_id: &str, endpoint_id: &str) -> u64 {
        let mut guard = self
            .override_counters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .entry((tenant_id.to_owned(), endpoint_id.to_owned()))
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    /// Lists override grants for `tenant_id`.
    #[must_use]
    pub fn list_override_grants(&self, tenant_id: &str) -> Vec<OverrideCodeGrantRecord> {
        self.override_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Lists maintenance windows for `tenant_id`.
    #[must_use]
    pub fn list_windows(&self, tenant_id: &str) -> Vec<MaintenanceWindowRecord> {
        self.windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|w| w.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Lists policy exceptions for `tenant_id`.
    #[must_use]
    pub fn list_exceptions(&self, tenant_id: &str) -> Vec<PolicyExceptionRecord> {
        self.exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Marks every active exception of `tenant_id` past its expiry as
    /// expired, returning the records changed (#211). Expired exceptions
    /// no longer apply; the caller logs each one.
    pub fn expire_due(&self, tenant_id: &str, now: i64) -> Vec<PolicyExceptionRecord> {
        let mut guard = self.exceptions.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = Vec::new();
        for rec in guard.values_mut().filter(|e| e.tenant_id == tenant_id) {
            if rec.effective_status(now) == ExceptionStatus::Expired
                && rec.status != ExceptionStatus::Expired
            {
                rec.status = ExceptionStatus::Expired;
                changed.push(rec.clone());
            }
        }
        changed
    }

    /// Records risk acceptance on a pending exception and activates it (#211).
    ///
    /// # Errors
    ///
    /// A message when the exception is missing or not awaiting acceptance.
    pub fn accept_risk(
        &self,
        tenant_id: &str,
        id: &str,
        acceptor: &str,
        now: i64,
    ) -> Result<PolicyExceptionRecord, &'static str> {
        self.accept_risk_resolved(tenant_id, id, acceptor, now, |principal_id| {
            principal_id.to_owned()
        })
        .map(|(_, updated)| updated)
    }

    /// Records risk acceptance on a pending exception, resolving owner and
    /// acceptor identities via `resolve_person` so a user cannot bypass the
    /// `#125` four-eyes check using their own PAT, and returning `(previous, updated)`
    /// so the caller can roll back if mandatory audit logging fails (#211).
    ///
    /// # Errors
    ///
    /// A message when the exception is missing, not awaiting acceptance,
    /// expired, or violates the `#125` distinct-approver check.
    pub fn accept_risk_resolved(
        &self,
        tenant_id: &str,
        id: &str,
        acceptor: &str,
        now: i64,
        resolve_person: impl Fn(&str) -> String,
    ) -> Result<(PolicyExceptionRecord, PolicyExceptionRecord), &'static str> {
        let mut guard = self.exceptions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .get_mut(id)
            .filter(|e| e.tenant_id == tenant_id)
            .ok_or("policy exception not found")?;
        if rec.status != ExceptionStatus::PendingApproval {
            return Err("policy exception is not awaiting risk acceptance");
        }
        if rec.expires_at_unix_secs.is_some_and(|at| at <= now) {
            return Err("policy exception has already expired");
        }
        if matches!(rec.kind, ExceptionKind::BlocklistExemption)
            && resolve_person(&rec.owner_id) == resolve_person(acceptor)
        {
            return Err("blocklist exemptions require a distinct second approver (#125)");
        }
        let prev = rec.clone();
        rec.accepted_by = Some(acceptor.to_owned());
        rec.accepted_at_unix_secs = Some(now);
        rec.approved_by = Some(acceptor.to_owned());
        rec.status = ExceptionStatus::Active;
        Ok((prev, rec.clone()))
    }

    /// Sets the next review of an exception (campaign renewal, #211).
    ///
    /// # Errors
    ///
    /// A message when the exception is missing.
    pub fn set_next_review(
        &self,
        tenant_id: &str,
        id: &str,
        next_review: i64,
    ) -> Result<PolicyExceptionRecord, &'static str> {
        let mut guard = self.exceptions.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .get_mut(id)
            .filter(|e| e.tenant_id == tenant_id)
            .ok_or("policy exception not found")?;
        rec.next_review_at_unix_secs = next_review;
        Ok(rec.clone())
    }

    /// Inserts an exception record directly (tests and hydration).
    pub fn insert_exception(&self, rec: PolicyExceptionRecord) {
        self.exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rec.id.clone(), rec);
    }

    /// Lists updater catalogue entries for `tenant_id`.
    #[must_use]
    pub fn list_updaters(&self, tenant_id: &str) -> Vec<UpdaterEntryRecord> {
        self.updaters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|u| u.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Returns the effective branding config for `tenant_id`.
    #[must_use]
    pub fn get_branding(&self, tenant_id: &str) -> BrandingConfig {
        self.branding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Updates branding for `tenant_id`.
    pub fn set_branding(&self, tenant_id: &str, cfg: BrandingConfig) {
        self.branding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant_id.to_owned(), cfg);
    }

    /// Lists message templates for `tenant_id`.
    #[must_use]
    pub fn list_messages(&self, tenant_id: &str) -> Vec<TenantMessageTemplate> {
        self.messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|m| m.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

/// Mounts all M2 control, branding, and message template routes.
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/override-codes",
            get(list_override_codes).post(issue_override_code),
        )
        .route(
            "/api/v1/override-codes/{id}/revoke",
            post(revoke_override_code),
        )
        .route("/api/v1/windows", get(list_windows).post(create_window))
        .route("/api/v1/windows/{id}", get(get_window).patch(update_window))
        .route("/api/v1/windows/{id}/end", post(end_window))
        .route("/api/v1/windows/{id}/active", get(window_active_eval))
        .route(
            "/api/v1/exceptions",
            get(list_exceptions).post(create_exception),
        )
        .route(
            "/api/v1/exceptions/{id}",
            get(get_exception)
                .patch(update_exception)
                .delete(revoke_exception),
        )
        .route("/api/v1/updaters", get(list_updaters).post(create_updater))
        .route(
            "/api/v1/updaters/{id}",
            get(get_updater).put(update_updater).delete(delete_updater),
        )
        .route("/api/v1/branding", get(get_branding).put(update_branding))
        .route("/api/v1/messages", get(list_messages).post(create_message))
        .route(
            "/api/v1/messages/{id}",
            get(get_message).put(update_message).delete(delete_message),
        )
}

fn perm_access(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

// ============================================================================
// 1. Offline Override Codes (#120)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueOverrideInput {
    endpoint_id: String,
    mode: OverrideMode,
    duration_minutes: u32,
    purpose: String,
    ticket_ref: Option<String>,
    slots: Option<[u32; 5]>,
}

async fn list_override_codes(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("override.view_usage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .m2_controls
        .list_override_grants(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn issue_override_code(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("override.generate"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: IssueOverrideInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.endpoint_id.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "endpoint_id is required",
        );
    }
    if input.purpose.trim().is_empty() || input.purpose.len() > MAX_TEXT_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "purpose is required (1..=1024 characters)",
        );
    }
    let slots = DurationSlots(input.slots.unwrap_or(DEFAULT_DURATION_SLOTS));
    let tenant_key = match state
        .m2_controls
        .tenant_override_key(&principal.acting_tenant)
    {
        Ok(k) => k,
        Err(msg) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Internal server error",
                msg,
            );
        }
    };
    let ep_key = match derive_endpoint_key(&tenant_key, &input.endpoint_id) {
        Ok(k) => k,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e.to_string(),
            );
        }
    };
    let counter = state
        .m2_controls
        .next_override_counter(&principal.acting_tenant, &input.endpoint_id);
    let code = match OtpCode::generate(
        &ep_key,
        slots,
        input.mode,
        input.duration_minutes,
        counter,
        CodeFormat::TenDigit,
    ) {
        Ok(c) => c,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e.to_string(),
            );
        }
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let grant = OverrideCodeGrantRecord {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        endpoint_id: input.endpoint_id.clone(),
        counter,
        mode: input.mode,
        duration_minutes: input.duration_minutes,
        purpose: input.purpose.clone(),
        ticket_ref: input.ticket_ref.clone(),
        issuer_id: principal.id.clone(),
        status: OverrideCodeStatus::AwaitingUse,
        issued_at_unix_secs: now_secs,
        expires_at_unix_secs: now_secs.saturating_add(DEFAULT_OTP_VALIDITY_SECS),
        revoked_by: None,
    };
    state
        .m2_controls
        .override_grants
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), grant.clone());

    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "override_code.issued",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "endpoint",
        &input.endpoint_id,
        &input.endpoint_id,
        None,
        Some(json!({
            "code_id": id,
            "counter": counter,
            "mode": input.mode,
            "duration_minutes": input.duration_minutes,
        })),
        Some(input.purpose),
        input.ticket_ref,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "override_code.issued",
        json!({ "id": grant.id, "endpoint_id": grant.endpoint_id, "mode": grant.mode }),
    );
    (
        StatusCode::CREATED,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({
            "code": code.format_grouped(),
            "code_id": grant.id,
            "counter": grant.counter,
            "expires_at_unix_secs": grant.expires_at_unix_secs,
            "grant": grant,
        })),
    )
        .into_response()
}

async fn revoke_override_code(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("override.revoke"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let updated = {
        let mut guard = state
            .m2_controls
            .override_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|g| g.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "override code grant not found",
            );
        };
        rec.status = OverrideCodeStatus::RevokedPendingCheckin;
        rec.revoked_by = Some(principal.id.clone());
        rec.clone()
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "override_code.revoked",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "override_code",
        &updated.id,
        &updated.endpoint_id,
        None,
        Some(json!({ "status": updated.status })),
        Some("revoked by administrator".to_owned()),
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

// ============================================================================
// 2. Maintenance / Update / Learning Windows (#122)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateWindowInput {
    name: String,
    kind: WindowKind,
    targets: Vec<String>,
    schedule: WindowSchedule,
    duration_minutes: u32,
    ticket_ref: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    user_can_end: bool,
    user_scope: Option<Vec<String>>,
    #[serde(default)]
    require_ticket: TicketRequirement,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateWindowInput {
    name: Option<String>,
    notes: Option<String>,
    ticket_ref: Option<String>,
    duration_minutes: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndWindowInput {
    reason: Option<String>,
}

async fn list_windows(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let at_secs = q
        .get("at")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| state.now_secs());
    let at_ts = Timestamp(at_secs);
    let items: Vec<Value> = state
        .m2_controls
        .list_windows(&principal.acting_tenant)
        .into_iter()
        .map(|rec| {
            let active = is_window_record_active_at(&rec, at_ts);
            json!({
                "record": rec,
                "active_at_query": active,
            })
        })
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len(), "evaluated_at": at_secs })),
    )
        .into_response()
}

fn is_window_record_active_at(rec: &MaintenanceWindowRecord, at: Timestamp) -> bool {
    if matches!(
        rec.window.status,
        WindowStatus::Ended | WindowStatus::Expired | WindowStatus::Cancelled
    ) {
        return false;
    }
    let from = Timestamp(at.0.saturating_sub(86_400));
    rec.window
        .materialize(from, DEFAULT_RRULE_HORIZON_DAYS)
        .map(|instances| instances.iter().any(|inst| inst.is_active_at(at, None)))
        .unwrap_or(false)
}

async fn create_window(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CreateWindowInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.name.trim().is_empty() || input.name.len() > 200 {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "name must be 1..=200 characters",
        );
    }
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let window = MaintenanceWindow {
        id: id.clone(),
        kind: input.kind,
        targets: input.targets,
        schedule: input.schedule,
        duration_minutes: input.duration_minutes,
        condition: None,
        user_scope: input.user_scope,
        learning_target: None,
        user_can_end: input.user_can_end,
        ticket_ref: input.ticket_ref.clone(),
        notes: input.notes.clone(),
        requested_by: principal.id.clone(),
        approved_by: Some(principal.id.clone()),
        status: WindowStatus::Scheduled,
        created_at: Timestamp(now_secs),
    };
    if let Err(e) = window.validate(input.require_ticket) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        );
    }
    let rec = MaintenanceWindowRecord {
        tenant_id: principal.acting_tenant.clone(),
        name: input.name,
        window,
        ended_by: None,
        end_reason: None,
    };
    state
        .m2_controls
        .windows
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), rec.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "window.created",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "maintenance_window",
        &id,
        &rec.name,
        None,
        Some(json!({ "kind": rec.window.kind, "duration_minutes": rec.window.duration_minutes })),
        input.notes,
        input.ticket_ref,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "window.created",
        json!({ "id": id, "name": rec.name, "kind": rec.window.kind }),
    );
    (StatusCode::CREATED, axum::Json(rec)).into_response()
}

async fn get_window(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(rec) = state
        .m2_controls
        .windows
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .filter(|w| w.tenant_id == principal.acting_tenant)
        .cloned()
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "maintenance window not found",
        );
    };
    (StatusCode::OK, axum::Json(rec)).into_response()
}

async fn update_window(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PATCH,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: UpdateWindowInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (prev, updated) = {
        let mut guard = state
            .m2_controls
            .windows
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|w| w.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "maintenance window not found",
            );
        };
        let prev = rec.clone();
        let mut candidate = rec.clone();
        if let Some(name) = input.name {
            candidate.name = name;
        }
        if let Some(notes) = input.notes {
            candidate.window.notes = Some(notes);
        }
        if let Some(ticket) = input.ticket_ref {
            candidate.window.ticket_ref = Some(ticket);
        }
        if let Some(dur) = input.duration_minutes {
            candidate.window.duration_minutes = dur;
        }
        if let Err(e) = candidate.window.validate(TicketRequirement::None) {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e.to_string(),
            );
        }
        *rec = candidate.clone();
        (prev, candidate)
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "window.updated",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "maintenance_window",
        &id,
        &updated.name,
        Some(json!({
            "name": prev.name,
            "duration_minutes": prev.window.duration_minutes,
            "ticket_ref": prev.window.ticket_ref,
        })),
        Some(json!({
            "name": updated.name,
            "duration_minutes": updated.window.duration_minutes,
            "ticket_ref": updated.window.ticket_ref,
        })),
        updated.window.notes.clone(),
        updated.window.ticket_ref.clone(),
    )
    .await
    {
        state
            .m2_controls
            .windows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, prev);
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn end_window(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let reason = if body.is_empty() {
        None
    } else {
        match decode_json_body::<EndWindowInput>(&body) {
            Ok(v) => v.reason,
            Err(r) => return *r,
        }
    };
    let updated = {
        let mut guard = state
            .m2_controls
            .windows
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|w| w.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "maintenance window not found",
            );
        };
        rec.window.status = WindowStatus::Ended;
        rec.ended_by = Some(principal.id.clone());
        rec.end_reason = reason.clone();
        rec.clone()
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "window.ended",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "maintenance_window",
        &id,
        &updated.name,
        None,
        Some(json!({ "status": updated.window.status })),
        reason,
        updated.window.ticket_ref.clone(),
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn window_active_eval(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("maintenance.start_end"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let at_secs = q
        .get("at")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| state.now_secs());
    let at_ts = Timestamp(at_secs);
    let Some(rec) = state
        .m2_controls
        .windows
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .filter(|w| w.tenant_id == principal.acting_tenant)
        .cloned()
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "maintenance window not found",
        );
    };
    let from = Timestamp(at_secs.saturating_sub(86_400));
    let instances = rec
        .window
        .materialize(from, DEFAULT_RRULE_HORIZON_DAYS)
        .unwrap_or_default();
    let active = !matches!(
        rec.window.status,
        WindowStatus::Ended | WindowStatus::Expired | WindowStatus::Cancelled
    ) && instances.iter().any(|inst| inst.is_active_at(at_ts, None));
    (
        StatusCode::OK,
        axum::Json(json!({
            "window_id": id,
            "evaluated_at": at_secs,
            "active": active,
            "upcoming_occurrences": instances.len(),
            "blocklists_still_enforced": true,
        })),
    )
        .into_response()
}

// ============================================================================
// 3. Policy Exceptions & Blocklist-Always-Wins Guard (#124, #125)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateExceptionInput {
    kind: ExceptionKind,
    object_ref: String,
    #[serde(default = "default_json_obj")]
    scope: Value,
    justification: String,
    #[serde(default)]
    compensating_controls: Vec<String>,
    risk_before: RiskLevel,
    risk_after: RiskLevel,
    caveats: Option<String>,
    ticket_ref: Option<String>,
    expires_at_unix_secs: Option<i64>,
    next_review_at_unix_secs: i64,
    #[serde(default)]
    bypasses_blocklist: bool,
    #[serde(default = "default_json_obj")]
    definition: Value,
    #[serde(default)]
    compensating_control_details: Vec<CompensatingControl>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateExceptionInput {
    justification: Option<String>,
    compensating_controls: Option<Vec<String>>,
    next_review_at_unix_secs: Option<i64>,
    status: Option<ExceptionStatus>,
}

fn default_json_obj() -> Value {
    json!({})
}

/// Checks `expires_at` and the compensating controls against the one-year
/// limits of the exceptions process (#211).
fn validate_exception_dates(input: &CreateExceptionInput, now: i64) -> Option<&'static str> {
    let max = now.saturating_add(MAX_REVIEW_HORIZON_SECS);
    if let Some(exp) = input.expires_at_unix_secs
        && (exp <= now || exp > max)
    {
        return Some("expires_at_unix_secs must be in the future and <= 365 days from now (#211)");
    }
    for c in &input.compensating_control_details {
        if c.description.trim().is_empty() || c.description.len() > MAX_TEXT_LEN {
            return Some("compensating control description is required (1..=1024 characters)");
        }
        if c.lifetime_days == 0 || c.lifetime_days > 365 {
            return Some("compensating control lifetime_days must be 1..=365");
        }
        if c.review_date_secs <= now || c.review_date_secs > max {
            return Some("compensating control review_date_secs must be within 365 days (#211)");
        }
    }
    None
}

fn violates_blocklist_invariant(input: &CreateExceptionInput) -> Option<&'static str> {
    if input.bypasses_blocklist {
        return Some("blocklist always wins (#125): exceptions cannot bypass mandatory blocklists");
    }
    let obj_lower = input.object_ref.to_ascii_lowercase();
    if matches!(input.kind, ExceptionKind::ModuleKillSwitch)
        && (obj_lower.contains("blocklist")
            || obj_lower.contains("tamper")
            || obj_lower.contains("telemetry"))
    {
        return Some(
            "kill-switches cannot disable blocklists, tamper protection, or decision telemetry (#124, #125)",
        );
    }
    if matches!(input.kind, ExceptionKind::BlocklistExemption)
        && input
            .scope
            .get("tenant_wide")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return Some("tenant-wide blocklist exemptions are forbidden (#125)");
    }
    if input
        .definition
        .get("disable_blocklist")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Some("blocklist always wins (#125): disable_blocklist is forbidden");
    }
    None
}

async fn list_exceptions(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("exception.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.m2_controls.list_exceptions(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn create_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("exception.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CreateExceptionInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Some(msg) = violates_blocklist_invariant(&input) {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "blocklist-invariant-violation",
            "Blocklist invariant violation",
            msg,
        );
    }
    if input.justification.trim().is_empty() || input.justification.len() > MAX_TEXT_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "justification is required (1..=1024 characters)",
        );
    }
    if input.object_ref.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "object_ref is required",
        );
    }
    let now_secs = state.now_secs();
    let max_review = now_secs.saturating_add(MAX_REVIEW_HORIZON_SECS);
    if input.next_review_at_unix_secs <= now_secs || input.next_review_at_unix_secs > max_review {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "next_review_at_unix_secs must be in the future and <= 365 days from now (#124)",
        );
    }
    if let Some(msg) = validate_exception_dates(&input, now_secs) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        );
    }
    // Residual risk at or above the tenant's high-risk threshold needs an
    // explicit acceptance by a role holding `risk.accept` (#211). Blocklist
    // exemptions always require approval by a distinct second authenticated
    // principal (#125) and never start Active on creation.
    let settings = state.governance.settings(&principal.acting_tenant);
    let can_accept = principal.permissions.contains("risk.accept");
    let needs_acceptance = settings.is_high_risk(input.risk_after);
    let needs_second_approver = matches!(input.kind, ExceptionKind::BlocklistExemption);
    let (status, approved_by, accepted_by, accepted_at) =
        if needs_second_approver || (needs_acceptance && !can_accept) {
            (ExceptionStatus::PendingApproval, None, None, None)
        } else if needs_acceptance || can_accept {
            (
                ExceptionStatus::Active,
                Some(principal.id.clone()),
                Some(principal.id.clone()),
                Some(now_secs),
            )
        } else {
            (
                ExceptionStatus::Active,
                Some(principal.id.clone()),
                None,
                None,
            )
        };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let rec = PolicyExceptionRecord {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        kind: input.kind,
        object_ref: input.object_ref,
        scope: input.scope,
        justification: input.justification.clone(),
        compensating_controls: input.compensating_controls,
        risk_before: input.risk_before,
        risk_after: input.risk_after,
        caveats: input.caveats,
        owner_id: principal.id.clone(),
        approved_by,
        ticket_ref: input.ticket_ref.clone(),
        created_at_unix_secs: now_secs,
        expires_at_unix_secs: input.expires_at_unix_secs,
        next_review_at_unix_secs: input.next_review_at_unix_secs,
        status,
        definition: input.definition,
        compensating_control_details: input.compensating_control_details,
        accepted_by,
        accepted_at_unix_secs: accepted_at,
    };
    state
        .m2_controls
        .exceptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), rec.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "exception.created",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "policy_exception",
        &id,
        &rec.object_ref,
        None,
        Some(json!({
            "kind": rec.kind,
            "risk_after": rec.risk_after,
            "status": rec.status,
            "accepted_by": rec.accepted_by,
            "expires_at_unix_secs": rec.expires_at_unix_secs,
        })),
        Some(input.justification),
        input.ticket_ref,
    )
    .await
    {
        state
            .m2_controls
            .exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "exception.created",
        json!({ "id": id, "kind": rec.kind, "object_ref": rec.object_ref }),
    );
    (StatusCode::CREATED, axum::Json(rec)).into_response()
}

async fn get_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("exception.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(rec) = state
        .m2_controls
        .exceptions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .filter(|e| e.tenant_id == principal.acting_tenant)
        .cloned()
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "policy exception not found",
        );
    };
    (StatusCode::OK, axum::Json(rec)).into_response()
}

async fn update_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PATCH,
        perm_access("exception.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: UpdateExceptionInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    if let Some(ref j) = input.justification
        && (j.trim().is_empty() || j.len() > MAX_TEXT_LEN)
    {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "justification is required (1..=1024 characters)",
        );
    }
    if let Some(review_at) = input.next_review_at_unix_secs
        && (review_at <= now_secs || review_at > now_secs.saturating_add(MAX_REVIEW_HORIZON_SECS))
    {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "next_review_at_unix_secs must be within 365 days (#124)",
        );
    }
    let settings = state.governance.settings(&principal.acting_tenant);
    let can_accept = principal.permissions.contains("risk.accept");
    let (prev, updated) = {
        let mut guard = state
            .m2_controls
            .exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|e| e.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "policy exception not found",
            );
        };
        let prev = rec.clone();
        let mut candidate = rec.clone();
        if let Some(st) = input.status {
            let effective = candidate.effective_status(now_secs);
            match (effective, st) {
                (cur, next) if cur == next => {}
                (ExceptionStatus::Revoked | ExceptionStatus::Expired, _) => {
                    return problem_resp(
                        StatusCode::CONFLICT,
                        "conflict",
                        "Invalid status transition",
                        "revoked or expired policy exceptions cannot be reactivated",
                    );
                }
                (
                    ExceptionStatus::Active | ExceptionStatus::PendingApproval,
                    ExceptionStatus::Revoked,
                ) => {
                    candidate.status = ExceptionStatus::Revoked;
                }
                (ExceptionStatus::PendingApproval, ExceptionStatus::Active) => {
                    if candidate
                        .expires_at_unix_secs
                        .is_some_and(|at| at <= now_secs)
                    {
                        return problem_resp(
                            StatusCode::CONFLICT,
                            "conflict",
                            "Invalid status transition",
                            "policy exception has already expired",
                        );
                    }
                    if matches!(candidate.kind, ExceptionKind::BlocklistExemption)
                        && state.api_auth.person_behind(&candidate.owner_id)
                            == state.api_auth.person_behind(&principal.id)
                    {
                        return problem_resp(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            "Two-person approval required",
                            "blocklist exemptions require approval by a distinct second principal (#125)",
                        );
                    }
                    if settings.is_high_risk(candidate.risk_after) {
                        if !can_accept {
                            return forbidden_missing_perm("risk.accept");
                        }
                        candidate.accepted_by = Some(principal.id.clone());
                        candidate.accepted_at_unix_secs = Some(now_secs);
                    }
                    candidate.approved_by = Some(principal.id.clone());
                    candidate.status = ExceptionStatus::Active;
                }
                _ => {
                    return problem_resp(
                        StatusCode::CONFLICT,
                        "conflict",
                        "Invalid status transition",
                        "unsupported policy exception status transition",
                    );
                }
            }
        }
        if let Some(j) = input.justification {
            candidate.justification = j;
        }
        if let Some(cc) = input.compensating_controls {
            candidate.compensating_controls = cc;
        }
        if let Some(nr) = input.next_review_at_unix_secs {
            candidate.next_review_at_unix_secs = nr;
        }
        *rec = candidate.clone();
        (prev, candidate)
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "exception.updated",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "policy_exception",
        &id,
        &updated.object_ref,
        Some(json!({
            "status": prev.status,
            "approved_by": prev.approved_by,
            "accepted_by": prev.accepted_by,
            "next_review_at_unix_secs": prev.next_review_at_unix_secs,
        })),
        Some(json!({
            "status": updated.status,
            "approved_by": updated.approved_by,
            "accepted_by": updated.accepted_by,
            "next_review_at_unix_secs": updated.next_review_at_unix_secs,
        })),
        Some(updated.justification.clone()),
        updated.ticket_ref.clone(),
    )
    .await
    {
        state
            .m2_controls
            .exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, prev);
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn revoke_exception(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("exception.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let updated = {
        let mut guard = state
            .m2_controls
            .exceptions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|e| e.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "policy exception not found",
            );
        };
        rec.status = ExceptionStatus::Revoked;
        rec.clone()
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "exception.revoked",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "policy_exception",
        &id,
        &updated.object_ref,
        None,
        Some(json!({ "status": updated.status })),
        Some("revoked by administrator".to_owned()),
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

// ============================================================================
// 4. Approved Updater Catalogue (#119)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertUpdaterInput {
    slug: String,
    display_name: String,
    vendor_display: String,
    category: String,
    version: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_true")]
    custom_clone: bool,
    signer_anchor: String,
    risk_note: Option<String>,
    #[serde(default)]
    components: Vec<Value>,
}

fn default_true() -> bool {
    true
}

const VALID_UPDATER_CATEGORIES: &[&str] = &[
    "os",
    "runtime",
    "browser",
    "office",
    "security",
    "driver_hardware",
    "collaboration",
    "dev_tools",
    "other",
];

fn validate_updater_input(input: &UpsertUpdaterInput) -> Result<(), &'static str> {
    if input.slug.trim().is_empty() || input.display_name.trim().is_empty() {
        return Err("slug and display_name are required");
    }
    if input.signer_anchor.trim().is_empty() {
        return Err(
            "updater definitions must be anchored on a signer or hash (path-only entries are rejected, #119)",
        );
    }
    if !VALID_UPDATER_CATEGORIES.contains(&input.category.as_str()) {
        return Err("invalid updater category");
    }
    Ok(())
}

async fn list_updaters(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("catalogue.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.m2_controls.list_updaters(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn create_updater(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("catalogue.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: UpsertUpdaterInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(msg) = validate_updater_input(&input) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        );
    }
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let rec = UpdaterEntryRecord {
        id: id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        slug: input.slug,
        display_name: input.display_name,
        vendor_display: input.vendor_display,
        category: input.category,
        version: input.version,
        enabled: input.enabled,
        custom_clone: input.custom_clone,
        signer_anchor: input.signer_anchor,
        risk_note: input.risk_note,
        components: input.components,
    };
    state
        .m2_controls
        .updaters
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), rec.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "updater.created",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "updater_catalogue",
        &id,
        &rec.slug,
        None,
        Some(json!({ "slug": rec.slug, "enabled": rec.enabled })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::CREATED, axum::Json(rec)).into_response()
}

async fn get_updater(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("catalogue.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(rec) = state
        .m2_controls
        .updaters
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .filter(|u| u.tenant_id == principal.acting_tenant)
        .cloned()
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "updater catalogue entry not found",
        );
    };
    (StatusCode::OK, axum::Json(rec)).into_response()
}

async fn update_updater(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_access("catalogue.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: UpsertUpdaterInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(msg) = validate_updater_input(&input) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            msg,
        );
    }
    let (prev, updated) = {
        let mut guard = state
            .m2_controls
            .updaters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|u| u.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "updater catalogue entry not found",
            );
        };
        let prev = rec.clone();
        rec.slug = input.slug;
        rec.display_name = input.display_name;
        rec.vendor_display = input.vendor_display;
        rec.category = input.category;
        rec.version = input.version;
        rec.enabled = input.enabled;
        rec.custom_clone = input.custom_clone;
        rec.signer_anchor = input.signer_anchor;
        rec.risk_note = input.risk_note;
        rec.components = input.components;
        (prev, rec.clone())
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "updater.updated",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "updater_catalogue",
        &id,
        &updated.slug,
        Some(json!({ "slug": prev.slug, "enabled": prev.enabled, "version": prev.version })),
        Some(
            json!({ "slug": updated.slug, "enabled": updated.enabled, "version": updated.version }),
        ),
        None,
        None,
    )
    .await
    {
        state
            .m2_controls
            .updaters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, prev);
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

async fn delete_updater(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("catalogue.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let removed = {
        let mut guard = state
            .m2_controls
            .updaters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard
            .get(&id)
            .is_some_and(|u| u.tenant_id == principal.acting_tenant)
        {
            guard.remove(&id)
        } else {
            None
        }
    };
    let Some(rec) = removed else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "updater catalogue entry not found",
        );
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "updater.deleted",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "updater_catalogue",
        &rec.id,
        &rec.slug,
        Some(json!({ "slug": rec.slug, "enabled": rec.enabled })),
        None,
        None,
        None,
    )
    .await
    {
        state
            .m2_controls
            .updaters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rec.id.clone(), rec);
        return *r;
    }
    (StatusCode::OK, axum::Json(json!({ "deleted": rec.id }))).into_response()
}

// ============================================================================
// 5. Tenant Branding (#148) & Message Templates (#147)
// ============================================================================

async fn get_branding(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("tenant.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg = state.m2_controls.get_branding(&principal.acting_tenant);
    (StatusCode::OK, axum::Json(cfg)).into_response()
}

async fn update_branding(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_access("branding.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let cfg: BrandingConfig = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let errs = cfg.validate();
    if !errs.is_empty() {
        let msg = errs
            .iter()
            .map(|e| format!("{}: {}", e.field, e.message))
            .collect::<Vec<_>>()
            .join("; ");
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "branding-validation-failed",
            "Branding validation failed",
            msg,
        );
    }
    state
        .m2_controls
        .set_branding(&principal.acting_tenant, cfg.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "branding.updated",
        AuditCategory::Tenant,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "branding",
        &principal.acting_tenant,
        &cfg.product_name,
        None,
        Some(
            json!({ "product_name": cfg.product_name, "organisation_name": cfg.organisation_name }),
        ),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "branding.updated",
        json!({ "product_name": cfg.product_name }),
    );
    (StatusCode::OK, axum::Json(cfg)).into_response()
}

async fn list_messages(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("message.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.m2_controls.list_messages(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn create_message(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("message.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut tpl: MessageTemplate = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    tpl.id = id.clone();
    tpl.tenant_id = principal.acting_tenant.clone();
    let diags = lint_template(&tpl);
    let errors: Vec<String> = diags
        .iter()
        .filter(|d| d.severity == LintSeverity::Error)
        .map(|d| format!("{}: {}", d.code, d.message))
        .collect();
    if !errors.is_empty() {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "message-lint-failed",
            "Message template lint failed",
            errors.join("; "),
        );
    }
    let rec = TenantMessageTemplate {
        tenant_id: principal.acting_tenant.clone(),
        template: tpl,
        updated_by: principal.id.clone(),
        updated_at_unix_secs: state.now_secs(),
    };
    state
        .m2_controls
        .messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), rec.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "message.created",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "message_template",
        &id,
        &rec.template.name,
        None,
        Some(json!({ "name": rec.template.name, "message_type": rec.template.message_type })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    (
        StatusCode::CREATED,
        axum::Json(json!({ "record": rec, "diagnostics": diags })),
    )
        .into_response()
}

async fn get_message(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("message.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(rec) = state
        .m2_controls
        .messages
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .filter(|m| m.tenant_id == principal.acting_tenant)
        .cloned()
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "message template not found",
        );
    };
    (StatusCode::OK, axum::Json(rec)).into_response()
}

async fn update_message(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::PUT,
        perm_access("message.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut tpl: MessageTemplate = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    tpl.id = id.clone();
    tpl.tenant_id = principal.acting_tenant.clone();
    let diags = lint_template(&tpl);
    let errors: Vec<String> = diags
        .iter()
        .filter(|d| d.severity == LintSeverity::Error)
        .map(|d| format!("{}: {}", d.code, d.message))
        .collect();
    if !errors.is_empty() {
        return problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "message-lint-failed",
            "Message template lint failed",
            errors.join("; "),
        );
    }
    let (prev, updated) = {
        let mut guard = state
            .m2_controls
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(&id)
            .filter(|m| m.tenant_id == principal.acting_tenant)
        else {
            return problem_resp(
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "message template not found",
            );
        };
        let prev = rec.clone();
        rec.template = tpl;
        rec.updated_by = principal.id.clone();
        rec.updated_at_unix_secs = state.now_secs();
        (prev, rec.clone())
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "message.updated",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "message_template",
        &id,
        &updated.template.name,
        Some(json!({ "name": prev.template.name, "message_type": prev.template.message_type })),
        Some(
            json!({ "name": updated.template.name, "message_type": updated.template.message_type }),
        ),
        None,
        None,
    )
    .await
    {
        state
            .m2_controls
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, prev);
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "record": updated, "diagnostics": diags })),
    )
        .into_response()
}

async fn delete_message(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::DELETE,
        perm_access("message.manage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let removed = {
        let mut guard = state
            .m2_controls
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard
            .get(&id)
            .is_some_and(|m| m.tenant_id == principal.acting_tenant)
        {
            guard.remove(&id)
        } else {
            None
        }
    };
    let Some(rec) = removed else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "message template not found",
        );
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "message.deleted",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "message_template",
        &rec.template.id,
        &rec.template.name,
        Some(json!({ "name": rec.template.name, "message_type": rec.template.message_type })),
        None,
        None,
        None,
    )
    .await
    {
        state
            .m2_controls
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rec.template.id.clone(), rec);
        return *r;
    }
    (
        StatusCode::OK,
        axum::Json(json!({ "deleted": rec.template.id })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use palisade_proto::events::TenantId;
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use super::*;

    fn token_for(state: &MgmtState, scopes: &[&str], desc: &str) -> String {
        let issued = state
            .api_tokens
            .issue(
                crate::token::CreateTokenRequest {
                    tenant: TenantId(state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: desc.to_owned(),
                    created_by: desc.to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    fn test_app(state: &MgmtState) -> axum::Router {
        use crate::config::{BindTarget, ListenerKind, ListenerSettings};
        let settings = ListenerSettings {
            kind: ListenerKind::Admin,
            bind: BindTarget::Ip([127, 0, 0, 1].into()),
            port: 8443,
            public_url: None,
            body_limit: 16 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            max_connections: 16,
            client_ca_file: None,
        };
        let health = Arc::new(crate::health::Health::new([ListenerKind::Admin]));
        let base = crate::http::routes(crate::http::AppState {
            health,
            detailed_health: false,
        });
        crate::http::apply_stack(
            base.merge(crate::mgmt::routes::router(state.clone())),
            &settings,
        )
    }

    async fn call(
        router: &axum::Router,
        method: &str,
        uri: &str,
        auth: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, auth);
        let req = match body {
            Some(v) => builder
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let res = router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 16 << 20)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, parsed)
    }

    #[tokio::test]
    async fn exception_patch_enforces_risk_accept_transitions_justification_and_audit() {
        let state = MgmtState::for_tests();
        let router = test_app(&state);
        let now = state.now_secs();
        let manager = token_for(&state, &["exception.manage", "exception.view"], "manager");
        let acceptor = token_for(
            &state,
            &["exception.manage", "exception.view", "risk.accept"],
            "acceptor",
        );

        // High-risk exception created without risk.accept starts PendingApproval with approved_by=None.
        let (st, _, ex) = call(
            &router,
            "POST",
            "/api/v1/exceptions",
            &manager,
            Some(json!({
                "kind": "path_exclusion",
                "object_ref": "C:\\Tools\\legacy.exe",
                "justification": "Needed for legacy batch job",
                "risk_before": "high",
                "risk_after": "high",
                "next_review_at_unix_secs": now + 86_400,
                "expires_at_unix_secs": now + 10 * 86_400
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{ex}");
        assert_eq!(ex["status"], "pending_approval");
        assert!(ex["approved_by"].is_null());
        let id = ex["id"].as_str().unwrap().to_owned();

        // Blank justification is rejected on PATCH.
        let (st, _, _) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &manager,
            Some(json!({ "justification": "   " })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Manager without risk.accept cannot activate PendingApproval via PATCH.
        let (st, _, body) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &manager,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["missing_permission"], "risk.accept");

        // Holder of risk.accept activates it, setting accepted_by/accepted_at and writing an audit record.
        let (st, _, active) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &acceptor,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{active}");
        assert_eq!(active["status"], "active");
        assert!(active["accepted_by"].is_string());
        assert!(active["accepted_at_unix_secs"].is_i64());
        assert!(
            state
                .audit
                .all_for_tenant(&state.root_tenant_id.to_string())
                .iter()
                .any(|e| e.action == "exception.updated" && e.target_id == id)
        );

        // Revoking and attempting to resurrect via PATCH is refused with 409 Conflict.
        let (st, _, _) = call(
            &router,
            "DELETE",
            &format!("/api/v1/exceptions/{id}"),
            &manager,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &acceptor,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);

        // An expired exception likewise cannot be reactivated via PATCH.
        {
            let mut guard = state.m2_controls.exceptions.lock().unwrap();
            let rec = guard.get_mut(&id).unwrap();
            rec.status = ExceptionStatus::Active;
            rec.expires_at_unix_secs = Some(now - 60);
        }
        let (st, _, _) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &acceptor,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn blocklist_exemption_requires_distinct_authenticated_second_approver() {
        let state = MgmtState::for_tests();
        let router = test_app(&state);
        let now = state.now_secs();
        let alice = token_for(&state, &["exception.manage", "risk.accept"], "alice");
        let bob = token_for(&state, &["exception.manage", "risk.accept"], "bob");

        // Even with definition.second_approver and risk.accept, blocklist_exemption
        // starts PendingApproval with approved_by = None.
        let (st, _, ex) = call(
            &router,
            "POST",
            "/api/v1/exceptions",
            &alice,
            Some(json!({
                "kind": "blocklist_exemption",
                "object_ref": "sha256:abcd",
                "scope": { "host_id": "ws-01" },
                "justification": "Scoped forensic tooling",
                "risk_before": "critical",
                "risk_after": "high",
                "next_review_at_unix_secs": now + 86_400,
                "definition": { "second_approver": "self-attested-bob" }
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{ex}");
        assert_eq!(ex["status"], "pending_approval");
        assert!(ex["approved_by"].is_null());
        let id = ex["id"].as_str().unwrap().to_owned();

        // Same principal (Alice) cannot self-approve via PATCH or accept_risk.
        let (st, _, _) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &alice,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let owner_id = ex["owner_id"].as_str().unwrap();
        assert!(
            state
                .m2_controls
                .accept_risk(&state.root_tenant_id.to_string(), &id, owner_id, now)
                .is_err()
        );
        // Distinct principal IDs resolving to the same person (e.g. session + PAT) are blocked.
        assert!(
            state
                .m2_controls
                .accept_risk_resolved(
                    &state.root_tenant_id.to_string(),
                    &id,
                    "pat-owned-by-alice",
                    now,
                    |pid| if pid == "pat-owned-by-alice" {
                        owner_id.to_owned()
                    } else {
                        pid.to_owned()
                    },
                )
                .is_err()
        );

        // Distinct authenticated second principal (Bob) can approve and activate.
        let (st, _, approved) = call(
            &router,
            "PATCH",
            &format!("/api/v1/exceptions/{id}"),
            &bob,
            Some(json!({ "status": "active" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{approved}");
        assert_eq!(approved["status"], "active");
        assert_ne!(approved["approved_by"].as_str(), Some(owner_id));
    }

    #[tokio::test]
    async fn override_code_sets_no_store_and_all_m2_mutations_are_audited() {
        let state = MgmtState::for_tests();
        let router = test_app(&state);
        let now = state.now_secs();
        let admin = token_for(
            &state,
            &[
                "override.generate",
                "maintenance.start_end",
                "catalogue.manage",
                "message.manage",
            ],
            "admin",
        );

        // Override code response includes Cache-Control: no-store.
        let (st, hdrs, otp_body) = call(
            &router,
            "POST",
            "/api/v1/override-codes",
            &admin,
            Some(json!({
                "endpoint_id": "ep-01",
                "mode": "audit",
                "duration_minutes": 60,
                "purpose": "Emergency diagnostics"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{otp_body}");
        assert_eq!(
            hdrs.get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Create + PATCH maintenance window -> audits window.updated.
        let (st, _, win) = call(
            &router,
            "POST",
            "/api/v1/windows",
            &admin,
            Some(json!({
                "name": "Patching",
                "kind": "monitor",
                "targets": ["group:workstations"],
                "schedule": WindowSchedule::ScheduledAt {
                    start_at: Timestamp(now + 60),
                },
                "duration_minutes": 60
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{win}");
        let win_id = win["window"]["id"].as_str().unwrap();
        let (st, _, win_upd) = call(
            &router,
            "PATCH",
            &format!("/api/v1/windows/{win_id}"),
            &admin,
            Some(json!({ "name": "Patching Updated" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{win_upd}");

        // Create + PUT + DELETE updater -> audits updater.updated and updater.deleted.
        let (st, _, upd) = call(
            &router,
            "POST",
            "/api/v1/updaters",
            &admin,
            Some(json!({
                "slug": "test-updater",
                "display_name": "Test Updater",
                "vendor_display": "Test Publisher",
                "category": "runtime",
                "version": "1.0",
                "enabled": true,
                "signer_anchor": "sha256:1234"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{upd}");
        let upd_id = upd["id"].as_str().unwrap();
        let (st, _, _) = call(
            &router,
            "PUT",
            &format!("/api/v1/updaters/{upd_id}"),
            &admin,
            Some(json!({
                "slug": "test-updater",
                "display_name": "Test Updater v2",
                "vendor_display": "Test Publisher",
                "category": "runtime",
                "version": "2.0",
                "enabled": true,
                "signer_anchor": "sha256:1234"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = call(
            &router,
            "DELETE",
            &format!("/api/v1/updaters/{upd_id}"),
            &admin,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Create + PUT + DELETE message template -> audits message.updated and message.deleted.
        let mut tpl = MessageTemplate::builtin_default(MessageType::Block);
        tpl.name = "Custom Block".to_owned();
        let (st, _, msg) = call(
            &router,
            "POST",
            "/api/v1/messages",
            &admin,
            Some(serde_json::to_value(&tpl).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{msg}");
        let msg_id = msg["record"]["template"]["id"].as_str().unwrap();
        tpl.name = "Custom Block v2".to_owned();
        let (st, _, _) = call(
            &router,
            "PUT",
            &format!("/api/v1/messages/{msg_id}"),
            &admin,
            Some(serde_json::to_value(&tpl).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = call(
            &router,
            "DELETE",
            &format!("/api/v1/messages/{msg_id}"),
            &admin,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let actions: Vec<String> = state
            .audit
            .all_for_tenant(&state.root_tenant_id.to_string())
            .into_iter()
            .map(|e| e.action)
            .collect();
        for expected in [
            "window.updated",
            "updater.updated",
            "updater.deleted",
            "message.updated",
            "message.deleted",
        ] {
            assert!(
                actions.iter().any(|a| a == expected),
                "missing audit action {expected} in {actions:?}"
            );
        }
    }
}
