//! Append-only, RFC 8785 hash-chained admin audit log (#132, #229).
//!
//! Every administrative, API, CLI, and system mutation writes an immutable
//! [`AuditEntry`] chained to the previous entry for its tenant via
//! `SHA-256(prev_hash || canonical_json(record_without_hash))`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::types::Uuid;

use crate::db::{Database, DbError, TenantScope, TenantTx};

/// Genesis `prev_hash` for sequence number 1 of any tenant chain.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum size of a `before` or `after` JSON snapshot stored inline (256 KiB).
const MAX_SNAPSHOT_BYTES: usize = 256 * 1024;

/// JSON key names redacted automatically inside audit before/after documents.
const SECRET_KEYS: &[&str] = &[
    "password",
    "password_hash",
    "new_password",
    "current_password",
    "secret",
    "secret_encoded",
    "totp_secret",
    "token",
    "token_hash",
    "api_key",
    "private_key",
    "client_secret",
    "recovery_codes",
    "support_pin",
];

/// Actor classification recorded on every audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// Human console or API user.
    User,
    /// Dedicated OAuth/API client.
    ApiClient,
    /// Non-human service account.
    ServiceAccount,
    /// SCIM provisioning connector.
    Scim,
    /// Scheduled or background server job.
    SystemJob,
    /// Hosting instance operator using support access.
    InstanceOperator,
    /// Managed endpoint agent.
    Agent,
}

impl ActorKind {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiClient => "api_client",
            Self::ServiceAccount => "service_account",
            Self::Scim => "scim",
            Self::SystemJob => "system_job",
            Self::InstanceOperator => "instance_operator",
            Self::Agent => "agent",
        }
    }
}

/// Authentication method used by the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// Local username + password only.
    Password,
    /// Local username + password + TOTP MFA.
    PasswordTotp,
    /// WebAuthn passkey.
    Passkey,
    /// OIDC SSO.
    Oidc,
    /// SAML 2.0 SSO.
    Saml,
    /// LDAP bind.
    Ldap,
    /// Admin bearer API token.
    Token,
    /// OAuth client credentials.
    OauthClient,
    /// Internal system action (CLI/job).
    System,
}

impl AuthMethod {
    /// Stable wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::PasswordTotp => "password+totp",
            Self::Passkey => "passkey",
            Self::Oidc => "oidc",
            Self::Saml => "saml",
            Self::Ldap => "ldap",
            Self::Token => "token",
            Self::OauthClient => "oauth_client",
            Self::System => "system",
        }
    }
}

/// Channel through which the audited action arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditChannel {
    /// Web console session.
    Console,
    /// REST API bearer call.
    Api,
    /// CLI (`pal` or `palisade-server`).
    Cli,
    /// SCIM 2.0 endpoint.
    Scim,
    /// Background job runner.
    Job,
    /// Managed endpoint agent.
    Agent,
}

impl AuditChannel {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Api => "api",
            Self::Cli => "cli",
            Self::Scim => "scim",
            Self::Job => "job",
            Self::Agent => "agent",
        }
    }
}

/// High-level audit event category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    /// Authentication, MFA, and session lifecycle.
    Auth,
    /// Tenant tree and settings changes.
    Tenant,
    /// User account administration.
    User,
    /// RBAC roles and role bindings.
    Role,
    /// Computer management.
    Computer,
    /// Computer group and assignment rules.
    Group,
    /// Policy lifecycle, drafts, locks, reviews, publish, rollback.
    Policy,
    /// Rules and rule groups.
    Rule,
    /// Staged rollouts and emergency lockdown.
    Deploy,
    /// Approvals and exceptions.
    Approval,
    /// Data exports and downloads.
    Export,
    /// Audit and privacy operations.
    Audit,
    /// System and operational events.
    System,
}

impl AuditCategory {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Tenant => "tenant",
            Self::User => "user",
            Self::Role => "role",
            Self::Computer => "computer",
            Self::Group => "group",
            Self::Policy => "policy",
            Self::Rule => "rule",
            Self::Deploy => "deploy",
            Self::Approval => "approval",
            Self::Export => "export",
            Self::Audit => "audit",
            Self::System => "system",
        }
    }
}

/// Outcome of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Action succeeded.
    Success,
    /// Action was denied by authentication or RBAC.
    Denied,
    /// Action failed due to validation or runtime error.
    Failed,
}

impl AuditOutcome {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

/// Severity of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    /// Routine operation.
    Info,
    /// Notable administrative change.
    Notice,
    /// Elevated risk or repeated failure.
    Warning,
    /// High-impact or break-glass security event.
    Critical,
}

impl AuditSeverity {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Input to append a new audit record.
#[derive(Debug, Clone)]
pub struct NewAuditRecord {
    /// Tenant whose chain receives this entry.
    pub tenant_id: Uuid7,
    /// Optional child tenant being impersonated.
    pub on_behalf_of_tenant: Option<Uuid7>,
    /// Unique identifier of the acting principal.
    pub actor_id: String,
    /// Kind of actor.
    pub actor_kind: ActorKind,
    /// Human-readable actor display name.
    pub actor_display: String,
    /// Authentication method used.
    pub auth_method: AuthMethod,
    /// Session or token identifier.
    pub session_id: Option<String>,
    /// Source IP address of the request.
    pub source_ip: String,
    /// User-Agent header of the request.
    pub user_agent: String,
    /// Channel (console, api, cli, etc.).
    pub channel: AuditChannel,
    /// Stable verb (for example `policy.publish`).
    pub action: String,
    /// Category.
    pub category: AuditCategory,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Severity.
    pub severity: AuditSeverity,
    /// Target resource type.
    pub target_type: String,
    /// Target resource ID.
    pub target_id: String,
    /// Human-readable target label.
    pub target_display: String,
    /// Optional state before the change (will be redacted and size-capped).
    pub before: Option<Value>,
    /// Optional state after the change (will be redacted and size-capped).
    pub after: Option<Value>,
    /// Optional justification reason.
    pub reason: Option<String>,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Request correlation ID.
    pub request_id: String,
    /// Optional bulk/deploy correlation ID.
    pub correlation_id: Option<String>,
}

/// A persisted, hash-chained admin audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditEntry {
    /// Unique UUIDv7 of this record.
    pub id: String,
    /// Gapless per-tenant monotonic sequence number starting at 1.
    pub seq: i64,
    /// UTC timestamp in RFC 3339 format.
    pub occurred_at: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Optional impersonated tenant ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of_tenant: Option<String>,
    /// Acting principal identifier.
    pub actor_id: String,
    /// Actor classification.
    pub actor_kind: String,
    /// Actor display label.
    pub actor_display: String,
    /// Authentication method.
    pub auth_method: String,
    /// Optional session or token ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Client IP address.
    pub source_ip: String,
    /// Client user agent.
    pub user_agent: String,
    /// Origin channel.
    pub channel: String,
    /// Stable action verb.
    pub action: String,
    /// Audit category.
    pub category: String,
    /// Outcome (`success`, `denied`, `failed`).
    pub outcome: String,
    /// Severity (`info`, `notice`, `warning`, `critical`).
    pub severity: String,
    /// Target type.
    pub target_type: String,
    /// Target ID.
    pub target_id: String,
    /// Target display name.
    pub target_display: String,
    /// Redacted before snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// Redacted after snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
    /// Computed JSON Patch diff between `before` and `after`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<Value>,
    /// Optional reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional ticket reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Request ID.
    pub request_id: String,
    /// Optional correlation ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Hash of the previous entry (`GENESIS_PREV_HASH` for `seq == 1`).
    pub prev_hash: String,
    /// SHA-256 hex digest of `prev_hash || canonical_json(record_without_hash)`.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Builds the canonical payload without `entry_hash` used to compute and
    /// verify the hash chain link.
    #[must_use]
    pub fn canonical_body(&self) -> Value {
        json!({
            "id": self.id,
            "seq": self.seq,
            "occurred_at": self.occurred_at,
            "tenant_id": self.tenant_id,
            "on_behalf_of_tenant": self.on_behalf_of_tenant,
            "actor_id": self.actor_id,
            "actor_kind": self.actor_kind,
            "actor_display": self.actor_display,
            "auth_method": self.auth_method,
            "session_id": self.session_id,
            "source_ip": self.source_ip,
            "user_agent": self.user_agent,
            "channel": self.channel,
            "action": self.action,
            "category": self.category,
            "outcome": self.outcome,
            "severity": self.severity,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "target_display": self.target_display,
            "before": self.before,
            "after": self.after,
            "diff": self.diff,
            "reason": self.reason,
            "ticket_ref": self.ticket_ref,
            "request_id": self.request_id,
            "correlation_id": self.correlation_id,
            "prev_hash": self.prev_hash,
        })
    }

    /// Recomputes the expected SHA-256 chain hash for this entry.
    #[must_use]
    pub fn recompute_hash(&self) -> String {
        compute_entry_hash(&self.prev_hash, &self.canonical_body())
    }
}

/// Result of verifying a tenant's audit hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChainVerification {
    /// Tenant verified.
    pub tenant_id: String,
    /// `true` iff every sequence number is gapless and every hash matches.
    pub valid: bool,
    /// Number of entries verified.
    pub checked_count: u64,
    /// Highest verified sequence number (0 if empty).
    pub latest_seq: i64,
    /// Hash of the latest verified entry, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_hash: Option<String>,
    /// First sequence number where tampering or a gap was detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_broken_seq: Option<i64>,
    /// Human-readable description of the first broken link, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Serializes any [`serde_json::Value`] into deterministic RFC 8785 (JCS)
/// canonical JSON with lexicographically sorted object keys and no extra
/// whitespace.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical_number(n: &serde_json::Number, out: &mut String) {
    if let Some(i) = n.as_i64() {
        out.push_str(&i.to_string());
        return;
    }
    if let Some(u) = n.as_u64() {
        out.push_str(&u.to_string());
        return;
    }
    if let Some(f) = n.as_f64() {
        if !f.is_finite() {
            out.push_str("null");
            return;
        }
        // RFC 8785 Section 3.2.2.3 (ECMAScript Number::toString):
        // -0.0 and +0.0 both serialize as "0".
        if f == 0.0 {
            out.push('0');
            return;
        }
        let abs = f.abs();
        // Integral floats inside exact IEEE-754 integer range [-(2^53), 2^53]
        // (and within fixed-point range < 1e21) serialize without `.0`.
        if f.fract() == 0.0 && abs < 9_007_199_254_740_992.0 {
            #[allow(clippy::cast_possible_truncation)]
            let i = f as i64;
            out.push_str(&i.to_string());
            return;
        }
        // ECMAScript fixed notation for 1e-6 <= |f| < 1e21; scientific otherwise.
        if (1e-6..1e21).contains(&abs) {
            let s = f.to_string();
            if let Some(stripped) = s.strip_suffix(".0") {
                out.push_str(stripped);
            } else {
                out.push_str(&s);
            }
        } else {
            let raw = format!("{f:e}");
            if let Some((mantissa, exp_str)) = raw.split_once('e') {
                let exp: i32 = exp_str.parse().unwrap_or(0);
                let trimmed_mantissa = if mantissa.contains('.') {
                    let m = mantissa.trim_end_matches('0');
                    m.strip_suffix('.').unwrap_or(m)
                } else {
                    mantissa
                };
                out.push_str(trimmed_mantissa);
                if exp >= 0 {
                    use std::fmt::Write as _;
                    let _ = write!(out, "e+{exp}");
                } else {
                    use std::fmt::Write as _;
                    let _ = write!(out, "e{exp}");
                }
            } else {
                out.push_str(&raw);
            }
        }
        return;
    }
    out.push_str(&n.to_string());
}

/// Normalizes an RFC 3339 timestamp into canonical UTC with microsecond
/// precision (matching Postgres `timestamptz` resolution) and trimmed trailing
/// fractional zeros, so whole-second timestamps stay `YYYY-MM-DDTHH:MM:SSZ`
/// and sub-second timestamps round-trip identically through Postgres.
#[must_use]
pub fn normalize_canonical_utc(raw: &str) -> String {
    let Ok(ts) = raw.trim().parse::<jiff::Timestamp>() else {
        return raw.to_owned();
    };
    let secs = ts.as_second();
    // Truncate sub-second nanoseconds to Postgres microsecond precision.
    let micros = ts.subsec_nanosecond().div_euclid(1_000);
    let Ok(base) = jiff::Timestamp::from_second(secs) else {
        return raw.to_owned();
    };
    let base_str = base.to_string(); // e.g. "2026-12-01T00:00:00Z"
    if micros == 0 {
        return base_str;
    }
    let frac = format!("{micros:06}");
    let trimmed = frac.trim_end_matches('0');
    let prefix = base_str.strip_suffix('Z').unwrap_or(&base_str);
    format!("{prefix}.{trimmed}Z")
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_canonical_number(n, out),
        Value::String(s) => {
            if let Ok(escaped) = serde_json::to_string(s) {
                out.push_str(&escaped);
            } else {
                out.push_str("\"\"");
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 orders keys by UTF-16 code units; collect and sort.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(escaped) = serde_json::to_string(k) {
                    out.push_str(&escaped);
                }
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
    }
}

/// Computes `hex(SHA-256(prev_hash || canonical_json(body)))`.
#[must_use]
pub fn compute_entry_hash(prev_hash: &str, body: &Value) -> String {
    let canonical = canonical_json(body);
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(canonical.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Computes `hex(SHA-256(canonical_json(value)))`.
#[must_use]
pub fn canonical_sha256(value: &Value) -> String {
    let canonical = canonical_json(value);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Redacts sensitive keys inside an audit snapshot and enforces the 256 KiB cap.
#[must_use]
pub fn sanitize_audit_doc(value: &Value) -> Value {
    let redacted = redact_value(value);
    let serialized = canonical_json(&redacted);
    if serialized.len() > MAX_SNAPSHOT_BYTES {
        json!({
            "_truncated": true,
            "original_bytes": serialized.len(),
            "sha256": canonical_sha256(&redacted),
        })
    } else {
        redacted
    }
}

fn redact_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SECRET_KEYS.iter().any(|s| lower == *s) {
                    out.insert(k.clone(), Value::String("***".to_owned()));
                } else {
                    out.insert(k.clone(), redact_value(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        other => other.clone(),
    }
}

/// Computes a lightweight RFC 6902 JSON Patch array between two JSON objects.
#[must_use]
pub fn compute_json_patch(before: &Value, after: &Value) -> Value {
    let mut ops = Vec::new();
    diff_values("", before, after, &mut ops);
    Value::Array(ops)
}

fn diff_values(path: &str, before: &Value, after: &Value, ops: &mut Vec<Value>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                let child = format!("{path}/{}", escape_pointer(k));
                match b.get(k) {
                    Some(bv) => diff_values(&child, v, bv, ops),
                    None => ops.push(json!({ "op": "remove", "path": child })),
                }
            }
            for (k, v) in b {
                if !a.contains_key(k) {
                    let child = format!("{path}/{}", escape_pointer(k));
                    ops.push(json!({ "op": "add", "path": child, "value": v }));
                }
            }
        }
        _ => {
            let ptr = if path.is_empty() { "/" } else { path };
            ops.push(json!({ "op": "replace", "path": ptr, "value": after }));
        }
    }
}

fn escape_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

/// Verifies a slice of audit entries belonging to `tenant_id`, ordered by
/// ascending `seq`.
#[must_use]
pub fn verify_chain(tenant_id: &str, entries: &[AuditEntry]) -> ChainVerification {
    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    let mut checked = 0_u64;
    let mut latest_seq = 0_i64;
    let mut latest_hash: Option<String> = None;

    for (expected_seq, entry) in (1_i64..).zip(entries.iter()) {
        if entry.tenant_id != tenant_id {
            return ChainVerification {
                tenant_id: tenant_id.to_owned(),
                valid: false,
                checked_count: checked,
                latest_seq,
                latest_hash,
                first_broken_seq: Some(entry.seq),
                error: Some(format!(
                    "entry seq {} belongs to tenant {}, expected {}",
                    entry.seq, entry.tenant_id, tenant_id
                )),
            };
        }
        if entry.seq != expected_seq {
            return ChainVerification {
                tenant_id: tenant_id.to_owned(),
                valid: false,
                checked_count: checked,
                latest_seq,
                latest_hash,
                first_broken_seq: Some(expected_seq),
                error: Some(format!(
                    "sequence gap at seq {}: expected {}",
                    entry.seq, expected_seq
                )),
            };
        }
        if entry.prev_hash != expected_prev {
            return ChainVerification {
                tenant_id: tenant_id.to_owned(),
                valid: false,
                checked_count: checked,
                latest_seq,
                latest_hash,
                first_broken_seq: Some(entry.seq),
                error: Some(format!(
                    "prev_hash mismatch at seq {}: chain continuity broken",
                    entry.seq
                )),
            };
        }
        let recomputed = entry.recompute_hash();
        if entry.entry_hash != recomputed {
            return ChainVerification {
                tenant_id: tenant_id.to_owned(),
                valid: false,
                checked_count: checked,
                latest_seq,
                latest_hash,
                first_broken_seq: Some(entry.seq),
                error: Some(format!(
                    "entry_hash mismatch at seq {}: record was modified after append",
                    entry.seq
                )),
            };
        }
        checked += 1;
        latest_seq = entry.seq;
        expected_prev = entry.entry_hash.clone();
        latest_hash = Some(entry.entry_hash.clone());
    }

    ChainVerification {
        tenant_id: tenant_id.to_owned(),
        valid: true,
        checked_count: checked,
        latest_seq,
        latest_hash,
        first_broken_seq: None,
        error: None,
    }
}

/// In-memory append-only hash-chained admin audit log (and mirror for tests).
#[derive(Debug, Default)]
pub struct AuditLog {
    chains: Mutex<BTreeMap<String, Vec<AuditEntry>>>,
    /// Latest verification per tenant with its time, for status displays.
    recent: Mutex<BTreeMap<String, (i64, ChainVerification)>>,
}

impl AuditLog {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Vec<AuditEntry>>> {
        self.chains.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends a new record to the tenant's hash chain and returns the sealed
    /// [`AuditEntry`].
    pub fn append(&self, record: NewAuditRecord, id: Uuid7, occurred_at: String) -> AuditEntry {
        let tenant_key = record.tenant_id.to_string();
        let mut guard = self.lock();
        let chain = guard.entry(tenant_key.clone()).or_default();
        let (seq, prev_hash) = match chain.last() {
            Some(last) => (last.seq + 1, last.entry_hash.clone()),
            None => (1, GENESIS_PREV_HASH.to_owned()),
        };

        let before = record.before.as_ref().map(sanitize_audit_doc);
        let after = record.after.as_ref().map(sanitize_audit_doc);
        let diff = match (&before, &after) {
            (Some(b), Some(a)) => Some(compute_json_patch(b, a)),
            _ => None,
        };

        let mut entry = AuditEntry {
            id: id.to_string(),
            seq,
            occurred_at,
            tenant_id: tenant_key,
            on_behalf_of_tenant: record.on_behalf_of_tenant.map(|t| t.to_string()),
            actor_id: record.actor_id,
            actor_kind: record.actor_kind.as_str().to_owned(),
            actor_display: record.actor_display,
            auth_method: record.auth_method.as_str().to_owned(),
            session_id: record.session_id,
            source_ip: record.source_ip,
            user_agent: record.user_agent,
            channel: record.channel.as_str().to_owned(),
            action: record.action,
            category: record.category.as_str().to_owned(),
            outcome: record.outcome.as_str().to_owned(),
            severity: record.severity.as_str().to_owned(),
            target_type: record.target_type,
            target_id: record.target_id,
            target_display: record.target_display,
            before,
            after,
            diff,
            reason: record.reason,
            ticket_ref: record.ticket_ref,
            request_id: record.request_id,
            correlation_id: record.correlation_id,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = entry.recompute_hash();
        chain.push(entry.clone());
        entry
    }

    /// Lists audit entries for `tenant_id`, optionally resuming after
    /// `after_seq` (checkpoint pull, #132) and capped at `limit`.
    #[must_use]
    pub fn list(&self, tenant_id: &str, after_seq: Option<i64>, limit: usize) -> Vec<AuditEntry> {
        let guard = self.lock();
        let Some(chain) = guard.get(tenant_id) else {
            return Vec::new();
        };
        chain
            .iter()
            .filter(|e| after_seq.is_none_or(|a| e.seq > a))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Returns all entries for `tenant_id`.
    #[must_use]
    pub fn all_for_tenant(&self, tenant_id: &str) -> Vec<AuditEntry> {
        self.lock().get(tenant_id).cloned().unwrap_or_default()
    }

    /// Verifies the full hash chain for `tenant_id`.
    #[must_use]
    pub fn verify(&self, tenant_id: &str) -> ChainVerification {
        let entries = self.all_for_tenant(tenant_id);
        verify_chain(tenant_id, &entries)
    }

    /// A verification of `tenant_id`'s chain made at most `max_age_secs` ago.
    #[must_use]
    pub fn recent_verification(
        &self,
        tenant_id: &str,
        now_secs: i64,
        max_age_secs: i64,
    ) -> Option<ChainVerification> {
        self.recent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant_id)
            .filter(|(at, _)| (0..=max_age_secs).contains(&now_secs.saturating_sub(*at)))
            .map(|(_, v)| v.clone())
    }

    /// Remembers `verification` for [`Self::recent_verification`].
    pub fn remember_verification(&self, now_secs: i64, verification: &ChainVerification) {
        self.recent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                verification.tenant_id.clone(),
                (now_secs, verification.clone()),
            );
    }

    /// Mirrors an already-committed Postgres audit entry into the in-memory
    /// cache preserving its authoritative sequence number and hash.
    pub fn mirror_committed(&self, entry: AuditEntry) {
        let mut guard = self.lock();
        let chain = guard.entry(entry.tenant_id.clone()).or_default();
        // Commits nearly always arrive in order; only a late one needs a search.
        if chain.last().is_none_or(|last| last.seq < entry.seq) {
            chain.push(entry);
            return;
        }
        if chain.iter().any(|e| e.seq == entry.seq) {
            return;
        }
        chain.push(entry);
        chain.sort_by_key(|e| e.seq);
    }

    /// Test-only helper to tamper with an entry in memory and verify detection.
    #[cfg(test)]
    pub(crate) fn tamper_action_for_test(&self, tenant_id: &str, seq: i64, new_action: &str) {
        let mut guard = self.lock();
        if let Some(chain) = guard.get_mut(tenant_id)
            && let Some(entry) = chain.iter_mut().find(|e| e.seq == seq)
        {
            entry.action = new_action.to_owned();
        }
    }
}

/// Appends an [`AuditEntry`] inside a tenant-scoped Postgres transaction using
/// strictly `SELECT` and `INSERT` (`palisade_runtime` privileges).
pub async fn pg_append_audit(
    tx: &mut TenantTx,
    record: NewAuditRecord,
    id: Uuid7,
    occurred_at: String,
) -> Result<AuditEntry, DbError> {
    let tenant_uuid = Uuid::from_bytes(*record.tenant_id.as_bytes());
    let id_uuid = Uuid::from_bytes(*id.as_bytes());
    let obo_uuid = record
        .on_behalf_of_tenant
        .map(|t| Uuid::from_bytes(*t.as_bytes()));

    // Serialize appends per tenant using a transaction-scoped advisory lock
    // derived from the tenant UUID's first 8 bytes.
    let mut key_bytes = [0u8; 8];
    key_bytes.copy_from_slice(&record.tenant_id.as_bytes()[..8]);
    let lock_key = i64::from_be_bytes(key_bytes);
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(tx.conn())
        .await?;

    let head: Option<(i64, String)> = sqlx::query_as(
        "SELECT seq, entry_hash FROM palisade.admin_audit
         WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(tenant_uuid)
    .fetch_optional(tx.conn())
    .await?;

    let (seq, prev_hash) = match head {
        Some((s, h)) => (s + 1, h),
        None => (1, GENESIS_PREV_HASH.to_owned()),
    };

    let before = record.before.as_ref().map(sanitize_audit_doc);
    let after = record.after.as_ref().map(sanitize_audit_doc);
    let diff = match (&before, &after) {
        (Some(b), Some(a)) => Some(compute_json_patch(b, a)),
        _ => None,
    };

    let occurred_at = normalize_canonical_utc(&occurred_at);
    let mut entry = AuditEntry {
        id: id.to_string(),
        seq,
        occurred_at: occurred_at.clone(),
        tenant_id: record.tenant_id.to_string(),
        on_behalf_of_tenant: record.on_behalf_of_tenant.map(|t| t.to_string()),
        actor_id: record.actor_id,
        actor_kind: record.actor_kind.as_str().to_owned(),
        actor_display: record.actor_display,
        auth_method: record.auth_method.as_str().to_owned(),
        session_id: record.session_id,
        source_ip: record.source_ip,
        user_agent: record.user_agent,
        channel: record.channel.as_str().to_owned(),
        action: record.action,
        category: record.category.as_str().to_owned(),
        outcome: record.outcome.as_str().to_owned(),
        severity: record.severity.as_str().to_owned(),
        target_type: record.target_type,
        target_id: record.target_id,
        target_display: record.target_display,
        before,
        after,
        diff,
        reason: record.reason,
        ticket_ref: record.ticket_ref,
        request_id: record.request_id,
        correlation_id: record.correlation_id,
        prev_hash,
        entry_hash: String::new(),
    };
    entry.entry_hash = entry.recompute_hash();

    let before_str = entry.before.as_ref().map(canonical_json);
    let after_str = entry.after.as_ref().map(canonical_json);
    let diff_str = entry.diff.as_ref().map(canonical_json);

    sqlx::query(
        "INSERT INTO palisade.admin_audit (
            tenant_id, seq, id, occurred_at, on_behalf_of_tenant,
            actor_id, actor_kind, actor_display, auth_method, session_id,
            source_ip, user_agent, channel, action, category, outcome, severity,
            target_type, target_id, target_display,
            before_doc, after_doc, diff_doc,
            reason, ticket_ref, request_id, correlation_id,
            prev_hash, entry_hash
         ) VALUES (
            $1, $2, $3, $4::text::timestamptz, $5,
            $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15, $16, $17,
            $18, $19, $20,
            $21::text::jsonb, $22::text::jsonb, $23::text::jsonb,
            $24, $25, $26, $27,
            $28, $29
         )",
    )
    .bind(tenant_uuid)
    .bind(entry.seq)
    .bind(id_uuid)
    .bind(&occurred_at)
    .bind(obo_uuid)
    .bind(&entry.actor_id)
    .bind(&entry.actor_kind)
    .bind(&entry.actor_display)
    .bind(&entry.auth_method)
    .bind(&entry.session_id)
    .bind(&entry.source_ip)
    .bind(&entry.user_agent)
    .bind(&entry.channel)
    .bind(&entry.action)
    .bind(&entry.category)
    .bind(&entry.outcome)
    .bind(&entry.severity)
    .bind(&entry.target_type)
    .bind(&entry.target_id)
    .bind(&entry.target_display)
    .bind(before_str)
    .bind(after_str)
    .bind(diff_str)
    .bind(&entry.reason)
    .bind(&entry.ticket_ref)
    .bind(&entry.request_id)
    .bind(&entry.correlation_id)
    .bind(&entry.prev_hash)
    .bind(&entry.entry_hash)
    .execute(tx.conn())
    .await?;

    Ok(entry)
}

#[derive(sqlx::FromRow)]
struct PgAuditRow {
    id: Uuid,
    seq: i64,
    occurred_at: String,
    tenant_id: Uuid,
    on_behalf_of_tenant: Option<Uuid>,
    actor_id: String,
    actor_kind: String,
    actor_display: String,
    auth_method: String,
    session_id: Option<String>,
    source_ip: String,
    user_agent: String,
    channel: String,
    action: String,
    category: String,
    outcome: String,
    severity: String,
    target_type: String,
    target_id: String,
    target_display: String,
    before_doc: Option<String>,
    after_doc: Option<String>,
    diff_doc: Option<String>,
    reason: Option<String>,
    ticket_ref: Option<String>,
    request_id: String,
    correlation_id: Option<String>,
    prev_hash: String,
    entry_hash: String,
}

impl PgAuditRow {
    fn into_entry(self) -> AuditEntry {
        AuditEntry {
            id: self.id.to_string(),
            seq: self.seq,
            occurred_at: normalize_canonical_utc(&self.occurred_at),
            tenant_id: self.tenant_id.to_string(),
            on_behalf_of_tenant: self.on_behalf_of_tenant.map(|u| u.to_string()),
            actor_id: self.actor_id,
            actor_kind: self.actor_kind,
            actor_display: self.actor_display,
            auth_method: self.auth_method,
            session_id: self.session_id,
            source_ip: self.source_ip,
            user_agent: self.user_agent,
            channel: self.channel,
            action: self.action,
            category: self.category,
            outcome: self.outcome,
            severity: self.severity,
            target_type: self.target_type,
            target_id: self.target_id,
            target_display: self.target_display,
            before: self
                .before_doc
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            after: self
                .after_doc
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            diff: self
                .diff_doc
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok()),
            reason: self.reason,
            ticket_ref: self.ticket_ref,
            request_id: self.request_id,
            correlation_id: self.correlation_id,
            prev_hash: self.prev_hash,
            entry_hash: self.entry_hash,
        }
    }
}

/// Lists durable `palisade.admin_audit` entries for `tenant_id` directly from
/// Postgres, resuming strictly after `after_seq` and capped at `limit`.
pub async fn pg_list_audit(
    db: &Database,
    tenant_id: Uuid7,
    after_seq: Option<i64>,
    limit: usize,
) -> Result<Vec<AuditEntry>, DbError> {
    let tenant_uuid = Uuid::from_bytes(*tenant_id.as_bytes());
    let mut tx = db.tenant_snapshot(&TenantScope::one(tenant_uuid)).await?;
    let after = after_seq.unwrap_or(0);
    let cap = i64::try_from(limit.min(10_000)).unwrap_or(10_000);
    let rows: Vec<PgAuditRow> = sqlx::query_as(
        "SELECT id, seq,
                to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                tenant_id, on_behalf_of_tenant,
                actor_id, actor_kind, actor_display, auth_method, session_id,
                source_ip, user_agent, channel, action, category, outcome, severity,
                target_type, target_id, target_display,
                before_doc::text AS before_doc,
                after_doc::text AS after_doc,
                diff_doc::text AS diff_doc,
                reason, ticket_ref, request_id, correlation_id,
                prev_hash, entry_hash
         FROM palisade.admin_audit
         WHERE tenant_id = $1 AND seq > $2
         ORDER BY seq ASC
         LIMIT $3",
    )
    .bind(tenant_uuid)
    .bind(after)
    .bind(cap)
    .fetch_all(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(rows.into_iter().map(PgAuditRow::into_entry).collect())
}

/// Verifies a tenant's `palisade.admin_audit` hash chain directly in Postgres
/// using bounded keyset batches inside one consistent snapshot transaction.
/// Returns an error if the tenant does not exist.
pub async fn pg_verify_tenant_chain(
    db: &Database,
    tenant_id: Uuid7,
) -> Result<ChainVerification, DbError> {
    const BATCH_SIZE: i64 = 500;
    let tenant_uuid = Uuid::from_bytes(*tenant_id.as_bytes());
    let mut tx = db.tenant_snapshot(&TenantScope::one(tenant_uuid)).await?;

    let tenant_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM palisade.tenant WHERE id = $1)")
            .bind(tenant_uuid)
            .fetch_one(tx.conn())
            .await?;
    if !tenant_exists {
        tx.commit().await?;
        return Err(DbError(format!("tenant '{tenant_id}' not found")));
    }

    let mut expected_seq: i64 = 1;
    let mut expected_prev = GENESIS_PREV_HASH.to_owned();
    let mut checked: u64 = 0;
    let mut latest_seq: i64 = 0;
    let mut latest_hash: Option<String> = None;
    let mut cursor_seq: i64 = 0;

    loop {
        let rows: Vec<PgAuditRow> = sqlx::query_as(
            "SELECT id, seq,
                    to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                    tenant_id, on_behalf_of_tenant,
                    actor_id, actor_kind, actor_display, auth_method, session_id,
                    source_ip, user_agent, channel, action, category, outcome, severity,
                    target_type, target_id, target_display,
                    before_doc::text AS before_doc,
                    after_doc::text AS after_doc,
                    diff_doc::text AS diff_doc,
                    reason, ticket_ref, request_id, correlation_id,
                    prev_hash, entry_hash
             FROM palisade.admin_audit
             WHERE tenant_id = $1 AND seq > $2
             ORDER BY seq ASC
             LIMIT $3",
        )
        .bind(tenant_uuid)
        .bind(cursor_seq)
        .bind(BATCH_SIZE)
        .fetch_all(tx.conn())
        .await?;

        if rows.is_empty() {
            break;
        }
        let batch_len = rows.len();
        for row in rows {
            cursor_seq = row.seq;
            let entry = row.into_entry();
            if entry.seq != expected_seq {
                tx.commit().await?;
                return Ok(ChainVerification {
                    tenant_id: tenant_id.to_string(),
                    valid: false,
                    checked_count: checked,
                    latest_seq,
                    latest_hash,
                    first_broken_seq: Some(expected_seq),
                    error: Some(format!(
                        "sequence gap: expected seq {expected_seq}, found {}",
                        entry.seq
                    )),
                });
            }
            if entry.prev_hash != expected_prev {
                tx.commit().await?;
                return Ok(ChainVerification {
                    tenant_id: tenant_id.to_string(),
                    valid: false,
                    checked_count: checked,
                    latest_seq,
                    latest_hash,
                    first_broken_seq: Some(entry.seq),
                    error: Some(format!(
                        "prev_hash mismatch at seq {}: expected {}, found {}",
                        entry.seq, expected_prev, entry.prev_hash
                    )),
                });
            }
            let recomputed = entry.recompute_hash();
            if entry.entry_hash != recomputed {
                tx.commit().await?;
                return Ok(ChainVerification {
                    tenant_id: tenant_id.to_string(),
                    valid: false,
                    checked_count: checked,
                    latest_seq,
                    latest_hash,
                    first_broken_seq: Some(entry.seq),
                    error: Some(format!(
                        "entry_hash mismatch at seq {}: expected {}, found {}",
                        entry.seq, recomputed, entry.entry_hash
                    )),
                });
            }
            expected_prev = entry.entry_hash.clone();
            latest_seq = entry.seq;
            latest_hash = Some(entry.entry_hash);
            expected_seq += 1;
            checked += 1;
        }
        if i64::try_from(batch_len).unwrap_or(i64::MAX) < BATCH_SIZE {
            break;
        }
    }

    tx.commit().await?;
    Ok(ChainVerification {
        tenant_id: tenant_id.to_string(),
        valid: true,
        checked_count: checked,
        latest_seq,
        latest_hash,
        first_broken_seq: None,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    fn sample_record(tenant_id: Uuid7, action: &str) -> NewAuditRecord {
        NewAuditRecord {
            tenant_id,
            on_behalf_of_tenant: None,
            actor_id: "user-1".to_owned(),
            actor_kind: ActorKind::User,
            actor_display: "Alice".to_owned(),
            auth_method: AuthMethod::PasswordTotp,
            session_id: Some("sess-1".to_owned()),
            source_ip: "198.51.100.10".to_owned(),
            user_agent: "palisade-test".to_owned(),
            channel: AuditChannel::Console,
            action: action.to_owned(),
            category: AuditCategory::Policy,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "policy".to_owned(),
            target_id: "pol-1".to_owned(),
            target_display: "Workstations".to_owned(),
            before: Some(json!({ "mode": "audit", "password": "secret" })),
            after: Some(json!({ "mode": "enforce", "password": "secret2" })),
            reason: Some("Rollout".to_owned()),
            ticket_ref: Some("CHG-123".to_owned()),
            request_id: "req-1".to_owned(),
            correlation_id: None,
        }
    }

    #[test]
    fn canonical_json_sorts_keys_recursively() {
        let a = json!({ "z": 1, "a": { "d": true, "b": [2, 1] } });
        let b = json!({ "a": { "b": [2, 1], "d": true }, "z": 1 });
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"b":[2,1],"d":true},"z":1}"#);
    }

    #[test]
    fn hash_chain_verifies_and_detects_tampering_and_gaps() {
        let log = AuditLog::default();
        let tenant = test_uuid(1);
        let e1 = log.append(
            sample_record(tenant, "policy.create"),
            test_uuid(10),
            "2026-12-01T00:00:00Z".to_owned(),
        );
        let e2 = log.append(
            sample_record(tenant, "policy.publish"),
            test_uuid(11),
            "2026-12-01T00:01:00Z".to_owned(),
        );
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.prev_hash, GENESIS_PREV_HASH);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        // Secrets inside before/after are redacted.
        assert_eq!(e1.before.as_ref().unwrap()["password"], "***");
        assert_eq!(e1.after.as_ref().unwrap()["password"], "***");

        let tenant_str = tenant.to_string();
        let ok = log.verify(&tenant_str);
        assert!(ok.valid);
        assert_eq!(ok.checked_count, 2);
        assert_eq!(ok.latest_seq, 2);

        // Tampering with seq 1 is detected immediately.
        log.tamper_action_for_test(&tenant_str, 1, "policy.tampered");
        let broken = log.verify(&tenant_str);
        assert!(!broken.valid);
        assert_eq!(broken.first_broken_seq, Some(1));

        // Sequence gap detection.
        let gap = verify_chain(&tenant_str, std::slice::from_ref(&e2));
        assert!(!gap.valid);
        assert_eq!(gap.first_broken_seq, Some(1));
    }

    #[test]
    fn canonical_json_normalizes_numbers_and_utc_timestamps() {
        let val = json!({
            "neg_zero": -0.0,
            "whole_float": 1.0,
            "frac": 1.5,
            "big": 1e21_f64
        });
        assert_eq!(
            canonical_json(&val),
            r#"{"big":1e+21,"frac":1.5,"neg_zero":0,"whole_float":1}"#
        );
        assert_eq!(
            normalize_canonical_utc("2026-12-01T00:00:00.000000Z"),
            "2026-12-01T00:00:00Z"
        );
        assert_eq!(
            normalize_canonical_utc("2026-12-01T00:00:00.123456789Z"),
            "2026-12-01T00:00:00.123456Z"
        );
        assert_eq!(
            normalize_canonical_utc("2026-12-01T00:00:00.500000Z"),
            "2026-12-01T00:00:00.5Z"
        );
    }
}
