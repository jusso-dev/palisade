//! Multi-tenancy hierarchy, template tenant cloning, impersonation scope
//! checks, CIDR allow/block lists, and the operator support-access dial (#128).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, hidden, part};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::PoisonError;

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::auth::{SessionIpBinding, ct_eq, sha256_hex};

/// Maximum nesting depth of organisations under the root tenant (default 4).
pub const MAX_TENANT_DEPTH: usize = 4;

/// Tenant kind in the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantKind {
    /// Single top-level root tenant.
    Root,
    /// Standard customer or organisational unit tenant.
    Organisation,
    /// Template tenant (cannot hold computers; cloned into new organisations).
    Template,
}

/// Lifecycle status of a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantStatus {
    /// Active and writable.
    Active,
    /// Suspended (read-only; agents keep enforcing last policy).
    Suspended,
    /// Soft-deleted pending retention purge.
    Deleting,
}

/// Creation-time deployment hint ("set type").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TenantTypeHint {
    /// Standard persistent fleet.
    #[default]
    Standard,
    /// Non-persistent VDI fleet (minimal inventory, cleanup on power-off).
    NonPersistentVdi,
    /// Loosely connected / offline-heavy endpoints.
    LooselyConnected,
}

/// Support-access dial controlling hosting `instance_operator` access (#128).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SupportAccessLevel {
    /// Instance operators receive 404 on every tenant resource.
    #[default]
    None,
    /// Instance operators may read resources, but writes return 403.
    ReadOnly,
    /// Instance operators have full access until expiry.
    Full,
}

/// The shortest time events can be kept, in days: the longest period that a
/// check before enforcement replays.
pub const MIN_EVENT_RETENTION_DAYS: u32 = crate::lookback::MAX_PERIOD_DAYS;
/// The longest time events can be kept, in days.
pub const MAX_EVENT_RETENTION_DAYS: u32 = 3650;
/// Minimum audit log retention in days (7 years).
pub const MIN_AUDIT_RETENTION_DAYS: u32 = 2555;
/// Minimum required policy reviewers.
pub const MIN_REQUIRED_REVIEWERS: u8 = 1;
/// Maximum required policy reviewers.
pub const MAX_REQUIRED_REVIEWERS: u8 = 3;

/// Tenant security, retention, and workflow settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TenantSettings {
    /// IANA timezone (e.g. `Australia/Sydney`, `UTC`).
    pub timezone: String,
    /// Default language code.
    pub default_language: String,
    /// Email domains for SSO home-realm discovery.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Idle session timeout in minutes (5..=480).
    pub idle_timeout_mins: i64,
    /// Absolute session timeout in minutes.
    pub absolute_timeout_mins: i64,
    /// Session IP binding mode.
    pub session_bind_ip: SessionIpBinding,
    /// Whether TOTP/MFA is mandatory for local accounts.
    pub mfa_required: bool,
    /// When true, local login is disabled except break-glass accounts.
    pub sso_only: bool,
    /// Console/API CIDR allowlist (empty = allow all not blocked).
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    /// Console/API CIDR blocklist.
    #[serde(default)]
    pub ip_blocklist: Vec<String>,
    /// Hosting operator support access dial.
    pub support_access: SupportAccessLevel,
    /// Optional expiry timestamp (epoch seconds) for time-boxed support access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_expires_secs: Option<i64>,
    /// SHA-256 hash of the current support PIN (never returned as plaintext).
    #[serde(default, skip_serializing_if = "hidden")]
    pub support_pin_hash: Option<String>,
    /// Classification banner label (e.g. `"OFFICIAL: Sensitive"`).
    pub data_label: String,
    /// Tenant type hint.
    pub tenant_type: TenantTypeHint,
    /// Days that uploaded events are kept (90 to 3650, default 400; ISM-1988
    /// warns below 365). Older ones are deleted.
    pub retention_days_events: u32,
    /// Audit retention days (minimum 2555 = 7 years).
    pub retention_days_audit: u32,
    /// Whether policy drafts require second-person review by default.
    pub require_review: bool,
    /// Required reviewer count (1..=3).
    pub required_reviewers: u8,
}

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            timezone: "UTC".to_owned(),
            default_language: "en".to_owned(),
            domains: Vec::new(),
            idle_timeout_mins: 30,
            absolute_timeout_mins: 720,
            session_bind_ip: SessionIpBinding::Off,
            mfa_required: false,
            sso_only: false,
            ip_allowlist: Vec::new(),
            ip_blocklist: Vec::new(),
            support_access: SupportAccessLevel::None,
            support_expires_secs: None,
            support_pin_hash: None,
            data_label: String::new(),
            tenant_type: TenantTypeHint::Standard,
            retention_days_events: 400,
            retention_days_audit: 2555,
            require_review: false,
            required_reviewers: 1,
        }
    }
}

/// A tenant node in the multi-tenant tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Tenant {
    /// Tenant UUIDv7.
    pub id: String,
    /// Parent tenant ID (`None` for root).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Tenant kind.
    pub kind: TenantKind,
    /// URL-safe slug (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`).
    pub slug: String,
    /// Display name (1..=100 chars).
    pub display_name: String,
    /// Lifecycle status.
    pub status: TenantStatus,
    /// Optional template tenant ID if cloned from a template.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloned_from_template: Option<String>,
    /// Extended tenant settings.
    pub settings: TenantSettings,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// Errors returned by tenant operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantError {
    /// Invalid slug, display name, or confirmation mismatch.
    Validation(String),
    /// Tenant or parent not found.
    NotFound(String),
    /// Duplicate slug or root already exists.
    Conflict(String),
    /// Nesting depth exceeded or cycle detected.
    Hierarchy(String),
    /// Optimistic concurrency revision mismatch.
    PreconditionFailed {
        /// Current revision on the server.
        current_revision: i64,
    },
}

impl std::fmt::Display for TenantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::NotFound(m) | Self::Conflict(m) | Self::Hierarchy(m) => {
                f.write_str(m)
            }
            Self::PreconditionFailed { current_revision } => {
                write!(
                    f,
                    "revision mismatch; current revision is {current_revision}"
                )
            }
        }
    }
}

/// Validates a tenant slug (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, 1..=63 chars).
pub fn validate_slug(slug: &str) -> Result<(), TenantError> {
    if slug.is_empty() || slug.len() > 63 {
        return Err(TenantError::Validation(
            "tenant slug must be 1..=63 ASCII characters".to_owned(),
        ));
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(TenantError::Validation(
            "tenant slug must start with a lowercase letter or digit".to_owned(),
        ));
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(TenantError::Validation(
            "tenant slug must end with a lowercase letter or digit".to_owned(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(TenantError::Validation(
            "tenant slug may contain only lowercase letters, digits, and '-'".to_owned(),
        ));
    }
    Ok(())
}

/// Whether `entry` is a usable allowlist or blocklist entry: an IP address,
/// a CIDR network, or an overlay preset (`overlay-cgnat`, `overlay-ula`).
#[must_use]
pub fn valid_ip_rule(entry: &str) -> bool {
    let trimmed = entry.trim();
    if palisade_proto::comms::overlay::preset(trimmed).is_some()
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return true;
    }
    let Some((net, prefix)) = trimmed.split_once('/') else {
        return false;
    };
    match (net.parse::<IpAddr>(), prefix.parse::<u8>()) {
        (Ok(IpAddr::V4(_)), Ok(p)) => p <= 32,
        (Ok(IpAddr::V6(_)), Ok(p)) => p <= 128,
        _ => false,
    }
}

/// Validates session timeout bounds and related settings before persisting.
pub fn validate_tenant_settings(settings: &TenantSettings) -> Result<(), TenantError> {
    for (list, entries) in [
        ("ip_allowlist", &settings.ip_allowlist),
        ("ip_blocklist", &settings.ip_blocklist),
    ] {
        if let Some(bad) = entries.iter().find(|e| !valid_ip_rule(e)) {
            return Err(TenantError::Validation(format!(
                "{list}: `{bad}` is not an IP address, CIDR network, or overlay preset \
                 (`overlay-cgnat`, `overlay-ula`)"
            )));
        }
    }
    if !(5..=480).contains(&settings.idle_timeout_mins) {
        return Err(TenantError::Validation(
            "idle_timeout_mins must be between 5 and 480 minutes".to_owned(),
        ));
    }
    if settings.absolute_timeout_mins < settings.idle_timeout_mins
        || settings.absolute_timeout_mins > 43_200
    {
        return Err(TenantError::Validation(
            "absolute_timeout_mins must be between idle_timeout_mins and 43200 (30 days)"
                .to_owned(),
        ));
    }
    if !(MIN_EVENT_RETENTION_DAYS..=MAX_EVENT_RETENTION_DAYS)
        .contains(&settings.retention_days_events)
    {
        return Err(TenantError::Validation(format!(
            "retention_days_events must be between {MIN_EVENT_RETENTION_DAYS} and \
             {MAX_EVENT_RETENTION_DAYS}"
        )));
    }
    if settings.retention_days_audit < MIN_AUDIT_RETENTION_DAYS {
        return Err(TenantError::Validation(format!(
            "retention_days_audit must be at least {MIN_AUDIT_RETENTION_DAYS} days (7 years)"
        )));
    }
    if !(MIN_REQUIRED_REVIEWERS..=MAX_REQUIRED_REVIEWERS).contains(&settings.required_reviewers) {
        return Err(TenantError::Validation(format!(
            "required_reviewers must be between {MIN_REQUIRED_REVIEWERS} and \
             {MAX_REQUIRED_REVIEWERS}"
        )));
    }
    Ok(())
}

/// Checks if `client_ip` is permitted by a tenant's CIDR allowlist/blocklist.
/// Rejects unknown or malformed client addresses whenever either list is configured.
#[must_use]
pub fn check_ip_access(settings: &TenantSettings, client_ip: &str) -> bool {
    let Ok(ip) = client_ip.parse::<IpAddr>() else {
        return settings.ip_allowlist.is_empty() && settings.ip_blocklist.is_empty();
    };
    if settings
        .ip_blocklist
        .iter()
        .any(|cidr| ip_in_cidr(ip, cidr))
    {
        return false;
    }
    if settings.ip_allowlist.is_empty() {
        return true;
    }
    settings
        .ip_allowlist
        .iter()
        .any(|cidr| ip_in_cidr(ip, cidr))
}

/// Parses an IPv4 or IPv6 CIDR (or bare IP) and tests membership. The
/// overlay presets `overlay-cgnat` (`100.64.0.0/10`) and `overlay-ula`
/// (`fc00::/7`) stand for their ranges (#239). An IPv4-mapped IPv6 client
/// address is compared as IPv4.
#[must_use]
pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    if let Some(nets) = palisade_proto::comms::overlay::preset(cidr) {
        return nets.iter().any(|net| ip_in_cidr(ip, net));
    }
    let trimmed = cidr.trim();
    if let Ok(exact) = trimmed.parse::<IpAddr>() {
        return ip == exact;
    }
    let Some((net_str, prefix_str)) = trimmed.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(prefix)) = (net_str.parse::<IpAddr>(), prefix_str.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Checks whether an `instance_operator` principal may access a tenant for a
/// read or write operation according to the tenant's support-access dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportAccessVerdict {
    /// Operator access allowed.
    Allowed,
    /// `support_access == none` or expired -> return 404 to hide tenant.
    NotFound,
    /// `support_access == read_only` and write attempted -> return 403.
    ReadOnlyDenied,
}

/// Evaluates the support-access dial at `now_secs`.
#[must_use]
pub fn evaluate_support_access(
    settings: &TenantSettings,
    is_write: bool,
    now_secs: i64,
) -> SupportAccessVerdict {
    if let Some(exp) = settings.support_expires_secs
        && now_secs >= exp
    {
        return SupportAccessVerdict::NotFound;
    }
    match settings.support_access {
        SupportAccessLevel::None => SupportAccessVerdict::NotFound,
        SupportAccessLevel::ReadOnly => {
            if is_write {
                SupportAccessVerdict::ReadOnlyDenied
            } else {
                SupportAccessVerdict::Allowed
            }
        }
        SupportAccessLevel::Full => SupportAccessVerdict::Allowed,
    }
}

/// Thread-safe in-memory multi-tenant tree store.
#[derive(Debug, Default)]
pub struct TenantStore {
    tenants: Tracked<BTreeMap<String, Tenant>>,
}

impl TenantStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![part!(self.tenants, "tenant", self, |_, v| Some(
            v.id.clone()
        ))]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, Tenant>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ensures a root tenant exists with `id` and returns it.
    pub fn ensure_root(&self, id: Uuid7, slug: &str, display_name: &str) -> Tenant {
        let mut guard = self.lock();
        if let Some(existing) = guard.values().find(|t| t.kind == TenantKind::Root) {
            return existing.clone();
        }
        let tenant = Tenant {
            id: id.to_string(),
            parent_id: None,
            kind: TenantKind::Root,
            slug: slug.to_owned(),
            display_name: display_name.to_owned(),
            status: TenantStatus::Active,
            cloned_from_template: None,
            settings: TenantSettings::default(),
            revision: 1,
        };
        guard.insert(tenant.id.clone(), tenant.clone());
        tenant
    }

    /// Hydrates a persisted tenant from PostgreSQL. When `tenant.kind` is
    /// [`TenantKind::Root`], any synthetic placeholder root with a different ID
    /// is replaced so the persisted root ID becomes authoritative.
    pub fn upsert_hydrated(&self, tenant: Tenant) {
        let mut guard = self.lock();
        if tenant.kind == TenantKind::Root {
            guard.retain(|id, existing| existing.kind != TenantKind::Root || *id == tenant.id);
        }
        guard.insert(tenant.id.clone(), tenant);
    }

    /// Every tenant.
    pub(crate) fn list_all(&self) -> Vec<Tenant> {
        self.lock().values().cloned().collect()
    }

    /// Creates a child organisation or template tenant.
    #[allow(clippy::too_many_arguments)]
    pub fn create_tenant(
        &self,
        id: Uuid7,
        parent_id: Option<String>,
        kind: TenantKind,
        slug: String,
        display_name: String,
        settings: TenantSettings,
        cloned_from_template: Option<String>,
    ) -> Result<Tenant, TenantError> {
        validate_slug(&slug)?;
        validate_tenant_settings(&settings)?;
        let display_name = display_name.trim().to_owned();
        if display_name.is_empty() || display_name.chars().count() > 100 {
            return Err(TenantError::Validation(
                "display_name must be 1..=100 characters".to_owned(),
            ));
        }
        let mut guard = self.lock();
        if guard.values().any(|t| t.slug == slug) {
            return Err(TenantError::Conflict(format!(
                "tenant slug '{slug}' already exists"
            )));
        }
        match kind {
            TenantKind::Root => {
                if parent_id.is_some() {
                    return Err(TenantError::Validation(
                        "root tenant cannot have a parent".to_owned(),
                    ));
                }
                if guard.values().any(|t| t.kind == TenantKind::Root) {
                    return Err(TenantError::Conflict(
                        "a root tenant already exists".to_owned(),
                    ));
                }
            }
            TenantKind::Organisation | TenantKind::Template => {
                let pid = parent_id.as_deref().ok_or_else(|| {
                    TenantError::Validation("non-root tenant requires parent_id".to_owned())
                })?;
                if !guard.contains_key(pid) {
                    return Err(TenantError::NotFound(format!(
                        "parent tenant '{pid}' not found"
                    )));
                }
                let depth = compute_depth(&guard, pid) + 1;
                if depth > MAX_TENANT_DEPTH {
                    return Err(TenantError::Hierarchy(format!(
                        "tenant nesting depth exceeds maximum of {MAX_TENANT_DEPTH}"
                    )));
                }
            }
        }
        let mut settings = settings;
        // Support-access dials and PINs may only be enabled explicitly via the
        // step-up `set_support_access` boundary, never inherited on create/clone.
        settings.support_access = SupportAccessLevel::None;
        settings.support_expires_secs = None;
        settings.support_pin_hash = None;
        if cloned_from_template.is_some() {
            settings.domains.clear();
        }
        let tenant = Tenant {
            id: id.to_string(),
            parent_id,
            kind,
            slug,
            display_name,
            status: TenantStatus::Active,
            cloned_from_template,
            settings,
            revision: 1,
        };
        guard.insert(tenant.id.clone(), tenant.clone());
        Ok(tenant)
    }

    /// Looks up a tenant by ID or slug.
    #[must_use]
    pub fn get(&self, id_or_slug: &str) -> Option<Tenant> {
        let guard = self.lock();
        guard
            .get(id_or_slug)
            .or_else(|| guard.values().find(|t| t.slug == id_or_slug))
            .cloned()
    }

    /// Lists all tenants (optionally restricted to `root_id` and its descendants).
    #[must_use]
    pub fn list(&self, scope_root: Option<&str>, include_descendants: bool) -> Vec<Tenant> {
        let guard = self.lock();
        match scope_root {
            None => guard.values().cloned().collect(),
            Some(root) if !include_descendants => guard.get(root).cloned().into_iter().collect(),
            Some(root) => {
                let allowed = descendants_of_map(&guard, root);
                guard
                    .values()
                    .filter(|t| t.id == root || allowed.contains(&t.id))
                    .cloned()
                    .collect()
            }
        }
    }

    /// Returns the set of ancestor tenant IDs strictly above `tenant_id`.
    #[must_use]
    pub fn ancestors_of(&self, tenant_id: &str) -> BTreeSet<String> {
        let guard = self.lock();
        let mut out = BTreeSet::new();
        let mut cur = guard.get(tenant_id).and_then(|t| t.parent_id.clone());
        while let Some(pid) = cur {
            if !out.insert(pid.clone()) {
                break;
            }
            cur = guard.get(&pid).and_then(|t| t.parent_id.clone());
        }
        out
    }

    /// Returns `true` if `candidate` is a strict descendant of `ancestor`.
    #[must_use]
    pub fn is_descendant(&self, ancestor: &str, candidate: &str) -> bool {
        self.ancestors_of(candidate).contains(ancestor)
    }

    /// Updates a tenant's display name or settings with optional ETag/revision check.
    pub fn update_tenant(
        &self,
        tenant_id: &str,
        display_name: Option<String>,
        settings: Option<TenantSettings>,
        expected_revision: Option<i64>,
    ) -> Result<Tenant, TenantError> {
        let mut guard = self.lock();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| TenantError::NotFound(format!("tenant '{tenant_id}' not found")))?;
        if let Some(exp) = expected_revision
            && t.revision != exp
        {
            return Err(TenantError::PreconditionFailed {
                current_revision: t.revision,
            });
        }
        if let Some(name) = display_name {
            let trimmed = name.trim().to_owned();
            if trimmed.is_empty() || trimmed.chars().count() > 100 {
                return Err(TenantError::Validation(
                    "display_name must be 1..=100 characters".to_owned(),
                ));
            }
            t.display_name = trimmed;
        }
        if let Some(s) = settings {
            validate_tenant_settings(&s)?;
            // Preserve support-access dial, expiry, and PIN hash; those may
            // change only via `set_support_access` (dedicated step-up endpoint).
            let support_access = t.settings.support_access;
            let support_expires_secs = t.settings.support_expires_secs;
            let support_pin_hash = t.settings.support_pin_hash.take();
            t.settings = s;
            t.settings.support_access = support_access;
            t.settings.support_expires_secs = support_expires_secs;
            t.settings.support_pin_hash = support_pin_hash;
        }
        t.revision += 1;
        Ok(t.clone())
    }

    /// Suspends or resumes a tenant.
    pub fn set_status(&self, tenant_id: &str, status: TenantStatus) -> Result<Tenant, TenantError> {
        let mut guard = self.lock();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| TenantError::NotFound(format!("tenant '{tenant_id}' not found")))?;
        if t.kind == TenantKind::Root && status != TenantStatus::Active {
            return Err(TenantError::Validation(
                "root tenant cannot be suspended or deleted".to_owned(),
            ));
        }
        t.status = status;
        t.revision += 1;
        Ok(t.clone())
    }

    /// Soft-deletes a tenant after verifying the typed slug confirmation (#128).
    pub fn soft_delete(&self, tenant_id: &str, confirm_slug: &str) -> Result<Tenant, TenantError> {
        let mut guard = self.lock();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| TenantError::NotFound(format!("tenant '{tenant_id}' not found")))?;
        if t.kind == TenantKind::Root {
            return Err(TenantError::Validation(
                "root tenant cannot be deleted".to_owned(),
            ));
        }
        if t.slug != confirm_slug {
            return Err(TenantError::Validation(
                "confirmation slug does not match tenant slug".to_owned(),
            ));
        }
        t.status = TenantStatus::Deleting;
        t.revision += 1;
        Ok(t.clone())
    }

    /// Updates the tenant's support-access dial and sets an optional time-boxed
    /// expiry and PIN hash.
    pub fn set_support_access(
        &self,
        tenant_id: &str,
        level: SupportAccessLevel,
        expires_secs: Option<i64>,
        support_pin: Option<&str>,
    ) -> Result<Tenant, TenantError> {
        let mut guard = self.lock();
        let t = guard
            .get_mut(tenant_id)
            .ok_or_else(|| TenantError::NotFound(format!("tenant '{tenant_id}' not found")))?;
        t.settings.support_access = level;
        t.settings.support_expires_secs = expires_secs;
        t.settings.support_pin_hash = support_pin.map(sha256_hex);
        t.revision += 1;
        Ok(t.clone())
    }

    /// Verifies a support PIN quoted by an instance operator.
    #[must_use]
    pub fn verify_support_pin(&self, tenant_id: &str, pin: &str) -> bool {
        let guard = self.lock();
        let Some(expected) = guard
            .get(tenant_id)
            .and_then(|t| t.settings.support_pin_hash.as_deref())
        else {
            return false;
        };
        let actual = sha256_hex(pin);
        ct_eq(expected.as_bytes(), actual.as_bytes())
    }
}

fn compute_depth(map: &BTreeMap<String, Tenant>, start_id: &str) -> usize {
    let mut depth = 0usize;
    let mut cur = map.get(start_id).and_then(|t| t.parent_id.as_deref());
    while let Some(pid) = cur {
        depth += 1;
        if depth > MAX_TENANT_DEPTH + 2 {
            break;
        }
        cur = map.get(pid).and_then(|t| t.parent_id.as_deref());
    }
    depth
}

fn descendants_of_map(map: &BTreeMap<String, Tenant>, root_id: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut frontier = vec![root_id.to_owned()];
    while let Some(parent) = frontier.pop() {
        for t in map.values() {
            if t.parent_id.as_deref() == Some(parent.as_str()) && out.insert(t.id.clone()) {
                frontier.push(t.id.clone());
            }
        }
    }
    out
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

    #[test]
    fn tenant_hierarchy_support_access_and_cidr() {
        let store = TenantStore::default();
        let root = store.ensure_root(test_uuid(1), "root", "Root");
        let org = store
            .create_tenant(
                test_uuid(2),
                Some(root.id.clone()),
                TenantKind::Organisation,
                "acme".to_owned(),
                "Acme Corp".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        let child = store
            .create_tenant(
                test_uuid(3),
                Some(org.id.clone()),
                TenantKind::Organisation,
                "acme-sydney".to_owned(),
                "Acme Sydney".to_owned(),
                TenantSettings::default(),
                None,
            )
            .unwrap();
        assert!(store.is_descendant(&root.id, &child.id));
        assert!(store.is_descendant(&org.id, &child.id));
        assert!(!store.is_descendant(&child.id, &org.id));

        // Support access dial defaults to None -> 404.
        assert_eq!(
            evaluate_support_access(&org.settings, false, 1000),
            SupportAccessVerdict::NotFound
        );
        let updated = store
            .set_support_access(
                &org.id,
                SupportAccessLevel::ReadOnly,
                Some(2000),
                Some("123456"),
            )
            .unwrap();
        assert_eq!(
            evaluate_support_access(&updated.settings, false, 1500),
            SupportAccessVerdict::Allowed
        );
        assert_eq!(
            evaluate_support_access(&updated.settings, true, 1500),
            SupportAccessVerdict::ReadOnlyDenied
        );
        assert_eq!(
            evaluate_support_access(&updated.settings, false, 2001),
            SupportAccessVerdict::NotFound
        );
        assert!(store.verify_support_pin(&org.id, "123456"));
        assert!(!store.verify_support_pin(&org.id, "000000"));

        // CIDR allowlist & blocklist.
        let s = TenantSettings {
            ip_allowlist: vec!["100.64.0.0/10".to_owned()],
            ip_blocklist: vec!["100.64.1.99/32".to_owned()],
            ..TenantSettings::default()
        };
        assert!(check_ip_access(&s, "100.64.1.10"));
        assert!(!check_ip_access(&s, "100.64.1.99"));
        assert!(!check_ip_access(&s, "203.0.113.5"));
    }

    #[test]
    fn overlay_presets_in_console_allowlists() {
        let s = TenantSettings {
            ip_allowlist: vec!["overlay-cgnat".to_owned(), "Overlay-ULA".to_owned()],
            ip_blocklist: vec!["100.64.9.9".to_owned()],
            ..TenantSettings::default()
        };
        validate_tenant_settings(&s).unwrap();
        assert!(check_ip_access(&s, "100.64.0.7"));
        assert!(check_ip_access(&s, "100.127.255.254"));
        assert!(check_ip_access(&s, "fd7a:115c:a1e0::7"));
        assert!(check_ip_access(&s, "::ffff:100.64.0.7"));
        assert!(!check_ip_access(&s, "100.64.9.9"));
        assert!(!check_ip_access(&s, "100.128.0.1"));
        assert!(!check_ip_access(&s, "192.168.1.10"));
        assert!(!check_ip_access(&s, "2600::1"));

        for bad in ["overlay", "100.64.0.0/33", "fd00::/129", "not-an-ip", ""] {
            let s = TenantSettings {
                ip_allowlist: vec![bad.to_owned()],
                ..TenantSettings::default()
            };
            assert!(
                matches!(
                    validate_tenant_settings(&s),
                    Err(TenantError::Validation(_))
                ),
                "{bad:?} should be rejected"
            );
        }
        for good in ["10.0.0.0/8", "fd00::/8", "100.64.0.7", "::1"] {
            assert!(valid_ip_rule(good), "{good}");
        }
    }

    #[test]
    fn create_tenant_scrubs_support_access_template_domains_and_enforces_settings_bounds() {
        let store = TenantStore::default();
        let root = store.ensure_root(test_uuid(10), "root", "Root");

        // Invalid retention_days_audit (< 2555) and required_reviewers (0 or 4) rejected.
        let bad_audit = TenantSettings {
            retention_days_audit: MIN_AUDIT_RETENTION_DAYS - 1,
            ..TenantSettings::default()
        };
        assert!(matches!(
            validate_tenant_settings(&bad_audit),
            Err(TenantError::Validation(_))
        ));
        for bad_rev in [0u8, 4u8] {
            let s = TenantSettings {
                required_reviewers: bad_rev,
                ..TenantSettings::default()
            };
            assert!(matches!(
                validate_tenant_settings(&s),
                Err(TenantError::Validation(_))
            ));
        }

        // create_tenant always scrubs support_access / expiry / pin_hash, and clears
        // domains when cloned from a template.
        let polluted = TenantSettings {
            domains: vec!["template.example".to_owned()],
            support_access: SupportAccessLevel::Full,
            support_expires_secs: Some(9_999_999),
            support_pin_hash: Some("deadbeef".to_owned()),
            retention_days_audit: MIN_AUDIT_RETENTION_DAYS,
            required_reviewers: 2,
            ..TenantSettings::default()
        };
        let cloned = store
            .create_tenant(
                test_uuid(11),
                Some(root.id.clone()),
                TenantKind::Organisation,
                "cloned-org".to_owned(),
                "Cloned Org".to_owned(),
                polluted.clone(),
                Some("tpl-1".to_owned()),
            )
            .unwrap();
        assert_eq!(cloned.settings.support_access, SupportAccessLevel::None);
        assert_eq!(cloned.settings.support_expires_secs, None);
        assert_eq!(cloned.settings.support_pin_hash, None);
        assert!(cloned.settings.domains.is_empty());

        // Non-template creation still scrubs support access while preserving explicit domains.
        let direct = store
            .create_tenant(
                test_uuid(12),
                Some(root.id),
                TenantKind::Organisation,
                "direct-org".to_owned(),
                "Direct Org".to_owned(),
                polluted,
                None,
            )
            .unwrap();
        assert_eq!(direct.settings.support_access, SupportAccessLevel::None);
        assert_eq!(direct.settings.support_expires_secs, None);
        assert_eq!(direct.settings.support_pin_hash, None);
        assert_eq!(direct.settings.domains, vec!["template.example".to_owned()]);
    }
}
