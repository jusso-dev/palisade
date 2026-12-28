//! The tenant's self-service catalogue: versioned publishing, the blocklist
//! guard, approved alternatives, install brokering with seats, requests
//! for new apps, the catalogue log and JSON import/export (#145).
//!
//! Each tenant has its own partition, so tenants never see each other's
//! items, seats or logs. Every operation on a partition runs under one
//! lock, so a visibility check, the seat assignment and the log entry for
//! an install are a single step.

#![forbid(unsafe_code)]

use crate::mgmt::auth::{random_token_256, sha256_hex};
use crate::mgmt::tracked::{Part, Tracked, hidden, part, part_value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::PoisonError;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::licence::{
    Assignee, KeyError, KeyVault, SealedKey, SeatLedger, SeatOutcome, SeatReport,
};
use super::model::{
    CatalogueItem, DEFAULT_CATEGORIES, DetectionRule, Elevation, InstallSource, ItemError,
    SeatAssignment, Viewer, check_id, is_sha256_hex,
};

/// Most alternatives a block dialog shows.
pub const MAX_ALTERNATIVES: usize = 3;
/// Most log entries kept per tenant before the oldest are dropped.
pub const MAX_LOG_ENTRIES: usize = 100_000;
/// Most open requests per tenant.
pub const MAX_REQUESTS: usize = 10_000;
/// Lifetime of a single-use install grant token, in seconds (4 hours).
pub const INSTALL_GRANT_TTL_SECS: i64 = 4 * 60 * 60;
/// Most pending install grants kept per tenant at once.
pub const MAX_PENDING_GRANTS: usize = 10_000;
/// The import/export format identifier.
pub const EXPORT_FORMAT: &str = "palisade.self_service_catalogue.v1";
/// What the item shows when every seat is taken.
pub const NO_LICENCES_MESSAGE: &str = "No licences available \u{2013} request";

/// A store operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The item is invalid.
    Invalid(ItemError),
    /// Publishing would override the tenant blocklist.
    Blocklisted {
        /// The blocklist rule hit.
        rule_id: String,
        /// The file that hit it.
        file: String,
        /// Explanation shown to the admin.
        explanation: String,
    },
    /// The item, version or request does not exist (or is not visible).
    NotFound,
    /// This version is already published.
    Conflict(String),
    /// The install grant token is missing, unknown, expired, already used, or
    /// bound to a different item, version, user or device.
    InvalidGrant(String),
    /// The caller is not permitted to act for another user or release their seat.
    Forbidden(String),
    /// Licence key sealing failed.
    Key(KeyError),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(e) => write!(f, "{e}"),
            Self::Blocklisted { explanation, .. } => f.write_str(explanation),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict(m) | Self::InvalidGrant(m) | Self::Forbidden(m) => f.write_str(m),
            Self::Key(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<ItemError> for StoreError {
    fn from(e: ItemError) -> Self {
        Self::Invalid(e)
    }
}

/// What a blocklist rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BlockMatch {
    /// A SHA-256 digest.
    Hash {
        /// Lowercase hex.
        sha256: String,
    },
    /// A signing publisher (case-insensitive).
    Publisher {
        /// Publisher name.
        publisher: String,
    },
    /// A file name (case-insensitive).
    FileName {
        /// File name.
        name: String,
    },
}

/// A tenant blocklist rule (#6), mirrored here for the publish guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRule {
    /// Rule identifier.
    pub id: String,
    /// What it matches.
    #[serde(rename = "match")]
    pub matches: BlockMatch,
    /// Why it is blocked.
    #[serde(default)]
    pub reason: String,
}

/// Tenant settings for the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The category taxonomy.
    pub categories: Vec<String>,
    /// The blocklist mirror.
    #[serde(default)]
    pub blocklist: Vec<BlockRule>,
    /// Lower-cased blocked application name to catalogue category, for
    /// block dialogs where no curated category is known.
    #[serde(default)]
    pub category_mappings: BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            categories: DEFAULT_CATEGORIES.iter().map(|c| (*c).to_owned()).collect(),
            blocklist: Vec::new(),
            category_mappings: BTreeMap::new(),
        }
    }
}

impl Settings {
    fn validate(&self) -> Result<(), ItemError> {
        if self.categories.is_empty() || self.categories.len() > 64 {
            return Err(ItemError {
                field: "categories".to_owned(),
                message: "between 1 and 64 categories".to_owned(),
            });
        }
        for c in &self.categories {
            if c.is_empty() || c.len() > 64 || c.chars().any(char::is_control) {
                return Err(ItemError {
                    field: "categories".to_owned(),
                    message: "category names are 1-64 printable characters".to_owned(),
                });
            }
        }
        for r in &self.blocklist {
            check_id("blocklist.id", &r.id)?;
            if let BlockMatch::Hash { sha256 } = &r.matches
                && !is_sha256_hex(sha256)
            {
                return Err(ItemError {
                    field: "blocklist.sha256".to_owned(),
                    message: "must be 64 lowercase hex characters".to_owned(),
                });
            }
        }
        for c in self.category_mappings.values() {
            if !self.categories.contains(c) {
                return Err(ItemError {
                    field: "category_mappings".to_owned(),
                    message: format!("'{c}' is not in the taxonomy"),
                });
            }
        }
        Ok(())
    }
}

/// One published version of an item.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct PublishedVersion {
    /// The item at this version (no plaintext key).
    pub item: CatalogueItem,
    /// When it was published (Unix seconds).
    pub published_at: i64,
    /// Who published it.
    pub published_by: String,
    /// Whether it is retired (no longer installable).
    pub retired: bool,
    #[serde(default, skip_serializing_if = "hidden")]
    sealed_key: Option<SealedKey>,
}

/// What the catalogue log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogKind {
    /// An item version was published.
    Publish,
    /// A version was retired.
    Retire,
    /// An item was enabled or disabled.
    Enable,
    /// An install was brokered.
    InstallStart,
    /// The device reported success.
    InstallSuccess,
    /// The device reported failure.
    InstallFailure,
    /// The installer did not match its pin: tamper alert.
    TamperAlert,
    /// An uninstall.
    Uninstall,
    /// A seat was assigned.
    LicenceAssign,
    /// A seat was released or reclaimed.
    LicenceReclaim,
    /// No seat was available.
    LicenceUnavailable,
    /// A licence key was shown.
    LicenceKeyViewed,
    /// A request was submitted or resolved.
    Request,
}

/// One catalogue log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Sequence number within the tenant.
    pub seq: u64,
    /// When (Unix seconds).
    pub at: i64,
    /// What happened.
    pub kind: LogKind,
    /// User (or admin) involved.
    pub user_id: String,
    /// Device involved, if any.
    pub device_id: Option<String>,
    /// Item involved, if any.
    pub item_id: Option<String>,
    /// Version involved, if any.
    pub version: Option<String>,
    /// Detail, never containing a licence key.
    pub detail: String,
}

/// Status of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    /// Waiting for an approver.
    Pending,
    /// Approved (and, for new apps, published).
    Approved,
    /// Declined.
    Declined,
}

/// A `catalogue_install` request: for an item needing approval, an item
/// with no seats left, or an app not in the catalogue (`item_id` null).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRequest {
    /// Request identifier.
    pub id: String,
    /// Always `catalogue_install`.
    pub kind: String,
    /// The item, or `None` for an app not in the catalogue.
    pub item_id: Option<String>,
    /// Application name.
    pub app_name: String,
    /// Where to get it, for new apps.
    pub url: Option<String>,
    /// The user's reason.
    pub reason: String,
    /// Business justification.
    pub business_justification: String,
    /// Requesting user.
    pub requested_by: String,
    /// Requesting device.
    pub device_id: Option<String>,
    /// When (Unix seconds).
    pub created_at: i64,
    /// Status.
    pub status: RequestStatus,
    /// The item published from this request, if any.
    pub published_item_id: Option<String>,
}

/// A request as submitted.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRequest {
    /// The item, or `None` for an app not in the catalogue.
    #[serde(default)]
    pub item_id: Option<String>,
    /// Application name.
    pub app_name: String,
    /// Where to get it.
    #[serde(default)]
    pub url: Option<String>,
    /// Reason.
    #[serde(default)]
    pub reason: String,
    /// Business justification.
    #[serde(default)]
    pub business_justification: String,
}

/// An item as a user sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ItemView {
    /// Item identifier.
    pub id: String,
    /// Latest installable version.
    pub version: String,
    /// Name.
    pub name: String,
    /// Publisher.
    pub publisher_display: String,
    /// Category.
    pub category: String,
    /// Short description.
    pub short_description: String,
    /// Whether installing needs approval.
    pub requires_approval: bool,
    /// Whether a seat is available (or already held, or unlimited).
    pub licence_available: bool,
    /// What the install button says.
    pub action: String,
}

/// An approved alternative for a block dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Alternative {
    /// Item identifier.
    pub id: String,
    /// Name.
    pub name: String,
    /// Publisher.
    pub publisher_display: String,
    /// Category.
    pub category: String,
}

/// Renders the `{catalogue.alternatives}` message variable (#147).
#[must_use]
pub fn render_alternatives_variable(alts: &[Alternative]) -> String {
    if alts.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = alts.iter().map(|a| a.name.as_str()).collect();
    format!("Approved alternatives: {}", names.join(", "))
}

/// The scope of trust a device may apply for an install. Never a blanket
/// allow: the rule overlay is exactly the item's rules, and the window
/// covers only the installer's process tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantScope {
    /// Application rules granted to the device.
    pub application_rule_ids: Vec<String>,
    /// Install window length, if one is opened.
    pub install_window_secs: Option<u32>,
    /// The window is restricted to the installer's process tree (#9
    /// chained origin). Always true.
    pub process_tree_only: bool,
}

/// A grant to install one item version: the scoped trust the device
/// applies and everything it needs to fetch, verify and detect the item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grant {
    /// Single-use server-tracked install grant token, presented to `/install/result`.
    pub grant_token: String,
    /// Unix seconds after which `grant_token` expires.
    pub grant_expires_at: i64,
    /// Item identifier.
    pub item_id: String,
    /// Version.
    pub version: String,
    /// The installer pin, if anything is installed.
    pub sha256: Option<String>,
    /// The trust the device applies.
    pub scope: GrantScope,
    /// Elevation for the installer or app (#12).
    pub elevation: Elevation,
    /// How the device confirms the install.
    pub detection_rule: Option<DetectionRule>,
    /// Where the installer comes from, with its pin.
    pub install_source: InstallSource,
    /// Installer arguments.
    pub install_args: Vec<String>,
    /// Uninstall command line, if any.
    pub uninstall_command: Option<String>,
    /// The seat outcome.
    pub seat: SeatOutcome,
}

/// The server's answer to an install request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InstallDecision {
    /// Go ahead.
    Granted(Box<Grant>),
    /// An approval request was created.
    ApprovalRequired {
        /// The request.
        request_id: String,
    },
    /// No seats left.
    NoLicences {
        /// What the item shows.
        message: String,
    },
}

/// An offline entitlement for the policy bundle (`catalogue.entitlements[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entitlement {
    /// Item identifier.
    pub item_id: String,
    /// Version.
    pub version: String,
    /// Device the entitlement is for.
    pub device_id: String,
    /// Installer pin.
    pub sha256: Option<String>,
    /// The trust the device applies.
    pub scope: GrantScope,
    /// Detection rule.
    pub detection_rule: Option<DetectionRule>,
    /// Where the installer comes from, with its pin.
    pub install_source: InstallSource,
    /// Installer arguments.
    pub install_args: Vec<String>,
    /// Uninstall command line, if any.
    pub uninstall_command: Option<String>,
    /// Elevation for the installer or app (#12).
    pub elevation: Elevation,
    /// Unix seconds after which the entitlement is void.
    pub expires_at: i64,
}

/// A server-tracked single-use install grant bound to one item version, user
/// and device within a tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingGrant {
    item_id: String,
    version: String,
    user_id: String,
    device_id: String,
    issued_at: i64,
    expires_at: i64,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Tenant {
    settings: Settings,
    items: BTreeMap<String, Vec<PublishedVersion>>,
    /// `(item, device)` to installed version.
    installs: BTreeMap<(String, String), String>,
    requests: Vec<AppRequest>,
    log: Vec<LogEntry>,
    next_seq: u64,
    seats: SeatLedger,
    /// Pending single-use install grants, keyed by SHA-256 hex of `grant_token`.
    #[serde(default)]
    pending_grants: BTreeMap<String, PendingGrant>,
    /// Owning `user_id` of a `per_device` seat for `(item_id, device_id)`.
    #[serde(default)]
    device_seat_owners: BTreeMap<(String, String), String>,
}

impl Tenant {
    fn store_grant(
        &mut self,
        grant_token: &str,
        item_id: &str,
        version: &str,
        viewer: &Viewer,
        now: i64,
    ) -> i64 {
        self.pending_grants.retain(|_, g| g.expires_at > now);
        while self.pending_grants.len() >= MAX_PENDING_GRANTS {
            let Some(oldest) = self
                .pending_grants
                .iter()
                .min_by_key(|(k, g)| (g.issued_at, k.as_str()))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.pending_grants.remove(&oldest);
        }
        let expires_at = now.saturating_add(INSTALL_GRANT_TTL_SECS);
        self.pending_grants.insert(
            sha256_hex(grant_token),
            PendingGrant {
                item_id: item_id.to_owned(),
                version: version.to_owned(),
                user_id: viewer.user_id.clone(),
                device_id: viewer.device_id.clone(),
                issued_at: now,
                expires_at,
            },
        );
        expires_at
    }

    fn consume_grant(
        &mut self,
        grant_token: &str,
        item_id: &str,
        version: &str,
        viewer: &Viewer,
        now: i64,
    ) -> Result<(), StoreError> {
        if grant_token.is_empty() {
            return Err(StoreError::InvalidGrant(
                "missing install grant token".to_owned(),
            ));
        }
        let hash = sha256_hex(grant_token);
        let Some(grant) = self.pending_grants.get(&hash) else {
            return Err(StoreError::InvalidGrant(
                "unknown or already-used install grant".to_owned(),
            ));
        };
        if now >= grant.expires_at {
            self.pending_grants.remove(&hash);
            return Err(StoreError::InvalidGrant(
                "install grant has expired".to_owned(),
            ));
        }
        if grant.item_id != item_id
            || grant.version != version
            || grant.user_id != viewer.user_id
            || grant.device_id != viewer.device_id
        {
            return Err(StoreError::InvalidGrant(
                "install grant does not match request".to_owned(),
            ));
        }
        self.pending_grants.remove(&hash);
        Ok(())
    }
    fn log(&mut self, at: i64, kind: LogKind, user_id: &str, rest: LogRest<'_>) {
        self.next_seq += 1;
        self.log.push(LogEntry {
            seq: self.next_seq,
            at,
            kind,
            user_id: user_id.to_owned(),
            device_id: rest.device.map(str::to_owned),
            item_id: rest.item.map(str::to_owned),
            version: rest.version.map(str::to_owned),
            detail: rest.detail.to_owned(),
        });
        if self.log.len() > MAX_LOG_ENTRIES {
            let excess = self.log.len() - MAX_LOG_ENTRIES;
            self.log.drain(..excess);
        }
    }

    fn latest(&self, item_id: &str) -> Option<&PublishedVersion> {
        self.items.get(item_id)?.iter().rev().find(|v| !v.retired)
    }

    fn version(&self, item_id: &str, version: Option<&str>) -> Option<&PublishedVersion> {
        match version {
            None => self.latest(item_id),
            Some(ver) => self
                .items
                .get(item_id)?
                .iter()
                .find(|v| !v.retired && v.item.version == ver),
        }
    }

    fn blocklist_hit(&self, item: &CatalogueItem) -> Option<StoreError> {
        for rule in &self.settings.blocklist {
            let hit = match &rule.matches {
                BlockMatch::Hash { sha256 } => item
                    .pinned_hashes()
                    .find(|(_, h)| h == sha256)
                    .map(|(n, _)| n.to_owned()),
                BlockMatch::Publisher { publisher } => item
                    .files
                    .iter()
                    .find(|f| {
                        f.publisher
                            .as_deref()
                            .is_some_and(|p| p.eq_ignore_ascii_case(publisher))
                    })
                    .map(|f| f.name.clone()),
                BlockMatch::FileName { name } => item
                    .pinned_hashes()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(n, _)| n.to_owned()),
            };
            if let Some(file) = hit {
                let reason = if rule.reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", rule.reason)
                };
                return Some(StoreError::Blocklisted {
                    explanation: format!(
                        "'{file}' matches blocklist rule '{}'{reason}; catalogue items cannot override the blocklist",
                        rule.id
                    ),
                    rule_id: rule.id.clone(),
                    file,
                });
            }
        }
        None
    }

    fn visible_latest(&self, viewer: &Viewer) -> impl Iterator<Item = &PublishedVersion> {
        self.items.keys().filter_map(move |id| {
            self.latest(id)
                .filter(|v| v.item.enabled && v.item.visibility.admits(viewer))
        })
    }

    fn grant_scope(item: &CatalogueItem) -> GrantScope {
        GrantScope {
            application_rule_ids: if item.trust_method.uses_rules() {
                item.application_rule_ids.clone()
            } else {
                Vec::new()
            },
            install_window_secs: item
                .trust_method
                .uses_window()
                .then_some(item.install_window_secs),
            process_tree_only: true,
        }
    }

    fn new_request(
        &mut self,
        id: String,
        req: NewRequest,
        viewer_user: &str,
        device: Option<&str>,
        now: i64,
    ) -> Result<AppRequest, StoreError> {
        let pending = self
            .requests
            .iter()
            .filter(|r| r.status == RequestStatus::Pending)
            .count();
        if pending >= MAX_REQUESTS {
            return Err(StoreError::Conflict("too many pending requests".to_owned()));
        }
        let bad = |field: &str, message: &str| {
            StoreError::Invalid(ItemError {
                field: field.to_owned(),
                message: message.to_owned(),
            })
        };
        if req.app_name.trim().is_empty() || req.app_name.len() > 128 {
            return Err(bad("app_name", "1-128 characters"));
        }
        if req.reason.len() > 2048 || req.business_justification.len() > 2048 {
            return Err(bad("reason", "at most 2048 characters"));
        }
        if let Some(url) = &req.url {
            super::model::check_https_url("url", url)?;
        }
        if let Some(item) = &req.item_id
            && !self.items.contains_key(item)
        {
            return Err(StoreError::NotFound);
        }
        let r = AppRequest {
            id,
            kind: "catalogue_install".to_owned(),
            item_id: req.item_id,
            app_name: super::sanitise::sanitise_markdown(&req.app_name),
            url: req.url,
            reason: super::sanitise::sanitise_markdown(&req.reason),
            business_justification: super::sanitise::sanitise_markdown(&req.business_justification),
            requested_by: viewer_user.to_owned(),
            device_id: device.map(str::to_owned),
            created_at: now,
            status: RequestStatus::Pending,
            published_item_id: None,
        };
        self.requests.push(r.clone());
        self.log(
            now,
            LogKind::Request,
            viewer_user,
            LogRest {
                device,
                item: r.item_id.as_deref(),
                version: None,
                detail: &format!("request {} submitted for '{}'", r.id, r.app_name),
            },
        );
        Ok(r)
    }
}

/// The optional parts of a log entry.
#[derive(Default)]
struct LogRest<'a> {
    device: Option<&'a str>,
    item: Option<&'a str>,
    version: Option<&'a str>,
    detail: &'a str,
}

/// The outcome of an install reported by a device.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum InstallResult {
    /// Installed and detected.
    Success,
    /// The installer did not match its SHA-256 pin.
    HashMismatch {
        /// The digest the device computed.
        actual_sha256: String,
    },
    /// Any other failure.
    Failure {
        /// What went wrong.
        reason: String,
    },
}

/// Every tenant's self-service catalogue.
#[derive(Debug)]
pub struct SelfServiceStore {
    tenants: Tracked<BTreeMap<String, Tenant>>,
    vault: Tracked<Option<KeyVault>>,
    allow_key_gen: bool,
    ids: Tracked<u64>,
}

impl Default for SelfServiceStore {
    fn default() -> Self {
        Self {
            tenants: Tracked::new(BTreeMap::new()),
            vault: Tracked::new(KeyVault::random().ok()),
            allow_key_gen: true,
            ids: Tracked::new(0),
        }
    }
}

impl SelfServiceStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.tenants, "self_service", self, |k, _| Some(k.clone())),
            part_value!(self.ids, "self_service_ids", self),
            part_value!(self.vault, "self_service_vault_key", self),
        ]
    }

    /// A store sealing licence keys with `vault` (`None` refuses items
    /// with keys).
    #[must_use]
    pub fn new(vault: Option<KeyVault>) -> Self {
        let allow_key_gen = vault.is_some();
        Self {
            tenants: Tracked::new(BTreeMap::new()),
            vault: Tracked::new(vault),
            allow_key_gen,
            ids: Tracked::new(0),
        }
    }

    fn seal_key(
        &self,
        tenant: &str,
        item_id: &str,
        plaintext: &str,
    ) -> Result<SealedKey, KeyError> {
        let mut guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_none() {
            if !self.allow_key_gen {
                return Err(KeyError::Crypto);
            }
            *guard = Some(KeyVault::random()?);
        }
        let vault = guard.as_ref().ok_or(KeyError::Crypto)?;
        vault.seal(tenant, item_id, plaintext)
    }

    fn open_key(
        &self,
        tenant: &str,
        item_id: &str,
        sealed: &SealedKey,
    ) -> Result<Zeroizing<String>, KeyError> {
        let guard = self.vault.lock().unwrap_or_else(PoisonError::into_inner);
        let vault = guard.as_ref().ok_or(if self.allow_key_gen {
            KeyError::Invalid
        } else {
            KeyError::Crypto
        })?;
        vault.open(tenant, item_id, sealed)
    }

    fn next_id(&self, prefix: &str, now: i64) -> String {
        let mut n = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        *n += 1;
        format!("{prefix}-{now:x}-{n:x}", n = *n)
    }

    fn with_tenant<R>(&self, tenant: &str, f: impl FnOnce(&mut Tenant) -> R) -> R {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        f(tenants.entry(tenant.to_owned()).or_default())
    }

    /// The tenant's settings.
    #[must_use]
    pub fn settings(&self, tenant: &str) -> Settings {
        self.with_tenant(tenant, |t| t.settings.clone())
    }

    /// Replaces the tenant's settings.
    ///
    /// # Errors
    ///
    /// When the settings are invalid.
    pub fn set_settings(&self, tenant: &str, settings: Settings) -> Result<(), StoreError> {
        settings.validate()?;
        self.with_tenant(tenant, |t| t.settings = settings);
        Ok(())
    }

    /// Validates and publishes a new version of `item`. Prior versions
    /// stay installable until retired. Returns the devices to notify of
    /// the update, when the item asks for that.
    ///
    /// # Errors
    ///
    /// When the item is invalid, hits the blocklist, or this version is
    /// already published.
    pub fn publish(
        &self,
        tenant: &str,
        item: CatalogueItem,
        actor: &str,
        now: i64,
    ) -> Result<(PublishedVersion, Vec<String>), StoreError> {
        self.with_tenant(tenant, |t| self.publish_in(t, tenant, item, actor, now))
    }

    fn publish_in(
        &self,
        t: &mut Tenant,
        tenant: &str,
        mut item: CatalogueItem,
        actor: &str,
        now: i64,
    ) -> Result<(PublishedVersion, Vec<String>), StoreError> {
        {
            item.validate_and_sanitise(&t.settings.categories)?;
            item.tenant_id = tenant.to_owned();
            if let Some(hit) = t.blocklist_hit(&item) {
                return Err(hit);
            }
            if t.items
                .get(&item.id)
                .is_some_and(|vs| vs.iter().any(|v| v.item.version == item.version))
            {
                return Err(StoreError::Conflict(format!(
                    "version {} of {} is already published",
                    item.version, item.id
                )));
            }
            let previous_key = t
                .items
                .get(&item.id)
                .and_then(|vs| vs.iter().rev().find_map(|v| v.sealed_key.clone()));
            let sealed_key = match item.licence.as_mut() {
                Some(l) => {
                    let sealed = match l.key.take() {
                        Some(k) => Some(
                            self.seal_key(tenant, &item.id, &k.0)
                                .map_err(StoreError::Key)?,
                        ),
                        // Keep the previous version's key when none is given.
                        None if l.has_key => previous_key,
                        None => None,
                    };
                    l.has_key = sealed.is_some();
                    sealed
                }
                None => None,
            };
            t.seats
                .configure(&item.id, item.licence.as_ref().and_then(|l| l.count));
            let notify: Vec<String> = if item.notify_installed_on_update {
                t.installs
                    .iter()
                    .filter(|((i, _), v)| i == &item.id && **v != item.version)
                    .map(|((_, d), _)| d.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let version = PublishedVersion {
                item,
                published_at: now,
                published_by: actor.to_owned(),
                retired: false,
                sealed_key,
            };
            let (id, ver) = (version.item.id.clone(), version.item.version.clone());
            t.items.entry(id.clone()).or_default().push(version.clone());
            t.log(
                now,
                LogKind::Publish,
                actor,
                LogRest {
                    item: Some(&id),
                    version: Some(&ver),
                    detail: "published",
                    ..LogRest::default()
                },
            );
            Ok((version, notify))
        }
    }

    /// Retires one version of an item.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] when there is no such live version.
    pub fn retire(
        &self,
        tenant: &str,
        item_id: &str,
        version: &str,
        actor: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.with_tenant(tenant, |t| {
            let v = t
                .items
                .get_mut(item_id)
                .and_then(|vs| {
                    vs.iter_mut()
                        .find(|v| v.item.version == version && !v.retired)
                })
                .ok_or(StoreError::NotFound)?;
            v.retired = true;
            t.log(
                now,
                LogKind::Retire,
                actor,
                LogRest {
                    item: Some(item_id),
                    version: Some(version),
                    detail: "retired",
                    ..LogRest::default()
                },
            );
            Ok(())
        })
    }

    /// Enables or disables every version of an item.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown item.
    pub fn set_enabled(
        &self,
        tenant: &str,
        item_id: &str,
        enabled: bool,
        actor: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        self.with_tenant(tenant, |t| {
            let vs = t.items.get_mut(item_id).ok_or(StoreError::NotFound)?;
            for v in vs.iter_mut() {
                v.item.enabled = enabled;
            }
            t.log(
                now,
                LogKind::Enable,
                actor,
                LogRest {
                    item: Some(item_id),
                    detail: if enabled { "enabled" } else { "disabled" },
                    ..LogRest::default()
                },
            );
            Ok(())
        })
    }

    /// Every version of every item, for the admin list.
    #[must_use]
    pub fn list(&self, tenant: &str) -> Vec<PublishedVersion> {
        self.with_tenant(tenant, |t| t.items.values().flatten().cloned().collect())
    }

    /// Every version of one item.
    #[must_use]
    pub fn versions(&self, tenant: &str, item_id: &str) -> Option<Vec<PublishedVersion>> {
        self.with_tenant(tenant, |t| t.items.get(item_id).cloned())
    }

    /// The items `viewer` can see (preview as user, and the tray list).
    #[must_use]
    pub fn visible_to(&self, tenant: &str, viewer: &Viewer) -> Vec<ItemView> {
        self.with_tenant(tenant, |t| {
            t.visible_latest(viewer)
                .map(|v| {
                    let item = &v.item;
                    let licence_available = item.licence.as_ref().is_none_or(|l| {
                        let assignee =
                            Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id);
                        let report = t.seats.report(&item.id);
                        report.available.is_none_or(|a| a > 0)
                            || report.assignees.iter().any(|s| s.assignee == assignee)
                    });
                    let action = if !licence_available {
                        NO_LICENCES_MESSAGE.to_owned()
                    } else if item.requires_approval {
                        "Request".to_owned()
                    } else {
                        "Install".to_owned()
                    };
                    ItemView {
                        id: item.id.clone(),
                        version: item.version.clone(),
                        name: item.name.clone(),
                        publisher_display: item.publisher_display.clone(),
                        category: item.category.clone(),
                        short_description: item.short_description.clone(),
                        requires_approval: item.requires_approval,
                        licence_available,
                        action,
                    }
                })
                .collect()
        })
    }

    /// Up to three approved alternatives for a block dialog: visible,
    /// enabled items in the blocked file's curated category, or in the
    /// category the tenant maps the blocked application's name to.
    #[must_use]
    pub fn alternatives(
        &self,
        tenant: &str,
        category: Option<&str>,
        blocked_app_name: Option<&str>,
        viewer: &Viewer,
    ) -> Vec<Alternative> {
        self.with_tenant(tenant, |t| {
            let mapped = blocked_app_name.and_then(|n| {
                t.settings
                    .category_mappings
                    .get(&n.trim().to_ascii_lowercase())
                    .cloned()
            });
            let Some(cat) = category.map(str::to_owned).or(mapped) else {
                return Vec::new();
            };
            t.visible_latest(viewer)
                .filter(|v| v.item.category.eq_ignore_ascii_case(&cat))
                .filter(|v| {
                    blocked_app_name.is_none_or(|n| !v.item.name.eq_ignore_ascii_case(n.trim()))
                })
                .take(MAX_ALTERNATIVES)
                .map(|v| Alternative {
                    id: v.item.id.clone(),
                    name: v.item.name.clone(),
                    publisher_display: v.item.publisher_display.clone(),
                    category: v.item.category.clone(),
                })
                .collect()
        })
    }

    /// Brokers an install for `viewer`: checks visibility, approval and
    /// seats, and returns the scoped grant. An item the viewer cannot see
    /// is reported as not found.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] when the item or version is not installable
    /// by this viewer, or [`StoreError::Forbidden`] when a per-device seat on
    /// `viewer.device_id` is held by another user.
    pub fn request_install(
        &self,
        tenant: &str,
        item_id: &str,
        version: Option<&str>,
        viewer: &Viewer,
        now: i64,
    ) -> Result<InstallDecision, StoreError> {
        self.request_install_with_override(tenant, item_id, version, viewer, false, now)
    }

    /// Brokers an install for `viewer`, allowing an admin or endpoint agent
    /// override when `allow_override` is set.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] when the item or version is not installable
    /// by this viewer, or [`StoreError::Forbidden`] when a per-device seat is
    /// held by another user and `allow_override` is `false`.
    pub(crate) fn request_install_with_override(
        &self,
        tenant: &str,
        item_id: &str,
        version: Option<&str>,
        viewer: &Viewer,
        allow_override: bool,
        now: i64,
    ) -> Result<InstallDecision, StoreError> {
        let request_id = self.next_id("req", now);
        let grant_token = random_token_256().map_err(|_| StoreError::Key(KeyError::Crypto))?;
        self.with_tenant(tenant, |t| {
            let item = t
                .version(item_id, version)
                .filter(|v| v.item.enabled && v.item.visibility.admits(viewer))
                .map(|v| v.item.clone())
                .ok_or(StoreError::NotFound)?;
            let device = Some(viewer.device_id.as_str());
            if item.requires_approval {
                let r = t.new_request(
                    request_id,
                    NewRequest {
                        item_id: Some(item.id.clone()),
                        app_name: item.name.clone(),
                        url: None,
                        reason: "catalogue item requires approval".to_owned(),
                        business_justification: String::new(),
                    },
                    &viewer.user_id,
                    device,
                    now,
                )?;
                return Ok(InstallDecision::ApprovalRequired { request_id: r.id });
            }
            let per_device_counted = item
                .licence
                .as_ref()
                .is_some_and(|l| l.assignment == SeatAssignment::PerDevice && l.count.is_some());
            if !allow_override
                && per_device_counted
                && t.device_seat_owners
                    .get(&(item.id.clone(), viewer.device_id.clone()))
                    .is_some_and(|owner| owner != &viewer.user_id)
            {
                return Err(StoreError::Forbidden(
                    "device seat is held by another user".to_owned(),
                ));
            }
            let seat = match &item.licence {
                Some(l) => {
                    let assignee =
                        Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id);
                    t.seats.try_assign(&item.id, &assignee, now)
                }
                None => SeatOutcome::Unlimited,
            };
            let rest = LogRest {
                device,
                item: Some(&item.id),
                version: Some(&item.version),
                detail: "",
            };
            if !seat.granted() {
                t.log(
                    now,
                    LogKind::LicenceUnavailable,
                    &viewer.user_id,
                    LogRest {
                        detail: "no seats left",
                        ..rest
                    },
                );
                return Ok(InstallDecision::NoLicences {
                    message: NO_LICENCES_MESSAGE.to_owned(),
                });
            }
            if per_device_counted
                && matches!(seat, SeatOutcome::Assigned | SeatOutcome::AlreadyHeld)
            {
                t.device_seat_owners
                    .entry((item.id.clone(), viewer.device_id.clone()))
                    .or_insert_with(|| viewer.user_id.clone());
            }
            if seat == SeatOutcome::Assigned {
                t.log(
                    now,
                    LogKind::LicenceAssign,
                    &viewer.user_id,
                    LogRest {
                        detail: "seat assigned",
                        ..rest
                    },
                );
            }
            let grant_expires_at =
                t.store_grant(&grant_token, &item.id, &item.version, viewer, now);
            t.log(
                now,
                LogKind::InstallStart,
                &viewer.user_id,
                LogRest {
                    detail: "install brokered",
                    ..rest
                },
            );
            Ok(InstallDecision::Granted(Box::new(Grant {
                grant_token,
                grant_expires_at,
                item_id: item.id.clone(),
                version: item.version.clone(),
                sha256: item.install_source.sha256().map(str::to_owned),
                scope: Tenant::grant_scope(&item),
                elevation: item.elevation,
                detection_rule: item.detection_rule.clone(),
                install_source: item.install_source.clone(),
                install_args: item.install_args.clone(),
                uninstall_command: item.uninstall_command.clone(),
                seat,
            })))
        })
    }

    /// Records the device's install result, atomically consuming `grant_token`.
    /// On success, returns the licence key only when the item is still enabled,
    /// not retired, visible to `viewer`, holds an active seat (or unlimited
    /// seats), and shows its key after install. On failure the seat is
    /// released; a hash mismatch is logged as a tamper alert.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidGrant`] when `grant_token` is missing, unknown,
    /// expired, already consumed, or bound to a different item, version, user
    /// or device; [`StoreError::NotFound`] for an unknown item version.
    #[allow(clippy::too_many_arguments)]
    pub fn record_result(
        &self,
        tenant: &str,
        grant_token: &str,
        item_id: &str,
        version: &str,
        viewer: &Viewer,
        result: &InstallResult,
        now: i64,
    ) -> Result<Option<Zeroizing<String>>, StoreError> {
        self.with_tenant(tenant, |t| {
            t.consume_grant(grant_token, item_id, version, viewer, now)?;
            let pv = t
                .items
                .get(item_id)
                .and_then(|vs| vs.iter().find(|v| v.item.version == version))
                .cloned()
                .ok_or(StoreError::NotFound)?;
            let device = Some(viewer.device_id.as_str());
            let rest = LogRest {
                device,
                item: Some(item_id),
                version: Some(version),
                detail: "",
            };
            let assignee =
                pv.item.licence.as_ref().map(|l| {
                    Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id)
                });
            let is_per_device = pv
                .item
                .licence
                .as_ref()
                .is_some_and(|l| l.assignment == SeatAssignment::PerDevice);
            match result {
                InstallResult::Success => {
                    t.installs.insert(
                        (item_id.to_owned(), viewer.device_id.clone()),
                        version.to_owned(),
                    );
                    t.log(
                        now,
                        LogKind::InstallSuccess,
                        &viewer.user_id,
                        LogRest {
                            detail: "installed and detected",
                            ..rest
                        },
                    );
                    let key_allowed = pv.item.enabled
                        && !pv.retired
                        && pv.item.visibility.admits(viewer)
                        && pv.item.licence.as_ref().is_some_and(|l| {
                            l.show_key_after_install
                                && (l.count.is_none()
                                    || assignee.as_ref().is_some_and(|a| t.seats.holds(item_id, a)))
                        });
                    match (&pv.sealed_key, key_allowed) {
                        (Some(sealed), true) => {
                            let key = self
                                .open_key(tenant, item_id, sealed)
                                .map_err(StoreError::Key)?;
                            t.log(
                                now,
                                LogKind::LicenceKeyViewed,
                                &viewer.user_id,
                                LogRest {
                                    detail: "licence key shown after install",
                                    ..rest
                                },
                            );
                            Ok(Some(key))
                        }
                        _ => Ok(None),
                    }
                }
                InstallResult::HashMismatch { actual_sha256 } => {
                    let detail = format!(
                        "installer hash mismatch: expected {}, got {}",
                        pv.item.install_source.sha256().unwrap_or("-"),
                        if is_sha256_hex(actual_sha256) {
                            actual_sha256.as_str()
                        } else {
                            "(malformed)"
                        }
                    );
                    t.log(
                        now,
                        LogKind::TamperAlert,
                        &viewer.user_id,
                        LogRest {
                            detail: &detail,
                            ..rest
                        },
                    );
                    if let Some(a) = &assignee
                        && t.seats.release(item_id, a)
                    {
                        if is_per_device {
                            t.device_seat_owners
                                .remove(&(item_id.to_owned(), viewer.device_id.clone()));
                        }
                        t.log(
                            now,
                            LogKind::LicenceReclaim,
                            &viewer.user_id,
                            LogRest {
                                detail: "seat released after failed install",
                                ..rest
                            },
                        );
                    }
                    Ok(None)
                }
                InstallResult::Failure { reason } => {
                    let detail: String = reason.chars().take(512).collect();
                    t.log(
                        now,
                        LogKind::InstallFailure,
                        &viewer.user_id,
                        LogRest {
                            detail: &detail,
                            ..rest
                        },
                    );
                    if let Some(a) = &assignee
                        && t.seats.release(item_id, a)
                    {
                        if is_per_device {
                            t.device_seat_owners
                                .remove(&(item_id.to_owned(), viewer.device_id.clone()));
                        }
                        t.log(
                            now,
                            LogKind::LicenceReclaim,
                            &viewer.user_id,
                            LogRest {
                                detail: "seat released after failed install",
                                ..rest
                            },
                        );
                    }
                    Ok(None)
                }
            }
        })
    }

    /// Records an uninstall and releases the seat.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown item, or
    /// [`StoreError::Forbidden`] when a per-device seat on `viewer.device_id`
    /// is held by another user.
    pub fn record_uninstall(
        &self,
        tenant: &str,
        item_id: &str,
        viewer: &Viewer,
        now: i64,
    ) -> Result<(), StoreError> {
        self.record_uninstall_with_override(tenant, item_id, viewer, false, now)
    }

    /// Records an uninstall and releases the seat, allowing an admin or
    /// endpoint agent override when `allow_override` is set.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown item, or
    /// [`StoreError::Forbidden`] when a per-device seat is held by another
    /// user and `allow_override` is `false`.
    pub(crate) fn record_uninstall_with_override(
        &self,
        tenant: &str,
        item_id: &str,
        viewer: &Viewer,
        allow_override: bool,
        now: i64,
    ) -> Result<(), StoreError> {
        self.with_tenant(tenant, |t| {
            let item = t
                .items
                .get(item_id)
                .and_then(|vs| vs.last())
                .map(|v| v.item.clone())
                .ok_or(StoreError::NotFound)?;
            let is_per_device = item
                .licence
                .as_ref()
                .is_some_and(|l| l.assignment == SeatAssignment::PerDevice);
            if !allow_override
                && is_per_device
                && t.device_seat_owners
                    .get(&(item_id.to_owned(), viewer.device_id.clone()))
                    .is_some_and(|owner| owner != &viewer.user_id)
            {
                return Err(StoreError::Forbidden(
                    "cannot release another user's seat".to_owned(),
                ));
            }
            let version = t
                .installs
                .remove(&(item_id.to_owned(), viewer.device_id.clone()));
            let rest = LogRest {
                device: Some(&viewer.device_id),
                item: Some(item_id),
                version: version.as_deref(),
                detail: "",
            };
            t.log(
                now,
                LogKind::Uninstall,
                &viewer.user_id,
                LogRest {
                    detail: "uninstalled",
                    ..rest
                },
            );
            if let Some(l) = &item.licence {
                let a = Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id);
                if t.seats.release(item_id, &a) {
                    if is_per_device {
                        t.device_seat_owners
                            .remove(&(item_id.to_owned(), viewer.device_id.clone()));
                    }
                    t.log(
                        now,
                        LogKind::LicenceReclaim,
                        &viewer.user_id,
                        LogRest {
                            detail: "seat released on uninstall",
                            ..rest
                        },
                    );
                }
            }
            Ok(())
        })
    }

    /// Records an execution of the item seen in telemetry, for reclaim.
    pub fn record_execution(&self, tenant: &str, item_id: &str, viewer: &Viewer, now: i64) {
        self.with_tenant(tenant, |t| {
            if let Some(l) = t.latest(item_id).and_then(|v| v.item.licence.clone()) {
                let a = Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id);
                t.seats.touch(item_id, &a, now);
            }
        });
    }

    /// Reclaims seats unused for longer than the item's
    /// `reclaim_after_days_unused`, or `days` when given.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown item.
    pub fn reclaim(
        &self,
        tenant: &str,
        item_id: &str,
        days: Option<u32>,
        actor: &str,
        now: i64,
    ) -> Result<Vec<Assignee>, StoreError> {
        self.with_tenant(tenant, |t| {
            let configured = t
                .latest(item_id)
                .ok_or(StoreError::NotFound)?
                .item
                .licence
                .as_ref()
                .and_then(|l| l.reclaim_after_days_unused);
            let Some(days) = days.or(configured) else {
                return Ok(Vec::new());
            };
            let reclaimed = t.seats.reclaim_unused(item_id, days, now);
            for a in &reclaimed {
                if let Some(dev) = a.0.strip_prefix("device:") {
                    t.device_seat_owners
                        .remove(&(item_id.to_owned(), dev.to_owned()));
                }
                t.log(
                    now,
                    LogKind::LicenceReclaim,
                    actor,
                    LogRest {
                        item: Some(item_id),
                        detail: &format!("reclaimed {} after {days} days unused", a.0),
                        ..LogRest::default()
                    },
                );
            }
            Ok(reclaimed)
        })
    }

    /// The seat report for an item.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown item.
    pub fn seat_report(&self, tenant: &str, item_id: &str) -> Result<SeatReport, StoreError> {
        self.with_tenant(tenant, |t| {
            if t.items.contains_key(item_id) {
                Ok(t.seats.report(item_id))
            } else {
                Err(StoreError::NotFound)
            }
        })
    }

    /// Opens the item's licence key for an admin holding
    /// `catalogue.licence.view_key`. The view is logged.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] when the item has no key.
    pub fn view_key(
        &self,
        tenant: &str,
        item_id: &str,
        actor: &str,
        now: i64,
    ) -> Result<Zeroizing<String>, StoreError> {
        self.with_tenant(tenant, |t| {
            let sealed = t
                .items
                .get(item_id)
                .and_then(|vs| vs.iter().rev().find_map(|v| v.sealed_key.clone()))
                .ok_or(StoreError::NotFound)?;
            let key = self
                .open_key(tenant, item_id, &sealed)
                .map_err(StoreError::Key)?;
            t.log(
                now,
                LogKind::LicenceKeyViewed,
                actor,
                LogRest {
                    item: Some(item_id),
                    detail: "licence key viewed by admin",
                    ..LogRest::default()
                },
            );
            Ok(key)
        })
    }

    /// Submits a `catalogue_install` request (for an app not in the
    /// catalogue when `item_id` is `None`).
    ///
    /// # Errors
    ///
    /// When the request is invalid or names an unknown item.
    pub fn submit_request(
        &self,
        tenant: &str,
        req: NewRequest,
        user_id: &str,
        device_id: Option<&str>,
        now: i64,
    ) -> Result<AppRequest, StoreError> {
        let id = self.next_id("req", now);
        self.with_tenant(tenant, |t| t.new_request(id, req, user_id, device_id, now))
    }

    /// Every request, newest first.
    #[must_use]
    pub fn requests(&self, tenant: &str) -> Vec<AppRequest> {
        self.with_tenant(tenant, |t| t.requests.iter().rev().cloned().collect())
    }

    /// Approves or declines a request. Approving a request for an app not
    /// in the catalogue may link the item published from it.
    ///
    /// # Errors
    ///
    /// [`StoreError::NotFound`] for an unknown request or published item.
    pub fn resolve_request(
        &self,
        tenant: &str,
        request_id: &str,
        approve: bool,
        published_item_id: Option<String>,
        actor: &str,
        now: i64,
    ) -> Result<AppRequest, StoreError> {
        self.with_tenant(tenant, |t| {
            if let Some(p) = &published_item_id
                && !t.items.contains_key(p)
            {
                return Err(StoreError::NotFound);
            }
            let r = t
                .requests
                .iter_mut()
                .find(|r| r.id == request_id && r.status == RequestStatus::Pending)
                .ok_or(StoreError::NotFound)?;
            r.status = if approve {
                RequestStatus::Approved
            } else {
                RequestStatus::Declined
            };
            r.published_item_id = published_item_id;
            let r = r.clone();
            t.log(
                now,
                LogKind::Request,
                actor,
                LogRest {
                    item: r.item_id.as_deref().or(r.published_item_id.as_deref()),
                    detail: &format!(
                        "request {} {}",
                        r.id,
                        if approve { "approved" } else { "declined" }
                    ),
                    ..LogRest::default()
                },
            );
            Ok(r)
        })
    }

    /// Log entries after `after_seq`, oldest first, at most `limit`.
    #[must_use]
    pub fn logs(&self, tenant: &str, after_seq: u64, limit: usize) -> Vec<LogEntry> {
        self.with_tenant(tenant, |t| {
            t.log
                .iter()
                .filter(|e| e.seq > after_seq)
                .take(limit)
                .cloned()
                .collect()
        })
    }

    /// Drops log entries older than `cutoff` (tenant retention policy).
    pub fn purge_logs_before(&self, tenant: &str, cutoff: i64) -> usize {
        self.with_tenant(tenant, |t| {
            let before = t.log.len();
            t.log.retain(|e| e.at >= cutoff);
            before - t.log.len()
        })
    }

    /// Offline entitlements for a device, for the policy bundle: items the
    /// viewer can see that allow offline installs, need no approval, and
    /// have a seat (unlimited, or already held).
    #[must_use]
    pub fn entitlements(
        &self,
        tenant: &str,
        viewer: &Viewer,
        valid_secs: i64,
        now: i64,
    ) -> Vec<Entitlement> {
        self.with_tenant(tenant, |t| {
            t.visible_latest(viewer)
                .filter(|v| v.item.offline_allowed && !v.item.requires_approval)
                .filter(|v| {
                    v.item.licence.as_ref().is_none_or(|l| {
                        let a =
                            Assignee::for_install(l.assignment, &viewer.device_id, &viewer.user_id);
                        l.count.is_none()
                            || t.seats
                                .report(&v.item.id)
                                .assignees
                                .iter()
                                .any(|s| s.assignee == a)
                    })
                })
                .map(|v| Entitlement {
                    item_id: v.item.id.clone(),
                    version: v.item.version.clone(),
                    device_id: viewer.device_id.clone(),
                    sha256: v.item.install_source.sha256().map(str::to_owned),
                    scope: Tenant::grant_scope(&v.item),
                    detection_rule: v.item.detection_rule.clone(),
                    install_source: v.item.install_source.clone(),
                    install_args: v.item.install_args.clone(),
                    uninstall_command: v.item.uninstall_command.clone(),
                    elevation: v.item.elevation,
                    expires_at: now.saturating_add(valid_secs),
                })
                .collect()
        })
    }

    /// Exports the taxonomy and the latest live version of every item as
    /// JSON. Licence keys are never exported.
    #[must_use]
    pub fn export(&self, tenant: &str) -> serde_json::Value {
        self.with_tenant(tenant, |t| {
            let items: Vec<&CatalogueItem> = t
                .items
                .keys()
                .filter_map(|id| t.latest(id).map(|v| &v.item))
                .collect();
            serde_json::json!({
                "format": EXPORT_FORMAT,
                "categories": t.settings.categories,
                "category_mappings": t.settings.category_mappings,
                "items": items,
            })
        })
    }

    /// Imports items from an export. Either every item is published or
    /// none is.
    ///
    /// # Errors
    ///
    /// When the document is malformed, or any item is invalid, hits the
    /// blocklist or conflicts with a published version.
    pub fn import(
        &self,
        tenant: &str,
        doc: &serde_json::Value,
        actor: &str,
        now: i64,
    ) -> Result<usize, StoreError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Doc {
            format: String,
            #[serde(default)]
            categories: Vec<String>,
            #[serde(default)]
            category_mappings: BTreeMap<String, String>,
            items: Vec<CatalogueItem>,
        }
        let bad = |m: String| {
            StoreError::Invalid(ItemError {
                field: "import".to_owned(),
                message: m,
            })
        };
        let doc: Doc = serde_json::from_value(doc.clone()).map_err(|e| bad(e.to_string()))?;
        if doc.format != EXPORT_FORMAT {
            return Err(bad(format!("expected format {EXPORT_FORMAT}")));
        }
        // Dry run against a copy of the tenant, then commit.
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        let t = tenants.entry(tenant.to_owned()).or_default();
        let mut settings = t.settings.clone();
        for c in doc.categories {
            if !settings.categories.contains(&c) {
                settings.categories.push(c);
            }
        }
        settings.category_mappings.extend(doc.category_mappings);
        settings.validate()?;
        let mut seen = Vec::new();
        for item in &doc.items {
            let mut probe = item.clone();
            probe.validate_and_sanitise(&settings.categories)?;
            if let Some(hit) = t.blocklist_hit(&probe) {
                return Err(hit);
            }
            let key = (probe.id.clone(), probe.version.clone());
            let dup = seen.contains(&key)
                || t.items
                    .get(&probe.id)
                    .is_some_and(|vs| vs.iter().any(|v| v.item.version == probe.version));
            if dup {
                return Err(StoreError::Conflict(format!(
                    "version {} of {} is already published",
                    probe.version, probe.id
                )));
            }
            seen.push(key);
        }
        // Commit under the same lock as the dry run. Only key sealing can
        // still fail; roll everything back if it does.
        let saved_settings = std::mem::replace(&mut t.settings, settings);
        let saved_items = t.items.clone();
        let saved_log = t.log.len();
        let count = doc.items.len();
        for item in doc.items {
            if let Err(e) = self.publish_in(t, tenant, item, actor, now) {
                t.settings = saved_settings;
                t.items = saved_items;
                t.log.truncate(saved_log);
                return Err(e);
            }
        }
        Ok(count)
    }
}
