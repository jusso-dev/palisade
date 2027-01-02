//! Production enrolment, check-in, and authenticated operator stack for
//! `palisade-server serve` (#223).
//!
//! Loads ceremony CA artifacts ([`Authority::load`], never holding the offline
//! root private key), registration-code HMAC pepper, optional unlock/escrow
//! keys, and pre-hashed bootstrap operator tokens from restricted files.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Request as AxumRequest, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use palisade_proto::comms::code::Pepper;
use palisade_proto::discovery::Limits as DiscoveryLimits;
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::MappingSet;
use palisade_proto::pki::{
    Clock, KeyPurpose, KeyType, PublicKey, SignatureAlgorithm, SoftwareSigner,
};
use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
use palisade_proto::secrets::token::TokenError;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::authority::{Authority, AuthorityFiles};
use super::repo::MemoryRepository;
use super::store::MemoryStore;
use super::{DeviceStore, EnrolService, EnrolStore, PgDeviceInventory, PgEnrolStore, health};
use crate::api_auth::{self, CredentialError, RequestFacts};
use crate::config::{EnrolConfig, ListenerKind};
use crate::db::Database;
use crate::mgmt::MgmtState;
use crate::mgmt::rbac::PermSet;
use crate::problem::Problem;
use crate::secret::read_secret_file;
use crate::server::Server;
use crate::token::{
    AdminTokenRecord, AdminTokenSummary, CreateTokenRequest, IssuedAdminToken, MemoryTokenStore,
    TokenStore, VerifiedToken, VerifyRejection,
};
use crate::unlock::{MemoryUnlockStore, UnlockPolicy, UnlockService};

const MAX_KEK_FILE: usize = 4096;
const MAX_TOKENS_FILE: usize = 1024 * 1024;
const MAX_KEY_FILE: usize = 64 * 1024;

/// Bridges static bootstrap operator tokens ([`MemoryTokenStore`]) with
/// [`MgmtState`]'s dynamic API credentials (PATs, API client secrets, and
/// OAuth2 Ed25519 JWTs) under strict least-privilege RBAC scope mapping.
///
/// Static bootstrap tokens continue to work unchanged. When an incoming
/// `Authorization: Bearer <token>` header is not a static bootstrap token,
/// [`api_auth::resolve`] verifies it as a PAT, API client secret, or OAuth2
/// JWT (enforcing revocation, expiry, user status, IP allowlists, and
/// certificate bindings — failing closed when peer IP or client-cert context is
/// absent and restrictions are configured).
#[derive(Clone)]
pub struct UnifiedTokenStore {
    bootstrap: Arc<MemoryTokenStore>,
    mgmt: MgmtState,
}

impl fmt::Debug for UnifiedTokenStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedTokenStore")
            .field("bootstrap", &self.bootstrap)
            .field("root_tenant_id", &self.mgmt.root_tenant_id)
            .finish()
    }
}

impl UnifiedTokenStore {
    /// Wraps `bootstrap` with a fallback into `mgmt`'s dynamic API credential store.
    #[must_use]
    pub fn new(bootstrap: Arc<MemoryTokenStore>, mgmt: MgmtState) -> Self {
        Self { bootstrap, mgmt }
    }
}

/// Extracts the raw bearer secret from an HTTP `Authorization` header.
fn parse_bearer_secret(header: &str) -> Option<&str> {
    let mut parts = header.trim().split_ascii_whitespace();
    let scheme = parts.next()?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = parts.next()?;
    if parts.next().is_some() || token.is_empty() {
        return None;
    }
    Some(token)
}

/// Maps granular management RBAC permissions (`PERMISSION_CATALOGUE`) to the
/// least-privilege operator scopes enforced by production enrolment, device,
/// readiness, inbox, analytics, learning, apps, catalogue, baseline, discovery,
/// update-rollout, and break-glass unlock routes.
#[must_use]
pub fn operator_scopes_for_permissions(perms: &PermSet) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    let mut add = |scope: &str| {
        if !scopes.iter().any(|existing| existing == scope) {
            scopes.push(scope.to_owned());
        }
    };

    if perms.contains("group.view") || perms.contains("group.manage_enrolment_key") {
        add(super::admin::SCOPE_ENROL_READ);
    }
    if perms.contains("group.manage_enrolment_key") {
        add(super::admin::SCOPE_ENROL_WRITE);
    }
    if perms.contains("computer.view") {
        add(super::admin::SCOPE_DEVICES_READ);
        add(health::TENANT_READ);
        add("updates:read");
    }
    if perms.contains("instance.health_view") {
        add(health::TENANT_READ);
    }
    if perms.contains("computer.update")
        || perms.contains("computer.delete")
        || perms.contains("computer.force_checkin")
    {
        add(super::admin::SCOPE_DEVICES_WRITE);
    }
    if perms.contains("agent_version.manage") {
        add("updates:read");
        add("updates:write");
    }
    if perms.contains("policy.view") {
        add("policy:read");
        add("policy:tenant_read");
        add("readiness:tenant_read");
        add(crate::learning::routes::TENANT_READ);
    }
    if perms.contains("simulation.run") {
        add("readiness:tenant_read");
    }
    if perms.contains("policy.edit_draft") {
        add("readiness:tenant_write");
        add("inbox:write");
        add("inbox:tenant_write");
    }
    if perms.contains("policy.publish") || perms.contains("policy.set_mode_enforce") {
        add("policy:write");
        add("policy:tenant_write");
        add("readiness:tenant_write");
    }
    if perms.contains("event.view")
        || perms.contains("approval.view")
        || perms.contains("recommendation.view")
    {
        add("inbox:read");
        add("inbox:tenant_read");
    }
    if perms.contains("approval.approve_group") || perms.contains("recommendation.apply") {
        add("inbox:write");
        add("inbox:tenant_write");
    }
    if perms.contains("file.view") || perms.contains("event.view") {
        add("analytics:tenant_read");
        add(crate::analytics::inventory::TENANT_READ);
    }
    if perms.contains("application.view") {
        add(crate::apps::routes::SCOPE_READ);
    }
    if perms.contains("application.manage") {
        add(crate::apps::routes::SCOPE_WRITE);
    }
    if perms.contains("catalogue.view") {
        add("catalogue:read");
    }
    if perms.contains("catalogue.manage") {
        add("catalogue:write");
    }
    if perms.contains("drift.view") || perms.contains("baseline.manage") {
        add("baseline:tenant_read");
    }
    if perms.contains("baseline.manage") {
        add("baseline:tenant_write");
    }
    if perms.contains("learning.start_stop") {
        add(crate::learning::routes::TENANT_READ);
        add(crate::learning::routes::TENANT_WRITE);
        add(crate::learning::routes::USER_END);
    }
    if perms.contains("recommendation.view") {
        add("recommend:read");
    }
    if perms.contains("recommendation.apply") {
        add("recommend:write");
    }
    if perms.contains("computer.uninstall_token")
        || perms.contains("computer.tamper_toggle")
        || perms.contains("override.generate")
    {
        add(crate::unlock::PERM_UNLOCK_ISSUE);
    }
    if perms.contains("approval.approve_computer") || perms.contains("override.generate") {
        add(crate::unlock::PERM_UNLOCK_APPROVE);
    }
    if perms.contains("override.revoke") {
        add(crate::unlock::PERM_UNLOCK_REVOKE);
    }
    if perms.contains("audit.view") {
        add(crate::unlock::PERM_UNLOCK_AUDIT);
    }
    if perms.contains("computer.view_details") || perms.contains("computer.tamper_toggle") {
        add(crate::unlock::PERM_STOPCODE_READ);
    }
    if perms.contains("computer.tamper_toggle") {
        add(crate::unlock::PERM_STOPCODE_WRITE);
    }
    if perms.contains("computer.tamper_toggle") || perms.contains("override.generate") {
        add(crate::unlock::PERM_DAILYCODE_VIEW);
    }

    scopes
}

impl TokenStore for UnifiedTokenStore {
    fn issue(
        &self,
        req: CreateTokenRequest,
        now: Timestamp,
    ) -> Result<IssuedAdminToken, TokenError> {
        self.bootstrap.issue(req, now)
    }

    fn verify_authorization_header(
        &self,
        header: &str,
        required_scope: Option<&str>,
        now: Timestamp,
    ) -> Result<VerifiedToken, VerifyRejection> {
        match self
            .bootstrap
            .verify_authorization_header(header, required_scope, now)
        {
            Ok(verified) => return Ok(verified),
            Err(
                rej @ (VerifyRejection::Revoked
                | VerifyRejection::Expired
                | VerifyRejection::MissingScope),
            ) => return Err(rej),
            Err(VerifyRejection::Malformed | VerifyRejection::InvalidCredentials) => {}
        }

        let Some(raw) = parse_bearer_secret(header) else {
            return Err(VerifyRejection::Malformed);
        };
        if !api_auth::is_api_credential(raw) {
            return Err(VerifyRejection::InvalidCredentials);
        }

        let now_secs = now.unix_micros().div_euclid(1_000_000);
        let facts = RequestFacts {
            ip: "",
            user_agent: "",
            cert_thumbprint: None,
            requested_tenant: None,
            now: now_secs,
        };
        let resolved = api_auth::resolve(&self.mgmt, raw, &facts).map_err(|err| match err {
            CredentialError::Expired => VerifyRejection::Expired,
            CredentialError::Revoked | CredentialError::Disabled => VerifyRejection::Revoked,
            CredentialError::Invalid
            | CredentialError::IpNotAllowed { .. }
            | CredentialError::CertMismatch
            | CredentialError::TenantNotBound => VerifyRejection::InvalidCredentials,
        })?;
        let tenant = resolved
            .tenant_id
            .parse::<Uuid7>()
            .map(TenantId)
            .map_err(|_| VerifyRejection::InvalidCredentials)?;
        let scopes = operator_scopes_for_permissions(&resolved.permissions);
        if let Some(scope) = required_scope
            && !scopes.iter().any(|s| s == scope)
        {
            return Err(VerifyRejection::MissingScope);
        }
        self.mgmt
            .api_auth
            .touch(&resolved.credential_id, "", "", now_secs);
        // Bind `created_by` to the underlying user UUID (for PATs) or client ID
        // so four-eyes dual-approval checks in `unlock` cannot be bypassed by
        // minting a second PAT under the same user account.
        let principal_identity = resolved
            .user_id
            .unwrap_or_else(|| resolved.credential_id.clone());
        Ok(VerifiedToken {
            tenant,
            id: resolved.token_id,
            prefix: resolved.credential_id,
            created_by: principal_identity,
            scopes,
        })
    }

    fn list(&self, tenant: TenantId) -> Vec<AdminTokenSummary> {
        self.bootstrap.list(tenant)
    }

    fn revoke(&self, tenant: TenantId, id: &str, now: Timestamp) -> bool {
        self.bootstrap.revoke(tenant, id, now)
    }
}

/// Refreshes persisted management credentials before handling operator routes
/// authenticated with dynamic API credentials (`pal_pat_*`, `pal_svc_*`, JWTs)
/// so HA replicas see newly issued or revoked credentials immediately.
async fn refresh_mgmt_credentials_middleware(
    State(mgmt): State<MgmtState>,
    req: AxumRequest,
    next: Next,
) -> Response {
    let needs_refresh = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer_secret)
        .is_some_and(api_auth::is_api_credential);
    if needs_refresh && let Err(e) = crate::mgmt::persist::refresh_if_attached(&mgmt).await {
        tracing::error!(
            error = %e,
            "cannot refresh persisted management credentials for operator route"
        );
        return Problem::for_status(StatusCode::SERVICE_UNAVAILABLE)
            .with_detail("management credential store is temporarily unavailable")
            .into_response();
    }
    next.run(req).await
}

/// Production enrolment stack ready to mount onto [`Server`].
#[derive(Debug)]
pub struct ProductionEnrol {
    /// The enrolment and agent check-in service.
    pub service: Arc<EnrolService>,
    /// The loaded issuing CA (never holding the root private key).
    pub authority: Arc<Authority>,
    /// Operator bearer-token store protecting `/api/v1/*` routes.
    pub tokens: Arc<MemoryTokenStore>,
    /// Optional break-glass unlock & device-secret escrow service (#222, #223).
    pub unlock: Option<Arc<UnlockService>>,
    /// Configured P-384 content-signing public keys verifying signed catalogues (#78).
    pub catalogue_keys: Vec<PublicKey>,
    /// Configured HTTPS URL for daily signed catalogue refresh (#78).
    pub catalogue_refresh_url: String,
    /// Discovery upload limits (#73).
    pub discovery_limits: DiscoveryLimits,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapTokenEntry {
    id: String,
    prefix: String,
    tenant: Uuid7,
    scopes: Vec<String>,
    description: String,
    created_by: String,
    hash: Sha256Hex,
    #[serde(default)]
    expires_at: Option<Timestamp>,
}

impl ProductionEnrol {
    /// Loads ceremony CA artifacts, pepper, optional unlock/escrow keys and
    /// operator tokens from `cfg`, constructing the production service stack.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error message (without secret contents) if any
    /// configured file cannot be read, fails permission checks, or fails
    /// cryptographic verification.
    pub fn load(
        cfg: &EnrolConfig,
        clock: Arc<dyn Clock + Send + Sync>,
        database: Option<&Database>,
    ) -> Result<Self, String> {
        let store = match database {
            Some(db) => DeviceStore::Postgres(PgEnrolStore::new(db.clone())),
            None => DeviceStore::Local(Arc::new(MemoryStore::default())),
        };
        Self::load_stack(cfg, store, clock, database)
    }

    /// As [`Self::load`], injecting a custom [`EnrolStore`] implementation.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn load_with_store(
        cfg: &EnrolConfig,
        store: Arc<dyn EnrolStore>,
        clock: Arc<dyn Clock + Send + Sync>,
        database: Option<&Database>,
    ) -> Result<Self, String> {
        Self::load_stack(cfg, DeviceStore::Local(store), clock, database)
    }

    fn load_stack(
        cfg: &EnrolConfig,
        store: DeviceStore,
        clock: Arc<dyn Clock + Send + Sync>,
        database: Option<&Database>,
    ) -> Result<Self, String> {
        let now = clock.now();
        let files = authority_files(cfg);
        let authority = Arc::new(Authority::load(&files, now).map_err(|e| e.to_string())?);
        let pepper = load_pepper(&cfg.pepper_file)?;
        let tokens = load_operator_tokens(cfg.operator_tokens_file.as_deref(), now)?;
        let unlock = load_unlock_service(cfg, Arc::clone(&clock), database)?;
        let catalogue_keys = load_catalogue_keys(&cfg.catalogue_key_files)?;
        let catalogue_refresh_url = cfg
            .catalogue_refresh_url
            .clone()
            .unwrap_or_else(|| crate::catalogue::channel::DEFAULT_URL.to_owned());

        let repo = Arc::new(MemoryRepository::default());
        let service = EnrolService::with_store(
            store,
            repo,
            Arc::clone(&authority),
            pepper,
            Arc::clone(&clock),
            cfg.settings.clone(),
        );
        if let (Some(source), Some(state)) = (&cfg.update_source_file, &cfg.rollout_state_file) {
            let pointer = authority
                .update_root
                .ok_or("signed trust set has no update root")?;
            let updates =
                crate::update::MemoryUpdateStore::open_verified(state, source, pointer, now)?;
            service.set_updates(Arc::new(updates));
        }
        if let Some(db) = database {
            let _ = service.set_health_store(health::Store::postgres(db.clone()));
        }
        if let DeviceStore::Postgres(pg) = &service.store {
            service.set_inventory(Arc::new(PgDeviceInventory::with_authority(
                pg.db.clone(),
                authority.clone(),
            )));
        }
        if let Some(unlock_svc) = &unlock {
            let _ = service.set_unlock(Arc::clone(unlock_svc));
        }
        Ok(Self {
            service,
            authority,
            tokens,
            unlock,
            catalogue_keys,
            catalogue_refresh_url,
            discovery_limits: DiscoveryLimits::DEFAULT,
        })
    }

    /// Overrides the discovery upload limits applied to mounted production
    /// discovery import routes (#73).
    #[must_use]
    pub fn with_discovery_limits(mut self, limits: DiscoveryLimits) -> Self {
        self.discovery_limits = limits;
        self
    }

    /// Mounts production enrolment, operator management, device health,
    /// optional break-glass unlock, and agent mTLS routes onto `server` using
    /// the static bootstrap [`TokenStore`] (`self.tokens`).
    #[must_use]
    pub fn mount(&self, server: Server) -> Server {
        self.mount_inner(server, self.tokens.clone(), None)
    }

    /// Mounts all production routes onto `server`, authenticating operator
    /// routes through a custom [`TokenStore`].
    #[must_use]
    pub fn mount_with_tokens(&self, server: Server, tokens: Arc<dyn TokenStore>) -> Server {
        self.mount_inner(server, tokens, None)
    }

    /// Mounts all production routes onto `server`, authenticating operator
    /// routes through [`UnifiedTokenStore`] backed by both static bootstrap
    /// tokens and `mgmt`'s dynamic API credentials (with HA persistence sync).
    #[must_use]
    pub fn mount_with_mgmt(&self, server: Server, mgmt: MgmtState) -> Server {
        let tokens: Arc<dyn TokenStore> = Arc::new(UnifiedTokenStore::new(
            Arc::clone(&self.tokens),
            mgmt.clone(),
        ));
        self.mount_inner(server, tokens, Some(mgmt))
    }

    fn mount_inner(
        &self,
        mut server: Server,
        tokens: Arc<dyn TokenStore>,
        refresh_mgmt: Option<MgmtState>,
    ) -> Server {
        server = server
            .with_routes(ListenerKind::Admin, self.service.admin_routes())
            .with_routes(ListenerKind::Agent, self.service.agent_routes());

        let mut operator = Router::new()
            .merge(self.service.operator_routes(Arc::clone(&tokens)))
            .merge(health::admin_routes(
                Arc::clone(&self.service),
                Arc::clone(&tokens),
            ));

        if let DeviceStore::Postgres(pg) = &self.service.store {
            operator = operator
                .merge(crate::recommend::authored::production_routes(
                    pg.db.clone(),
                    self.authority.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ))
                .merge(crate::recommend::production::routes(
                    pg.db.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ))
                .merge(crate::baseline::assignment::admin_routes(
                    pg.db.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ))
                .merge(crate::analytics::inventory::admin_routes(
                    pg.db.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ))
                .merge(crate::learning::production::routes(
                    pg.db.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ))
                .merge(crate::apps::production::routes(
                    pg.db.clone(),
                    Arc::clone(&tokens),
                    Arc::clone(&self.service.clock),
                ));
            server = server
                .with_recommend_worker(crate::recommend::production::Worker {
                    db: pg.db.clone(),
                    clock: Arc::clone(&self.service.clock),
                })
                .with_learning_worker(super::learning_daily::Worker {
                    db: pg.db.clone(),
                    authority: self.authority.clone(),
                    clock: Arc::clone(&self.service.clock),
                })
                .with_drift_worker(crate::baseline::scheduled::Worker {
                    db: pg.db.clone(),
                    clock: Arc::clone(&self.service.clock),
                });
            let catalogue_store = Arc::new(crate::catalogue::store::Store::postgres(pg.db.clone()));
            operator = operator.merge(
                crate::catalogue::routes::Routes {
                    store: Arc::clone(&catalogue_store),
                    content_keys: self.catalogue_keys.clone(),
                    tokens: Arc::clone(&tokens),
                    clock: Arc::clone(&self.service.clock),
                }
                .router(),
            );
            if !self.catalogue_keys.is_empty() {
                server = server.with_catalogue_worker(crate::catalogue::channel::Worker {
                    store: catalogue_store,
                    keys: self.catalogue_keys.clone(),
                    url: self.catalogue_refresh_url.clone(),
                });
            }
            if let Ok(mappings) = MappingSet::builtin() {
                operator = operator.merge(
                    crate::discovery::routes::ProductionDiscovery {
                        imports: Arc::new(crate::discovery::store::PgImports::new(pg.db.clone())),
                        db: pg.db.clone(),
                        tokens: Arc::clone(&tokens),
                        clock: Arc::clone(&self.service.clock),
                        mappings: Arc::new(mappings),
                        limits: self.discovery_limits,
                    }
                    .routes(),
                );
            }
        }
        if let Some(updates) = self.service.updates.get().cloned() {
            operator = operator.merge(
                crate::update::routes::ProductionUpdateRoutes {
                    store: updates,
                    tokens: Arc::clone(&tokens),
                    clock: Arc::clone(&self.service.clock),
                }
                .routes(),
            );
        }
        if let Some(unlock) = &self.unlock {
            operator = operator.merge(
                crate::unlock::UnlockRoutes {
                    service: Arc::clone(unlock),
                    tokens: Arc::clone(&tokens),
                    clock: Arc::clone(&self.service.clock),
                }
                .routes_with_updates(self.service.updates.get().cloned()),
            );
        }
        if let Some(mgmt) = refresh_mgmt {
            operator = operator.layer(middleware::from_fn_with_state(
                mgmt,
                refresh_mgmt_credentials_middleware,
            ));
        }
        server.with_routes(ListenerKind::Admin, operator)
    }
}

/// Validates every file referenced by `[enrol]` before binding listeners
/// (`check-config` and `serve` preflight). Returns every problem found.
pub fn preflight(cfg: &EnrolConfig, now: Timestamp) -> Vec<String> {
    preflight_with_database(cfg, false, now)
}

/// Validates every file referenced by `[enrol]`, also requiring
/// `enrol.escrow_kek_file` when both a database and `enrol.unlock_key_file`
/// are configured so escrowed device recovery secrets remain decryptable across
/// restarts.
pub fn preflight_with_database(
    cfg: &EnrolConfig,
    has_database: bool,
    now: Timestamp,
) -> Vec<String> {
    let mut errors = Vec::new();
    let files = authority_files(cfg);
    if let Err(e) = Authority::load(&files, now) {
        errors.push(format!("enrol authority: {e}"));
    }
    if let Err(e) = load_pepper(&cfg.pepper_file) {
        errors.push(format!("enrol.pepper_file: {e}"));
    }
    if has_database && cfg.unlock_key_file.is_some() && cfg.escrow_kek_file.is_none() {
        errors.push(
            "enrol.escrow_kek_file is required when both [database] and enrol.unlock_key_file are configured".to_owned(),
        );
    }
    if let Some(kek_file) = &cfg.escrow_kek_file
        && let Err(e) = load_32_byte_key(kek_file, "escrow KEK")
    {
        errors.push(format!("enrol.escrow_kek_file: {e}"));
    }
    if let Err(e) = load_operator_tokens(cfg.operator_tokens_file.as_deref(), now) {
        errors.push(format!("enrol.operator_tokens_file: {e}"));
    }
    if let Err(e) = load_catalogue_keys(&cfg.catalogue_key_files) {
        errors.push(format!("enrol.catalogue_key_files: {e}"));
    }
    errors
}

fn load_catalogue_keys(paths: &[std::path::PathBuf]) -> Result<Vec<PublicKey>, String> {
    let mut keys = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("cannot read catalogue key {}: {e}", path.display()))?;
        let key = PublicKey::from_spki_der(&bytes)
            .map_err(|e| format!("invalid catalogue key {}: {e}", path.display()))?;
        if key.key_type() != KeyType::P384 {
            return Err(format!(
                "catalogue key {} is not a P-384 public key",
                path.display()
            ));
        }
        keys.push(key);
    }
    Ok(keys)
}

fn authority_files(cfg: &EnrolConfig) -> AuthorityFiles {
    AuthorityFiles {
        root_cert_file: cfg.root_cert_file.clone(),
        issuing_cert_file: cfg.issuing_cert_file.clone(),
        issuing_key_file: cfg.issuing_key_file.clone(),
        trust_set_file: cfg.trust_set_file.clone(),
        policy_key_file: cfg.policy_key_file.clone(),
        unlock_key_file: cfg.unlock_key_file.clone(),
    }
}

fn load_pepper(path: &Path) -> Result<Pepper, String> {
    let bytes = load_32_byte_key(path, "pepper key")?;
    Ok(Pepper::new(&bytes))
}

pub(crate) fn load_32_byte_key(path: &Path, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = read_secret_file(path, MAX_KEK_FILE).map_err(|e| e.to_string())?;
    let bytes = decode_key_bytes(raw.expose(), label)?;
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        format!(
            "{} must decode to exactly 32 bytes for {label}",
            path.display()
        )
    })?;
    Ok(Zeroizing::new(arr))
}

fn decode_key_bytes(raw: &[u8], label: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use base64::Engine as _;
    if raw.len() == 32 && std::str::from_utf8(raw).is_err() {
        return Ok(Zeroizing::new(raw.to_vec()));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let decoded: Option<Vec<u8>> = (0..64)
                .step_by(2)
                .map(|i| {
                    trimmed
                        .get(i..i + 2)
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                })
                .collect();
            if let Some(bytes) = decoded {
                return Ok(Zeroizing::new(bytes));
            }
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed)
            && !decoded.is_empty()
        {
            return Ok(Zeroizing::new(decoded));
        }
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
        }
    }
    if raw.is_empty() {
        return Err(format!("{label} file is empty"));
    }
    Ok(Zeroizing::new(raw.to_vec()))
}

fn load_operator_tokens(
    path: Option<&Path>,
    now: Timestamp,
) -> Result<Arc<MemoryTokenStore>, String> {
    let store = Arc::new(MemoryTokenStore::default());
    let Some(path) = path else {
        return Ok(store);
    };
    let raw = read_secret_file(path, MAX_TOKENS_FILE).map_err(|e| e.to_string())?;
    let entries: Vec<BootstrapTokenEntry> = serde_json::from_slice(raw.expose())
        .map_err(|e| format!("invalid operator tokens JSON in {}: {e}", path.display()))?;
    for entry in entries {
        store.insert_record(AdminTokenRecord {
            summary: AdminTokenSummary {
                id: entry.id,
                prefix: entry.prefix,
                tenant: TenantId(entry.tenant),
                scopes: entry.scopes,
                description: entry.description,
                created_by: entry.created_by,
                created_at: now,
                expires_at: entry.expires_at,
                last_used_at: None,
                revoked_at: None,
            },
            hash: entry.hash,
        });
    }
    Ok(store)
}

fn load_unlock_service(
    cfg: &EnrolConfig,
    clock: Arc<dyn Clock + Send + Sync>,
    database: Option<&Database>,
) -> Result<Option<Arc<UnlockService>>, String> {
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    let Some(unlock_key_path) = &cfg.unlock_key_file else {
        return Ok(None);
    };
    let raw = read_secret_file(unlock_key_path, MAX_KEY_FILE).map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::from_pem_slice(raw.expose()).map_err(|e| {
        format!(
            "cannot parse PEM private key {}: {e}",
            unlock_key_path.display()
        )
    })?;
    let der = Zeroizing::new(key.secret_der().to_vec());
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(
            KeyPurpose::UnlockToken,
            SignatureAlgorithm::EcdsaP384Sha384,
            &der,
        )
        .map_err(|e| format!("cannot import unlock signing key: {e:?}"))?;
    let kek_id = KekId::new("enrol-escrow-kek-1").map_err(|e| e.to_string())?;
    let kek = match &cfg.escrow_kek_file {
        Some(path) => {
            let key_bytes = load_32_byte_key(path, "escrow KEK")?;
            Arc::new(SoftwareKekProvider::new(kek_id, &key_bytes).map_err(|e| e.to_string())?)
        }
        None if database.is_some() => {
            return Err(
                "enrol.escrow_kek_file is required when both [database] and enrol.unlock_key_file are configured"
                    .to_owned(),
            );
        }
        None => Arc::new(SoftwareKekProvider::generate(kek_id).map_err(|e| e.to_string())?),
    };
    Ok(Some(Arc::new(
        UnlockService::new(
            Arc::new(signer),
            kid,
            kek,
            Arc::new(MemoryUnlockStore::default()),
            clock,
            UnlockPolicy::default(),
        )
        .with_production_recovery(database, cfg.escrow_kek_file.is_some()),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_auth::NewPersonalToken;
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    #[test]
    fn unified_token_store_authenticates_bootstrap_and_mgmt_pats_with_least_privilege() {
        let mgmt = MgmtState::for_tests();
        let tenant_id = mgmt.root_tenant_id;
        let now = mgmt.clock.now();
        let now_secs = mgmt.now_secs();

        let bootstrap = Arc::new(MemoryTokenStore::default());
        let boot = bootstrap
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(tenant_id),
                    env: "prod".to_owned(),
                    scopes: vec![super::super::admin::SCOPE_DEVICES_READ.to_owned()],
                    description: "bootstrap".to_owned(),
                    created_by: "ops".to_owned(),
                    expires_at: None,
                },
                now,
            )
            .unwrap();

        let user_id = mgmt.next_id();
        mgmt.auth
            .create_user(
                user_id,
                tenant_id.to_string(),
                "alice".to_owned(),
                "alice@example.test".to_owned(),
                "Alice".to_owned(),
                "very-strong-test-passphrase-1",
                false,
                false,
            )
            .unwrap();
        mgmt.rbac
            .grant_binding(
                RoleBinding {
                    id: mgmt.next_id().to_string(),
                    principal_id: user_id.to_string(),
                    role_id: "builtin:super_admin".to_owned(),
                    scope: RoleScope {
                        tenant_id: tenant_id.to_string(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();

        let (_pat_ro, pat_ro_raw) = mgmt
            .api_auth
            .create_pat(
                &user_id.to_string(),
                &tenant_id.to_string(),
                NewPersonalToken {
                    name: "readonly".to_owned(),
                    scopes: vec!["computer.view".to_owned(), "group.view".to_owned()],
                    expires_in_days: Some(30),
                    inactivity_expiry_days: None,
                    allowed_cidrs: Vec::new(),
                },
                now_secs,
            )
            .unwrap();
        let (pat_rw, pat_rw_raw) = mgmt
            .api_auth
            .create_pat(
                &user_id.to_string(),
                &tenant_id.to_string(),
                NewPersonalToken {
                    name: "enrol-writer".to_owned(),
                    scopes: vec!["group.manage_enrolment_key".to_owned()],
                    expires_in_days: Some(30),
                    inactivity_expiry_days: None,
                    allowed_cidrs: Vec::new(),
                },
                now_secs,
            )
            .unwrap();
        let (_pat_ip, pat_ip_raw) = mgmt
            .api_auth
            .create_pat(
                &user_id.to_string(),
                &tenant_id.to_string(),
                NewPersonalToken {
                    name: "ip-locked".to_owned(),
                    scopes: vec!["computer.view".to_owned()],
                    expires_in_days: Some(30),
                    inactivity_expiry_days: None,
                    allowed_cidrs: vec!["10.0.0.0/8".to_owned()],
                },
                now_secs,
            )
            .unwrap();

        let unified = UnifiedTokenStore::new(bootstrap, mgmt.clone());

        // Static bootstrap token still works and enforces its own scope.
        let boot_hdr = format!("Bearer {}", boot.token.expose());
        assert!(
            unified
                .verify_authorization_header(
                    &boot_hdr,
                    Some(super::super::admin::SCOPE_DEVICES_READ),
                    now
                )
                .is_ok()
        );
        assert_eq!(
            unified.verify_authorization_header(
                &boot_hdr,
                Some(super::super::admin::SCOPE_DEVICES_WRITE),
                now
            ),
            Err(VerifyRejection::MissingScope)
        );

        // Read-only PAT gets devices:read and enrol:read, never enrol:write or devices:write.
        let ro_hdr = format!("Bearer {}", pat_ro_raw.expose());
        let ro_verified = unified
            .verify_authorization_header(
                &ro_hdr,
                Some(super::super::admin::SCOPE_DEVICES_READ),
                now,
            )
            .unwrap();
        assert_eq!(ro_verified.tenant, TenantId(tenant_id));
        assert_eq!(ro_verified.created_by, user_id.to_string());
        assert!(ro_verified.has_scope(super::super::admin::SCOPE_ENROL_READ));
        assert_eq!(
            unified.verify_authorization_header(
                &ro_hdr,
                Some(super::super::admin::SCOPE_ENROL_WRITE),
                now
            ),
            Err(VerifyRejection::MissingScope)
        );

        // Writer PAT gets enrol:write and binds created_by to the same user UUID.
        let rw_hdr = format!("Bearer {}", pat_rw_raw.expose());
        let rw_verified = unified
            .verify_authorization_header(&rw_hdr, Some(super::super::admin::SCOPE_ENROL_WRITE), now)
            .unwrap();
        assert_eq!(rw_verified.created_by, user_id.to_string());

        // IP-restricted PAT fails closed when peer IP is unavailable.
        let ip_hdr = format!("Bearer {}", pat_ip_raw.expose());
        assert_eq!(
            unified.verify_authorization_header(
                &ip_hdr,
                Some(super::super::admin::SCOPE_DEVICES_READ),
                now
            ),
            Err(VerifyRejection::InvalidCredentials)
        );

        // Revoking the PAT takes effect immediately.
        mgmt.api_auth
            .revoke_pat(&user_id.to_string(), &pat_rw.id, now_secs)
            .unwrap();
        assert_eq!(
            unified.verify_authorization_header(
                &rw_hdr,
                Some(super::super::admin::SCOPE_ENROL_WRITE),
                now
            ),
            Err(VerifyRejection::Revoked)
        );
    }

    #[test]
    fn preflight_with_database_requires_escrow_kek_when_unlock_key_is_set() {
        let cfg = EnrolConfig {
            root_cert_file: "/nonexistent/root.crt".into(),
            issuing_cert_file: "/nonexistent/issuing.crt".into(),
            issuing_key_file: "/nonexistent/issuing.key".into(),
            trust_set_file: "/nonexistent/trust.bin".into(),
            pepper_file: "/nonexistent/pepper.key".into(),
            policy_key_file: None,
            unlock_key_file: Some("/nonexistent/unlock.key".into()),
            escrow_kek_file: None,
            operator_tokens_file: None,
            update_source_file: None,
            rollout_state_file: None,
            catalogue_key_files: Vec::new(),
            catalogue_refresh_url: None,
            catalogue_refresh_tenants: Vec::new(),
            drift_scheduler_tenants: Vec::new(),
            learning_scheduler_tenants: Vec::new(),
            settings: crate::enrol::EnrolSettings::default(),
        };
        let now = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        let with_db = preflight_with_database(&cfg, true, now);
        assert!(
            with_db
                .iter()
                .any(|e| e.contains("enrol.escrow_kek_file is required")),
            "expected escrow_kek_file error with database, got {with_db:?}"
        );
        let without_db = preflight_with_database(&cfg, false, now);
        assert!(
            !without_db
                .iter()
                .any(|e| e.contains("enrol.escrow_kek_file is required")),
            "should not require escrow_kek_file without database: {without_db:?}"
        );
    }
}
