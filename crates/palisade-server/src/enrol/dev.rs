//! The development server path (#223, #334): a throwaway CA, files for the
//! server's TLS identity and agent CA bundle, an in-memory store with one
//! registration code, and the enrolment, check-in and event routes, ready
//! to start. Ingested events are kept in memory and appended to
//! `<dir>/events.jsonl` ([`EVENTS_FILE`]).
//!
//! `palisade-server dev-pki <dir>` and the end-to-end tests use it. Nothing
//! here is fit for production: the root key lives in process memory and
//! every device is forgotten on restart.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_proto::comms::code::{self, Code, Pepper};
use palisade_proto::events::{DnsName, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::{Clock, SystemClock};

use super::authority::{Authority, AuthorityError};
use super::events::MemoryEvents;
use super::inventory::MemoryDeviceInventory;
use super::repo::MemoryRepository;
use super::store::{CodeRecord, MemoryStore, Published};
use super::{EnrolService, EnrolSettings};

/// A development tenant: fixed IDs so runs are easy to read.
pub const DEV_TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";
/// The development group.
pub const DEV_GROUP: &str = "019a0000-0000-7000-8000-0000000000bb";
/// The file in the development directory that ingested events are
/// appended to, one canonical JSON event per line.
pub const EVENTS_FILE: &str = "events.jsonl";
/// The file in the development directory that holds the `unlock-token`
/// key (PEM, PKCS#8), for [`issue_unlock`].
pub const UNLOCK_KEY_FILE: &str = "unlock-token.key";
/// The administrator development unlock tokens name as their issuer.
pub const DEV_ADMIN: &str = "019a0000-0000-7000-8000-0000000000cc";

/// What [`DevServer::create`] wrote and holds.
pub struct DevServer {
    /// The enrolment service, for [`EnrolService::admin_routes`] and
    /// [`EnrolService::agent_routes`].
    pub service: Arc<EnrolService>,
    /// The store, to publish policy or revoke devices.
    pub store: Arc<MemoryStore>,
    /// The events agents uploaded.
    pub events: Arc<MemoryEvents>,
    /// Where they are appended ([`EVENTS_FILE`]).
    pub events_file: PathBuf,
    /// The file repository (#64), to look at identities and files.
    pub repo: Arc<MemoryRepository>,
    /// Shared store for baseline captures and drift reports.
    pub baselines: Arc<dyn crate::baseline::store::BaselineStore>,
    drift_cache: Arc<crate::baseline::routes::LiveDrift>,
    /// Full per-device file inventories (#480), for complete baseline drift.
    pub inventory: Arc<MemoryDeviceInventory>,
    /// Break-glass unlock service (#222), wired into enrolment & check-in.
    pub unlock: Arc<crate::unlock::UnlockService>,
    /// In-memory admin token store protecting [`Self::unlock_routes`].
    pub unlock_tokens: Arc<crate::token::MemoryTokenStore>,
    /// Shared grouped applications store (#74, #76, #79).
    pub applications: Arc<crate::apps::MemoryApplications>,
    /// Shared capture files and application edit audit trails (#72).
    pub app_aux: Arc<crate::apps::routes::MemoryAppState>,
    /// Shared capture-station registry and live install-capture sessions (#72).
    pub capture_sessions: Arc<crate::apps::session::MemoryCaptureSessions>,
    /// Shared catalogue staging, acceptance and overlay (#78).
    pub catalogues: Arc<crate::catalogue::store::Store>,
    /// Pinned public keys for the application catalogue.
    pub catalogue_keys: Vec<palisade_proto::pki::PublicKey>,
    /// Shared recommendation review store (#74, #75, #79).
    pub review: Arc<crate::recommend::review::store::MemoryReview>,
    /// Discovery uploads shared with group triage.
    pub imports: Arc<dyn crate::discovery::store::ImportStore>,
    /// Configurable size and item limits applied to discovery and offline-scan imports (#73).
    pub discovery_limits: palisade_proto::discovery::Limits,
    /// Shared application inbox store (#79).
    pub inbox: Arc<dyn crate::inbox::store::InboxStore>,
    /// Shared readiness report history, including observed group coverage.
    pub reports: Arc<dyn crate::lookback::store::ReportStore>,
    /// Shared rule hit-report store for analytics hygiene (#76).
    pub hits: Arc<crate::analytics::routes::MemoryHitStore>,
    /// Shared signed agent update release & rollout store (#66).
    pub updates: Arc<crate::update::MemoryUpdateStore>,
    /// Shared scoped learning window & report store (#70).
    pub learning: Arc<crate::learning::store::MemoryLearningStore>,
    /// The authority, to sign policy bundles.
    pub authority: Arc<Authority>,
    /// The clock the service runs on.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The registration code, to give the agent.
    pub code: Code,
    /// The CA pin agents are installed with: `sha256/<hex>` of the root key.
    pub ca_pin: String,
    /// The server certificate chain file (PEM).
    pub cert_file: PathBuf,
    /// The server key file (PEM, mode 0600 on Unix).
    pub key_file: PathBuf,
    /// The agent listener's client CA bundle (PEM).
    pub agent_ca_file: PathBuf,
    /// The root certificate (PEM), for clients that want it.
    pub root_file: PathBuf,
}

impl std::fmt::Debug for DevServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevServer")
            .field("ca_pin", &self.ca_pin)
            .field("cert_file", &self.cert_file)
            .finish_non_exhaustive()
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write(path: &Path, contents: &str, secret: bool) -> Result<(), AuthorityError> {
    use std::io::Write as _;
    let err = |what: &str, e: std::io::Error| {
        AuthorityError(format!("cannot {what} {}: {e}", path.display()))
    };
    if !secret {
        return std::fs::write(path, contents).map_err(|e| err("write", e));
    }
    let mut file = create_secret(path).map_err(|e| err("create", e))?;
    file.write_all(contents.as_bytes())
        .map_err(|e| err("write", e))?;
    Ok(())
}

/// Creates `path` with private-key permissions before a byte is written. A file already there (a restart reuses the
/// directory) is removed first rather than truncated: its mode, or a
/// symbolic link put in its place, would otherwise carry over.
fn create_secret(path: &Path) -> std::io::Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    crate::secret::create_secret_file(path)
}

impl DevServer {
    /// Generates a hierarchy for `server_names`, writes the TLS files into
    /// `dir`, and builds the service with one registration code for the
    /// development tenant and group.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if generation or a write fails.
    pub fn create(
        dir: &Path,
        server_names: &[DnsName],
        settings: EnrolSettings,
    ) -> Result<Self, AuthorityError> {
        Self::create_with_clock(dir, server_names, settings, Arc::new(SystemClock))
    }

    /// As [`Self::create`], with a clock.
    ///
    /// # Errors
    ///
    /// As [`Self::create`].
    pub fn create_with_clock(
        dir: &Path,
        server_names: &[DnsName],
        settings: EnrolSettings,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Result<Self, AuthorityError> {
        Self::create_with_update_source(dir, server_names, settings, clock, None)
    }

    /// Builds a development server with an optional operator-pinned release source.
    /// Valid releases are reverified on every start. A rejected candidate is
    /// excluded from offers and downloads while other releases remain available.
    ///
    /// # Errors
    ///
    /// As [`Self::create`], or if the configured source or its pinned root is invalid.
    pub fn create_with_update_source(
        dir: &Path,
        server_names: &[DnsName],
        settings: EnrolSettings,
        clock: Arc<dyn Clock + Send + Sync>,
        source: Option<&Path>,
    ) -> Result<Self, AuthorityError> {
        let now: Timestamp = clock.now();
        std::fs::create_dir_all(dir)
            .map_err(|e| AuthorityError(format!("cannot create {}: {e}", dir.display())))?;
        let updates = Arc::new(
            crate::update::MemoryUpdateStore::open(&dir.join("rollouts.sqlite3"))
                .map_err(|e| AuthorityError(e.to_string()))?,
        );
        let pointer = source
            .map(|path| crate::update::source::load(&updates, path, now))
            .transpose()
            .map_err(AuthorityError)?;
        let dev = Authority::generate_with_update_root(now, server_names, pointer)?;
        let cert_file = dir.join("server.crt");
        let key_file = dir.join("server.key");
        let agent_ca_file = dir.join("agent-ca.crt");
        let root_file = dir.join("root.crt");
        write(
            &dir.join(UNLOCK_KEY_FILE),
            &pem("PRIVATE KEY", dev.unlock_key.expose()),
            true,
        )?;
        let chain: String = dev
            .server_chain
            .iter()
            .map(|c| pem("CERTIFICATE", c))
            .collect();
        write(&cert_file, &chain, false)?;
        write(
            &key_file,
            &pem("PRIVATE KEY", dev.server_key.expose()),
            true,
        )?;
        write(
            &agent_ca_file,
            &pem("CERTIFICATE", dev.authority.issuing_der()),
            false,
        )?;
        write(
            &root_file,
            &pem("CERTIFICATE", dev.authority.root_der()),
            false,
        )?;

        let mut pepper_key = [0u8; 32];
        crate::tls::fill_random(&mut pepper_key).map_err(AuthorityError)?;
        let pepper = Pepper::new(&pepper_key);
        let code = code::generate(code::DEFAULT_LEN).map_err(|e| AuthorityError(e.to_string()))?;
        let tenant: Uuid7 = DEV_TENANT
            .parse()
            .map_err(|_| AuthorityError("bad development tenant".to_owned()))?;
        let group: Uuid7 = DEV_GROUP
            .parse()
            .map_err(|_| AuthorityError("bad development group".to_owned()))?;
        let store = Arc::new(MemoryStore::default());
        let repo = Arc::new(MemoryRepository::default());
        store.add_code(
            pepper.hash(&code),
            CodeRecord {
                tenant: TenantId(tenant),
                group,
                expires_at: None,
                max_uses: None,
                uses: 0,
                revoked: false,
                allowed_sources: Vec::new(),
                require_hardware_key: false,
                permit_replace: false,
            },
        );
        let ca_pin = format!("sha256/{}", dev.authority.root_key().spki_sha256());
        let authority = Arc::new(dev.authority);
        let service = EnrolService::new(
            store.clone(),
            repo.clone(),
            authority.clone(),
            pepper,
            Arc::clone(&clock),
            settings,
        );
        let mut unlock_signer = palisade_proto::pki::SoftwareSigner::new();
        let unlock_kid = unlock_signer
            .import_pkcs8(
                palisade_proto::pki::KeyPurpose::UnlockToken,
                palisade_proto::pki::SignatureAlgorithm::EcdsaP384Sha384,
                dev.unlock_key.expose(),
            )
            .map_err(|e| AuthorityError(format!("cannot import dev unlock key: {e:?}")))?;
        let kek_id = palisade_proto::secrets::envelope::KekId::new("dev-unlock-kek-1")
            .map_err(|e| AuthorityError(format!("dev unlock kek id: {e}")))?;
        let kek = Arc::new(
            palisade_proto::secrets::envelope::SoftwareKekProvider::generate(kek_id)
                .map_err(|e| AuthorityError(format!("dev unlock kek: {e}")))?,
        );
        let unlock = Arc::new(crate::unlock::UnlockService::new(
            Arc::new(unlock_signer),
            unlock_kid,
            kek,
            Arc::new(crate::unlock::MemoryUnlockStore::default()),
            Arc::clone(&clock),
            crate::unlock::UnlockPolicy::default(),
        ));
        let unlock_tokens = Arc::new(crate::token::MemoryTokenStore::default());
        for (feature, description, scopes) in [
            (
                "recovery",
                "Development signed-update qualification",
                &[crate::unlock::PERM_UNLOCK_ISSUE][..],
            ),
            (
                "baseline",
                "Development group baseline administrator",
                &[
                    "baseline:tenant_read",
                    "baseline:tenant_write",
                    "policy:read",
                ][..],
            ),
            (
                "health",
                "Development device health reader",
                &[super::health::TENANT_READ][..],
            ),
            (
                "inventory",
                "Development inventory reader",
                &[crate::analytics::inventory::TENANT_READ][..],
            ),
            (
                "catalogue",
                "Development catalogue administrator",
                &["catalogue:read", "catalogue:write"][..],
            ),
            (
                "inbox",
                "Development inbox operator",
                &["inbox:read", "inbox:write", "inbox:tenant_read"][..],
            ),
            (
                // The fleet lab's operator (#240): lab registration codes,
                // device list, status and deregistration.
                "fleet",
                "Development fleet lab operator",
                &[
                    super::admin::SCOPE_ENROL_READ,
                    super::admin::SCOPE_ENROL_WRITE,
                    super::admin::SCOPE_DEVICES_READ,
                    super::admin::SCOPE_DEVICES_WRITE,
                    super::health::TENANT_READ,
                    "policy:read",
                    SCOPE_DEV_POLICY_WRITE,
                ][..],
            ),
        ] {
            let expires_at = if feature == "recovery" {
                if source.is_none()
                    || std::env::var("PALISADE_TEST_INSTALLED_RECOVERY").as_deref() != Ok("1")
                {
                    continue;
                }
                Some(
                    Timestamp::from_unix_micros(now.unix_micros() + 3_600_000_000)
                        .unwrap_or(Timestamp::MAX),
                )
            } else {
                None
            };
            let issued = crate::token::TokenStore::issue(
                &*unlock_tokens,
                crate::token::CreateTokenRequest {
                    tenant: TenantId(tenant),
                    env: "dev".into(),
                    scopes: scopes.iter().copied().map(String::from).collect(),
                    description: description.into(),
                    created_by: DEV_ADMIN.into(),
                    expires_at,
                },
                clock.now(),
            )
            .map_err(|e| AuthorityError(format!("cannot issue {feature} credential: {e}")))?;
            write(
                &dir.join(format!("{feature}-admin.token")),
                issued.token.expose(),
                true,
            )?;
        }
        let events_file = dir.join(EVENTS_FILE);
        write(&events_file, "", false)?;
        let events = Arc::new(
            MemoryEvents::with_file(events_file.clone()).with_propagation(
                store.clone(),
                repo.clone(),
                clock.clone(),
            ),
        );
        service.set_events(events.clone());
        let inventory = Arc::new(MemoryDeviceInventory::with_propagation(
            events.clone(),
            std::env::var("PALISADE_TEST_INVENTORY_DIR").ok(),
        ));
        service.set_inventory(inventory.clone());
        service.set_unlock(Arc::clone(&unlock));
        let applications = Arc::new(crate::apps::MemoryApplications::default());
        let app_aux = Arc::new(crate::apps::routes::MemoryAppState::default());
        let capture_sessions = Arc::new(crate::apps::session::MemoryCaptureSessions::default());
        let review = Arc::new(crate::recommend::review::store::MemoryReview::default());
        let inbox = Arc::new(crate::inbox::store::MemoryInbox::default());
        let hits = Arc::new(crate::analytics::routes::MemoryHitStore::default());
        service.set_hits(Arc::clone(&hits));
        service.set_updates(Arc::clone(&updates));
        Ok(Self {
            service,
            store,
            events,
            events_file,
            repo,
            inventory,
            drift_cache: Arc::default(),
            baselines: Arc::new(crate::baseline::store::MemoryBaselines::default()),
            unlock,
            unlock_tokens,
            catalogues: Arc::default(),
            catalogue_keys: Vec::new(),
            applications,
            app_aux,
            capture_sessions,
            review,
            inbox,
            imports: Arc::new(crate::discovery::store::MemoryImports::default()),
            discovery_limits: palisade_proto::discovery::Limits::DEFAULT,
            reports: Arc::new(crate::lookback::store::MemoryReports::default()),
            hits,
            updates,
            learning: Arc::new(crate::learning::store::MemoryLearningStore::new()),
            authority,
            clock,
            code,
            ca_pin,
            cert_file,
            key_file,
            agent_ca_file,
            root_file,
        })
    }

    /// Development-only routes for the admin listener, to drive the file
    /// repository (#64) by hand. They have **no authentication**: the
    /// development server binds to loopback only, and the real admin API
    /// with its access control and audit is #229.
    ///
    /// - `POST /dev/v1/devices/{device}/commands` queues a
    ///   [`palisade_proto::comms::repo::Command`] (JSON) for a device.
    /// - `GET /dev/v1/repo/identities/{sha256}` returns a stored identity.
    /// - `GET /dev/v1/repo/files/{sha256}` returns a verified file.
    /// - `POST /dev/v1/policy` signs and publishes a policy bundle (raw
    ///   canonical CBOR bundle or JSON `PolicyDocument`) for the development
    ///   group (#451).
    pub fn dev_routes(&self) -> axum::Router {
        use axum::routing::{get, post};
        axum::Router::new()
            .route("/dev/v1/devices/{device}/commands", post(dev_command))
            .route("/dev/v1/repo/identities/{sha256}", get(dev_identity))
            .route("/dev/v1/repo/files/{sha256}", get(dev_file))
            .route("/dev/v1/policy", post(dev_publish_policy))
            .with_state(DevState {
                service: Arc::clone(&self.service),
                repo: Arc::clone(&self.repo),
                store: Arc::clone(&self.store),
                authority: Arc::clone(&self.authority),
                clock: Arc::clone(&self.clock),
            })
    }

    /// The authenticated development policy route for a fleet lab's remote
    /// console (#240): `POST /api/v1/dev/policy` takes the same body as
    /// `POST /dev/v1/policy` and a bearer token with `policy:write` (the
    /// `fleet-admin.token`), so it is safe to serve beyond loopback.
    pub fn fleet_routes(&self) -> axum::Router {
        use axum::routing::post;
        axum::Router::new()
            .route("/api/v1/dev/policy", post(fleet_publish_policy))
            .with_state(FleetState {
                dev: DevState {
                    service: Arc::clone(&self.service),
                    repo: Arc::clone(&self.repo),
                    store: Arc::clone(&self.store),
                    authority: Arc::clone(&self.authority),
                    clock: Arc::clone(&self.clock),
                },
                tokens: Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>,
            })
    }

    /// The development readiness routes (#71), over the development
    /// tenant, group, devices and events, with reports in memory
    /// ([`crate::lookback::routes`]). Like [`Self::dev_routes`], they have
    /// no authentication.
    pub fn readiness_routes(&self) -> axum::Router {
        let (Some(tenant), Ok(group)) = (dev_tenant(), DEV_GROUP.parse::<Uuid7>()) else {
            return axum::Router::new();
        };
        crate::lookback::routes::DevReadiness {
            tenant,
            group,
            store: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
            reports: self.reports.clone(),
            inbox: self.dev_inbox(tenant, group),
            clock: Arc::clone(&self.clock),
        }
        .routes()
    }

    /// The development discovery import routes (#73), over the development
    /// tenant's events and repository, with imports in memory
    /// ([`crate::discovery::routes`]). Like [`Self::dev_routes`], they have
    /// no authentication.
    pub fn discovery_routes(&self) -> axum::Router {
        let (Some(tenant), Ok(mappings)) =
            (dev_tenant(), palisade_proto::mapping::MappingSet::builtin())
        else {
            return axum::Router::new();
        };
        let discovery = crate::discovery::routes::DevDiscovery {
            tenant,
            imports: self.imports.clone(),
            events: Arc::clone(&self.events),
            repo: Arc::clone(&self.repo),
            clock: Arc::clone(&self.clock),
            mappings: Arc::new(mappings),
            limits: self.discovery_limits,
        };
        let Ok(group) = DEV_GROUP.parse() else {
            return discovery.routes();
        };
        discovery
            .clone()
            .routes()
            .merge(discovery.admin_routes(group, self.unlock_tokens.clone()))
    }

    /// Loopback development routes and authenticated admin routes for the configured inbox (#79).
    pub fn inbox_routes(&self) -> axum::Router {
        let (Some(tenant), Ok(group)) = (dev_tenant(), DEV_GROUP.parse::<Uuid7>()) else {
            return axum::Router::new();
        };
        let inbox = self.dev_inbox(tenant, group);
        inbox.clone().routes().merge(
            inbox
                .admin_routes(Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>),
        )
    }

    fn dev_inbox(&self, tenant: TenantId, group: Uuid7) -> crate::inbox::routes::DevInbox {
        crate::inbox::routes::DevInbox {
            tenant,
            group,
            store: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
            repo: Arc::clone(&self.repo),
            inventory: Arc::clone(&self.inventory),
            applications: Arc::clone(&self.applications),
            review: Arc::clone(&self.review)
                as Arc<dyn crate::recommend::review::store::ReviewStore>,
            catalogues: Arc::clone(&self.catalogues),
            imports: self.imports.clone(),
            inbox: Arc::clone(&self.inbox),
            reports: self.reports.clone(),
            clock: Arc::clone(&self.clock),
        }
    }

    /// Application CRUD, merge/split/move/rename, missing dependencies,
    /// capture import/rescan and live `capture_station` session routes (#72).
    pub fn apps_routes(&self) -> axum::Router {
        let Some(tenant) = dev_tenant() else {
            return axum::Router::new();
        };
        let apps = crate::apps::routes::DevApps {
            tenant,
            applications: Arc::clone(&self.applications),
            aux: Arc::clone(&self.app_aux),
            sessions: Arc::clone(&self.capture_sessions),
            devices: Arc::clone(&self.store),
            inventory: Arc::clone(&self.inventory),
            repo: Arc::clone(&self.repo),
            catalogues: Arc::clone(&self.catalogues),
            events: Arc::clone(&self.events),
            clock: Arc::clone(&self.clock),
        };
        apps.clone().routes().merge(
            apps.admin_routes(Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>),
        )
    }

    /// The development and authenticated admin recommendation routes (#74, #75),
    /// sharing [`Self::applications`], [`Self::review`], and [`Self::events`].
    pub fn recommendation_routes(&self) -> axum::Router {
        let Some(tenant) = dev_tenant() else {
            return axum::Router::new();
        };
        let recs = crate::recommend::routes::DevRecommendations {
            tenant,
            default_group: DEV_GROUP.parse().ok(),
            devices: Arc::clone(&self.store),
            inventory: Arc::clone(&self.inventory),
            repo: Arc::clone(&self.repo),
            catalogues: Arc::clone(&self.catalogues),
            store: Arc::clone(&self.review)
                as Arc<dyn crate::recommend::review::store::ReviewStore>,
            applications: Arc::clone(&self.applications),
            events: Arc::clone(&self.events),
            explain_provider: None,
            clock: Arc::clone(&self.clock),
        };
        recs.clone().routes().merge(
            recs.admin_routes(Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>),
        )
    }

    /// The development staged update rollout and history routes (#66), backed
    /// by the same [`Self::updates`] store wired into [`Self::service`].
    /// Like [`Self::dev_routes`], they have no authentication.
    pub fn update_routes(&self) -> axum::Router {
        let Some(tenant) = dev_tenant() else {
            return axum::Router::new();
        };
        crate::update::routes::DevUpdateRoutes {
            tenant,
            store: Arc::clone(&self.updates),
            clock: Arc::clone(&self.clock),
        }
        .routes()
    }

    /// The development analytics routes (#76) for prevalence, propagation,
    /// software metering (JSON/CSV), hit-report ingestion, and rule hygiene.
    /// Like [`Self::dev_routes`], they have no authentication.
    pub fn analytics_routes(&self) -> axum::Router {
        let (Some(tenant), Ok(group)) = (dev_tenant(), DEV_GROUP.parse::<Uuid7>()) else {
            return axum::Router::new();
        };
        crate::analytics::routes::DevAnalytics {
            inventory: Arc::clone(&self.inventory),
            tenant,
            group,
            store: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
            repo: Arc::clone(&self.repo),
            applications: Arc::clone(&self.applications),
            catalogues: Arc::clone(&self.catalogues),
            hits: Arc::clone(&self.hits),
            clock: Arc::clone(&self.clock),
        }
        .routes()
    }

    /// The development baseline and drift routes (#77), over the
    /// development tenant's devices, events and repository, with
    /// baselines and reports in the configured store ([`crate::baseline::routes`]). Like
    /// [`Self::dev_routes`], they have no authentication.
    pub fn baseline_routes(&self) -> axum::Router {
        self.baseline_state()
            .map_or_else(axum::Router::new, |s| s.routes())
    }

    /// Uses the same durable captures for development and authenticated group drift.
    pub fn persistent_baseline_routes(&mut self, db: crate::db::Database) -> axum::Router {
        use crate::baseline::{assignment, store::PgBaselines};
        self.baselines = Arc::new(PgBaselines::new(db.clone()));
        let routes =
            assignment::admin_routes(db.clone(), self.unlock_tokens.clone(), self.clock.clone());
        match self.baseline_state() {
            Some(live) => routes.merge(assignment::assigned_preview_routes(
                db,
                self.unlock_tokens.clone(),
                live,
            )),
            None => routes,
        }
    }

    fn baseline_state(&self) -> Option<crate::baseline::routes::DevBaselines> {
        Some(crate::baseline::routes::DevBaselines {
            tenant: dev_tenant()?,
            store: self.baselines.clone(),
            review: self.review.clone(),
            default_group: DEV_GROUP.parse().ok()?,
            devices: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
            repo: Arc::clone(&self.repo),
            drift_cache: Arc::clone(&self.drift_cache),
            device_inventories: Some(Arc::clone(&self.inventory)
                as Arc<dyn crate::enrol::inventory::DeviceInventoryStore>),
            clock: Arc::clone(&self.clock),
            limits: self.discovery_limits,
        })
    }

    /// Authenticated tenant catalogue routes, sharing the matching state with the inbox.
    pub fn catalogue_routes(&self) -> axum::Router {
        crate::catalogue::routes::Routes {
            content_keys: self.catalogue_keys.clone(),
            store: Arc::clone(&self.catalogues),
            tokens: self.unlock_tokens.clone(),
            clock: Arc::clone(&self.clock),
        }
        .router()
    }

    /// Authenticated break-glass unlock API routes (#222):
    /// `/api/v1/devices/{id}/unlock-tokens`, `/api/v1/unlock-tokens/{id}/approve`,
    /// `/api/v1/unlock-tokens/{id}`, `/api/v1/unlock-tokens`,
    /// `/api/v1/unlock-usage`, `/api/v1/groups/{id}/stop-code`, and
    /// `/api/v1/devices/{id}/daily-code`, authenticated via [`Self::unlock_tokens`].
    pub fn unlock_routes(&self) -> axum::Router {
        crate::unlock::UnlockRoutes {
            service: Arc::clone(&self.unlock),
            tokens: Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>,
            clock: Arc::clone(&self.clock),
        }
        .routes_with_updates(Some(Arc::clone(&self.updates)))
    }

    /// Authenticated scoped learning window & report API routes (#70):
    /// `/api/v1/learning/windows`, `/api/v1/learning/windows/{id}`,
    /// `/api/v1/learning/windows/{id}/end`, and
    /// `/api/v1/learning/windows/{id}/report`.
    pub fn learning_routes(&self) -> axum::Router {
        crate::learning::routes::LearningRoutes {
            store: Arc::clone(&self.learning) as Arc<dyn crate::learning::store::LearningStore>,
            devices: Arc::clone(&self.store),
            events: Arc::clone(&self.events),
            repo: Arc::clone(&self.repo),
            applications: Arc::clone(&self.applications),
            catalogues: Arc::clone(&self.catalogues),
            tokens: Arc::clone(&self.unlock_tokens) as Arc<dyn crate::token::TokenStore>,
            clock: Arc::clone(&self.clock),
        }
        .routes()
    }

    /// Signs `bundle` and publishes it for the development group.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if the bundle is not canonical.
    pub fn publish(&self, bundle: &[u8], version: u64) -> Result<(), AuthorityError> {
        let envelope = self.authority.sign_policy(bundle)?;
        let tenant: Uuid7 = DEV_TENANT
            .parse()
            .map_err(|_| AuthorityError("bad development tenant".to_owned()))?;
        let group: Uuid7 = DEV_GROUP
            .parse()
            .map_err(|_| AuthorityError("bad development group".to_owned()))?;
        self.store.publish(
            TenantId(tenant),
            group,
            Published {
                version,
                bundle_hash: palisade_proto::policy_bundle::content_hash(bundle),
                envelope: Arc::from(envelope),
            },
        );
        Ok(())
    }

    /// Publishes either a JSON `PolicyDocument` (compiled into a canonical
    /// bundle targeting the development tenant and group) or a raw canonical
    /// CBOR policy bundle, signing it with the development authority (#451).
    /// Returns `(policy_version, bundle_hash)`.
    ///
    /// # Errors
    ///
    /// [`AuthorityError`] if the document or bundle is invalid, fails
    /// compilation, or cannot be signed.
    pub fn publish_input(
        &self,
        bytes: &[u8],
    ) -> Result<(u64, palisade_proto::events::Sha256Hex), AuthorityError> {
        publish_input_with(&self.store, &self.authority, self.clock.as_ref(), bytes)
    }
}

/// Signs a single-use break-glass unlock token (#222) for `device` in the
/// development tenant, allowing `ops` for an hour from `now`, with the key
/// a development server wrote to `dir` ([`UNLOCK_KEY_FILE`]). Returns the
/// token as text, for `UNLOCK_TOKEN=` or `palisade-agent --unlock-stop=`.
/// `palisade-server dev-unlock` prints it; the Windows harness uses it to
/// stop and remove an enrolled agent (#26). Development only.
///
/// # Errors
///
/// [`AuthorityError`] if the key cannot be read or the token not signed.
pub fn issue_unlock(
    dir: &Path,
    device: palisade_proto::events::HostId,
    ops: palisade_proto::pki::unlock::Operations,
    now: Timestamp,
) -> Result<String, AuthorityError> {
    use base64::Engine as _;
    use palisade_proto::pki::unlock::{Claims, UnlockToken};
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, SoftwareSigner};
    let path = dir.join(UNLOCK_KEY_FILE);
    let bytes = crate::secret::read_secret_file(&path, 4096).map_err(AuthorityError)?;
    let text = std::str::from_utf8(bytes.expose())
        .map_err(|_| AuthorityError(format!("{} is not PEM", path.display())))?;
    let b64: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
        text.lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>(),
    );
    let der = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| AuthorityError(format!("{} is not PEM", path.display())))?,
    );
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .import_pkcs8(
            KeyPurpose::UnlockToken,
            SignatureAlgorithm::EcdsaP384Sha384,
            &der,
        )
        .map_err(|e| AuthorityError(format!("the unlock key: {e:?}")))?;
    let bad = |what: &str| AuthorityError(format!("bad development {what}"));
    let tenant: Uuid7 = DEV_TENANT.parse().map_err(|_| bad("tenant"))?;
    let issuer: Uuid7 = DEV_ADMIN.parse().map_err(|_| bad("administrator"))?;
    let at = |offset: i64| {
        Timestamp::from_unix_micros(now.unix_micros().saturating_add(offset))
            .ok_or_else(|| bad("time"))
    };
    let mut nonce = [0u8; 16];
    crate::tls::fill_random(&mut nonce).map_err(AuthorityError)?;
    let claims = Claims {
        kid,
        device,
        tenant: TenantId(tenant),
        ops,
        not_before: at(-60_000_000)?,
        expires: at(3_600_000_000)?,
        nonce,
        issuer,
        reason: "development unlock".to_owned(),
        ticket: None,
        single_use: true,
    };
    UnlockToken::sign(claims, &signer)
        .map(|t| t.to_text())
        .map_err(|e| AuthorityError(format!("cannot sign the unlock token: {e:?}")))
}

#[derive(Clone)]
struct DevState {
    service: Arc<EnrolService>,
    repo: Arc<MemoryRepository>,
    store: Arc<MemoryStore>,
    authority: Arc<Authority>,
    clock: Arc<dyn Clock + Send + Sync>,
}

fn dev_tenant() -> Option<TenantId> {
    DEV_TENANT.parse().ok().map(TenantId)
}

fn publish_input_with(
    store: &MemoryStore,
    authority: &Authority,
    clock: &dyn Clock,
    bytes: &[u8],
) -> Result<(u64, palisade_proto::events::Sha256Hex), AuthorityError> {
    let tenant: Uuid7 = DEV_TENANT
        .parse()
        .map_err(|_| AuthorityError("bad development tenant".to_owned()))?;
    let group: Uuid7 = DEV_GROUP
        .parse()
        .map_err(|_| AuthorityError("bad development group".to_owned()))?;
    let trimmed = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |i| &bytes[i..]);
    let (bundle, version, authored) = if trimmed.starts_with(b"{") {
        let json = std::str::from_utf8(bytes)
            .map_err(|e| AuthorityError(format!("policy JSON is not UTF-8: {e}")))?;
        let doc = palisade_policy::model::PolicyDocument::from_json(json)
            .map_err(|e| AuthorityError(format!("invalid policy JSON: {e}")))?;
        let version = doc.policy.revision.max(1);
        let policy_id = doc.policy.id;
        let schema_version = doc.schema_version;
        let validated = doc
            .validate()
            .map_err(|e| AuthorityError(format!("policy validation failed: {e:?}")))?;
        let mut header = palisade_policy::bundle::Header::new(
            palisade_policy::bundle::Target {
                tenant,
                scope: palisade_policy::bundle::TargetScope::Group(group),
            },
            version,
            clock.now().unix_micros(),
        );
        header.schema_version = schema_version;
        let catalogue = palisade_policy::library::Catalogue::default();
        let source = palisade_policy::bundle::Source {
            policy: &validated,
            catalogue: &catalogue,
            from: palisade_policy::library::Visibility::Global,
            sources: palisade_policy::bundle::SourceRevisions {
                policies: vec![(policy_id, version)],
                libraries: Vec::new(),
            },
            facts: palisade_policy::analysis::Facts::default(),
            admin: None,
        };
        let compiled = palisade_policy::bundle::compile(
            &source,
            header,
            &palisade_policy::bundle::BundleLimits::DEFAULT,
        )
        .map_err(|e| AuthorityError(format!("bundle compilation failed: {e}")))?;
        (compiled.bytes, version, Some(validated.into_document()))
    } else {
        let header = palisade_policy::bundle::decode_header(
            bytes,
            &palisade_policy::bundle::BundleLimits::DEFAULT,
        )
        .map_err(|e| AuthorityError(format!("invalid policy bundle: {e}")))?;
        (bytes.to_vec(), header.policy_version, None)
    };
    let envelope = authority.sign_policy(&bundle)?;
    let bundle_hash = palisade_proto::policy_bundle::content_hash(&bundle);
    store.publish_with_source(
        TenantId(tenant),
        group,
        Published {
            version,
            bundle_hash,
            envelope: Arc::from(envelope),
        },
        authored,
    );
    tracing::info!(
        event = "dev.policy.published",
        policy_version = version,
        bundle_hash = %bundle_hash,
        "published development policy bundle"
    );
    Ok((version, bundle_hash))
}

async fn dev_publish_policy(
    axum::extract::State(state): axum::extract::State<DevState>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    match publish_input_with(&state.store, &state.authority, state.clock.as_ref(), &body) {
        Ok((policy_version, bundle_hash)) => super::json_response(&serde_json::json!({
            "policy_version": policy_version,
            "bundle_hash": bundle_hash,
        })),
        Err(e) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    }
}

#[derive(Clone)]
struct FleetState {
    dev: DevState,
    tokens: Arc<dyn crate::token::TokenStore>,
}

/// Scope the authenticated development publish route requires.
pub const SCOPE_DEV_POLICY_WRITE: &str = "policy:write";

async fn fleet_publish_policy(
    axum::extract::State(state): axum::extract::State<FleetState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse as _;
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state.tokens.verify_authorization_header(
        auth,
        Some(SCOPE_DEV_POLICY_WRITE),
        state.dev.clock.now(),
    ) {
        Ok(_) => {}
        Err(crate::token::VerifyRejection::MissingScope) => {
            return StatusCode::FORBIDDEN.into_response();
        }
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    }
    dev_publish_policy(axum::extract::State(state.dev), body).await
}

async fn dev_command(
    axum::extract::State(state): axum::extract::State<DevState>,
    axum::extract::Path(device): axum::extract::Path<String>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    let Ok(device) = device.parse::<Uuid7>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(command) = serde_json::from_slice::<palisade_proto::comms::repo::Command>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(tenant) = dev_tenant() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    match state
        .service
        .queue_command(tenant, palisade_proto::events::HostId(device), command)
        .await
    {
        Ok(true) => StatusCode::ACCEPTED.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => super::store_failure(error).into_response(),
    }
}

async fn dev_identity(
    axum::extract::State(state): axum::extract::State<DevState>,
    axum::extract::Path(sha256): axum::extract::Path<String>,
) -> axum::response::Response {
    use super::repo::FileRepository as _;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    let (Ok(sha), Some(tenant)) = (sha256.parse(), dev_tenant()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match state.repo.identity(tenant, &sha) {
        Some(i) => super::json_response(&i.content),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn dev_file(
    axum::extract::State(state): axum::extract::State<DevState>,
    axum::extract::Path(sha256): axum::extract::Path<String>,
) -> axum::response::Response {
    use super::repo::FileRepository as _;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    let (Ok(sha), Some(tenant)) = (sha256.parse(), dev_tenant()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match state.repo.file(tenant, &sha) {
        Some(f) => super::binary_response(&f),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::events::HostId;
    use palisade_proto::pki::unlock::{Operation, Operations, UnlockToken};
    use palisade_proto::pki::{FixedClock, SkewTolerance, TrustAnchor};
    use std::str::FromStr as _;

    #[cfg(unix)]
    #[test]
    fn private_keys_are_never_readable_by_others() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = std::env::temp_dir().join(format!("palisade-dev-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // Owner-only from creation, before anything is written.
        let key = dir.join("a.key");
        let file = create_secret(&key).unwrap();
        assert_eq!((mode(&key), file.metadata().unwrap().len()), (0o600, 0));
        drop(file);
        // A key left world-readable by an earlier run is replaced.
        std::fs::write(&key, "old").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        write(&key, "secret", true).unwrap();
        assert_eq!(mode(&key), 0o600);
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "secret");
        // A link in the key's place is replaced, not written through.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, "").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
        let linked = dir.join("b.key");
        symlink(&elsewhere, &linked).unwrap();
        write(&linked, "secret", true).unwrap();
        let through = std::fs::read_to_string(&elsewhere).unwrap();
        let is_link = std::fs::symlink_metadata(&linked)
            .unwrap()
            .file_type()
            .is_symlink();
        let linked_mode = mode(&linked);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(through, "", "the key went through the link");
        assert!(!is_link);
        assert_eq!(linked_mode, 0o600);
    }

    #[test]
    fn development_unlock_tokens_verify_against_the_trust_set() {
        let now = Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap();
        let dir = std::env::temp_dir().join(format!("palisade-dev-unlock-{}", std::process::id()));
        let dev = DevServer::create_with_clock(
            &dir,
            &["localhost".parse().unwrap()],
            EnrolSettings::default(),
            Arc::new(FixedClock(now)),
        )
        .unwrap();
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        let ops = Operations::new(&[Operation::Stop]).unwrap();
        let text = issue_unlock(&dir, device, ops, now).unwrap();
        let token = UnlockToken::from_text(&text).unwrap();
        let mut anchor =
            TrustAnchor::new(dev.authority.root_key().clone(), SkewTolerance::DEFAULT).unwrap();
        let trust = anchor.accept(&dev.authority.trust_set(), now).unwrap();
        let tenant = TenantId(DEV_TENANT.parse().unwrap());
        let claims = token
            .verify(trust, device, tenant, now, SkewTolerance::DEFAULT)
            .unwrap();
        assert!(claims.single_use && claims.ops.contains(Operation::Stop));
        // Bound to the one device.
        let other = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000002").unwrap());
        assert!(
            token
                .verify(trust, other, tenant, now, SkewTolerance::DEFAULT)
                .is_err()
        );
        drop(dev);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(issue_unlock(&dir, device, ops, now).is_err());
    }
}
