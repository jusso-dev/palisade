//! Production enrolment, check-in, and authenticated operator stack for
//! `palisade-server serve` (#223).
//!
//! Loads ceremony CA artifacts ([`Authority::load`], never holding the offline
//! root private key), registration-code HMAC pepper, optional unlock/escrow
//! keys, and pre-hashed bootstrap operator tokens from restricted files.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use palisade_proto::comms::code::Pepper;
use palisade_proto::discovery::Limits as DiscoveryLimits;
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::MappingSet;
use palisade_proto::pki::{
    Clock, KeyPurpose, KeyType, PublicKey, SignatureAlgorithm, SoftwareSigner,
};
use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::authority::{Authority, AuthorityFiles};
use super::repo::MemoryRepository;
use super::store::MemoryStore;
use super::{DeviceStore, EnrolService, EnrolStore, PgDeviceInventory, PgEnrolStore, health};
use crate::config::{EnrolConfig, ListenerKind};
use crate::db::Database;
use crate::secret::read_secret_file;
use crate::server::Server;
use crate::token::{AdminTokenRecord, AdminTokenSummary, MemoryTokenStore};
use crate::unlock::{MemoryUnlockStore, UnlockPolicy, UnlockService};

const MAX_KEK_FILE: usize = 4096;
const MAX_TOKENS_FILE: usize = 1024 * 1024;
const MAX_KEY_FILE: usize = 64 * 1024;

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
    /// optional break-glass unlock, and agent mTLS routes onto `server`.
    #[must_use]
    pub fn mount(&self, mut server: Server) -> Server {
        server = server
            .with_routes(ListenerKind::Admin, self.service.admin_routes())
            .with_routes(
                ListenerKind::Admin,
                self.service.operator_routes(self.tokens.clone()),
            )
            .with_routes(
                ListenerKind::Admin,
                health::admin_routes(Arc::clone(&self.service), self.tokens.clone()),
            )
            .with_routes(ListenerKind::Agent, self.service.agent_routes());
        if let DeviceStore::Postgres(pg) = &self.service.store {
            server = server
                .with_routes(
                    ListenerKind::Admin,
                    crate::recommend::authored::production_routes(
                        pg.db.clone(),
                        self.authority.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                )
                .with_routes(
                    ListenerKind::Admin,
                    crate::recommend::production::routes(
                        pg.db.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                )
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
                })
                .with_routes(
                    ListenerKind::Admin,
                    crate::baseline::assignment::admin_routes(
                        pg.db.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                )
                .with_routes(
                    ListenerKind::Admin,
                    crate::analytics::inventory::admin_routes(
                        pg.db.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                )
                .with_routes(
                    ListenerKind::Admin,
                    crate::learning::production::routes(
                        pg.db.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                )
                .with_routes(
                    ListenerKind::Admin,
                    crate::apps::production::routes(
                        pg.db.clone(),
                        self.tokens.clone(),
                        Arc::clone(&self.service.clock),
                    ),
                );
            let catalogue_store = Arc::new(crate::catalogue::store::Store::postgres(pg.db.clone()));
            server = server.with_routes(
                ListenerKind::Admin,
                crate::catalogue::routes::Routes {
                    store: Arc::clone(&catalogue_store),
                    content_keys: self.catalogue_keys.clone(),
                    tokens: self.tokens.clone(),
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
                server = server.with_routes(
                    ListenerKind::Admin,
                    crate::discovery::routes::ProductionDiscovery {
                        imports: Arc::new(crate::discovery::store::PgImports::new(pg.db.clone())),
                        db: pg.db.clone(),
                        tokens: self.tokens.clone(),
                        clock: Arc::clone(&self.service.clock),
                        mappings: Arc::new(mappings),
                        limits: self.discovery_limits,
                    }
                    .routes(),
                );
            }
        }
        if let Some(unlock) = &self.unlock {
            server = server.with_routes(
                ListenerKind::Admin,
                crate::unlock::UnlockRoutes {
                    service: Arc::clone(unlock),
                    tokens: self.tokens.clone(),
                    clock: Arc::clone(&self.service.clock),
                }
                .routes_with_updates(self.service.updates.get().cloned()),
            );
        }
        server
    }
}

/// Validates every file referenced by `[enrol]` before binding listeners
/// (`check-config` and `serve` preflight). Returns every problem found.
pub fn preflight(cfg: &EnrolConfig, now: Timestamp) -> Vec<String> {
    let mut errors = Vec::new();
    let files = authority_files(cfg);
    if let Err(e) = Authority::load(&files, now) {
        errors.push(format!("enrol authority: {e}"));
    }
    if let Err(e) = load_pepper(&cfg.pepper_file) {
        errors.push(format!("enrol.pepper_file: {e}"));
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
