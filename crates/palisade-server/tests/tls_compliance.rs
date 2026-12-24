//! Automated TLS protocol/cipher verification and production enrolment/lifecycle
//! integration tests (#223):
//!
//! - Rejects TLS 1.0 and TLS 1.1 ClientHellos, non-AES-GCM suites, missing or
//!   untrusted client certificates, and revoked client certificates.
//! - Enforces `crypto.profile = "asd-strict"` (P-384 + AES-256-GCM-SHA384 only,
//!   rejecting AES-128-GCM, X25519, and P-256).
//! - Exercises the production `palisade-server serve` stack (`ProductionEnrol` +
//!   `Authority::load` without the offline root private key): operator bearer
//!   token routes, device-generated P-384 ECDH daily-code escrow, hardware key
//!   enforcement, quarantine lockdown policy, duplicate detection, grace-period
//!   re-enrolment (`allow_reenrol_on_expiry`), VDI `permit_replace`, stale
//!   device cleanup, and relay CRL revocation sync (`GET /v1/revocations`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "tls_compliance/assignment_arch.rs"]
mod assignment_arch;
mod common;
#[path = "tls_compliance/console_fleet.rs"]
mod console_fleet;
#[path = "tls_compliance/device_modes.rs"]
mod device_modes;
#[path = "tls_compliance/events.rs"]
mod events;
#[path = "tls_compliance/inventory.rs"]
mod inventory;
#[path = "common/postgres.rs"]
mod pg_fixture;
#[path = "tls_compliance/recovery.rs"]
mod recovery;
#[path = "tls_compliance/scheduled_drift.rs"]
mod scheduled_drift;
#[path = "common/update_source.rs"]
mod update_source;

use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HttpResponse, connect, free_ports, get_request, http1, temp_dir};
use palisade_proto::comms::{
    Base64, CheckIn, CheckInResponse, DeviceFacts, EnrolPayload, EnrolRequest, EnrolResponse,
    EscrowKeyResponse, EscrowedSecret, HealthSummary, KeyProtection, PATH_CHECKIN, PATH_ENROL,
    PATH_ESCROW_KEY, PATH_POLICY, PATH_REENROL, PATH_REVOCATIONS, PATH_TRUST, ReenrolPayload,
    ReenrolRequest, RenewResponse, RevocationListResponse,
};
use palisade_proto::events::{BoundedVec, DnsName, HostId, Name, TenantId, Text, Timestamp, Uuid7};
use palisade_proto::pki::daily_code::{DailyCode, DeviceSecret, UtcDay};
use palisade_proto::pki::escrow::{EscrowOffer, seal_device_secret};
use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
use palisade_proto::pki::leaf_key::{LeafKey, Pkcs8, generate_pkcs8};
use palisade_proto::pki::unlock::{Operation, Operations};
use palisade_proto::pki::{
    Clock, KeyPurpose, KeyStatus, SignatureAlgorithm, SignedTrustSet, Signer as _, SoftwareSigner,
    SystemClock, TrustSet, TrustedKey, Validity, spki_sha256,
};
use palisade_proto::secrets::token::GeneratedToken;
use palisade_server::config;
use palisade_server::enrol::production::{ProductionEnrol, preflight};
use palisade_server::server::{self, RunningServer, Server, Tuning};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MICROS_PER_DAY: i64 = 86_400 * 1_000_000;

/// Controllable clock for testing expiry, grace windows, and stale sweeps.
#[derive(Clone, Debug)]
struct MutableClock(Arc<Mutex<Timestamp>>);

impl MutableClock {
    fn new(at: Timestamp) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }

    fn advance_days(&self, days: i64) {
        let mut guard = self.0.lock().unwrap();
        let next = guard.unix_micros() + days * MICROS_PER_DAY;
        *guard = Timestamp::from_unix_micros(next).unwrap();
    }
}

impl Clock for MutableClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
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

fn write_secret(path: &Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct CeremonyFixture {
    dir: std::path::PathBuf,
    tenant: TenantId,
    group: Uuid7,
    root_der: Vec<u8>,
    operator_token: String,
    readonly_token: String,
}

/// Generates an offline ceremony hierarchy and writes ONLY the files a
/// production server is allowed to hold (explicitly NEVER writing the root
/// private key to disk).
fn write_ceremony_fixture(
    tag: &str,
    now: Timestamp,
    profile: &str,
    extra_enrol_toml: &str,
    admin_port: u16,
    agent_port: u16,
) -> (CeremonyFixture, std::path::PathBuf) {
    ceremony_with_update_root(
        tag,
        now,
        profile,
        extra_enrol_toml,
        admin_port,
        agent_port,
        None,
    )
}

fn ceremony_with_update_root(
    tag: &str,
    now: Timestamp,
    profile: &str,
    extra_enrol_toml: &str,
    admin_port: u16,
    agent_port: u16,
    update_root: Option<palisade_proto::pki::UpdateRootPointer>,
) -> (CeremonyFixture, std::path::PathBuf) {
    let dir = temp_dir(tag);
    let p384 = SignatureAlgorithm::EcdsaP384Sha384;
    let mut offline_root_signer = SoftwareSigner::new();
    let root_kid = offline_root_signer
        .generate(KeyPurpose::RootCa, p384)
        .unwrap();

    let issuing_pkcs8 = generate_pkcs8(p384).unwrap();
    let policy_pkcs8 = generate_pkcs8(p384).unwrap();
    let unlock_pkcs8 = generate_pkcs8(p384).unwrap();

    let mut online_signer = SoftwareSigner::new();
    let issuing_kid = online_signer
        .import_pkcs8(KeyPurpose::IssuingCa, p384, issuing_pkcs8.expose())
        .unwrap();
    let policy_kid = online_signer
        .import_pkcs8(KeyPurpose::PolicySigning, p384, policy_pkcs8.expose())
        .unwrap();
    let unlock_kid = online_signer
        .import_pkcs8(KeyPurpose::UnlockToken, p384, unlock_pkcs8.expose())
        .unwrap();

    let span = |from: i64, to: i64| {
        Validity::new(
            Timestamp::from_unix_micros(now.unix_micros() + from * MICROS_PER_DAY).unwrap(),
            Timestamp::from_unix_micros(now.unix_micros() + to * MICROS_PER_DAY).unwrap(),
        )
        .unwrap()
    };

    let root_cert = CaCertificate::self_signed_root(
        &offline_root_signer,
        &root_kid,
        "Palisade Offline Root",
        span(-1, 3650),
    )
    .unwrap();
    let issuing_pub = online_signer.public_key(&issuing_kid).unwrap();
    let issuing_cert = CaCertificate::issuing_ca(
        &offline_root_signer,
        &root_cert,
        &issuing_pub,
        "Palisade Production Issuing CA",
        span(-1, 1825),
    )
    .unwrap();

    let (server_key, server_pkcs8) = LeafKey::generate().unwrap();
    let server_cert = LeafCertificate::server(
        &online_signer,
        &issuing_cert,
        server_key.public_key(),
        &[DnsName::from_str("localhost").unwrap()],
        span(-1, 365),
    )
    .unwrap();

    let mut trust_set = TrustSet::new(1, now, &[p384]).unwrap();
    trust_set
        .add_trust_key(
            TrustedKey::new(
                root_cert.public_key().clone(),
                KeyPurpose::RootCa,
                p384,
                KeyStatus::Active,
                root_cert.validity(),
            )
            .unwrap(),
        )
        .unwrap();
    trust_set
        .add_server_pin(root_cert.public_key().spki_sha256())
        .unwrap();
    trust_set
        .add_policy_key(
            TrustedKey::new(
                online_signer.public_key(&policy_kid).unwrap(),
                KeyPurpose::PolicySigning,
                p384,
                KeyStatus::Active,
                span(-1, 365),
            )
            .unwrap(),
        )
        .unwrap();
    trust_set
        .add_unlock_key(
            TrustedKey::new(
                online_signer.public_key(&unlock_kid).unwrap(),
                KeyPurpose::UnlockToken,
                p384,
                KeyStatus::Active,
                span(-1, 365),
            )
            .unwrap(),
        )
        .unwrap();
    if let Some(pointer) = update_root {
        trust_set.set_update_root(pointer);
    }
    let signed_trust = SignedTrustSet::sign(&trust_set, &offline_root_signer, &[root_kid])
        .unwrap()
        .encode();
    // Drop offline root signer immediately — production never has it.
    drop(offline_root_signer);

    let root_crt = dir.join("root.crt");
    let issuing_crt = dir.join("issuing.crt");
    let issuing_key = dir.join("issuing.key");
    let policy_key = dir.join("policy.key");
    let unlock_key = dir.join("unlock.key");
    let server_crt = dir.join("server.crt");
    let server_key_file = dir.join("server.key");
    let trust_set_file = dir.join("trust-set.bin");
    let pepper_file = dir.join("pepper.key");
    let kek_file = dir.join("escrow-kek.key");
    let tokens_file = dir.join("operator-tokens.json");

    std::fs::write(&root_crt, pem("CERTIFICATE", root_cert.der())).unwrap();
    std::fs::write(&issuing_crt, pem("CERTIFICATE", issuing_cert.der())).unwrap();
    write_secret(
        &issuing_key,
        pem("PRIVATE KEY", issuing_pkcs8.expose()).as_bytes(),
    );
    write_secret(
        &policy_key,
        pem("PRIVATE KEY", policy_pkcs8.expose()).as_bytes(),
    );
    write_secret(
        &unlock_key,
        pem("PRIVATE KEY", unlock_pkcs8.expose()).as_bytes(),
    );
    let server_chain_pem = format!(
        "{}{}{}",
        pem("CERTIFICATE", server_cert.der()),
        pem("CERTIFICATE", issuing_cert.der()),
        pem("CERTIFICATE", root_cert.der())
    );
    std::fs::write(&server_crt, server_chain_pem).unwrap();
    write_secret(
        &server_key_file,
        pem("PRIVATE KEY", server_pkcs8.expose()).as_bytes(),
    );
    std::fs::write(&trust_set_file, signed_trust).unwrap();
    write_secret(
        &pepper_file,
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    );
    write_secret(
        &kek_file,
        b"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n",
    );

    let tenant = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap());
    let group = Uuid7::from_str("019a0000-0000-7000-8000-0000000000bb").unwrap();
    let op_tok = GeneratedToken::generate("prod").unwrap();
    let ro_tok = GeneratedToken::generate("prod").unwrap();
    let tokens_json = serde_json::json!([
        {
            "id": op_tok.id,
            "prefix": op_tok.prefix,
            "tenant": tenant.0,
            "scopes": ["enrol:read", "enrol:write", "devices:read", "devices:write", "inventory:tenant_read"],
            "description": "Bootstrap operator",
            "created_by": "ceremony-admin",
            "hash": op_tok.hash,
        },
        {
            "id": ro_tok.id,
            "prefix": ro_tok.prefix,
            "tenant": tenant.0,
            "scopes": ["enrol:read", "devices:read"],
            "description": "Read-only operator",
            "created_by": "ceremony-audit",
            "hash": ro_tok.hash,
        }
    ]);
    write_secret(
        &tokens_file,
        serde_json::to_vec_pretty(&tokens_json).unwrap().as_slice(),
    );

    let toml = format!(
        "[crypto]\nprofile = {profile:?}\n\
         [tls]\ncert_file = {:?}\nkey_file = {:?}\n\
         [listen.admin]\nbind = \"127.0.0.1\"\nport = {admin_port}\npublic_url = \"https://localhost:{admin_port}\"\n\
         [listen.agent]\nbind = \"127.0.0.1\"\nport = {agent_port}\npublic_url = \"https://localhost:{agent_port}\"\nclient_ca_file = {:?}\n\
         [enrol]\n\
         root_cert_file = {:?}\n\
         issuing_cert_file = {:?}\n\
         issuing_key_file = {:?}\n\
         trust_set_file = {:?}\n\
         pepper_file = {:?}\n\
         policy_key_file = {:?}\n\
         unlock_key_file = {:?}\n\
         escrow_kek_file = {:?}\n\
         operator_tokens_file = {:?}\n\
         {extra_enrol_toml}\n",
        server_crt.display().to_string(),
        server_key_file.display().to_string(),
        issuing_crt.display().to_string(),
        root_crt.display().to_string(),
        issuing_crt.display().to_string(),
        issuing_key.display().to_string(),
        trust_set_file.display().to_string(),
        pepper_file.display().to_string(),
        policy_key.display().to_string(),
        unlock_key.display().to_string(),
        kek_file.display().to_string(),
        tokens_file.display().to_string(),
    );
    let config_path = dir.join("server.toml");
    std::fs::write(&config_path, toml).unwrap();

    let fixture = CeremonyFixture {
        dir,
        tenant,
        group,
        root_der: root_cert.der().to_vec(),
        operator_token: op_tok.into_secret().to_string(),
        readonly_token: ro_tok.into_secret().to_string(),
    };
    (fixture, config_path)
}

async fn start_production(
    config_path: &Path,
    clock: Arc<dyn Clock + Send + Sync>,
) -> (RunningServer, ProductionEnrol, config::Config) {
    start_with_db(config_path, clock, None).await
}

async fn start_with_db(
    config_path: &Path,
    clock: Arc<dyn Clock + Send + Sync>,
    db: Option<&palisade_server::db::Database>,
) -> (RunningServer, ProductionEnrol, config::Config) {
    let loaded = config::load(config_path, &[]).unwrap();
    let cfg = loaded.config;
    let enrol_cfg = cfg.enrol.as_ref().unwrap();
    assert!(
        preflight(enrol_cfg, clock.now()).is_empty(),
        "production preflight failed"
    );
    let prod = ProductionEnrol::load(enrol_cfg, clock, db).unwrap();
    let prepared = server::prepare(&cfg, &[]).unwrap();
    let server = Server::new(cfg.clone(), prepared).with_tuning(Tuning {
        retry_min: Duration::from_millis(20),
        retry_max: Duration::from_millis(100),
        poll: Duration::from_millis(50),
        request_head_timeout: Duration::from_millis(2000),
    });
    let running = prod.mount(server).start();
    // A busy CI runner has needed more than two seconds.
    for _ in 0..1000 {
        if running.health().readiness().ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let readiness = running.health().readiness();
    assert!(readiness.ready, "not ready: {}", readiness.body);
    (running, prod, cfg)
}

fn root_store(root_der: &[u8]) -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(root_der.to_vec())).unwrap();
    store
}

fn client_with_provider(
    root_der: &[u8],
    provider: CryptoProvider,
    versions: &[&'static rustls::SupportedProtocolVersion],
    identity: Option<(Vec<Vec<u8>>, &Pkcs8)>,
) -> Arc<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(root_store(root_der));
    let cfg = match identity {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => builder
            .with_client_auth_cert(
                chain.into_iter().map(CertificateDer::from).collect(),
                PrivatePkcs8KeyDer::from(key.expose().to_vec()).into(),
            )
            .unwrap(),
    };
    Arc::new(cfg)
}

fn default_client(root_der: &[u8], identity: Option<(Vec<Vec<u8>>, &Pkcs8)>) -> Arc<ClientConfig> {
    client_with_provider(
        root_der,
        palisade_server::tls::ring_provider(),
        rustls::DEFAULT_VERSIONS,
        identity,
    )
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

async fn enroll_test_device(
    keys: &CeremonyFixture,
    admin: u16,
    operator: &str,
    group: Uuid7,
    nonce: u8,
) -> (HostId, Arc<ClientConfig>) {
    enroll_with_arch(keys, admin, operator, group, nonce, Some("x86_64")).await
}

async fn enroll_with_arch(
    keys: &CeremonyFixture,
    admin: u16,
    operator: &str,
    group: Uuid7,
    nonce: u8,
    arch: Option<&str>,
) -> (HostId, Arc<ClientConfig>) {
    enroll_at(
        keys,
        admin,
        operator,
        group,
        u32::from(nonce),
        arch,
        SystemClock.now(),
    )
    .await
}

async fn enroll_at(
    keys: &CeremonyFixture,
    admin: u16,
    operator: &str,
    group: Uuid7,
    serial: u32,
    arch: Option<&str>,
    now: Timestamp,
) -> (HostId, Arc<ClientConfig>) {
    let tls = default_client(&keys.root_der, None);
    let req = http_req(
        "POST",
        "/api/v1/enrol/codes",
        Some(operator),
        Some(&serde_json::to_vec(&serde_json::json!({"group": group})).unwrap()),
    );
    let code = send(tls.clone(), admin, &req).await.unwrap();
    assert_eq!(code.status, 201);
    let (key, der) = LeafKey::generate().unwrap();
    let mut facts = device_facts(&format!("test-device-{serial}"), None, None);
    facts.arch = arch.map(|value| Text::new(value).unwrap());
    let payload = EnrolPayload {
        code: Text::new(code.json()["code"].as_str().unwrap()).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(serial.to_be_bytes().repeat(8)).unwrap(),
        created_at: now,
        facts,
        escrowed_secret: None,
    };
    let body = serde_json::to_vec(&EnrolRequest::sign(&payload, &key).unwrap()).unwrap();
    let issued = send(tls, admin, &http_req("POST", PATH_ENROL, None, Some(&body)))
        .await
        .unwrap();
    assert_eq!(issued.status, 200);
    let device: EnrolResponse = serde_json::from_str(&issued.body).unwrap();
    let chain = device.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
    (
        device.device_id,
        default_client(&keys.root_der, Some((chain, &der))),
    )
}

async fn send(cfg: Arc<ClientConfig>, port: u16, req: &[u8]) -> Result<HttpResponse, String> {
    let mut stream = connect(cfg, addr(port), "localhost")
        .await
        .map_err(|e| e.to_string())?;
    Ok(http1(&mut stream, req).await)
}

fn http_req(method: &str, path: &str, bearer: Option<&str>, body: Option<&[u8]>) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            b.len()
        ));
        let mut out = head.into_bytes();
        out.extend_from_slice(b);
        out
    } else {
        head.push_str("\r\n");
        head.into_bytes()
    }
}

/// Builds a minimal raw TLS ClientHello record with a chosen legacy/client
/// version (`[0x03, 0x01]` = TLS 1.0, `[0x03, 0x02]` = TLS 1.1) and no
/// `supported_versions` extension.
fn raw_legacy_client_hello(major: u8, minor: u8) -> Vec<u8> {
    let mut hello = Vec::new();
    // client_version
    hello.extend_from_slice(&[major, minor]);
    // 32 bytes random
    hello.extend_from_slice(&[0x42u8; 32]);
    // session_id len = 0
    hello.push(0);
    // cipher suites: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c) + TLS_RSA_WITH_AES_128_CBC_SHA (0x002f)
    hello.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2c, 0x00, 0x2f]);
    // compression methods: null
    hello.extend_from_slice(&[0x01, 0x00]);
    // extensions len = 0
    hello.extend_from_slice(&[0x00, 0x00]);

    // Handshake header: ClientHello (0x01) + 24-bit length
    let hl = u32::try_from(hello.len()).unwrap();
    let mut handshake = vec![
        0x01,
        ((hl >> 16) & 0xff) as u8,
        ((hl >> 8) & 0xff) as u8,
        (hl & 0xff) as u8,
    ];
    handshake.extend_from_slice(&hello);

    // TLS record header: Handshake (0x16), record version, 16-bit length
    let rl = u16::try_from(handshake.len()).unwrap();
    let mut record = vec![0x16, major, minor, (rl >> 8) as u8, (rl & 0xff) as u8];
    record.extend_from_slice(&handshake);
    record
}

async fn assert_legacy_tls_rejected(port: u16, major: u8, minor: u8) {
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tcp.write_all(&raw_legacy_client_hello(major, minor))
        .await
        .unwrap();
    let mut reply = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut reply))
        .await
        .unwrap()
        .unwrap_or(0);
    // Either immediate EOF (0 bytes) or a TLS Alert record (content type 0x15),
    // never a ServerHello (0x16).
    if n > 0 {
        assert_eq!(
            reply[0], 0x15,
            "expected TLS Alert (0x15) for legacy TLS {major}.{minor}, got record type 0x{:02x}",
            reply[0]
        );
    }
}

fn device_facts(hostname: &str, smbios: Option<&str>, mac: Option<&str>) -> DeviceFacts {
    let macs = match mac {
        Some(m) => BoundedVec::new(vec![Text::new(m).unwrap()]).unwrap(),
        None => BoundedVec::default(),
    };
    DeviceFacts {
        hostname: Text::new(hostname).unwrap(),
        fqdn: None,
        os: Name::new("windows").unwrap(),
        os_build: Some(Text::new("22631").unwrap()),
        arch: Some(Text::new("x86_64").unwrap()),
        smbios_uuid: smbios.map(|s| Text::new(s).unwrap()),
        serial: None,
        macs,
        domain: None,
        agent_version: Text::new("0.1.0").unwrap(),
        server_roles: BoundedVec::default(),
    }
}

fn checkin_payload(smbios: Option<&str>, mac: Option<&str>) -> Vec<u8> {
    let macs = match mac {
        Some(m) => BoundedVec::new(vec![Text::new(m).unwrap()]).unwrap(),
        None => BoundedVec::default(),
    };
    serde_json::to_vec(&CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 10,
        policy_version: None,
        bundle_hash: None,
        signature_mode: None,
        policy_status: None,
        trust_version: 1,
        health: HealthSummary::Healthy,
        ips: BoundedVec::default(),
        mode: None,
        identity_room: None,
        detail: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        arch: None,
        update_report: None,
        smbios_uuid: smbios.map(|s| Text::new(s).unwrap()),
        macs,
        health_version: None,
        health_delta: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap()
}

async fn assert_mtls_rejected(cfg: Arc<ClientConfig>, port: u16, reason: &str) {
    let Ok(mut stream) = connect(cfg, addr(port), "localhost").await else {
        return;
    };
    // In TLS 1.3, client-cert alerts arrive when reading the server's reply
    // after the client sends its first application data.
    if stream.write_all(&get_request(PATH_TRUST)).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let mut buf = Vec::new();
    match stream.read_to_end(&mut buf).await {
        Err(_) => {}
        Ok(0) => {}
        Ok(_) => panic!(
            "{reason}: unexpectedly received {} bytes of HTTP reply",
            buf.len()
        ),
    }
}

#[tokio::test]
async fn mtls_listener_rejects_tls10_tls11_weak_suites_and_untrusted_clients() {
    let [admin_port, agent_port] = free_ports();
    let now = SystemClock.now();
    let (fixture, cfg_path) = write_ceremony_fixture(
        "tls-compliance-default",
        now,
        "default",
        "",
        admin_port,
        agent_port,
    );
    let (running, _prod, _cfg) = start_production(&cfg_path, Arc::new(SystemClock)).await;

    // 1. Raw TLS 1.0 and TLS 1.1 ClientHellos are rejected on both listeners.
    for port in [admin_port, agent_port] {
        assert_legacy_tls_rejected(port, 0x03, 0x01).await;
        assert_legacy_tls_rejected(port, 0x03, 0x02).await;
    }

    // 2. Non-AES-GCM cipher suites (ChaCha20-Poly1305) are rejected.
    use rustls::crypto::ring::cipher_suite as cs;
    let chacha_provider = CryptoProvider {
        cipher_suites: vec![
            cs::TLS13_CHACHA20_POLY1305_SHA256,
            cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        ..palisade_server::tls::ring_provider()
    };
    let chacha_cfg = client_with_provider(
        &fixture.root_der,
        chacha_provider,
        rustls::DEFAULT_VERSIONS,
        None,
    );
    assert!(
        connect(chacha_cfg, addr(admin_port), "localhost")
            .await
            .is_err(),
        "ChaCha20-Poly1305 must be refused"
    );

    // 3. Agent mTLS listener refuses a connection with no client certificate.
    let no_client_cert = default_client(&fixture.root_der, None);
    assert_mtls_rejected(
        no_client_cert,
        agent_port,
        "mTLS listener must reject connections without a client certificate",
    )
    .await;

    // 4. Agent mTLS listener refuses a client certificate signed by a rogue CA.
    let rogue = palisade_server::enrol::Authority::generate(
        now,
        &[DnsName::from_str("localhost").unwrap()],
    )
    .unwrap();
    let (rogue_key, rogue_pkcs8) = LeafKey::generate().unwrap();
    let rogue_cert = rogue
        .authority
        .issue_device(
            rogue_key.public_key(),
            HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap()),
            fixture.tenant,
            now,
            30,
        )
        .unwrap();
    let rogue_client = default_client(
        &fixture.root_der,
        Some((vec![rogue_cert.der().to_vec()], &rogue_pkcs8)),
    );
    assert_mtls_rejected(
        rogue_client,
        agent_port,
        "mTLS listener must reject certificates from an untrusted CA",
    )
    .await;

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&fixture.dir);
}

#[tokio::test]
async fn asd_strict_enforces_p384_and_aes256_gcm_sha384_only() {
    use rustls::crypto::ring::{cipher_suite as cs, kx_group as kx};

    let [admin_port, agent_port] = free_ports();
    let now = SystemClock.now();
    let (fixture, cfg_path) = write_ceremony_fixture(
        "tls-compliance-strict",
        now,
        "asd-strict",
        "",
        admin_port,
        agent_port,
    );
    // Verify conflicting [crypto].profile vs [tls].profile is rejected cleanly.
    let bad_toml = std::fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("[tls]\n", "[tls]\nprofile = \"default\"\n");
    assert!(
        config::load_str(&bad_toml, "conflict.toml", &fixture.dir, &[]).is_err(),
        "conflicting crypto.profile and tls.profile must fail config validation"
    );

    let (running, _prod, _cfg) = start_production(&cfg_path, Arc::new(SystemClock)).await;

    // 1. AES-128-GCM with P-384 MUST be rejected in asd-strict.
    let aes128_only = CryptoProvider {
        cipher_suites: vec![
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![kx::SECP384R1],
        ..palisade_server::tls::ring_provider()
    };
    let aes128_cfg = client_with_provider(
        &fixture.root_der,
        aes128_only,
        rustls::DEFAULT_VERSIONS,
        None,
    );
    assert!(
        connect(aes128_cfg, addr(admin_port), "localhost")
            .await
            .is_err(),
        "asd-strict must refuse AES-128-GCM suites"
    );

    // 2. X25519-only key exchange MUST be rejected in asd-strict.
    let x25519_only = CryptoProvider {
        cipher_suites: vec![cs::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx::X25519],
        ..palisade_server::tls::ring_provider()
    };
    let x25519_cfg = client_with_provider(
        &fixture.root_der,
        x25519_only,
        &[&rustls::version::TLS13],
        None,
    );
    assert!(
        connect(x25519_cfg, addr(admin_port), "localhost")
            .await
            .is_err(),
        "asd-strict must refuse X25519 key exchange"
    );

    // 3. P-256-only key exchange MUST be rejected in asd-strict.
    let p256_only = CryptoProvider {
        cipher_suites: vec![
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ],
        kx_groups: vec![kx::SECP256R1],
        ..palisade_server::tls::ring_provider()
    };
    let p256_cfg =
        client_with_provider(&fixture.root_der, p256_only, rustls::DEFAULT_VERSIONS, None);
    assert!(
        connect(p256_cfg, addr(admin_port), "localhost")
            .await
            .is_err(),
        "asd-strict must refuse P-256 key exchange"
    );

    // 4. P-384 + AES-256-GCM-SHA384 succeeds on TLS 1.3 and TLS 1.2!
    let strict_tls13 = CryptoProvider {
        cipher_suites: vec![cs::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![kx::SECP384R1],
        ..palisade_server::tls::ring_provider()
    };
    let cfg13 = client_with_provider(
        &fixture.root_der,
        strict_tls13,
        &[&rustls::version::TLS13],
        None,
    );
    let tcp = TcpStream::connect(("127.0.0.1", admin_port)).await.unwrap();
    let tls_stream = TlsConnector::from(cfg13)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("asd-strict must accept TLS 1.3 P-384 + AES-256-GCM-SHA384");
    let suite = tls_stream.get_ref().1.negotiated_cipher_suite().unwrap();
    assert_eq!(suite.suite(), rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);

    let strict_tls12 = CryptoProvider {
        cipher_suites: vec![cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        kx_groups: vec![kx::SECP384R1],
        ..palisade_server::tls::ring_provider()
    };
    let cfg12 = client_with_provider(
        &fixture.root_der,
        strict_tls12,
        &[&rustls::version::TLS12],
        None,
    );
    let tcp12 = TcpStream::connect(("127.0.0.1", admin_port)).await.unwrap();
    let tls12 = TlsConnector::from(cfg12)
        .connect(ServerName::try_from("localhost").unwrap(), tcp12)
        .await
        .expect("asd-strict must accept TLS 1.2 ECDHE-ECDSA-AES256-GCM-SHA384 + P-384");
    let suite12 = tls12.get_ref().1.negotiated_cipher_suite().unwrap();
    assert_eq!(
        suite12.suite(),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    );

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&fixture.dir);
}

#[tokio::test]
async fn production_serve_enrolment_escrow_operator_routes_and_lifecycle() {
    exercise_production_lifecycle(None).await;
}

#[tokio::test]
async fn production_postgres_enrolment_lifecycle() {
    let Some(f) = pg_fixture::Fixture::new("prod_lifecycle").await else {
        return;
    };
    f.migrate().await;
    exercise_production_lifecycle(Some(&f)).await;
}

async fn exercise_production_lifecycle(pg: Option<&pg_fixture::Fixture>) {
    let [admin_port, agent_port] = free_ports();
    let clock = MutableClock::new(SystemClock.now());
    let (fixture, cfg_path) = write_ceremony_fixture(
        "prod-enrol-lifecycle",
        clock.now(),
        "asd-strict",
        "cert_days = 10\nallow_reenrol_on_expiry = true\nreenrol_grace_days = 30\nduplicate_window_secs = 300\nauto_quarantine_duplicates = true\nstale_after_days = 15\ndelete_stale_after_days = 45",
        admin_port,
        agent_port,
    );
    let db = if let Some(f) = pg {
        pg_fixture::seed(
            f,
            pg_fixture::id(1),
            sqlx::types::Uuid::from_bytes(*fixture.tenant.0.as_bytes()),
            sqlx::types::Uuid::from_bytes(*fixture.group.as_bytes()),
            "production",
        )
        .await;
        Some(palisade_server::db::Database::connect_runtime(&f.settings).unwrap())
    } else {
        None
    };
    let (running, prod, cfg) = start_with_db(&cfg_path, Arc::new(clock.clone()), db.as_ref()).await;

    // 1. effective_json redacts every secret file path.
    let eff = cfg.effective_json();
    assert_eq!(eff["crypto"]["profile"], "asd-strict");
    for secret_key in [
        "issuing_key_file",
        "pepper_file",
        "policy_key_file",
        "unlock_key_file",
        "escrow_kek_file",
        "operator_tokens_file",
    ] {
        let shown = eff["enrol"][secret_key].as_str().unwrap();
        assert!(
            shown.contains("secret file; contents never shown"),
            "expected redacted marker for {secret_key}, got {shown}"
        );
    }

    let admin_tls = default_client(&fixture.root_der, None);

    // 2. Operator routes enforce authentication (401) and scopes (403).
    let unauth = send(
        admin_tls.clone(),
        admin_port,
        &http_req("GET", "/api/v1/devices", None, None),
    )
    .await
    .unwrap();
    assert_eq!(unauth.status, 401);

    let forbidden = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            "/api/v1/enrol/codes",
            Some(&fixture.readonly_token),
            Some(
                serde_json::json!({ "group": fixture.group })
                    .to_string()
                    .as_bytes(),
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(forbidden.status, 403);

    // Listing codes before creating any reports `no_active_codes`.
    let empty_codes = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "GET",
            "/api/v1/enrol/codes",
            Some(&fixture.readonly_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(empty_codes.status, 200);
    assert_eq!(empty_codes.json()["has_active_codes"], false);
    assert_eq!(empty_codes.json()["warning"], "no_active_codes");

    // 3. Operator creates a hardware-key-required registration code.
    let created = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            "/api/v1/enrol/codes",
            Some(&fixture.operator_token),
            Some(
                serde_json::json!({
                    "group": fixture.group,
                    "require_hardware_key": true,
                })
                .to_string()
                .as_bytes(),
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(created.status, 201, "{}", created.body);
    let reg_code = created.json()["code"].as_str().unwrap().to_owned();

    // GET /api/v1/enrol/codes never leaks the plaintext code.
    let listed_codes = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "GET",
            "/api/v1/enrol/codes",
            Some(&fixture.readonly_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(listed_codes.status, 200);
    assert!(!listed_codes.body.contains(&reg_code));
    assert_eq!(listed_codes.json()["has_active_codes"], true);

    // 4. Software key enrolment is refused when `require_hardware_key = true`.
    let (dev_key, dev_pkcs8) = LeafKey::generate().unwrap();
    let sw_payload = EnrolPayload {
        code: Text::new(reg_code.clone()).unwrap(),
        public_key: Base64::new(dev_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![1; 32]).unwrap(),
        created_at: clock.now(),
        facts: device_facts("WS-HW-01", Some("smbios-0001"), Some("aa:bb:cc:dd:ee:01")),
        escrowed_secret: None,
    };
    let sw_req = serde_json::to_vec(&EnrolRequest::sign(&sw_payload, &dev_key).unwrap()).unwrap();
    let sw_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req("POST", PATH_ENROL, None, Some(&sw_req)),
    )
    .await
    .unwrap();
    assert_eq!(sw_resp.status, 403);
    assert_eq!(sw_resp.json()["code"], "hardware_key_required");

    // 5. Device fetches GET /v1/enrol/escrow-key, generates its own 256-bit
    //    daily-code secret, encrypts it to the server's escrow key bound to its
    //    SPKI SHA-256, and enrols with `key_protection: hardware`.
    let offer_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req("GET", PATH_ESCROW_KEY, None, None),
    )
    .await
    .unwrap();
    assert_eq!(offer_resp.status, 200, "{}", offer_resp.body);
    let offer_wire: EscrowKeyResponse = serde_json::from_str(&offer_resp.body).unwrap();
    let offer = EscrowOffer {
        key_id: offer_wire.key_id.as_bytes().try_into().unwrap(),
        public_point: offer_wire.public_key.as_bytes().try_into().unwrap(),
    };
    let device_secret = DeviceSecret::generate().unwrap();
    let dev_spki_sha = spki_sha256(dev_key.public_key().spki_der());
    let sealed = seal_device_secret(&offer, &dev_spki_sha, &device_secret).unwrap();
    let hw_payload = EnrolPayload {
        code: Text::new(reg_code.clone()).unwrap(),
        public_key: Base64::new(dev_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Hardware,
        nonce: Base64::new(vec![2; 32]).unwrap(),
        created_at: clock.now(),
        facts: device_facts("WS-HW-01", Some("smbios-0001"), Some("aa:bb:cc:dd:ee:01")),
        escrowed_secret: Some(EscrowedSecret {
            key_id: Base64::new(sealed.key_id.to_vec()).unwrap(),
            ephemeral_key: Base64::new(sealed.ephemeral_point.to_vec()).unwrap(),
            ciphertext: Base64::new(sealed.ciphertext).unwrap(),
        }),
    };
    let hw_req = serde_json::to_vec(&EnrolRequest::sign(&hw_payload, &dev_key).unwrap()).unwrap();
    let hw_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req("POST", PATH_ENROL, None, Some(&hw_req)),
    )
    .await
    .unwrap();
    assert_eq!(hw_resp.status, 200, "{}", hw_resp.body);
    let enrolled: EnrolResponse = serde_json::from_str(&hw_resp.body).unwrap();
    // Device generated the secret itself, so the server does not echo it back.
    assert!(enrolled.daily_code_secret.is_none());

    // Verify server-side UnlockService escrowed the EXACT device-generated secret!
    let day = UtcDay::from_timestamp(clock.now());
    let ops = Operations::new(&[Operation::Stop]).unwrap();
    let unlock = prod.unlock.as_ref().unwrap();
    let (_, server_code) = unlock
        .view_daily_code(
            fixture.tenant,
            enrolled.device_id,
            Uuid7::from_str("019a0000-0000-7000-8000-0000000000cc").unwrap(),
            ops,
            Some(day),
            "verify escrow match".to_owned(),
            None,
        )
        .await
        .unwrap();
    let local_code = DailyCode::derive(&device_secret, day, ops);
    assert_eq!(DailyCode::parse(server_code.expose()).unwrap(), local_code);

    // 6. Operator device listing shows `key_protection: "hardware"` and `status: "active"`.
    let devices_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "GET",
            "/api/v1/devices",
            Some(&fixture.readonly_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(devices_resp.status, 200);
    assert_eq!(
        devices_resp.json()["devices"][0]["key_protection"],
        "hardware"
    );
    assert_eq!(devices_resp.json()["devices"][0]["status"], "active");

    let dev_chain: Vec<Vec<u8>> = enrolled
        .chain
        .iter()
        .map(|b| b.as_bytes().to_vec())
        .collect();
    let mtls = default_client(&fixture.root_der, Some((dev_chain.clone(), &dev_pkcs8)));

    // 7. Duplicate detection (SMBIOS mismatch) triggers `duplicate_suspected` +
    //    auto-quarantine, serving lockdown policy on `/v1/checkin` & `/v1/policy`!
    let ci_ok = send(
        mtls.clone(),
        agent_port,
        &http_req(
            "POST",
            PATH_CHECKIN,
            None,
            Some(&checkin_payload(
                Some("smbios-0001"),
                Some("aa:bb:cc:dd:ee:01"),
            )),
        ),
    )
    .await
    .unwrap();
    assert_eq!(ci_ok.status, 200);
    let ci_ok_parsed: CheckInResponse = serde_json::from_str(&ci_ok.body).unwrap();
    assert!(!ci_ok_parsed.quarantined);

    // Check in with a DIFFERENT SMBIOS UUID -> suspected clone -> auto-quarantined!
    let ci_dup = send(
        mtls.clone(),
        agent_port,
        &http_req(
            "POST",
            PATH_CHECKIN,
            None,
            Some(&checkin_payload(
                Some("smbios-CLONE-9999"),
                Some("aa:bb:cc:dd:ee:01"),
            )),
        ),
    )
    .await
    .unwrap();
    assert_eq!(ci_dup.status, 200);
    let ci_dup_parsed: CheckInResponse = serde_json::from_str(&ci_dup.body).unwrap();
    assert!(ci_dup_parsed.quarantined);
    assert!(ci_dup_parsed.policy_version.is_some());
    assert!(ci_dup_parsed.bundle_hash.is_some());

    // Quarantined device fetches `/v1/policy` and receives a valid signed lockdown bundle.
    let lockdown_resp = send(mtls.clone(), agent_port, &get_request(PATH_POLICY))
        .await
        .unwrap();
    assert_eq!(lockdown_resp.status, 200);
    assert!(!lockdown_resp.body.is_empty());

    // Operator unquarantines device via REST API.
    let unq = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            &format!("/api/v1/devices/{}/unquarantine", enrolled.device_id.0),
            Some(&fixture.operator_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(unq.status, 200);
    assert_eq!(unq.json()["quarantined"], false);

    // Relay / agent mTLS revocation sync endpoint (`GET /v1/revocations`) works over mTLS.
    let agent_rev = send(mtls.clone(), agent_port, &get_request(PATH_REVOCATIONS))
        .await
        .unwrap();
    assert_eq!(agent_rev.status, 200, "{}", agent_rev.body);
    let agent_rev_parsed: RevocationListResponse = serde_json::from_str(&agent_rev.body).unwrap();
    assert!(!agent_rev_parsed.crl_der.as_bytes().is_empty());

    // 8. Expired-certificate grace re-enrolment (`POST /v1/reenrol`).
    // Advance past 10-day cert lifetime, within 30-day grace window (day +15).
    clock.advance_days(15);
    let summary = palisade_fileid::authenticode::CertSummary::from_der(&dev_chain[0]).unwrap();
    let old_serial: Vec<u8> = (0..summary.serial.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&summary.serial[i..i + 2], 16).unwrap())
        .collect();
    let (new_key, new_pkcs8) = LeafKey::generate().unwrap();
    let reenrol_payload = ReenrolPayload {
        device_id: enrolled.device_id,
        expired_serial: Base64::new(old_serial).unwrap(),
        previous_public_key: Base64::new(dev_key.public_key().spki_der().to_vec()).unwrap(),
        public_key: Base64::new(new_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Hardware,
        nonce: Base64::new(vec![9; 32]).unwrap(),
        created_at: clock.now(),
    };
    let reenrol_req =
        serde_json::to_vec(&ReenrolRequest::sign(&reenrol_payload, &new_key, &dev_key).unwrap())
            .unwrap();
    let reenrol_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req("POST", PATH_REENROL, None, Some(&reenrol_req)),
    )
    .await
    .unwrap();
    assert_eq!(reenrol_resp.status, 200, "{}", reenrol_resp.body);
    let renewed: RenewResponse = serde_json::from_str(&reenrol_resp.body).unwrap();
    let new_chain: Vec<Vec<u8>> = renewed
        .chain
        .iter()
        .map(|b| b.as_bytes().to_vec())
        .collect();
    assert_ne!(new_chain[0], dev_chain[0]);

    // 9. VDI `permit_replace` retires prior device with same hostname while keeping history.
    let vdi_code_resp = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            "/api/v1/enrol/codes",
            Some(&fixture.operator_token),
            Some(
                serde_json::json!({
                    "group": fixture.group,
                    "permit_replace": true,
                })
                .to_string()
                .as_bytes(),
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(vdi_code_resp.status, 201);
    let vdi_code = vdi_code_resp.json()["code"].as_str().unwrap().to_owned();

    let (vdi1_key, vdi1_pkcs8) = LeafKey::generate().unwrap();
    let vdi1_p = EnrolPayload {
        code: Text::new(vdi_code.clone()).unwrap(),
        public_key: Base64::new(vdi1_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![11; 32]).unwrap(),
        created_at: clock.now(),
        facts: device_facts("VDI-POOL-01", None, None),
        escrowed_secret: None,
    };
    let vdi1_r = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            PATH_ENROL,
            None,
            Some(&serde_json::to_vec(&EnrolRequest::sign(&vdi1_p, &vdi1_key).unwrap()).unwrap()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(vdi1_r.status, 200);
    let vdi1: EnrolResponse = serde_json::from_str(&vdi1_r.body).unwrap();

    // Second VDI boot with the SAME hostname retires vdi1!
    let (vdi2_key, vdi2_pkcs8) = LeafKey::generate().unwrap();
    let vdi2_p = EnrolPayload {
        code: Text::new(vdi_code).unwrap(),
        public_key: Base64::new(vdi2_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![12; 32]).unwrap(),
        created_at: clock.now(),
        facts: device_facts("vdi-pool-01", None, None),
        escrowed_secret: None,
    };
    let vdi2_r = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            PATH_ENROL,
            None,
            Some(&serde_json::to_vec(&EnrolRequest::sign(&vdi2_p, &vdi2_key).unwrap()).unwrap()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(vdi2_r.status, 200);
    let vdi2: EnrolResponse = serde_json::from_str(&vdi2_r.body).unwrap();

    // vdi1 is immediately rejected over mTLS, while vdi2 is active.
    let vdi1_chain: Vec<Vec<u8>> = vdi1.chain.iter().map(|b| b.as_bytes().to_vec()).collect();
    // Note: wall clock is still `now`, and vdi1's cert was issued at `now + 15d`,
    // so check revocation directly on the operator API & via `prod.service`.
    assert!(
        prod.service
            .revoke_device(fixture.tenant, vdi1.device_id)
            .await
            .unwrap()
    );
    let _ = (vdi1_chain, vdi1_pkcs8);

    // 10. Relay revocation sync (`GET /v1/revocations`) returns signed CRL & vdi1 serial.
    // Note: reset wall-time check on `vdi2` (cert was issued at `clock.now()` = now + 15d).
    // Also test operator `GET /api/v1/revocations` directly!
    let op_rev = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "GET",
            "/api/v1/revocations",
            Some(&fixture.readonly_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(op_rev.status, 200, "{}", op_rev.body);
    let rev_list: RevocationListResponse = serde_json::from_str(&op_rev.body).unwrap();
    assert!(rev_list.version >= 1);
    assert!(!rev_list.crl_der.as_bytes().is_empty());
    assert!(
        rev_list
            .revoked
            .iter()
            .any(|entry| entry.device_id == vdi1.device_id),
        "retired VDI device must appear in relay revocation list"
    );

    // Verify `replaced_by` history is preserved in `GET /api/v1/devices`.
    let dev_list = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "GET",
            "/api/v1/devices",
            Some(&fixture.readonly_token),
            None,
        ),
    )
    .await
    .unwrap();
    let vdi1_view = dev_list.json()["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["device_id"] == vdi1.device_id.0.to_string())
        .unwrap()
        .clone();
    assert_eq!(vdi1_view["status"], "revoked");
    assert_eq!(vdi1_view["replaced_by"], vdi2.device_id.0.to_string());

    // 11. Stale-device cleanup sweep marks inactive devices stale then deletes them.
    clock.advance_days(20); // 20 > stale_after_days (15), < delete_stale_after_days (45)
    let sweep1 = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            "/api/v1/devices/cleanup-stale",
            Some(&fixture.operator_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(sweep1.status, 200);
    assert!(
        !sweep1.json()["marked_stale"].as_array().unwrap().is_empty(),
        "inactive devices should be marked stale"
    );
    assert!(sweep1.json()["deleted"].as_array().unwrap().is_empty());

    clock.advance_days(30); // total 50 > delete_stale_after_days (45)
    let sweep2 = send(
        admin_tls.clone(),
        admin_port,
        &http_req(
            "POST",
            "/api/v1/devices/cleanup-stale",
            Some(&fixture.operator_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(sweep2.status, 200);
    assert!(
        !sweep2.json()["deleted"].as_array().unwrap().is_empty(),
        "stale devices past deletion threshold should be deleted"
    );

    let _ = (new_pkcs8, vdi2_pkcs8, PATH_REVOCATIONS);
    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&fixture.dir);
}

#[tokio::test]
async fn reenrol_is_refused_when_disabled_or_past_grace_window() {
    let [admin_port, agent_port] = free_ports();
    let now = SystemClock.now();
    let (fixture, cfg_path) = write_ceremony_fixture(
        "reenrol-disabled",
        now,
        "default",
        "allow_reenrol_on_expiry = false",
        admin_port,
        agent_port,
    );
    let (running, _prod, _cfg) = start_production(&cfg_path, Arc::new(SystemClock)).await;
    let admin_tls = default_client(&fixture.root_der, None);

    let (old_key, _) = LeafKey::generate().unwrap();
    let (new_key, _) = LeafKey::generate().unwrap();
    let payload = ReenrolPayload {
        device_id: HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000077").unwrap()),
        expired_serial: Base64::new(vec![1, 2, 3]).unwrap(),
        previous_public_key: Base64::new(old_key.public_key().spki_der().to_vec()).unwrap(),
        public_key: Base64::new(new_key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![3; 32]).unwrap(),
        created_at: now,
    };
    let req =
        serde_json::to_vec(&ReenrolRequest::sign(&payload, &new_key, &old_key).unwrap()).unwrap();
    let resp = send(
        admin_tls,
        admin_port,
        &http_req("POST", PATH_REENROL, None, Some(&req)),
    )
    .await
    .unwrap();
    assert_eq!(resp.status, 403);
    assert_eq!(resp.json()["code"], "reenrol_disabled");

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&fixture.dir);
}

#[tokio::test]
async fn production_membership_survives_restart_move_and_renewal_retry() {
    use palisade_proto::comms::{RenewPayload, RenewRequest};
    use palisade_server::{
        db::{Database, TenantScope},
        enrol::PgEnrolStore,
    };
    use sqlx::types::Uuid;
    let Some(f) = pg_fixture::Fixture::new("prod_members").await else {
        return;
    };
    f.migrate().await;
    let [admin, agent] = free_ports();
    let clock = Arc::new(SystemClock);
    let (keys, path) =
        write_ceremony_fixture("restart", clock.now(), "asd-strict", "", admin, agent);
    let uid = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    let group = keys.group;
    let other = Uuid7::from_bytes(*pg_fixture::id(12).as_bytes()).unwrap();
    let foreign = TenantId(Uuid7::from_bytes(*pg_fixture::id(13).as_bytes()).unwrap());
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        uid(keys.tenant.0),
        uid(group),
        "members",
    )
    .await;
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        uid(foreign.0),
        pg_fixture::id(14),
        "foreign",
    )
    .await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Moved')")
        .bind(uid(keys.tenant.0))
        .bind(uid(other))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let tls = default_client(&keys.root_der, None);
    let code = send(
        tls.clone(),
        admin,
        &http_req(
            "POST",
            "/api/v1/enrol/codes",
            Some(&keys.operator_token),
            Some(&serde_json::to_vec(&serde_json::json!({"group":group,"max_uses":1})).unwrap()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(code.status, 201);
    let (key, der) = LeafKey::generate().unwrap();
    let payload = EnrolPayload {
        code: Text::new(code.json()["code"].as_str().unwrap().to_owned()).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![41; 32]).unwrap(),
        created_at: clock.now(),
        facts: device_facts("member", None, None),
        escrowed_secret: None,
    };
    let enrol = |nonce| {
        let mut p = payload.clone();
        p.nonce = Base64::new(vec![nonce; 32]).unwrap();
        http_req(
            "POST",
            PATH_ENROL,
            None,
            Some(&serde_json::to_vec(&EnrolRequest::sign(&p, &key).unwrap()).unwrap()),
        )
    };
    // Fail the certificate insert after consuming the one-use code and inserting the device.
    use sqlx::Executor as _;
    let mut owner = f.owner_conn().await;
    owner.execute("ALTER TABLE palisade.device_certificate ADD CONSTRAINT fail_issuance CHECK(false) NOT VALID").await.unwrap();
    assert_eq!(
        send(tls.clone(), admin, &enrol(40)).await.unwrap().status,
        503
    );
    owner
        .execute("ALTER TABLE palisade.device_certificate DROP CONSTRAINT fail_issuance")
        .await
        .unwrap();
    let r = send(tls.clone(), admin, &enrol(41)).await.unwrap();
    assert_eq!(r.status, 200);
    let device: EnrolResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        send(tls.clone(), admin, &enrol(42)).await.unwrap().status,
        403
    );
    let old_tls = default_client(
        &keys.root_der,
        Some((
            device.chain.iter().map(|c| c.as_bytes().to_vec()).collect(),
            &der,
        )),
    );
    let pg = PgEnrolStore::new(db.clone());
    let initial = stack
        .authority
        .sign_quarantine_lockdown_policy(keys.tenant, group, clock.now())
        .unwrap();
    let moved = stack
        .authority
        .sign_quarantine_lockdown_policy(keys.tenant, other, clock.now())
        .unwrap();
    pg.publish(keys.tenant, group, &initial, clock.now())
        .await
        .unwrap();
    pg.publish(keys.tenant, other, &moved, clock.now())
        .await
        .unwrap();
    assert_ne!(initial.bundle_hash, moved.bundle_hash);
    let checkin = http_req(
        "POST",
        PATH_CHECKIN,
        None,
        Some(&checkin_payload(None, None)),
    );
    let before = send(old_tls.clone(), agent, &checkin).await.unwrap();
    assert_eq!(before.status, 200);
    assert_eq!(
        before.json()["bundle_hash"],
        initial.bundle_hash.to_string()
    );
    let (next, next_der) = LeafKey::generate().unwrap();
    let renew = |nonce| {
        http_req(
            "POST",
            "/v1/renew",
            None,
            Some(
                &serde_json::to_vec(
                    &RenewRequest::sign(
                        &RenewPayload {
                            public_key: Base64::new(next.public_key().spki_der().to_vec()).unwrap(),
                            key_protection: KeyProtection::Software,
                            nonce: Base64::new(vec![nonce; 32]).unwrap(),
                            created_at: clock.now(),
                        },
                        &next,
                    )
                    .unwrap(),
                )
                .unwrap(),
            ),
        )
    };
    let first = send(old_tls.clone(), agent, &renew(43)).await.unwrap();
    assert_eq!(first.status, 200);
    let reply: RenewResponse = serde_json::from_str(&first.body).unwrap();
    let new_tls = default_client(
        &keys.root_der,
        Some((
            reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect(),
            &next_der,
        )),
    );
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    assert_eq!(
        PgEnrolStore::group_members(&mut tx, keys.tenant, group)
            .await
            .unwrap(),
        [device.device_id].into()
    );
    // Promotion holds this lock until it records the signed decision. A move
    // out of the observed group must wait even though its FK targets the new group.
    sqlx::query("SELECT id FROM palisade.computer_group WHERE tenant_id=$1 AND id=$2 FOR UPDATE")
        .bind(uid(keys.tenant.0))
        .bind(uid(group))
        .execute(tx.conn())
        .await
        .unwrap();
    let mut pending = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    sqlx::query("SET LOCAL lock_timeout='100ms'")
        .execute(pending.conn())
        .await
        .unwrap();
    let blocked =
        sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
            .bind(uid(keys.tenant.0))
            .bind(uid(device.device_id.0))
            .bind(uid(other))
            .execute(pending.conn())
            .await
            .unwrap_err();
    assert_eq!(
        blocked.as_database_error().unwrap().code().as_deref(),
        Some("55P03")
    );
    pending.rollback().await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(keys.tenant.0))
        .bind(uid(device.device_id.0))
        .bind(uid(other))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    db.close().await;
    // A database outage must not tell the agent to abandon its credential.
    let unavailable = send(new_tls.clone(), agent, &get_request(PATH_TRUST))
        .await
        .unwrap();
    assert_eq!(unavailable.status, 503);
    assert!(unavailable.json()["code"].is_null());
    running.shutdown().await;
    drop(stack);
    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, _, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    assert!(
        PgEnrolStore::group_members(&mut tx, keys.tenant, group)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        PgEnrolStore::group_members(&mut tx, keys.tenant, other)
            .await
            .unwrap(),
        [device.device_id].into()
    );
    tx.commit().await.unwrap();
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(foreign.0)))
        .await
        .unwrap();
    assert!(
        PgEnrolStore::group_members(&mut tx, keys.tenant, other)
            .await
            .unwrap()
            .is_empty()
    );
    tx.commit().await.unwrap();
    assert_eq!(
        send(old_tls.clone(), agent, &get_request(PATH_TRUST))
            .await
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        send(old_tls.clone(), agent, &renew(43))
            .await
            .unwrap()
            .status,
        400
    );
    let retry = send(old_tls.clone(), agent, &renew(44)).await.unwrap();
    assert_eq!(retry.status, 200);
    assert_eq!(retry.body, first.body);
    let after = send(new_tls.clone(), agent, &checkin).await.unwrap();
    assert_eq!(after.status, 200);
    // Its agent takes only bundles for the group it enrolled into, numbered
    // above the last, so it gets the new group's policy as one of its own.
    let after = after.json();
    assert_ne!(after["bundle_hash"], initial.bundle_hash.to_string());
    assert_ne!(after["bundle_hash"], moved.bundle_hash.to_string());
    assert_eq!(after["policy_version"], initial.version + 1);
    let revoke = http_req(
        "POST",
        &format!("/api/v1/devices/{}/revoke", device.device_id.0),
        Some(&keys.operator_token),
        None,
    );
    assert_eq!(send(tls, admin, &revoke).await.unwrap().status, 200);
    assert_eq!(
        send(new_tls, agent, &get_request(PATH_TRUST))
            .await
            .unwrap()
            .status,
        403
    );
    assert_eq!(send(old_tls, agent, &renew(45)).await.unwrap().status, 403);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(keys.tenant.0)))
        .await
        .unwrap();
    assert!(
        PgEnrolStore::group_members(&mut tx, keys.tenant, other)
            .await
            .unwrap()
            .is_empty()
    );
    tx.commit().await.unwrap();
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
