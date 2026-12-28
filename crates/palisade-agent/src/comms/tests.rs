//! End-to-end tests of enrolment and check-in against a stand-in server.
//!
//! The agent may not depend on `palisade-server` (ADR 0003), so these tests
//! run a small TLS server here, built from the same pieces the real one
//! uses: `rustls` with the issued server certificate, client certificates
//! required on the check-in listener, and the internal CA from
//! `palisade_proto::pki::issue`. `palisade-server`'s own tests cover its
//! routes; these cover the agent's half of the protocol.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use palisade_proto::comms::{
    Base64, CheckIn, CheckInResponse, EnrolRequest, EnrolResponse, ErrorCode,
};
use palisade_proto::events::{BoundedVec, DnsName, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::issue::{CaCertificate, LeafCertificate};
use palisade_proto::pki::leaf_key::LeafKey;
use palisade_proto::pki::{
    KeyPurpose, KeyStatus, Kid, SignatureAlgorithm, SignedTrustSet, Signer as _, SoftwareSigner,
    TrustSet, TrustedKey, Validity, spki_sha256,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::enrol::{self, EnrolConfig, EnrolError};
use super::transport::{Endpoint, Proxy};
use super::*;
use crate::policy_cache::MemoryProtector;
use palisade_proto::events::Text;

mod connectivity;
mod diagnostics;
mod event_load;
mod initial_learning;
pub(crate) mod inventory_signing;
mod log_level;
mod renewal;
mod rotation;
#[cfg(not(windows))] // The disposable MSI signer is not in the Windows OS trust store.
mod update_refusal;
mod update_window;

#[derive(Clone, Debug)]
pub(crate) struct Machine(pub(crate) Arc<MemoryProtector>);

impl Protector for Machine {
    fn protect(&self, data: &[u8], purpose: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.protect(data, purpose)
    }

    fn unprotect(&self, data: &[u8], purpose: &[u8]) -> std::io::Result<Vec<u8>> {
        self.0.unprotect(data, purpose)
    }
}

async fn boot(config: &CommsConfig, machine: &Machine) -> CheckInContext {
    let (identity, store) = load_or_enrol(
        config,
        Box::new(machine.clone()),
        device_facts("rotation-test").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context(&identity, store, config, None, None, now()).unwrap();
    ctx.repo = None;
    ctx
}

const DAY: i64 = 86_400 * 1_000_000;

fn now() -> Timestamp {
    use palisade_proto::pki::Clock as _;
    palisade_proto::pki::SystemClock.now()
}

fn window(from: i64, to: i64) -> Validity {
    let n = now().unix_micros();
    Validity::new(
        Timestamp::from_unix_micros(n + from * DAY).unwrap(),
        Timestamp::from_unix_micros(n + to * DAY).unwrap(),
    )
    .unwrap()
}

fn uuid(s: &str) -> Uuid7 {
    Uuid7::from_str(s).unwrap()
}

/// The stand-in server's PKI and state.
struct Pki {
    signer: SoftwareSigner,
    root: CaCertificate,
    issuing: CaCertificate,
    policy_kid: Kid,
    server_chain: Vec<Vec<u8>>,
    server_key: Vec<u8>,
    trust_sets: Vec<Vec<u8>>,
}

impl Pki {
    fn new() -> Self {
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut signer = SoftwareSigner::new();
        let root_kid = signer.generate(KeyPurpose::RootCa, p384).unwrap();
        let issuing_kid = signer.generate(KeyPurpose::IssuingCa, p384).unwrap();
        let policy_kid = signer.generate(KeyPurpose::PolicySigning, p384).unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Test Root", window(-1, 3650))
                .unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &signer.public_key(&issuing_kid).unwrap(),
            "Test Issuing",
            window(-1, 1000),
        )
        .unwrap();
        let (server_key, server_pkcs8) = LeafKey::generate().unwrap();
        let server = LeafCertificate::server(
            &signer,
            &issuing,
            server_key.public_key(),
            &[DnsName::from_str("localhost").unwrap()],
            window(-1, 300),
        )
        .unwrap();
        let mut pki = Self {
            server_chain: vec![
                server.der().to_vec(),
                issuing.der().to_vec(),
                root.der().to_vec(),
            ],
            server_key: server_pkcs8.expose().to_vec(),
            signer,
            root,
            issuing,
            policy_kid,
            trust_sets: Vec::new(),
        };
        pki.trust_sets.push(pki.trust_set(1));
        pki.trust_sets.push(pki.trust_set(2));
        pki
    }

    fn trust_set(&self, version: u64) -> Vec<u8> {
        SignedTrustSet::sign(
            &self.manifest(version, &[self.pin()]),
            &self.signer,
            &[self.root.kid()],
        )
        .unwrap()
        .encode()
    }

    fn manifest(&self, version: u64, pins: &[Sha256Hex]) -> TrustSet {
        let p384 = SignatureAlgorithm::EcdsaP384Sha384;
        let mut set = TrustSet::new(version, now(), &[p384]).unwrap();
        set.add_trust_key(
            TrustedKey::new(
                self.root.public_key().clone(),
                KeyPurpose::RootCa,
                p384,
                KeyStatus::Active,
                self.root.validity(),
            )
            .unwrap(),
        )
        .unwrap();
        for pin in pins {
            set.add_server_pin(*pin).unwrap();
        }
        set.add_policy_key(
            TrustedKey::new(
                self.signer.public_key(&self.policy_kid).unwrap(),
                KeyPurpose::PolicySigning,
                p384,
                KeyStatus::Active,
                window(-1, 300),
            )
            .unwrap(),
        )
        .unwrap();
        set
    }

    fn pin(&self) -> Sha256Hex {
        self.root.public_key().spki_sha256()
    }
}

#[derive(Default)]
struct State {
    /// Device ID → (serial, key hash, revoked).
    devices: BTreeMap<HostId, (Vec<u8>, Sha256Hex, bool)>,
    enrol_validity: Option<Validity>,
    enrol_group: Option<palisade_proto::events::Uuid7>,
    renew_validities: std::collections::VecDeque<Validity>,
    server_time: Option<Timestamp>,
    renewals: u32,
    renewal: Option<renewal::Receipt>,
    /// The trust version the server offers.
    trust_version: u64,
    /// The policy envelope and version published for the device.
    policy: Option<(u64, Sha256Hex, Vec<u8>)>,
    policy_fetches: usize,
    /// Enrolments seen.
    enrolments: u32,
    /// Device facts from the most recent enrolment request.
    last_enrol_facts: Option<palisade_proto::comms::DeviceFacts>,
    /// Advertise the negotiated Summary format on authenticated check-in.
    summary_chain: bool,
    class_modes: bool,
    /// Event batch bodies received.
    batches: Vec<Vec<u8>>,
    load_receipts: Option<event_load::Receipts>,
    withhold_event_ack: bool,
    /// The next answers to event batches, as (status, body); then a full
    /// acknowledgement.
    event_replies: std::collections::VecDeque<(u16, String)>,
    /// The last check-in body.
    last_checkin: Option<palisade_proto::comms::CheckIn>,
    /// Commands for the next check-in (#64).
    commands: Vec<palisade_proto::comms::repo::Command>,
    /// Identities the repository holds.
    repo_held: std::collections::BTreeSet<Sha256Hex>,
    fail_identity_upload: bool,
    repo_identities: Vec<palisade_proto::comms::repo::IdentityUpload>,
    /// Bytes of the file being uploaded.
    repo_file: Vec<u8>,
    /// Refusals received.
    repo_refused: Vec<palisade_proto::comms::repo::RefusalReason>,
    /// The server's suggested check-in interval.
    suggested_interval_s: Option<u32>,
    /// Check-in bodies received.
    check_ins: Vec<palisade_proto::comms::CheckIn>,
    clone_reports: Vec<palisade_proto::comms::ImageOrigin>,
    template_inventory: Option<Sha256Hex>,
    inventory_body_bytes: usize,
    inventory_bodies: Vec<Vec<u8>>,
    inventory_deltas: Vec<palisade_proto::comms::inventory::InventoryBatch>,
    /// The next answers to check-ins, as (status, `Retry-After`); then
    /// success.
    checkin_failures: std::collections::VecDeque<(u16, Option<u32>)>,
    /// Deregistered devices (#57).
    deregistered: usize,
    /// Revoked unlock token nonces to deliver on the next check-in (#222).
    revoked_unlock_nonces: Vec<[u8; 16]>,
    /// Remote CLI lockout reset ID to deliver on the next check-in (#222).
    cli_lockout_reset_id: Option<Uuid7>,
    /// Signed release command bytes to deliver on the next check-in (#222).
    release_command: Option<Vec<u8>>,
    /// Ask the agent for a full health resync on the next check-in reply (#67).
    resync_health: bool,
    /// Optional update offer + artefacts served over `/v1/update/*` (#66).
    update_offer: Option<palisade_proto::update::UpdateOffer>,
    update_root: Option<Vec<u8>>,
    update_manifests: BTreeMap<String, Vec<u8>>,
    update_packages: BTreeMap<String, Vec<u8>>,
    recovery_status: Option<u16>,
    grant: Option<(
        palisade_proto::pki::unlock::recovery::RecoveryScope,
        crate::update::recovery::RecoveryGrant,
    )>,
    /// Signed server commands queued for `GET /v1/commands` (#62).
    signed_commands: Vec<palisade_proto::comms::commands::CommandEnvelope>,
    /// Acknowledgements received on `POST /v1/commands/ack` (#62).
    signed_command_acks: Vec<palisade_proto::comms::commands::CommandAck>,
}

struct Server {
    pki: Pki,
    state: Mutex<State>,
    code: &'static str,
    checkin_port: Mutex<u16>,
}

/// Serialises any reply type for the stand-in server.
mod erased {
    pub trait Ser {
        fn to_json(&self) -> Vec<u8>;
    }
    impl<T: serde::Serialize> Ser for T {
        fn to_json(&self) -> Vec<u8> {
            serde_json::to_vec(self).unwrap()
        }
    }
}

const TENANT: &str = "019a0000-0000-7000-8000-0000000000aa";
const GROUP: &str = "019a0000-0000-7000-8000-0000000000bb";
const DEVICE: &str = "019a0000-0000-7000-8000-000000000001";

fn tls_config(pki: &Pki, client_ca: Option<&CaCertificate>) -> Arc<ServerConfig> {
    let provider = Arc::new(tls::provider());
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap();
    let builder = if let Some(ca) = client_ca {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
        builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
        )
    } else {
        builder.with_no_client_auth()
    };
    Arc::new(
        builder
            .with_single_cert(
                pki.server_chain
                    .iter()
                    .map(|c| CertificateDer::from(c.clone()))
                    .collect(),
                PrivatePkcs8KeyDer::from(pki.server_key.clone()).into(),
            )
            .unwrap(),
    )
}

/// Serves HTTP/1.1 requests on `listener` with `handle`, one per
/// connection.
async fn serve(listener: TcpListener, config: Arc<ArcSwap<ServerConfig>>, server: Arc<Server>) {
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let acceptor = TlsAcceptor::from(config.load_full());
        let server = server.clone();
        tokio::spawn(async move {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let cert = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head_end, len) = loop {
                let n = tls.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                    let len = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .map_or(0, |v| v.trim().parse::<usize>().unwrap());
                    break (end + 4, len);
                }
            };
            while buf.len() < head_end + len {
                let n = tls.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let line =
                String::from_utf8_lossy(&buf[..buf.iter().position(|&b| b == b'\r').unwrap()])
                    .into_owned();
            let body = &buf[head_end..head_end + len];
            if line.starts_with("POST /v1/inventory") {
                server.state.lock().unwrap().inventory_body_bytes += body.len();
            }
            if cert.is_some() && line.starts_with("POST /v1/checkin ") {
                let headers = String::from_utf8_lossy(&buf[..head_end]);
                for header in headers.lines().skip(1) {
                    if let Some((k, v)) = header.split_once(':')
                        && k.eq_ignore_ascii_case(palisade_proto::comms::IMAGE_ORIGIN_HEADER)
                        && let Some(origin) = palisade_proto::comms::ImageOrigin::parse(v.trim())
                    {
                        server.state.lock().unwrap().clone_reports.push(origin);
                    }
                }
            }
            let (status, ctype, out, retry_after) = if line.starts_with("POST /v1/enrol ") {
                let head = String::from_utf8_lossy(&buf[..head_end]);
                let requested = head.lines().any(|line| {
                    line.split_once(':').is_some_and(|(k, v)| {
                        k.eq_ignore_ascii_case(palisade_proto::comms::ENROL_POLICY_HEADER)
                            && v.trim() == "1"
                    })
                });
                let (status, ctype, out) = server.enrol(body, requested);
                (status, ctype, out, None)
            } else {
                server.reply(&line, body, cert.as_deref())
            };
            if line.starts_with("POST /v1/events ")
                && server.state.lock().unwrap().withhold_event_ack
            {
                // Keep the validated request outstanding until the writer dies.
                let _ = tls.read(&mut chunk).await;
                return;
            }
            let retry_after =
                retry_after.map_or(String::new(), |s| format!("Retry-After: {s}\r\n"));
            let summary_header = if status == 200
                && line.starts_with("POST /v1/checkin ")
                && server.state.lock().unwrap().summary_chain
            {
                "Palisade-Summary-Format: chain-v1\r\n"
            } else {
                ""
            };
            let class_header = if status == 200
                && line.starts_with("POST /v1/checkin ")
                && server.state.lock().unwrap().class_modes
            {
                "Palisade-Class-Modes: 1\r\n"
            } else {
                ""
            };
            let content_length = if (100..200).contains(&status) || status == 204 {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", out.len())
            };
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\n{content_length}{retry_after}{summary_header}{class_header}Connection: close\r\n\r\n",
            );
            let _ = tls.write_all(reply.as_bytes()).await;
            if !((100..200).contains(&status) || status == 204) {
                let _ = tls.write_all(&out).await;
            }
            let _ = tls.shutdown().await;
        });
    }
}

fn problem(status: u16, code: ErrorCode) -> (u16, &'static str, Vec<u8>) {
    (
        status,
        "application/problem+json",
        serde_json::to_vec(&serde_json::json!({ "status": status, "code": code })).unwrap(),
    )
}

impl Server {
    /// [`Self::handle`], or the next queued check-in failure.
    fn reply(
        &self,
        line: &str,
        body: &[u8],
        cert: Option<&[u8]>,
    ) -> (u16, &'static str, Vec<u8>, Option<u32>) {
        if line.starts_with("POST /v1/checkin ") && self.known(cert) {
            let mut s = self.state.lock().unwrap();
            if let Some((status, after)) = s.checkin_failures.pop_front() {
                s.check_ins.push(serde_json::from_slice(body).unwrap());
                return (status, "application/json", Vec::new(), after);
            }
        }
        let (status, ctype, out) = self.handle(line, body, cert);
        (status, ctype, out, None)
    }

    fn handle(&self, line: &str, body: &[u8], cert: Option<&[u8]>) -> (u16, &'static str, Vec<u8>) {
        match line {
            l if l.starts_with("POST /v1/enrol ") => self.enrol(body, false),
            l if l.starts_with("POST /v1/renew ") => self.renew(body, cert),
            l if l.starts_with("POST /v1/checkin ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let mut s = self.state.lock().unwrap();
                let checkin: CheckIn = serde_json::from_slice(body).unwrap();
                if !s.class_modes
                    && checkin
                        .mode
                        .as_ref()
                        .is_some_and(|m| m.class_defaults.is_some())
                {
                    // Released decoders refuse unknown nested mode fields.
                    return problem(400, ErrorCode::BadRequest);
                }
                s.last_checkin = Some(checkin.clone());
                s.check_ins.push(checkin);
                let commands = std::mem::take(&mut s.commands);
                let revoked_unlock_nonces = BoundedVec::new(
                    s.revoked_unlock_nonces
                        .iter()
                        .map(|n| Base64::new(n.to_vec()).unwrap())
                        .collect(),
                )
                .unwrap();
                let cli_lockout_reset_id = s.cli_lockout_reset_id;
                let release_command = s
                    .release_command
                    .as_ref()
                    .map(|b| Base64::new(b.clone()).unwrap());
                let reply = CheckInResponse {
                    server_time: s.server_time.unwrap_or_else(now),
                    policy_version: s.policy.as_ref().map(|p| p.0),
                    bundle_hash: s.policy.as_ref().map(|p| p.1),
                    trust_version: s.trust_version,
                    next_checkin_s: s.suggested_interval_s.unwrap_or(10),
                    commands: BoundedVec::new(commands).unwrap(),
                    revoked_unlock_nonces,
                    update_offer: s.update_offer.clone(),
                    revocation_version: 0,
                    quarantined: false,
                    cli_lockout_reset_id,
                    release_command,
                    resync_health: std::mem::take(&mut s.resync_health),
                };
                (200, "application/json", serde_json::to_vec(&reply).unwrap())
            }
            l if l.starts_with("GET /v1/trust ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let v = self.state.lock().unwrap().trust_version;
                let index = usize::try_from(v).unwrap() - 1;
                (
                    200,
                    "application/octet-stream",
                    self.pki.trust_sets[index].clone(),
                )
            }
            l if l.starts_with("POST /v1/deregister ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let req: palisade_proto::comms::DeregisterRequest =
                    serde_json::from_slice(body).unwrap();
                assert_eq!(req.reason.as_str(), "uninstall");
                let mut s = self.state.lock().unwrap();
                let already_revoked = s.deregistered > 0;
                s.deregistered += 1;
                (
                    200,
                    "application/json",
                    serde_json::to_vec(&palisade_proto::comms::DeregisterResponse {
                        device_id: HostId(uuid(DEVICE)),
                        already_revoked,
                    })
                    .unwrap(),
                )
            }
            l if l.starts_with("GET /v1/policy ") || l.starts_with("GET /v1/policy?base=") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let mut state = self.state.lock().unwrap();
                state.policy_fetches += 1;
                match &state.policy {
                    Some(p) => (200, "application/octet-stream", p.2.clone()),
                    None => problem(404, ErrorCode::NotFound),
                }
            }
            l if l.starts_with("GET /v1/commands ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let commands = self.state.lock().unwrap().signed_commands.clone();
                let batch = palisade_proto::comms::commands::CommandBatch {
                    commands: BoundedVec::new(commands).unwrap(),
                };
                (200, "application/json", serde_json::to_vec(&batch).unwrap())
            }
            l if l.starts_with("POST /v1/commands/ack ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let batch: palisade_proto::comms::commands::CommandAckBatch =
                    serde_json::from_slice(body).unwrap();
                let mut s = self.state.lock().unwrap();
                let acked = u32::try_from(batch.acks.len()).unwrap();
                for ack in batch.acks.iter() {
                    s.signed_commands
                        .retain(|env| env.unverified_command_id() != Some(ack.command_id));
                    s.signed_command_acks.push(ack.clone());
                }
                let receipt = palisade_proto::comms::commands::CommandAckReceipt {
                    acknowledged: acked,
                    unknown: 0,
                };
                (
                    200,
                    "application/json",
                    serde_json::to_vec(&receipt).unwrap(),
                )
            }
            l if l.starts_with("POST /v1/inventory") && self.known(cert) => {
                use palisade_proto::comms::inventory::*;
                let mut s = self.state.lock().unwrap();
                if l.starts_with("POST /v1/inventory/template ") {
                    let request: TemplateInventory = serde_json::from_slice(body).unwrap();
                    return (
                        if s.template_inventory == Some(request.fingerprint) {
                            204
                        } else {
                            409
                        },
                        "application/json",
                        Vec::new(),
                    );
                }
                let batch: InventoryBatch = serde_json::from_slice(body).unwrap();
                batch.validate().unwrap();
                s.inventory_bodies.push(body.to_vec());
                match batch.kind {
                    BatchKind::Snapshot { final_batch: true } => {
                        s.template_inventory =
                            Some(template_fingerprint(batch.entries.iter().map(|f| {
                                (
                                    f.path.as_str(),
                                    f.sha256.unwrap(),
                                    f.authenticode_sha256,
                                    f.size,
                                    f.fixed_volume,
                                    f.user_writable,
                                )
                            })));
                    }
                    BatchKind::Delta => s.inventory_deltas.push(batch.clone()),
                    BatchKind::Snapshot { final_batch: false } => {
                        panic!("test template fits one batch")
                    }
                }
                (
                    200,
                    "application/json",
                    serde_json::to_vec(&InventoryReply {
                        generation: batch.generation,
                        acked_seq: batch.seq,
                        complete: true,
                        resync_required: false,
                    })
                    .unwrap(),
                )
            }
            l if l.starts_with("POST /v1/events ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let mut s = self.state.lock().unwrap();
                if s.load_receipts.is_none() {
                    s.batches.push(body.to_vec());
                }
                if let Some((status, reply)) = s.event_replies.pop_front() {
                    return (status, "application/json", reply.into_bytes());
                }
                use palisade_proto::comms::ingest::{
                    EventAck, Item, RejectReason, Rejected, read_batch,
                };
                let leaf =
                    palisade_fileid::authenticode::CertSummary::from_der(cert.unwrap()).unwrap();
                let device = HostId(uuid(leaf.subject.common_name().unwrap()));
                let mut stored = 0;
                let mut rejected = Vec::new();
                let mut acked_seq = None;
                for item in read_batch(body).unwrap() {
                    let Some(seq) = item.seq() else { break };
                    acked_seq = Some(seq);
                    match item {
                        Item::Event(e)
                            if e.tenant_id == TenantId(uuid(TENANT)) && e.host.id == device =>
                        {
                            if let Some(load) = &mut s.load_receipts {
                                load.record(&e);
                            }
                            stored += 1
                        }
                        Item::Event(_) => rejected.push(Rejected {
                            seq,
                            reason: RejectReason::WrongDevice,
                        }),
                        Item::Invalid { .. } | Item::Unreadable => rejected.push(Rejected {
                            seq,
                            reason: RejectReason::Invalid,
                        }),
                    }
                }
                let ack = EventAck {
                    acked_seq,
                    stored,
                    duplicates: 0,
                    rejected: BoundedVec::new(rejected).unwrap(),
                };
                (200, "application/json", serde_json::to_vec(&ack).unwrap())
            }
            l if l.starts_with("POST /v1/repo/") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                self.repo(l, body)
            }
            l if l.starts_with("POST /v1/update/recovery-grant ") && self.known(cert) => {
                let scope = serde_json::from_slice(body).unwrap();
                let state = self.state.lock().unwrap();
                if let Some(status) = state.recovery_status {
                    return (status, "application/octet-stream", Vec::new());
                }
                match &state.grant {
                    Some((expected, grant)) if *expected == scope => (
                        200,
                        "application/octet-stream",
                        grant.text().unwrap().as_bytes().to_vec(),
                    ),
                    _ => (204, "application/octet-stream", Vec::new()),
                }
            }
            l if l.starts_with("GET /v1/update/root ") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                match &self.state.lock().unwrap().update_root {
                    Some(b) => (200, "application/json", b.clone()),
                    None => problem(404, ErrorCode::NotFound),
                }
            }
            l if l.starts_with("GET /v1/update/manifest") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let query = l
                    .split_whitespace()
                    .nth(1)
                    .and_then(|path| path.split_once('?'))
                    .map(|(_, q)| q)
                    .unwrap_or_default();
                match self.state.lock().unwrap().update_manifests.get(query) {
                    Some(b) => (200, "application/json", b.clone()),
                    None => problem(404, ErrorCode::NotFound),
                }
            }
            l if l.starts_with("GET /v1/update/package") => {
                if !self.known(cert) {
                    return problem(403, ErrorCode::DeviceRejected);
                }
                let offset = l
                    .split("offset=")
                    .nth(1)
                    .and_then(|s| s.split(&['&', ' '][..]).next())
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                let query = l
                    .split_once('?')
                    .and_then(|(_, q)| q.split_once("&offset="))
                    .map(|(key, _)| key)
                    .unwrap_or_default();
                match self.state.lock().unwrap().update_packages.get(query) {
                    Some(b) => (
                        200,
                        "application/octet-stream",
                        b.get(offset..).unwrap_or_default().to_vec(),
                    ),
                    None => problem(404, ErrorCode::NotFound),
                }
            }
            _ => problem(404, ErrorCode::NotFound),
        }
    }

    fn repo(&self, line: &str, body: &[u8]) -> (u16, &'static str, Vec<u8>) {
        use palisade_proto::comms::repo::*;
        let json = |v: &dyn erased::Ser| (200, "application/json", v.to_json());
        let mut s = self.state.lock().unwrap();
        match line.split(' ').nth(1).unwrap_or_default() {
            PATH_REPO_HAVE => {
                let r: HaveIdentities = serde_json::from_slice(body).unwrap();
                let lacking = r
                    .hashes
                    .iter()
                    .filter(|h| !s.repo_held.contains(h))
                    .copied()
                    .collect();
                json(&HaveReply {
                    lacking: BoundedVec::new(lacking).unwrap(),
                })
            }
            PATH_REPO_IDENTITIES => {
                if s.fail_identity_upload {
                    return (503, "application/json", Vec::new());
                }
                let r: UploadIdentities = serde_json::from_slice(body).unwrap();
                for i in r.identities.iter() {
                    assert!(!i.content.as_map().contains_key("path"));
                    s.repo_held.insert(i.sha256);
                    s.repo_identities.push(i.clone());
                }
                json(&UploadReply {
                    stored: u32::try_from(r.identities.len()).unwrap(),
                    already_known: 0,
                    rejected: BoundedVec::default(),
                })
            }
            PATH_REPO_FILE => {
                let c: FileChunk = serde_json::from_slice(body).unwrap();
                if c.offset == s.repo_file.len() as u64 {
                    s.repo_file.extend_from_slice(c.data.as_bytes());
                }
                let held = s.repo_file.len() as u64;
                let state = if held < c.total_size {
                    UploadState::Partial
                } else if content_sha256(&s.repo_file) == c.sha256 {
                    UploadState::Verified
                } else {
                    UploadState::HashMismatch
                };
                json(&ChunkReply {
                    next_offset: held,
                    state,
                })
            }
            PATH_REPO_FILE_REFUSED => {
                let r: FileRefused = serde_json::from_slice(body).unwrap();
                s.repo_refused.push(r.reason);
                (204, "application/json", Vec::new())
            }
            _ => problem(404, ErrorCode::NotFound),
        }
    }

    fn known(&self, cert: Option<&[u8]>) -> bool {
        let Some(cert) = cert else { return false };
        let Ok(summary) = palisade_fileid::authenticode::CertSummary::from_der(cert) else {
            return false;
        };
        let s = self.state.lock().unwrap();
        s.devices.values().any(|(serial, key, revoked)| {
            !revoked
                && summary.spki_sha256 == key.to_string()
                && summary.serial
                    == serial
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
        })
    }

    fn enrol(&self, body: &[u8], policy_requested: bool) -> (u16, &'static str, Vec<u8>) {
        let Ok(request) = serde_json::from_slice::<EnrolRequest>(body) else {
            return problem(400, ErrorCode::BadRequest);
        };
        let Ok((payload, key)) = request.open() else {
            return problem(400, ErrorCode::BadRequest);
        };
        if payload.code.as_str() != self.code {
            return problem(403, ErrorCode::CodeRejected);
        }
        let mut s = self.state.lock().unwrap();
        s.enrolments += 1;
        s.last_enrol_facts = Some(payload.facts.clone());
        let device = HostId(uuid(&format!(
            "019a0000-0000-7000-8000-{:012x}",
            s.enrolments
        )));
        let tenant = TenantId(uuid(TENANT));
        let cert = LeafCertificate::device(
            &self.pki.signer,
            &self.pki.issuing,
            &key,
            device,
            tenant,
            s.enrol_validity.unwrap_or_else(|| window(0, 30)),
        )
        .unwrap();
        s.trust_version = 1;
        s.devices.insert(
            device,
            (cert.serial().to_vec(), spki_sha256(key.spki_der()), false),
        );
        let policy_head =
            s.policy
                .as_ref()
                .filter(|_| policy_requested)
                .map(
                    |(version, bundle_hash, _)| palisade_proto::comms::PolicyHead {
                        version: *version,
                        bundle_hash: *bundle_hash,
                    },
                );
        let group_id = s.enrol_group.unwrap_or_else(|| uuid(GROUP));
        drop(s);
        let reply = EnrolResponse {
            policy_head,
            device_id: device,
            tenant_id: tenant,
            group_id,
            chain: BoundedVec::new(vec![
                Base64::new(cert.der().to_vec()).unwrap(),
                Base64::new(self.pki.issuing.der().to_vec()).unwrap(),
            ])
            .unwrap(),
            root_key: Base64::new(self.pki.root.public_key().spki_der().to_vec()).unwrap(),
            trust_set: Base64::new(self.pki.trust_sets[0].clone()).unwrap(),
            checkin_url: Some(palisade_proto::events::Text::new(self.checkin_url()).unwrap()),
            daily_code_secret: None,
        };
        (200, "application/json", serde_json::to_vec(&reply).unwrap())
    }

    fn checkin_url(&self) -> String {
        format!("https://localhost:{}", *self.checkin_port.lock().unwrap())
    }
}

struct Env {
    server: Arc<Server>,
    enrol_addr: SocketAddr,
    agent_tls: Arc<ArcSwap<ServerConfig>>,
}

async fn start(code: &'static str) -> Env {
    start_with_pki(code, Pki::new()).await
}

async fn start_with_pki(code: &'static str, pki: Pki) -> Env {
    let enrol_tls = Arc::new(ArcSwap::from(tls_config(&pki, None)));
    let agent_tls = Arc::new(ArcSwap::from(tls_config(&pki, Some(&pki.issuing))));
    let server = Arc::new(Server {
        pki,
        state: Mutex::new(State::default()),
        code,
        checkin_port: Mutex::new(0),
    });
    let enrol_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enrol_addr = enrol_listener.local_addr().unwrap();
    *server.checkin_port.lock().unwrap() = agent_listener.local_addr().unwrap().port();
    tokio::spawn(serve(enrol_listener, enrol_tls, server.clone()));
    tokio::spawn(serve(agent_listener, agent_tls.clone(), server.clone()));
    Env {
        server,
        enrol_addr,
        agent_tls,
    }
}

fn enrol_config(env: &Env, code: &str, pin: Sha256Hex) -> EnrolConfig {
    loopback_enrol(env.enrol_addr.port(), code, pin)
}

fn loopback_enrol(port: u16, code: &str, pin: Sha256Hex) -> EnrolConfig {
    EnrolConfig {
        server: Endpoint::parse(&format!("https://localhost:{port}")).unwrap(),
        code: code.to_owned(),
        ca_pin: pin,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    }
}

fn data_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-comms-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// An enrolled agent and the inventory bodies received by its mTLS peer.
pub(crate) struct InventoryPeer {
    ctx: checkin::CheckInContext,
    env: Env,
}

impl InventoryPeer {
    pub(crate) async fn new(
        dir: &std::path::Path,
        files: crate::inventory::files::InventoryFiles,
    ) -> Self {
        let env = start("ABCDEFGHJKMN").await;
        let config = CommsConfig {
            data_dir: dir.to_owned(),
            enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
            proxy: None,
            no_proxy: Vec::new(),
            ..CommsConfig::default()
        };
        let (identity, store) = load_or_enrol(
            &config,
            Box::new(MemoryProtector::new().unwrap()),
            device_facts("inventory").unwrap(),
            now(),
        )
        .await
        .unwrap();
        let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
        ctx.inventory = Some(inventory::InventorySync::new(Arc::new(files)));
        Self { ctx, env }
    }

    pub(crate) async fn round(&mut self, at: Timestamp) -> Vec<Vec<u8>> {
        assert!(matches!(
            self.ctx.round(at).await,
            checkin::Round::Ok { .. }
        ));
        std::mem::take(&mut self.env.server.state.lock().unwrap().inventory_bodies)
    }
}

/// A signed policy bundle for the enrolled device, version `version`.
fn policy_envelope(pki: &Pki, version: u64) -> (Sha256Hex, Vec<u8>) {
    policy_envelope_for(
        pki,
        version,
        palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
        |_| {},
    )
}

fn policy_envelope_for(
    pki: &Pki,
    version: u64,
    scope: palisade_policy::bundle::TargetScope,
    configure: impl FnOnce(&mut palisade_policy::model::PolicyDocument),
) -> (Sha256Hex, Vec<u8>) {
    use palisade_policy::bundle::{Body, Header, PolicyBundle, SourceRevisions, Target};
    use palisade_policy::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, hash};
    let mut doc = PolicyBuilder::new()
        .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
        .build();
    configure(&mut doc);
    let header = Header::new(
        Target {
            tenant: uuid(TENANT),
            scope,
        },
        version,
        now().unix_micros(),
    );
    let bundle = PolicyBundle::new(
        header,
        Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
    )
    .to_bytes()
    .unwrap();
    let envelope = palisade_proto::policy_bundle::envelope::Envelope::sign_bundle(
        &bundle,
        &pki.signer,
        &[pki.policy_kid],
    )
    .unwrap()
    .encode();
    (
        palisade_proto::policy_bundle::content_hash(&bundle),
        envelope,
    )
}

/// A started policy cache for the enrolled device that verifies against
/// `trust`.
fn cache(dir: &std::path::Path, trust: SharedTrust) -> Arc<PolicyCache> {
    cache_for(
        dir,
        trust,
        palisade_proto::policy_bundle::Scope::Device(HostId(uuid(DEVICE))),
    )
}

fn cache_for(
    dir: &std::path::Path,
    trust: SharedTrust,
    scope: palisade_proto::policy_bundle::Scope,
) -> Arc<PolicyCache> {
    use crate::policy_cache::{
        AgentFacts, BoundedSink, CacheSetup, FileRecordStore, PolicyStore, SignedEnvelopes,
    };
    use palisade_proto::policy_bundle::{
        EffectiveMode, Target, record::RecordKey, stale::StaleAfter,
    };
    let c = PolicyCache::new(CacheSetup {
        target: Target {
            tenant: TenantId(uuid(TENANT)),
            scope,
        },
        store: PolicyStore::open(dir.join("policy")).unwrap(),
        records: Box::new(FileRecordStore::open(dir.join("record")).unwrap()),
        key: RecordKey::from_bytes(&[3; 32]),
        verifier: Box::new(SignedEnvelopes::new(trust)),
        facts: AgentFacts::default(),
        events: Arc::new(BoundedSink::default()),
        mode: EffectiveMode::ENFORCE,
        stale_after: StaleAfter::DEFAULT,
        engine: palisade_policy::engine::EngineConfig::default(),
    });
    c.load_startup(now());
    Arc::new(c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agent_enrols_checks_in_and_takes_trust_sets_and_policy() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("e2e");
    let protector = MemoryProtector::new().unwrap();
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let facts = device_facts("ws-01").unwrap();

    // Enrol and store the identity.
    let (identity, store) = load_or_enrol(&config, Box::new(protector), facts.clone(), now())
        .await
        .unwrap();
    assert_eq!(identity.device, HostId(uuid(DEVICE)));
    assert!(dir.join(identity::IDENTITY_FILE).exists());

    // Check in: nothing to update yet.
    let trust: SharedTrust = Arc::new(arc_swap::ArcSwap::from_pointee(
        TrustSet::new(1, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    let policy_cache = cache(&dir, trust.clone());
    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust.clone()),
        Some(policy_cache.clone()),
        now(),
    )
    .unwrap();
    assert_eq!(trust.load().trust_version(), 1);
    // The mode controller (#69): its report rides on the check-in, and the
    // authenticated reply anchors its trusted time.
    let mode = Arc::new(crate::mode::ModeController::new(
        Arc::new(crate::platform::SystemClock),
        Arc::new(crate::mode::LogModeSink),
    ));
    let first = mode.tick(&policy_cache);
    assert!(first.1.is_none());
    assert_eq!(mode.trusted_now(), None);
    ctx.mode = Some(Arc::clone(&mode));
    let round = ctx.round(now()).await;
    assert!(mode.trusted_now().is_some());
    let reported = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap();
    assert_eq!(reported.mode, mode.report());
    assert!(reported.mode.is_some());
    assert!(
        matches!(
            round,
            Round::Ok {
                trust_updated: false,
                policy_updated: false,
                ..
            }
        ),
        "{round:?}"
    );

    // A host can attach the mode controller without attaching a policy cache to comms.
    let attached_cache = ctx.cache.take();
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let cacheless = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap();
    let aggregate = mode.report().unwrap();
    assert!(aggregate.class_defaults.is_none());
    assert_eq!(cacheless.mode, Some(aggregate));
    ctx.cache = attached_cache;

    // The server publishes trust version 2 and a policy: the next round
    // takes both, through the anchor and the cache's own checks.
    let (hash, envelope) = policy_envelope(&env.server.pki, 7);
    {
        let mut s = env.server.state.lock().unwrap();
        s.trust_version = 2;
        s.policy = Some((7, hash, envelope));
    }
    let round = ctx.round(now()).await;
    assert!(
        matches!(
            round,
            Round::Ok {
                trust_updated: true,
                policy_updated: true,
                ..
            }
        ),
        "{round:?}"
    );
    assert_eq!(trust.load().trust_version(), 2);
    assert_eq!(policy_cache.current().policy_version(), 7);
    // And the next round finds nothing new.
    assert!(matches!(
        ctx.round(now()).await,
        Round::Ok {
            trust_updated: false,
            policy_updated: false,
            ..
        }
    ));
    let status = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap()
        .policy_status
        .unwrap();
    assert!(!status.stale);
    assert!(status.pending_version.is_none());
    assert!(status.last_rejection.is_none());
    assert!(status.sections.is_some());

    assert_eq!(env.server.state.lock().unwrap().enrolments, 1);

    // Revoked: the next round stops.
    env.server
        .state
        .lock()
        .unwrap()
        .devices
        .values_mut()
        .for_each(|d| d.2 = true);
    assert_eq!(ctx.round(now()).await, Round::Rejected);
    let _ = std::fs::remove_dir_all(&dir);
}

fn image_registry(guid: &str) -> palisade_core::test_util::MockRegistry {
    use palisade_core::{
        platform::{Hive, RegistryValue},
        test_util::MockRegistry,
    };
    let mut registry = MockRegistry::new();
    registry.set_value(
        Hive::LocalMachine,
        crate::profile::os_ids::CRYPTOGRAPHY,
        "MachineGuid",
        RegistryValue::String(guid.to_owned()),
    );
    registry
}

fn copy_image_fixture(source: &std::path::Path, child: &std::path::Path) {
    use std::fs;
    fs::create_dir(child).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = child.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_image_fixture(&entry.path(), &target);
        } else {
            assert!(kind.is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_image_enrols_five_distinct_clones_and_recovers_their_identity() {
    use super::inventory::InventorySync;
    use crate::image::{self, DeviceBinding};
    use crate::inventory::{
        entry::{Discovery, EntryKey, IdentitySummary, InvEntry},
        files::InventoryFiles,
        store::{InventoryStore, JournalCursor, sqlite::SqliteStore},
    };
    use palisade_core::platform::UtcTime;
    use std::sync::atomic::AtomicBool;
    use std::{collections::BTreeSet, fs, path::Path};

    fn inventory(dir: &Path) -> (Arc<Mutex<SqliteStore>>, Arc<InventoryFiles>) {
        let dir = dir.join("data/inventory");
        fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Mutex::new(
            SqliteStore::open(&dir.join("inventory.sqlite3")).unwrap(),
        ));
        let files = InventoryFiles::from_store(store.clone(), Arc::new(AtomicBool::new(true)));
        (store, Arc::new(files))
    }

    fn file_key(n: usize) -> EntryKey {
        EntryKey {
            volume_serial: 1,
            file_id: (n as u128).to_le_bytes(),
        }
    }

    fn store(dir: &Path, registry: &palisade_core::test_util::MockRegistry) -> IdentityStore {
        IdentityStore::new(&dir.join("data"), Box::new(MemoryProtector::new().unwrap()))
            .with_binding(DeviceBinding::new(dir, registry))
    }

    let env = start("ABCDEFGHJKMN").await;
    let root = data_dir("five-clones");
    let source = root.join("template");
    let config_at = |dir: &Path| CommsConfig {
        data_dir: dir.join("data"),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        no_proxy: vec![],
        proxy: None,
        ..CommsConfig::default()
    };
    let template = image_registry("template");
    let facts = device_facts("desktop").unwrap();
    let (original, original_store) = load_or_enrol_with_store(
        &config_at(&source),
        store(&source, &template),
        facts.clone(),
        now(),
        &key_provider::SoftwareKeyProvider,
    )
    .await
    .unwrap();
    let (db, baseline) = inventory(&source);
    {
        let mut db = db.lock().unwrap();
        for n in 0..800 {
            let mut entry = InvEntry::new(
                file_key(n),
                format!(r"C:\Program Files\Template\component-{n}.exe"),
                UtcTime(10),
                Discovery::InitialScan,
            );
            entry.fixed_volume = Some(true);
            entry.user_writable_location = Some(false);
            entry.stale = false;
            entry.identity = Some(IdentitySummary {
                sha256: Some(Sha256Hex::from_bytes([n.to_le_bytes()[0]; 32]).to_string()),
                size: Some(4096),
                ..Default::default()
            });
            db.put(entry).unwrap();
        }
        db.set_cursor(
            1,
            JournalCursor {
                journal_id: 1,
                next_usn: 800,
            },
        )
        .unwrap();
    }
    drop(db);
    let mut template_ctx = context(
        &original,
        original_store,
        &config_at(&source),
        None,
        None,
        now(),
    )
    .unwrap();
    let generation = || u64::try_from(now().unix_micros()).unwrap();
    template_ctx.inventory =
        Some(InventorySync::new(baseline).with_initial_generation(generation()));
    let group = palisade_proto::policy_bundle::Scope::Group(original.group);
    let (hash, envelope) = policy_envelope_for(
        &env.server.pki,
        12,
        palisade_policy::bundle::TargetScope::Group(original.group),
        |_| {},
    );
    // This inventory/identity fixture uses a fixed record key. Independent machine
    // protection and its pre-check-in decisions are exercised in the test below.
    let template_cache = cache_for(&source.join("data"), Arc::clone(&template_ctx.trust), group);
    template_cache.activate(&envelope, now()).unwrap();
    template_ctx.cache = Some(template_cache);
    assert!(matches!(
        template_ctx.round(now()).await,
        checkin::Round::Ok { .. }
    ));
    drop(template_ctx); // The service is stopped before the image is captured.
    let template_bytes = env.server.state.lock().unwrap().inventory_body_bytes;
    assert!(template_bytes > 0);
    let original_file = source.join("data").join(identity::IDENTITY_FILE);
    let foreign = fs::read(&original_file).unwrap();
    fs::create_dir(source.join("spool")).unwrap();
    fs::write(source.join("spool/events"), b"template event").unwrap();
    image::seal_with_template(
        &template,
        &source,
        &source.join("data"),
        Some(original.device),
    )
    .unwrap();
    assert!(!original_file.exists());
    assert!(!source.join("spool/events").exists());
    let err = load_or_enrol_with_store(
        &config_at(&source),
        store(&source, &template),
        facts.clone(),
        now(),
        &key_provider::SoftwareKeyProvider,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, StartError::Identity(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
    );

    let mut devices = BTreeSet::from([original.device]);
    for i in 0..5 {
        let dir = root.join(format!("clone-{i}"));
        copy_image_fixture(&source, &dir);
        // An image sealed by an older release may still contain the template's credential.
        fs::write(dir.join("data").join(identity::IDENTITY_FILE), &foreign).unwrap();
        let registry = image_registry(&format!("clone-{i}"));
        let binding = DeviceBinding::new(&dir, &registry);
        let (db, files) = inventory(&dir);
        // The service captures before enrolment when it owns first boot.
        let captured_by_service = if i == 0 {
            Some(subsystem::capture_template(&binding, files.as_ref()).unwrap())
        } else {
            None
        };
        let store = store(&dir, &registry);
        assert!(store.load().unwrap().is_none());
        let (identity, store) = load_or_enrol_with_store(
            &config_at(&dir),
            store,
            facts.clone(),
            now(),
            &key_provider::SoftwareKeyProvider,
        )
        .await
        .unwrap();
        assert!(devices.insert(identity.device));
        assert!(!dir.join(image::SEAL_FILE).exists());

        // Recover the interval after saving the new key and before removing the seal.
        fs::copy(source.join(image::SEAL_FILE), dir.join(image::SEAL_FILE)).unwrap();
        let (restarted, recovered) = load_or_enrol_with_store(
            &config_at(&dir),
            store,
            facts.clone(),
            now(),
            &key_provider::SoftwareKeyProvider,
        )
        .await
        .unwrap();
        assert_eq!(restarted.device, identity.device);
        assert!(!dir.join(image::SEAL_FILE).exists());
        let mut ctx = context(&restarted, recovered, &config_at(&dir), None, None, now()).unwrap();
        let inherited = cache_for(&dir.join("data"), Arc::clone(&ctx.trust), group);
        let active = inherited.current();
        assert_eq!(active.bundle_sha256(), Some(hash));
        assert_eq!(active.policy_version(), 12);
        use palisade_policy::decision::Outcome;
        assert_eq!(
            crate::policy_cache::tests::decide(&active, 'a').0,
            Outcome::Allowed
        );
        assert_eq!(
            crate::policy_cache::tests::decide(&active, 'f').0,
            Outcome::Blocked
        );
        ctx.cache = Some(inherited);
        // Standalone --enrol finishes before the other services start.
        let captured =
            captured_by_service.or_else(|| subsystem::capture_template(&binding, files.as_ref()));
        assert!(captured.is_some());
        {
            let mut db = db.lock().unwrap();
            db.remove(&file_key(799)).unwrap();
            let mut changed = db.get(&file_key(i)).unwrap().unwrap();
            changed.identity.as_mut().unwrap().sha256 =
                Some(Sha256Hex::from_bytes([0xff; 32]).to_string());
            db.put(changed).unwrap();
            db.set_cursor(
                1,
                JournalCursor {
                    journal_id: 1,
                    next_usn: 802,
                },
            )
            .unwrap();
        }
        ctx.inventory = Some(
            InventorySync::new(files)
                .with_initial_generation(generation())
                .with_captured_template(captured),
        );
        let before = env.server.state.lock().unwrap().inventory_body_bytes;
        assert!(matches!(ctx.round(now()).await, checkin::Round::Ok { .. }));
        let state = env.server.state.lock().unwrap();
        assert!(binding.pending_template_inventory().is_none());
        assert_eq!(state.check_ins.len(), i + 2);
        assert_eq!(state.check_ins.last().unwrap().policy_version, Some(12));
        let delta = &state.inventory_deltas[i];
        assert_eq!(delta.entries.len(), 2);
        assert_eq!(delta.seq, 2);
        let sent = state.inventory_body_bytes - before;
        eprintln!("clone {i}: {sent} inventory body bytes, template {template_bytes}");
        assert!(
            sent * 100 < template_bytes,
            "clone {i} sent {sent} vs {template_bytes} template bytes"
        );
    }
    let state = env.server.state.lock().unwrap();
    assert_eq!(state.enrolments, 6);
    assert_eq!(
        state.clone_reports,
        vec![palisade_proto::comms::ImageOrigin::Template(original.device); 5]
    );
    let keys: BTreeSet<_> = state.devices.values().map(|(_, key, _)| *key).collect();
    assert_eq!(keys.len(), 6);
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

/// What an enrolled device finds in its policy cache when it starts names
/// the device, so it is delivered instead of being retired as unowned.
#[cfg(not(windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_findings_at_startup_belong_to_the_enrolled_device() {
    use crate::pipeline::core::EventOwner;

    let env = start("ABCDEFGHJKMN").await;
    let root = data_dir("startup-findings");
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let boot = || {
        let uploader = events::LiveEventUploader::new();
        let (intake, outlet) = crate::pipeline::intake::channel(16, 16);
        let sink = crate::pipeline::intake::PolicySink::new(
            intake.with_uploader(Arc::new(uploader.clone())),
            Box::new(crate::pipeline::subsystem::ClockAdapter(
                crate::platform::SystemClock,
            )),
        );
        let machine = machine.clone();
        let service = subsystem::CommsSubsystem::new(
            CommsConfig {
                data_dir: root.clone(),
                enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
                ..CommsConfig::default()
            },
            Box::new(move || Ok(Box::new(machine.clone()))),
            Arc::new(crate::platform::SystemClock),
            "desktop".into(),
        )
        .with_enrolling_cache(Arc::new(PolicyCache::unenrolled(
            Default::default(),
            Arc::new(sink),
        )))
        .with_event_uploader(uploader);
        (service, outlet)
    };
    let (first, _outlet) = boot();
    let ctx = first.start().await.unwrap();
    let owner = EventOwner {
        tenant: ctx.tenant_id.unwrap(),
        device: ctx.device_id.unwrap(),
    };
    drop(ctx);

    std::fs::write(root.join("policy").join("active"), b"damaged").unwrap();
    let (restarted, outlet) = boot();
    restarted.start().await.unwrap();
    let mut found = Vec::new();
    while let Some(event) = outlet.recv(std::time::Duration::ZERO) {
        found.push((event.event_type.as_str(), EventOwner::of(&event)));
    }
    assert!(!found.is_empty());
    assert!(found.iter().all(|(_, of)| *of == owner), "{found:?}");
    std::fs::remove_dir_all(root).unwrap();
}

// Exercise the installed cache setup with independent portable machine keys.
// Windows' real setup also writes the machine-wide policy-record registry mirror.
// Its portability must be measured in separate generalised guests.
#[cfg(not(windows))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_image_seeds_five_machine_owned_caches_before_checkin() {
    use crate::image::{self, DeviceBinding};
    use crate::policy_cache::{BoundedSink, tests::decide};
    use palisade_policy::decision::Outcome;
    use palisade_proto::policy_bundle::select::Load;
    use std::{collections::BTreeSet, fs};

    let env = start("ABCDEFGHJKMN").await;
    let root = data_dir("protected-clone");
    let config = |dir: &std::path::Path| CommsConfig {
        data_dir: dir.join("data"),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        ..CommsConfig::default()
    };
    let cache = || {
        Arc::new(PolicyCache::unenrolled(
            Default::default(),
            Arc::new(BoundedSink::default()),
        ))
    };
    let service = |config, machine: Machine, cache| {
        subsystem::CommsSubsystem::new(
            config,
            Box::new(move || Ok(Box::new(machine.clone()))),
            Arc::new(crate::platform::SystemClock),
            "desktop".into(),
        )
        .with_enrolling_cache(cache)
    };
    let original = root.join("template");
    let data = original.join("data");
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let template_service = service(config(&original), machine.clone(), cache());
    let ctx = template_service.start().await.unwrap();
    let identity = IdentityStore::new(&data, Box::new(machine.clone()))
        .load()
        .unwrap()
        .unwrap();
    let (hash, envelope) = policy_envelope_for(
        &env.server.pki,
        12,
        palisade_policy::bundle::TargetScope::Group(identity.group),
        |_| {},
    );
    let template_cache = ctx.cache.unwrap();
    template_cache.activate(&envelope, now()).unwrap();
    assert_eq!(decide(&template_cache.current(), 'a').0, Outcome::Allowed);
    assert_eq!(decide(&template_cache.current(), 'f').0, Outcome::Blocked);
    image::seal_with_template(
        &image_registry("template"),
        &original,
        &data,
        Some(identity.device),
    )
    .unwrap();

    assert!(!data.join(identity::IDENTITY_FILE).exists());
    let mut devices = BTreeSet::from([identity.device]);
    let mut protector_probes = Vec::<Vec<u8>>::new();
    let (new_hash, new_envelope) = policy_envelope_for(
        &env.server.pki,
        13,
        palisade_policy::bundle::TargetScope::Group(identity.group),
        |_| {},
    );
    let other_group = uuid(DEVICE);
    let (other_hash, other_envelope) = policy_envelope_for(
        &env.server.pki,
        12,
        palisade_policy::bundle::TargetScope::Group(other_group),
        |doc| {
            use palisade_policy::test_util::{RuleBuilder, hash};
            doc.rule_sets[0].rules = vec![RuleBuilder::allow(1, hash('b')).build()];
        },
    );
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Case {
        Image,
        Encrypted,
        Superseded,
        StaleDownload,
        WrongGroup,
        Missing,
        WrongDigest,
        Reassigned,
    }
    use Case::*;
    let cases = [
        Image,
        Image,
        Image,
        Image,
        Encrypted,
        Superseded,
        StaleDownload,
        WrongGroup,
        Missing,
        WrongDigest,
        Reassigned,
    ];
    for (i, case) in cases.into_iter().enumerate() {
        let issued_group = if case == Reassigned {
            other_group
        } else {
            identity.group
        };
        {
            let mut server = env.server.state.lock().unwrap();
            server.enrol_group = Some(issued_group);
            server.policy = match case {
                Image | Encrypted => Some((12, hash, envelope.clone())),
                Superseded => Some((13, new_hash, new_envelope.clone())),
                StaleDownload => Some((13, new_hash, envelope.clone())),
                WrongGroup | Reassigned => Some((12, other_hash, other_envelope.clone())),
                Missing => None,
                WrongDigest => Some((12, new_hash, envelope.clone())),
            };
        }
        let name = format!("clone-{i}-{case:?}");
        let child = root.join(&name);
        let child_config = config(&child);
        copy_image_fixture(&original, &child);
        if case == Encrypted {
            // The captured level-2 cache can only open on the template.
            crate::policy_cache::PolicyStore::for_enrolment(
                &child_config.data_dir.join("policy"),
                true,
                Box::new(machine.clone()),
            )
            .unwrap();
        }
        let prior_gets = env.server.state.lock().unwrap().policy_fetches;
        let child_machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
        // Each simulated machine has its own protection boundary.
        for probe in &protector_probes {
            assert!(child_machine.unprotect(probe, b"clone-test").is_err());
        }
        protector_probes.push(child_machine.protect(b"probe", b"clone-test").unwrap());
        let enrol_child = || {
            load_or_enrol_with_store(
                &child_config,
                IdentityStore::new(&child_config.data_dir, Box::new(child_machine.clone()))
                    .with_binding(DeviceBinding::new(&child, &image_registry(&name))),
                device_facts(&name).unwrap(),
                now(),
                &key_provider::SoftwareKeyProvider,
            )
        };
        let (enrolled, _) = if i == 0 {
            let (cli, service) = tokio::join!(enrol_child(), enrol_child());
            let cli = cli.unwrap();
            assert_eq!(cli.0.device, service.unwrap().0.device);
            cli
        } else {
            enrol_child().await.unwrap()
        };
        let gets = env.server.state.lock().unwrap().policy_fetches - prior_gets;
        assert_eq!(gets, usize::from(!matches!(case, Image | Missing)));
        assert!(devices.insert(enrolled.device));
        assert_eq!(
            (enrolled.tenant, enrolled.group),
            (identity.tenant, issued_group)
        );
        let retained_key = child_config
            .data_dir
            .join(crate::tamper::keys::RECORD_KEY_FILE);
        let inherited = fs::read(&retained_key).unwrap();
        let key_error =
            crate::tamper::keys::record_key(&child_config.data_dir, &child_machine).unwrap_err();
        assert_eq!(key_error.kind(), std::io::ErrorKind::InvalidData);

        let inspect = || {
            crate::admin::open_configured_policy_cache_with_protector(
                Some(&child_config.data_dir),
                now(),
                &Default::default(),
                &|| Ok(Box::new(child_machine.clone())),
            )
            .unwrap()
        };
        // A second process can decide immediately after standalone enrolment.
        let offline = inspect();
        let service_cache = cache();
        subsystem::CommsSubsystem::hold_registered_clone(
            &service_cache,
            &DeviceBinding::new(&child, &image_registry(&name)),
            Default::default(),
        );
        assert_eq!(service_cache.load_startup(now()).load, Load::Emergency);
        let prior_reports = env.server.state.lock().unwrap().check_ins.len();
        let service = service(
            child_config.clone(),
            child_machine.clone(),
            service_cache.clone(),
        );
        let mut ctx = service.start().await.unwrap();
        for policies in [&offline, service_cache.as_ref()] {
            let active = policies.current();
            match case {
                Image | Encrypted | Superseded => {
                    assert_eq!(
                        active.bundle_sha256(),
                        Some(if case == Superseded { new_hash } else { hash })
                    );
                    assert_eq!(decide(&active, 'a').0, Outcome::Allowed);
                    assert_eq!(decide(&active, 'f').0, Outcome::Blocked);
                }
                Reassigned => {
                    assert_eq!(active.bundle_sha256(), Some(other_hash));
                    assert_eq!(decide(&active, 'b').0, Outcome::Allowed);
                    assert_eq!(decide(&active, 'a').0, Outcome::Blocked);
                }
                _ => {
                    assert_eq!(active.load(), Load::Emergency);
                    assert_eq!(decide(&active, 'a').0, Outcome::Blocked);
                }
            }
        }
        assert_eq!(
            env.server.state.lock().unwrap().check_ins.len(),
            prior_reports
        );
        if matches!(case, Image | Encrypted) {
            assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
            {
                let server = env.server.state.lock().unwrap();
                assert_eq!(server.check_ins.len(), prior_reports + 1);
                assert_eq!(server.check_ins.last().unwrap().bundle_hash, Some(hash));
            }
            // Activating a newer version survives restart. Neither the saved
            // enrolment response nor the still-present template resets the floor.
            offline.activate(&new_envelope, now()).unwrap();
            let restarted = inspect();
            assert_eq!(restarted.current().policy_version(), 13);
            assert!(restarted.activate(&envelope, now()).is_err());
            let owner = identity::clone_cache_dir(&child_config.data_dir, enrolled.device);
            let record_key = fs::read(owner.join(crate::tamper::keys::RECORD_KEY_FILE)).unwrap();
            assert!(
                child_machine
                    .unprotect(&record_key, crate::tamper::keys::RECORD_KEY_PURPOSE)
                    .is_ok()
            );
            assert!(record_key != inherited);
            let ciphertext = fs::read(owner.join("policy/active")).unwrap();
            assert!(ciphertext.starts_with(b"PLCE"));
            if case == Encrypted {
                fs::remove_file(owner.join(crate::tamper::keys::RECORD_KEY_FILE)).unwrap();
                assert!(service.start().await.is_err());
                assert!(!owner.join(crate::tamper::keys::RECORD_KEY_FILE).exists());
            }
        }
        if case == StaleDownload {
            assert!(offline.activate(&envelope, now()).is_err());
        }
        assert!(fs::read(retained_key).unwrap() == inherited);
        if case == WrongDigest {
            assert!(offline.activate(&envelope, now()).is_err());
            env.server.state.lock().unwrap().policy = Some((13, new_hash, new_envelope.clone()));
            assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
            assert_eq!(service_cache.current().bundle_sha256(), Some(new_hash));
        }
    }
    let state = env.server.state.lock().unwrap();
    assert_eq!(state.enrolments, u32::try_from(cases.len()).unwrap() + 1);
    let public_keys: BTreeSet<_> = state.devices.values().map(|(_, key, _)| *key).collect();
    assert_eq!(public_keys.len(), cases.len() + 1);
    drop(state);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_pin_or_code_never_enrols() {
    let env = start("ABCDEFGHJKMN").await;
    let facts = device_facts("ws-01").unwrap();

    // Another CA's pin: the handshake fails as a pin mismatch, before the
    // code is sent.
    let wrong = enrol_config(&env, "ABCDEFGHJKMN", Sha256Hex::from_bytes([7; 32]));
    assert!(matches!(
        enrol::enrol(&wrong, facts.clone(), now()).await,
        Err(EnrolError::PinMismatch)
    ));
    assert_eq!(env.server.state.lock().unwrap().enrolments, 0);

    // The right pin, a wrong code: refused, and not worth retrying.
    let bad = enrol_config(&env, "ZZZZZZZZZZZZ", env.server.pki.pin());
    assert!(matches!(
        enrol::enrol(&bad, facts.clone(), now()).await,
        Err(EnrolError::Refused(ErrorCode::CodeRejected))
    ));

    // Not enrolled, and no code configured.
    let config = CommsConfig {
        data_dir: data_dir("none"),
        enrol: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    assert!(matches!(
        load_or_enrol(
            &config,
            Box::new(MemoryProtector::new().unwrap()),
            facts,
            now()
        )
        .await,
        Err(StartError::NotEnrolled)
    ));
}

/// A `CONNECT` proxy that tunnels to `target`, after checking the request.
async fn proxy(target: SocketAddr, seen: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if client.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unavailable_direct_endpoint_fails_over_to_the_relay_and_returns() {
    use palisade_policy::model::{CommsEndpoint, EndpointMode};
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("relay-failback");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let target: SocketAddr = ([127, 0, 0, 1], ctx.client.endpoint().port).into();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let relay = proxy(target, seen.clone()).await;
    // The direct route accepts TCP but cannot finish TLS until recovery.
    // Keep the port reserved throughout the test.
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ctx.client.configure_routes(&[
        CommsEndpoint {
            url: format!("https://localhost:{}", direct.local_addr().unwrap().port()),
            priority: 0,
            mode: EndpointMode::Failover,
        },
        CommsEndpoint {
            url: format!("http://localhost:{}", relay.port()),
            priority: 1,
            mode: EndpointMode::Failover,
        },
    ]);
    let first = ctx
        .client
        .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
        .await
        .unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(seen.lock().unwrap().len(), 1);
    tokio::spawn(serve(direct, env.agent_tls.clone(), env.server.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(5050)).await;
    let second = ctx
        .client
        .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
        .await
        .unwrap();
    assert_eq!(second.status, 200);
    assert_eq!(seen.lock().unwrap().len(), 1);
    // Every connection observes the verified trust set shared with policy,
    // including removal of a pin that the previous connection accepted.
    let previous = ctx.trust.load_full();
    ctx.trust.store(Arc::new(
        TrustSet::new(99, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    assert!(matches!(
        ctx.client
            .clone()
            .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
            .await,
        Err(transport::TransportError::PinMismatch)
    ));
    ctx.trust.store(previous);
    assert_eq!(
        ctx.client
            .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
            .await
            .unwrap()
            .status,
        200
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolment_works_through_a_connect_proxy_with_tls_end_to_end() {
    let env = start("ABCDEFGHJKMN").await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let proxy_addr = proxy(env.enrol_addr, seen.clone()).await;
    let mut config = enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin());
    let mut p = Proxy::parse(&format!("http://127.0.0.1:{}", proxy_addr.port())).unwrap();
    p.authorization = Some("Basic dXNlcjpwdw==".to_owned());
    config.proxy = Some(p);
    let (identity, _) = enrol::enrol(&config, device_facts("ws-01").unwrap(), now())
        .await
        .unwrap();
    assert_eq!(identity.device, HostId(uuid(DEVICE)));
    let seen = seen.lock().unwrap();
    assert!(seen[0].starts_with(&format!(
        "CONNECT localhost:{} HTTP/1.1\r\n",
        env.enrol_addr.port()
    )));
    assert!(seen[0].contains("Proxy-Authorization: Basic dXNlcjpwdw==\r\n"));
    // The proxy saw only the tunnel request: the code went inside TLS.
    assert!(!seen[0].contains("ABCDEFGHJKMN"));
}

#[test]
fn a_tampered_reply_is_refused_before_anything_is_stored() {
    // The check runs on the parsed reply; build one by hand.
    let pki = Pki::new();
    let (key, _) = LeafKey::generate().unwrap();
    let (other, _) = LeafKey::generate().unwrap();
    let cert = LeafCertificate::device(
        &pki.signer,
        &pki.issuing,
        other.public_key(),
        HostId(uuid(DEVICE)),
        TenantId(uuid(TENANT)),
        window(0, 30),
    )
    .unwrap();
    let reply = |chain: Vec<Vec<u8>>, root: Vec<u8>| EnrolResponse {
        policy_head: None,
        device_id: HostId(uuid(DEVICE)),
        tenant_id: TenantId(uuid(TENANT)),
        group_id: uuid(GROUP),
        chain: BoundedVec::new(chain.into_iter().map(|c| Base64::new(c).unwrap()).collect())
            .unwrap(),
        root_key: Base64::new(root).unwrap(),
        trust_set: Base64::new(pki.trust_sets[0].clone()).unwrap(),
        checkin_url: None,
        daily_code_secret: None,
    };
    let server = Endpoint::parse("https://localhost:1").unwrap();
    // A certificate for another key.
    let r = reply(
        vec![cert.der().to_vec()],
        pki.root.public_key().spki_der().to_vec(),
    );
    let err = enrol::check_reply(r, key, &pki.pin(), &server, now()).unwrap_err();
    assert!(err.to_string().contains("this device's key"), "{err}");
    // A root key that is not the pinned one.
    let (key, _) = LeafKey::generate().unwrap();
    let r = reply(
        vec![cert.der().to_vec()],
        other.public_key().spki_der().to_vec(),
    );
    let err = enrol::check_reply(r, key, &pki.pin(), &server, now()).unwrap_err();
    assert!(err.to_string().contains("CA pin"), "{err}");
}

#[test]
fn the_install_time_settings_parse_strictly() {
    let dir = std::env::temp_dir();
    let path = dir.to_str().unwrap();
    let pin = format!("sha256/{}", "ab".repeat(32));
    let env = |pairs: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k: &str| map.get(k).cloned()
    };
    assert!(config_from_env(env(&[])).unwrap().is_none());
    let c = config_from_env(env(&[
        ("PALISADE_SERVER", "https://palisade.example:8443"),
        ("PALISADE_CA_PIN", &pin),
        ("PALISADE_REGCODE", "ABCD-EFGH-JKMN"),
        ("PALISADE_PROXY", "http://proxy:3128"),
        ("NO_PROXY", ".corp,localhost"),
        ("PALISADE_DATA_DIR", path),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(c.data_dir, dir);
    assert_eq!(c.no_proxy, vec![".corp".to_owned(), "localhost".to_owned()]);
    assert!(c.proxy.is_some());
    assert_eq!(c.enrol.unwrap().server.port, 8443);
    // Enrolled devices need no code. The data directory is set: without it
    // the default comes from `ProgramData`, which this fake environment
    // does not have, so the case would fail on Windows.
    let c = config_from_env(env(&[
        ("PALISADE_SERVER", "https://p"),
        ("PALISADE_CA_PIN", &pin),
        ("PALISADE_DATA_DIR", path),
    ]))
    .unwrap()
    .unwrap();
    assert!(c.enrol.is_none());
    for bad in [
        vec![("PALISADE_SERVER", "https://p")],
        vec![
            ("PALISADE_SERVER", "http://p"),
            ("PALISADE_CA_PIN", pin.as_str()),
        ],
        vec![
            ("PALISADE_SERVER", "https://p"),
            ("PALISADE_CA_PIN", "sha256/xx"),
        ],
        vec![
            ("PALISADE_SERVER", "https://p"),
            ("PALISADE_CA_PIN", pin.as_str()),
            ("PALISADE_PROXY", "socks://p:1"),
        ],
    ] {
        assert!(config_from_env(env(&bad)).is_err(), "{bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_resumes_the_same_pinned_device_after_service_replacement() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("service-upgrade");
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let provision = |k: &str| match k {
        "PALISADE_DATA_DIR" => Some(dir.to_str().unwrap().to_owned()),
        "PALISADE_PROXY" => Some("http://proxy.invalid:3128".to_owned()),
        "NO_PROXY" => Some("localhost".to_owned()),
        "PALISADE_CRYPTO_PROFILE" => Some("default".to_owned()),
        "PALISADE_TRANSPORT_TRUST" => Some("pinned".to_owned()),
        "PALISADE_REQUIRE_HARDWARE_KEY" => Some("false".to_owned()),
        _ => None,
    };
    let saved = |k: &str| Ok(provision(k));
    let resume = || {
        host_config(
            &crate::config::AgentConfig {
                crypto: crate::config::CryptoConfig {
                    profile: tls::CryptoProfile::AsdStrict,
                },
                transport: crate::config::TransportConfig {
                    trust: tls::TrustMode::PinnedPlusOs,
                },
                ..Default::default()
            },
            &|_| None,
            &saved,
        )
    };
    assert!(resume().unwrap().is_none());
    let initial = host_config(
        &Default::default(),
        &|k| match k {
            "PALISADE_SERVER" => Some(format!("https://localhost:{}", env.enrol_addr.port())),
            "PALISADE_CA_PIN" => Some(format!("sha256/{}", env.server.pki.pin())),
            "PALISADE_REGCODE" => Some(env.server.code.to_owned()),
            _ => provision(k),
        },
        &|_| Ok(None),
    )
    .unwrap()
    .unwrap();
    let mut before = boot(&initial, &machine).await;
    assert!(matches!(before.round(now()).await, Round::Ok { .. }));

    let resumed = resume().unwrap().unwrap();
    assert_eq!(resumed.data_dir, dir);
    assert_eq!(resumed.crypto_profile, initial.crypto_profile);
    assert_eq!(resumed.trust_mode, initial.trust_mode);
    assert!(resumed.enrol.is_none());
    assert_eq!(resumed.proxy, initial.proxy);
    assert_eq!(resumed.no_proxy, initial.no_proxy);
    let mut after = boot(&resumed, &machine).await;
    assert_eq!(before.device_id, after.device_id);
    assert_eq!(before.tenant_id, after.tenant_id);
    assert_eq!(before.client.endpoint(), after.client.endpoint());
    assert!(matches!(after.round(now()).await, Round::Ok { .. }));

    let other = Pki::new();
    env.agent_tls
        .store(tls_config(&other, Some(&env.server.pki.issuing)));
    let mut restarted = boot(&resumed, &machine).await;
    assert!(matches!(restarted.round(now()).await,
        Round::Retry { reason, .. } if reason.contains(tls::PIN_MISMATCH)));
    assert_eq!(env.server.state.lock().unwrap().enrolments, 1);
    assert!(
        host_config(
            &crate::config::AgentConfig {
                offline: true,
                ..Default::default()
            },
            &|_| panic!("offline environment read"),
            &|_| panic!("offline registry read"),
        )
        .unwrap()
        .is_none()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn service_store_locator_survives_replacement_and_refuses_invalid_state() {
    use palisade_core::{
        platform::{Hive, RegistryValue},
        test_util::MockRegistry,
    };

    let hklm = Hive::LocalMachine;
    let service = r"SYSTEM\CurrentControlSet\Services\PalisadeAgent";
    let name = "PALISADE_DATA_DIR";
    let mut registry = MockRegistry::new();
    assert_eq!(read_installed_transport(&registry, name).unwrap(), None);
    registry.set_value(
        hklm,
        crate::bootstrap::SETTINGS_KEY,
        name,
        RegistryValue::String("saved".into()),
    );
    assert_eq!(
        read_installed_transport(&registry, name)
            .unwrap()
            .as_deref(),
        Some("saved")
    );
    registry.set_value(
        hklm,
        service,
        "Environment",
        RegistryValue::MultiString(vec![
            "palisade_data_dir=live".into(),
            "PALISADE_REGCODE=unused".into(),
        ]),
    );
    assert_eq!(
        read_installed_transport(&registry, name)
            .unwrap()
            .as_deref(),
        Some("live")
    );
    registry.set_value(
        hklm,
        service,
        "Environment",
        RegistryValue::String("invalid".into()),
    );
    assert!(read_installed_transport(&registry, name).is_err());
    assert!(resolve_data_dir(Some(String::new()), &|_| None).is_err());
    assert_eq!(
        resolve_data_dir(Some("relative".into()), &|_| None).is_err(),
        cfg!(windows)
    );
}

#[test]
fn current_environment_overrides_migrated_values_per_setting() {
    let path = std::env::temp_dir();
    let config = crate::config::AgentConfig {
        crypto: crate::config::CryptoConfig {
            profile: tls::CryptoProfile::AsdStrict,
        },
        ..Default::default()
    };
    let live = |name: &str| match name {
        "PALISADE_SERVER" => Some("https://example.test".into()),
        "PALISADE_CA_PIN" => Some(format!("sha256/{}", "ab".repeat(32))),
        "PALISADE_DATA_DIR" => Some(path.to_string_lossy().into_owned()),
        "no_proxy" => Some(".local".into()),
        "PALISADE_TRANSPORT_TRUST" => Some("pinned".into()),
        _ => None,
    };
    let saved = |name: &str| match name {
        "PALISADE_PROXY" => Ok(Some("http://proxy.test:3128".into())),
        "PALISADE_REQUIRE_HARDWARE_KEY" => Ok(Some("true".into())),
        "PALISADE_CRYPTO_PROFILE" => Ok(None),
        _ => panic!("unexpected registry lookup for {name}"),
    };
    let c = host_config(&config, &live, &saved).unwrap().unwrap();
    assert_eq!(c.data_dir, path);
    assert_eq!(c.no_proxy, [".local"]);
    assert_eq!(c.proxy.unwrap().host, "proxy.test");
    assert_eq!(c.crypto_profile, tls::CryptoProfile::AsdStrict);
    assert_eq!(c.trust_mode, tls::TrustMode::Pinned);
    assert!(c.require_hardware_key);
    assert!(c.enrol.is_none());
    let invalid = |name: &str| match name {
        "PALISADE_PROXY" => Ok(Some("http://user:private@proxy.test:3128".into())),
        _ => saved(name),
    };
    let error = host_config(&config, &live, &invalid).unwrap_err();
    assert!(!error.contains("private"));
}

#[tokio::test]
async fn resuming_preserves_failed_provisioning_and_identity_errors() {
    let dir = data_dir("resume-errors");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(identity::IDENTITY_FILE), b"damaged fixture").unwrap();
    let resolve = |name: &str, value: &str| {
        host_config(
            &Default::default(),
            &|k| match k {
                "PALISADE_DATA_DIR" => Some(dir.to_str().unwrap().to_owned()),
                _ if k == name => Some(value.to_owned()),
                _ => None,
            },
            &|_| Ok(None),
        )
    };
    assert!(
        resolve("PALISADE_SERVER", "https://example.invalid")
            .unwrap_err()
            .contains("PALISADE_CA_PIN")
    );
    let error = resolve("PALISADE_SERVER", "https://fixture:secret@invalid/").unwrap_err();
    assert!(error.contains("PALISADE_SERVER") && !error.contains("secret"));
    for (name, value) in [
        ("PALISADE_PROXY", "http://fixture:secret@proxy.invalid:80"),
        ("PALISADE_TRANSPORT_TRUST", "secret"),
        ("PALISADE_CRYPTO_PROFILE", "secret"),
        ("PALISADE_REQUIRE_HARDWARE_KEY", "secret"),
    ] {
        assert!(!resolve(name, value).unwrap_err().contains("secret"));
    }

    let config = resolve("PALISADE_REGCODE", "unused-fixture")
        .unwrap()
        .unwrap();
    assert!(config.enrol.is_none());
    let error = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("test").unwrap(),
        now(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, StartError::Identity(_)));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_subsystem_enrols_checks_in_and_stops_cleanly() {
    use crate::subsystem::{Health, Subsystem as _};
    use subsystem::CommsSubsystem;
    let env = start("ABCDEFGHJKMN").await;
    let config = CommsConfig {
        data_dir: data_dir("subsystem"),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let protector: subsystem::ProtectorFactory = Box::new(|| {
        MemoryProtector::new().map(|p| Box::new(p) as Box<dyn crate::policy_cache::Protector>)
    });
    let live = events::LiveEventUploader::new();
    let pipeline = Arc::new(crate::pipeline::subsystem::EventPipeline::new(
        crate::platform::SystemClock,
        None,
        Arc::new(live.clone()),
    ));
    let intake = pipeline.intake();
    assert!(intake.offer(audit_event()));
    let (pipeline_ctx, stop_pipeline) = crate::subsystem::test_context("event-pipeline");
    let worker = tokio::spawn(Arc::clone(&pipeline).run(pipeline_ctx));
    let sub = Arc::new(
        CommsSubsystem::new(
            config,
            protector,
            Arc::new(crate::platform::SystemClock),
            "ws-01".to_owned(),
        )
        .with_event_uploader(live),
    );
    assert!(matches!(sub.health(), Health::Degraded(_)));
    let (ctx, stop) = crate::subsystem::test_context("comms");
    let task = tokio::spawn(Arc::clone(&sub).run(ctx));
    // Enrolment (key generation, TLS, first check-in) can take well over two
    // seconds on slow runners such as windows-11-arm, so wait on a deadline
    // rather than a fixed iteration count.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while sub.health() != Health::Healthy && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(sub.health(), Health::Healthy);
    assert!(intake.offer(audit_event()));
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while env.server.state.lock().unwrap().batches.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    // The event from before enrolment names no device. Every new installation
    // has some, so they are left out without a fault.
    assert_eq!(pipeline.health(), Health::Healthy);
    {
        use palisade_proto::comms::ingest::{Item, read_batch};
        let state = env.server.state.lock().unwrap();
        assert_eq!(state.enrolments, 1);
        assert_eq!(state.batches.len(), 1);
        let items = read_batch(&state.batches[0]).unwrap();
        let [Item::Event(event)] = items.as_slice() else {
            panic!("expected one enrolled audit event");
        };
        assert_eq!(event.seq, 1);
        assert_eq!(event.tenant_id, TenantId(uuid(TENANT)));
        assert!(state.devices.contains_key(&event.host.id));
        assert!(event.prev_hash.is_some());
    }
    stop_pipeline();
    worker.await.unwrap().unwrap();
    stop();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_code_leaves_the_subsystem_unhealthy_without_retrying() {
    use crate::subsystem::{Health, Subsystem as _};
    use subsystem::CommsSubsystem;
    let env = start("ABCDEFGHJKMN").await;
    let config = CommsConfig {
        data_dir: data_dir("refused"),
        enrol: Some(enrol_config(&env, "ZZZZZZZZZZZZ", env.server.pki.pin())),
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let sub = Arc::new(CommsSubsystem::new(
        config,
        Box::new(|| {
            MemoryProtector::new().map(|p| Box::new(p) as Box<dyn crate::policy_cache::Protector>)
        }),
        Arc::new(crate::platform::SystemClock),
        "ws-01".to_owned(),
    ));
    let (ctx, stop) = crate::subsystem::test_context("comms");
    let task = tokio::spawn(Arc::clone(&sub).run(ctx));
    for _ in 0..200 {
        if matches!(sub.health(), Health::Unhealthy(_)) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        matches!(sub.health(), Health::Unhealthy(_)),
        "{:?}",
        sub.health()
    );
    stop();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_are_uploaded_over_mtls_and_resent_until_acknowledged() {
    use super::events::{Delivered, EventUploader, UploadError, deliver_all};
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("events");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let uploader = EventUploader::new(ctx.client.clone());
    let mut chain = crate::pipeline::chain::Chainer::default();
    let events: Vec<(u64, Vec<u8>)> = (0..5)
        .map(|seq| {
            let mut e = audit_event();
            e.tenant_id = identity.tenant;
            e.host.id = identity.device;
            (seq, chain.stamp(e).unwrap().canonical)
        })
        .collect();

    // One call: the stand-in acknowledges the whole batch.
    let one: Vec<&[u8]> = events.iter().map(|(_, e)| e.as_slice()).collect();
    assert!(matches!(
        uploader.send(&one).await.unwrap(),
        Delivered::UpTo { seq: 4, .. }
    ));

    // Partly acknowledged, then throttled: the rest is sent again.
    env.server.state.lock().unwrap().event_replies.extend([
        (
            200,
            r#"{"acked_seq":1,"stored":2,"duplicates":0}"#.to_owned(),
        ),
        (429, String::new()),
    ]);
    let report = deliver_all(&uploader, &events, 5).await.unwrap();
    assert_eq!(report.batches, 3);
    assert_eq!(report.stored, 2 + 3);
    let batches = env.server.state.lock().unwrap().batches.clone();
    let last =
        palisade_proto::comms::ingest::write_batch(events[2..].iter().map(|(_, e)| e.as_slice()));
    assert_eq!(batches.last().unwrap(), &last);

    // A server that acknowledges nothing is given up on.
    env.server
        .state
        .lock()
        .unwrap()
        .event_replies
        .extend(std::iter::repeat_n(
            (200, r#"{"stored":0,"duplicates":0}"#.to_owned()),
            2,
        ));
    assert!(matches!(
        deliver_all(&uploader, &events, 2).await,
        Err(UploadError::Stalled)
    ));

    // A revoked device is refused at once.
    env.server
        .state
        .lock()
        .unwrap()
        .devices
        .values_mut()
        .for_each(|d| d.2 = true);
    assert!(matches!(
        deliver_all(&uploader, &events, 5).await,
        Err(UploadError::Refused(403))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_summary_negotiation_and_downgrade_replay_the_original_spool_bytes() {
    use crate::pipeline::{
        core::{Identity, Pipeline},
        segment::Class,
        spool::{SegmentSpool, SpoolLimits},
        storage::MemoryStorage,
        testing,
        upload::{Ack, Batch, Uploader},
    };
    use palisade_proto::comms::ingest;
    use palisade_proto::events::Outcome;
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("summary-format");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        ..CommsConfig::default()
    };
    let mut ctx = boot(&config, &Machine(Arc::new(MemoryProtector::new().unwrap()))).await;
    let owner = ctx.client.event_owner.unwrap();
    let mut identity = Identity::unenrolled();
    identity.tenant = owner.tenant;
    identity.host.id = owner.device;
    let (spool, rec) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    let mut pipe = Pipeline::new(identity, Default::default(), Box::new(spool), &rec, [1; 4]);
    for path in ["a.exe", "b.exe", "c.exe"] {
        pipe.submit(testing::exec(Outcome::Allowed, 0, path), 0);
    }
    pipe.tick(testing::at(300), 300_000_000);
    let batch = Batch {
        class: Class::Summary,
        events: pipe
            .spool_mut()
            .pending(Class::Summary, None, 10, usize::MAX)
            .unwrap(),
    };
    assert_eq!(batch.events.len(), 3);
    let clear = ingest::write_batch(batch.events.iter().map(|r| r.payload.as_slice()));
    let live = events::LiveEventUploader::new();
    live.attach(ctx.client.clone(), tokio::runtime::Handle::current());
    let upload = || {
        let (live, batch) = (live.clone(), batch.clone());
        tokio::task::spawn_blocking(move || assert_eq!(live.upload(&batch).unwrap(), Ack::UpTo(2)))
    };
    upload().await.unwrap();
    env.server.state.lock().unwrap().summary_chain = true;
    ctx.round(now()).await;
    upload().await.unwrap();
    // Fail over after negotiation to a peer that only accepts canonical batches.
    env.server
        .state
        .lock()
        .unwrap()
        .event_replies
        .push_back((400, String::new()));
    upload().await.unwrap();
    upload().await.unwrap();
    let received = env.server.state.lock().unwrap().batches.clone();
    assert_eq!(received.len(), 5);
    assert_eq!(received[0], clear);
    assert_eq!(ingest::summary_chain::expand(&received[1]).unwrap(), clear);
    assert_eq!(received[2], received[1]);
    assert_eq!(received[3], clear);
    assert_eq!(received[4], clear);
    std::fs::remove_dir_all(dir).unwrap();
}

fn audit_event() -> palisade_proto::events::Event {
    use palisade_proto::events::{EventType, Outcome};
    crate::pipeline::core::new_event(
        EventType::AgentTamper,
        Outcome::Info,
        "observe",
        "Audit observation.",
        now(),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolled_intake_preserves_original_records_and_does_not_starve_current_device() {
    use crate::pipeline::{
        chain,
        core::{EventOwner, Pipeline},
        intake,
        segment::Class,
        spool::{SegmentSpool, SpoolLimits},
        storage::MemoryStorage,
        upload::{Ack, Batch, Delivery, UploadError as PipelineUploadError, Uploader},
    };
    use palisade_proto::comms::ingest;
    let env = start("ABCDEFGHJKMN").await;
    let temp = data_dir("event-ownership");
    let live = Arc::new(events::LiveEventUploader::new());
    let (intake, outlet) = intake::channel(20, 20);
    let intake = intake.with_uploader(live.clone());
    assert!(intake.offer(audit_event()));
    let mut devices = Vec::new();
    for label in ["first", "second"] {
        let config = CommsConfig {
            data_dir: temp.join(label),
            enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
            proxy: None,
            no_proxy: Vec::new(),
            ..CommsConfig::default()
        };
        let (identity, store) = load_or_enrol(
            &config,
            Box::new(MemoryProtector::new().unwrap()),
            device_facts(label).unwrap(),
            now(),
        )
        .await
        .unwrap();
        let ctx = context(&identity, store, &config, None, None, now()).unwrap();
        live.attach(ctx.client.clone(), tokio::runtime::Handle::current());
        assert_eq!(
            live.event_owner(),
            Some(EventOwner {
                tenant: identity.tenant,
                device: identity.device
            })
        );
        devices.push(identity.device);
        assert!(intake.offer(audit_event()));
        if label == "first" {
            live.detach();
            assert_eq!(live.event_owner(), None);
            assert!(intake.offer(audit_event()));
        }
    }
    let mut foreign = audit_event();
    foreign.tenant_id = TenantId(uuid(GROUP));
    foreign.host.id = devices[1];
    assert!(intake.offer(foreign));
    assert!(intake.offer(audit_event()));
    let (spool, recovery) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    let mut pipeline = Pipeline::new(
        crate::pipeline::core::Identity::unenrolled(),
        Default::default(),
        Box::new(spool),
        &recovery,
        [1, 2, 3, 4],
    );
    for i in 0..6 {
        pipeline.submit_captured(outlet.recv(std::time::Duration::ZERO).unwrap(), i);
    }
    pipeline.flush(now(), 7);
    let original = pipeline
        .spool_mut()
        .pending(Class::Security, None, 10, usize::MAX)
        .unwrap();
    let parsed: Vec<_> = original
        .iter()
        .map(|r| {
            palisade_proto::events::Event::from_json(std::str::from_utf8(&r.payload).unwrap())
                .unwrap()
        })
        .collect();
    assert_eq!(parsed.len(), 6);
    assert_eq!(EventOwner::of(&parsed[0]), EventOwner::UNENROLLED);
    assert_eq!(parsed[1].host.id, devices[0]);
    assert_eq!(EventOwner::of(&parsed[2]), EventOwner::UNENROLLED);
    assert_eq!(parsed[4].tenant_id, TenantId(uuid(GROUP)));
    assert!(chain::verify(None, &parsed));
    let retry = live.clone();
    let (report, empty) = tokio::task::spawn_blocking(move || {
        let mut delivery = Delivery::new(Default::default());
        let report = delivery.pump(pipeline.spool_mut(), live.as_ref(), 10);
        let empty = pipeline
            .spool_mut()
            .pending(Class::Security, None, 10, usize::MAX)
            .unwrap()
            .is_empty();
        (report, empty)
    })
    .await
    .unwrap();
    assert_eq!(report.acked.get(&Class::Security), Some(&2));
    // Two records name another device or tenant. The two written while no
    // identity was attached are retired without counting as a failure.
    assert_eq!(report.rejected.get(&Class::Security), Some(&2));
    assert_eq!(report.unowned, 2);
    assert!(empty);
    let received = env.server.state.lock().unwrap().batches.clone();
    assert_eq!(
        received,
        [
            ingest::write_batch([original[3].payload.as_slice()]),
            ingest::write_batch([original[5].payload.as_slice()])
        ]
    );
    // Only seq 3 belongs to the submitted prefix. An overreaching ACK cannot
    // advance the cursor; an explicit rejection of the submitted seq can.
    let mixed = Batch {
        class: Class::Security,
        events: original[3..].to_vec(),
    };
    env.server.state.lock().unwrap().event_replies.extend([
        (200, r#"{"acked_seq":5,"stored":1,"duplicates":0}"#.into()),
        (200, r#"{"acked_seq":3,"stored":0,"duplicates":0,"rejected":[{"seq":3,"reason":"wrong_device"}]}"#.into()),
    ]);
    let (overreach, refusal) =
        tokio::task::spawn_blocking(move || (retry.upload(&mixed), retry.upload(&mixed)))
            .await
            .unwrap();
    assert!(matches!(overreach, Err(PipelineUploadError::Transport(_))));
    assert_eq!(
        refusal.unwrap(),
        Ack::WithRejections {
            seq: 3,
            rejected: 1,
            unowned: 0
        }
    );
    let _ = std::fs::remove_dir_all(&temp);
}

/// A file read once from disk, reporting a Windows path.
struct Disk {
    path: String,
    data: Vec<u8>,
}

impl repo::OpenedFile for Disk {
    fn final_path(&self) -> Option<String> {
        Some(self.path.clone())
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.data.len() as u64)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = usize::try_from(offset).unwrap().min(self.data.len());
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }
}

/// File access with one executable on disk, found by discovery. It reports
/// a Windows path (anything else counts as excluded) and reads the real
/// file behind it.
struct OneFile {
    path: String,
    real: std::path::PathBuf,
    sha256: Sha256Hex,
    size: u64,
}

impl repo::FileAccess for OneFile {
    fn locate(&self, sha256: &Sha256Hex, _: Option<&str>) -> Option<repo::Located> {
        (*sha256 == self.sha256).then(|| repo::Located {
            path: self.path.clone(),
            size: self.size,
            executable: true,
        })
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn repo::OpenedFile>> {
        assert_eq!(path, self.path);
        Ok(Box::new(Disk {
            path: self.path.clone(),
            data: std::fs::read(&self.real)?,
        }))
    }

    fn identity(&self, sha256: &Sha256Hex, _: bool) -> Option<serde_json::Value> {
        (*sha256 == self.sha256).then(|| {
            serde_json::json!({
                "schema": "fileid.v1",
                "library_version": "0.1.0",
                "path": self.path,
                "content_sha256": self.sha256.to_string(),
            })
        })
    }

    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, _: usize) -> Vec<Sha256Hex> {
        if known(&self.sha256) {
            Vec::new()
        } else {
            vec![self.sha256]
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_in_uploads_identities_and_requested_files_over_mtls() {
    use palisade_proto::comms::repo::{Command, FileRequest, RefusalReason};
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("repo");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let file = dir.join("tool.exe");
    let mut body = b"MZ".to_vec();
    body.extend((0..3 * 1024 * 1024u32).map(|i| (i % 253) as u8));
    std::fs::write(&file, &body).unwrap();
    let sha256 = palisade_proto::comms::repo::content_sha256(&body);
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    ctx.metered = || false;
    ctx.repo.as_mut().unwrap().set_files(Box::new(OneFile {
        path: r"C:\Tools\tool.exe".to_owned(),
        real: file.clone(),
        sha256,
        size: body.len() as u64,
    }));
    let request = |id: &str, max_size| {
        Command::UploadFile(FileRequest {
            id: uuid(id),
            sha256,
            path_hint: None,
            reason: Text::new("triage").unwrap(),
            max_size,
            requested_by: Text::new("admin@example").unwrap(),
        })
    };
    ctx.cache = Some(cache(&dir, ctx.trust.clone()));
    let id = "019a0000-0000-7000-8000-00000000f001";
    let publish = |version, settings| {
        let (hash, envelope) = policy_envelope_for(
            &env.server.pki,
            version,
            palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
            |doc| doc.policy.settings.file_upload = settings,
        );
        let mut state = env.server.state.lock().unwrap();
        state.trust_version = 2;
        state.policy = Some((version, hash, envelope));
    };
    // No verified policy yet. Metadata still syncs, but no file leaves the agent.
    env.server.state.lock().unwrap().commands = vec![request(id, 64 << 20)];
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    {
        let mut state = env.server.state.lock().unwrap();
        assert_eq!(
            std::mem::take(&mut state.repo_refused),
            [RefusalReason::NotAllowed]
        );
        assert!(state.repo_file.is_empty());
    }
    // New commands and the new signed policy arrive in the same response.
    use palisade_policy::model::FileUploadSettings;
    for (version, settings, reason) in [
        (
            1,
            FileUploadSettings {
                exclude_paths: vec![r"?:\tools".into()],
                ..Default::default()
            },
            RefusalReason::Excluded,
        ),
        (
            2,
            FileUploadSettings {
                require_user_notice: true,
                ..Default::default()
            },
            RefusalReason::NoticeUnavailable,
        ),
        (
            3,
            FileUploadSettings {
                allowed: false,
                ..Default::default()
            },
            RefusalReason::NotAllowed,
        ),
    ] {
        publish(version, Some(settings));
        env.server.state.lock().unwrap().commands = vec![request(id, 64 << 20)];
        assert!(matches!(
            ctx.round(now()).await,
            Round::Ok {
                policy_updated: true,
                ..
            }
        ));
        let mut state = env.server.state.lock().unwrap();
        assert_eq!(std::mem::take(&mut state.repo_refused), [reason]);
        assert!(state.repo_file.is_empty());
    }
    // A signed document from before this setting existed keeps the executable default.
    publish(4, None);
    env.server.state.lock().unwrap().commands = vec![
        request(id, 64 << 20),
        request("019a0000-0000-7000-8000-00000000f002", 10),
    ];
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    {
        let s = env.server.state.lock().unwrap();
        assert!(
            s.repo_file == body,
            "{} bytes, refused {:?}",
            s.repo_file.len(),
            s.repo_refused
        );
        assert_eq!(s.repo_refused, vec![RefusalReason::TooLarge]);
        assert!(s.repo_held.contains(&sha256));
    }
    // Nothing left to do: the next round sends nothing more.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert!(ctx.repo.as_ref().unwrap().outbox.is_uploaded(&sha256));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_ins_carry_health_and_a_nudge_checks_in_early() {
    use palisade_proto::comms::HealthSummary;
    use palisade_proto::comms::health::{AgentStatus, HealthDetail, ProtectionStatus};
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("health");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context_with_environment(
        &identity,
        store,
        &config,
        None,
        None,
        now(),
        Box::new(palisade_core::test_util::MockEnvironment::default()),
    )
    .unwrap();

    // Without a source: healthy, no detail.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let degraded = HealthDetail {
        native_policies: None,
        state: AgentStatus::Degraded,
        protection: ProtectionStatus::AuditOnly,
        degraded_reasons: BoundedVec::new(vec![
            Text::new("native probe: Bearer dummyWireCredential").unwrap(),
        ])
        .unwrap(),
        subsystems: BoundedVec::default(),
        selftest: None,
    };
    let sent = degraded.clone();
    ctx.health = Some(Arc::new(move || Some(sent.clone())));
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    {
        let s = env.server.state.lock().unwrap();
        assert_eq!(s.check_ins[0].health, HealthSummary::Healthy);
        assert!(s.check_ins[0].detail.is_none());
        assert_eq!(s.check_ins[1].health, HealthSummary::Degraded);
        let received = s.check_ins[1].detail.as_ref().unwrap();
        assert_eq!(received.state, degraded.state);
        assert_eq!(received.protection, degraded.protection);
        assert!(
            received
                .degraded_reasons
                .iter()
                .next()
                .unwrap()
                .as_str()
                .contains("native probe")
        );
        assert!(
            !serde_json::to_string(&s.check_ins[1])
                .unwrap()
                .contains("dummyWireCredential")
        );
    }

    // The loop: the first round runs at once; the server's interval is
    // 10 s (jittered to at least 8 s), so a third round within that comes
    // only from the nudge.
    let nudge = Arc::new(tokio::sync::Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run(
        ctx,
        now,
        async {
            let _ = stop_rx.await;
        },
        Some(Arc::clone(&nudge)),
    ));
    let count = || env.server.state.lock().unwrap().check_ins.len();
    for _ in 0..200 {
        if count() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count(), 3);
    // Timed from before the nudge, so the gap is measured in full.
    let started = std::time::Instant::now();
    nudge.notify_one();
    for _ in 0..800 {
        if count() == 4 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count(), 4);
    assert!(started.elapsed() >= checkin::MIN_NUDGE_GAP);
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    stop_tx.send(()).unwrap();
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nudge_never_cuts_a_retry_wait_short() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("nudge-retry");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let ctx = context(&identity, store, &config, None, None, now()).unwrap();

    // The first round is refused with `Retry-After: 9`; a nudge right after
    // must not start a round before those 9 s are up.
    env.server
        .state
        .lock()
        .unwrap()
        .checkin_failures
        .push_back((503, Some(9)));
    let nudge = Arc::new(tokio::sync::Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(run(
        ctx,
        now,
        async {
            let _ = stop_rx.await;
        },
        Some(Arc::clone(&nudge)),
    ));
    let count = || env.server.state.lock().unwrap().check_ins.len();
    for _ in 0..200 {
        if count() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count(), 1);
    let refused = std::time::Instant::now();
    nudge.notify_one();
    // A nudge would start a round after `MIN_NUDGE_GAP` (5 s).
    tokio::time::sleep(checkin::MIN_NUDGE_GAP + std::time::Duration::from_secs(2)).await;
    assert_eq!(count(), 1, "a nudge cut the Retry-After wait short");
    // The retry itself still comes once the wait is over.
    for _ in 0..600 {
        if count() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(count(), 2);
    assert!(refused.elapsed() >= std::time::Duration::from_secs(8));
    stop_tx.send(()).unwrap();
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn needs_renewal_triggers_at_two_thirds_and_live_uploader_starts_offline() {
    use crate::pipeline::segment::Class;
    use crate::pipeline::upload::{Batch, UploadError as PipeErr, Uploader};

    let pki = Pki::new();
    let (key, _) = LeafKey::generate().unwrap();
    let cert = palisade_proto::pki::issue::LeafCertificate::device(
        &pki.signer,
        &pki.issuing,
        key.public_key(),
        HostId(uuid(DEVICE)),
        TenantId(uuid(TENANT)),
        window(0, 30),
    )
    .unwrap();
    let start_s = now().unix_micros() / 1_000_000;
    let day_19 = Timestamp::from_unix_micros((start_s + 19 * 86_400) * 1_000_000).unwrap();
    assert!(!checkin::needs_renewal(cert.der(), day_19));
    let day_20 = Timestamp::from_unix_micros((start_s + 20 * 86_400) * 1_000_000).unwrap();
    assert!(checkin::needs_renewal(cert.der(), day_20));

    let live = events::LiveEventUploader::new();
    assert!(!live.is_attached());
    let empty_batch = Batch {
        class: Class::Audit,
        events: Vec::new(),
    };
    assert!(matches!(live.upload(&empty_batch), Err(PipeErr::Offline)));
}

#[tokio::test(start_paused = true)]
async fn interface_changes_trigger_one_immediate_check_and_coalesce_a_burst_for_thirty_seconds() {
    use std::time::Duration;
    let (tx, changes) = tokio::sync::watch::channel(());
    let nudge = Arc::new(tokio::sync::Notify::new());
    let watcher = tokio::spawn(super::interface_nudges(changes, nudge.clone(), || {}));
    tx.send_replace(());
    nudge.notified().await;
    for _ in 0..100 {
        tx.send_replace(());
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(29), nudge.notified())
            .await
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), nudge.notified())
        .await
        .unwrap();
    drop(tx);
    watcher.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_push_agent_activates_a_publication_on_its_next_ten_second_poll() {
    use std::time::Duration;
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("no-push-poll");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("poll-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let trust: SharedTrust = Arc::new(arc_swap::ArcSwap::from_pointee(
        TrustSet::new(1, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    let cache = cache(&dir, trust.clone());
    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust),
        Some(cache.clone()),
        now(),
    )
    .unwrap();
    let settings = palisade_policy::model::CommsSettings {
        checkin_interval_s: 10,
        jitter_pct: 0,
        push_enabled: false,
        ..Default::default()
    };
    let publish = |version| {
        let (hash, envelope) = policy_envelope_for(
            &env.server.pki,
            version,
            palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
            |doc| doc.policy.settings.comms = Some(settings.clone()),
        );
        let mut state = env.server.state.lock().unwrap();
        state.trust_version = 2;
        state.suggested_interval_s = Some(300);
        state.policy = Some((version, hash, envelope));
    };
    publish(10);
    let first = ctx.round(now()).await;
    assert!(
        matches!(first, Round::Ok { interval, policy_updated: true, .. }
        if interval == Duration::from_secs(10)),
        "{first:?}"
    );
    assert_eq!(cache.current().policy_version(), 10);
    let (stop, exit) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(run(
        ctx,
        now,
        async {
            let _ = exit.await;
        },
        None,
    ));
    // Publish only after the immediate service heartbeat has already received
    // the old version. Its next scheduled heartbeat must fetch the new one.
    tokio::time::timeout(Duration::from_secs(45), async {
        while env.server.state.lock().unwrap().check_ins.len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        publish(11);
        while cache.current().policy_version() != 11 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(env.server.state.lock().unwrap().check_ins.len(), 3);
    stop.send(()).unwrap();
    service.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn deregister_best_effort_notifies_server_and_never_blocks_offline() {
    use super::deregister::{DeregisterOutcome, authorize_uninstall, deregister_best_effort};
    use crate::tamper::state::{DeviceRelease, OpenSession, Redeemed, StateStore};
    use palisade_proto::pki::unlock::Operation;
    use std::time::Duration;

    let env = start("GOODCODE1234").await;
    let dir = data_dir("deregister-test");
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));

    // 1. Unenrolled host returns NotEnrolled cleanly without touching the server.
    let outcome = deregister_best_effort(
        &dir,
        Box::new(machine.clone()),
        None,
        None,
        Vec::new(),
        now(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(outcome, DeregisterOutcome::NotEnrolled);
    let tamper_store = StateStore::in_dir(&dir, Box::new(machine.clone())).unwrap();
    let authorized = |at| authorize_uninstall(&dir, Box::new(machine.clone()), &tamper_store, at);
    assert_eq!(authorized(now()), Ok(()), "nobody could authorise it");

    // Enrol the device.
    let cfg = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "GOODCODE1234", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let _ = load_or_enrol(
        &cfg,
        Box::new(machine.clone()),
        device_facts("deregister-host").unwrap(),
        now(),
    )
    .await
    .unwrap();

    // 2. Without an active authorised uninstall session, deregistration is refused.
    assert!(authorized(now()).is_err());
    let outcome = deregister_best_effort(
        &dir,
        Box::new(machine.clone()),
        Some(&tamper_store),
        None,
        Vec::new(),
        now(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(outcome, DeregisterOutcome::Unauthorized);
    assert_eq!(env.server.state.lock().unwrap().deregistered, 0);

    // The server's release of the device needs no session, while it lasts.
    let t_now = now();
    let later = Timestamp::from_unix_micros(t_now.unix_micros() + 2_000_000).unwrap();
    let release = |allow_without_token| {
        tamper_store
            .update(|s| {
                s.release = Some(DeviceRelease {
                    nonce: [9u8; 16],
                    issued_at: t_now.unix_micros(),
                    expires: later.unix_micros(),
                    allow_without_token,
                });
                Ok::<_, std::io::Error>(())
            })
            .unwrap();
    };
    release(false);
    assert!(authorized(t_now).is_err());
    release(true);
    assert_eq!(authorized(t_now), Ok(()));
    assert!(authorized(later).is_err());

    // 3. Record an authorised uninstall session; online deregistration succeeds.
    tamper_store
        .update(|s| {
            s.session = Some(OpenSession {
                token: Redeemed {
                    nonce: [7u8; 16],
                    expires: t_now.unix_micros() + 3600 * 1_000_000,
                },
                ops: Operation::Uninstall.bit(),
                max_micros: 3600 * 1_000_000,
            });
            Ok::<_, std::io::Error>(())
        })
        .unwrap();
    let outcome = deregister_best_effort(
        &dir,
        Box::new(machine.clone()),
        Some(&tamper_store),
        None,
        Vec::new(),
        t_now,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(outcome, DeregisterOutcome::Deregistered);
    assert_eq!(env.server.state.lock().unwrap().deregistered, 1);

    // 4. A repeated online deregistration reports AlreadyRevoked.
    let outcome = deregister_best_effort(
        &dir,
        Box::new(machine.clone()),
        Some(&tamper_store),
        None,
        Vec::new(),
        t_now,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(outcome, DeregisterOutcome::AlreadyRevoked);

    // 5. When the server is offline/unreachable (a bound-and-closed port),
    // best-effort deregistration returns OfflineOrFailed promptly without
    // blocking uninstall.
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let id_store = IdentityStore::new(&dir, Box::new(machine.clone()));
    let mut offline_id = id_store.load().unwrap().unwrap();
    offline_id.checkin_url = format!("https://127.0.0.1:{closed_port}");
    let (_, dummy_pkcs8) = LeafKey::generate().unwrap();
    id_store.save(&offline_id, &dummy_pkcs8).unwrap();
    let outcome = deregister_best_effort(
        &dir,
        Box::new(machine.clone()),
        Some(&tamper_store),
        None,
        Vec::new(),
        t_now,
        Duration::from_secs(2),
    )
    .await;
    assert!(
        matches!(outcome, DeregisterOutcome::OfflineOrFailed(_)),
        "expected OfflineOrFailed, got {outcome:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkin_propagates_durable_revocations_and_remote_lockout_reset() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("checkin-breakglass");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let protector = Arc::new(MemoryProtector::new().unwrap());
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    #[derive(Clone, Debug)]
    struct SharedProt(Arc<MemoryProtector>);
    impl crate::policy_cache::Protector for SharedProt {
        fn protect(&self, d: &[u8], p: &[u8]) -> std::io::Result<Vec<u8>> {
            self.0.protect(d, p)
        }
        fn unprotect(&self, d: &[u8], p: &[u8]) -> std::io::Result<Vec<u8>> {
            self.0.unprotect(d, p)
        }
    }

    let make_guard = || {
        let state_store =
            crate::tamper::state::StateStore::in_dir(&dir, Box::new(SharedProt(protector.clone())))
                .unwrap();
        let events = Arc::new(crate::tamper::events::BoundedTamperSink::default());
        let g = Arc::new(crate::tamper::Guard::new(
            state_store,
            Arc::new(crate::platform::SystemClock),
            events,
            now().unix_micros(),
        ));
        g.start().unwrap();
        g
    };

    let guard = make_guard();
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    ctx.guard = Some(guard.clone());

    let revoked_nonce = [0xAB; 16];
    let reset_id = uuid("019a0000-0000-7000-8000-0000000000cc");
    {
        let mut s = env.server.state.lock().unwrap();
        s.revoked_unlock_nonces = vec![revoked_nonce];
        s.cli_lockout_reset_id = Some(reset_id);
    }

    // Round 1 receives the revocation and lockout reset and persists both.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(
        guard.pending_revocation_acks().unwrap(),
        vec![revoked_nonce]
    );
    assert_eq!(ctx.pending_cli_lockout_reset_ack, Some(reset_id));

    // Simulate a restart (empty in-memory pending_revocation_acks) with a fresh
    // Guard backed by the same sealed state file: durable pending ack survives!
    ctx.pending_revocation_acks.clear();
    let restarted_guard = make_guard();
    assert_eq!(
        restarted_guard.pending_revocation_acks().unwrap(),
        vec![revoked_nonce]
    );
    ctx.guard = Some(restarted_guard.clone());
    {
        let mut s = env.server.state.lock().unwrap();
        s.revoked_unlock_nonces.clear();
        s.cli_lockout_reset_id = None;
    }

    // Round 2 confirms both back to the server and clears durable pending acks.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let last = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap();
    assert_eq!(last.confirmed_unlock_revocations.len(), 1);
    assert_eq!(
        last.confirmed_unlock_revocations.as_slice()[0].as_bytes(),
        &revoked_nonce
    );
    assert_eq!(last.confirmed_cli_lockout_reset, Some(reset_id));
    assert!(
        restarted_guard
            .pending_revocation_acks()
            .unwrap()
            .is_empty()
    );
    assert!(ctx.pending_cli_lockout_reset_ack.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn delta_health_checkins_and_server_resync() {
    use palisade_proto::comms::health::{AgentStatus, HealthDetail, ProtectionStatus};

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("health-delta-resync");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("ws-01").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context_with_environment(
        &identity,
        store,
        &config,
        None,
        None,
        now(),
        Box::new(palisade_core::test_util::MockEnvironment::default()),
    )
    .unwrap();

    let v1 = HealthDetail {
        native_policies: None,
        state: AgentStatus::Running,
        protection: ProtectionStatus::Protected,
        degraded_reasons: BoundedVec::default(),
        subsystems: BoundedVec::default(),
        selftest: None,
    };
    let current = Arc::new(Mutex::new(v1.clone()));
    let reader = Arc::clone(&current);
    ctx.health = Some(Arc::new(move || Some(reader.lock().unwrap().clone())));

    // 1st check-in: full detail + health_version = 1.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));

    // 2nd check-in (state changed to Degraded): sends compact delta, detail = None.
    // Server replies with resync_health = true.
    let mut v2 = v1.clone();
    v2.state = AgentStatus::Degraded;
    v2.degraded_reasons = BoundedVec::new(vec![Text::new("ETW session lost").unwrap()]).unwrap();
    *current.lock().unwrap() = v2.clone();
    env.server.state.lock().unwrap().resync_health = true;
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));

    // 3rd check-in: honours resync_health and sends full detail again!
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));

    let check_ins = env.server.state.lock().unwrap().check_ins.clone();
    assert_eq!(check_ins.len(), 3);
    // Check-in 0: full detail, no delta, version 1.
    assert_eq!(check_ins[0].health_version, Some(1));
    assert_eq!(check_ins[0].detail.as_ref(), Some(&v1));
    assert!(check_ins[0].health_delta.is_none());

    // Check-in 1: compact delta from 1 -> 2, no full detail.
    assert!(check_ins[1].health_version.is_none());
    assert!(check_ins[1].detail.is_none());
    let delta = check_ins[1]
        .health_delta
        .as_ref()
        .expect("second check-in carries health_delta");
    assert_eq!(delta.base_version, 1);
    assert_eq!(delta.version, 2);
    assert_eq!(v1.apply_delta(delta, 1).unwrap(), v2);

    // Check-in 2: forced full resync at version 3.
    assert_eq!(check_ins[2].health_version, Some(3));
    assert_eq!(check_ins[2].detail.as_ref(), Some(&v2));
    assert!(check_ins[2].health_delta.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn enrolment_and_checkin_report_detected_server_roles() {
    use crate::profile::{ServerRole, ServerRoleDetector as _, StaticServerRoleDetector};

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("server-roles");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let expected = vec![
        ServerRole::HyperV,
        ServerRole::Dns,
        ServerRole::DomainController,
    ];
    let detector = Arc::new(StaticServerRoleDetector::new(expected.clone()));
    let facts = device_facts_with_roles("dc-01", &detector.detect_roles()).unwrap();
    assert_eq!(facts.server_roles.as_slice(), expected.as_slice());

    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        facts,
        now(),
    )
    .await
    .unwrap();
    assert_eq!(
        env.server
            .state
            .lock()
            .unwrap()
            .last_enrol_facts
            .as_ref()
            .unwrap()
            .server_roles
            .as_slice(),
        expected.as_slice()
    );

    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    ctx.role_detector = detector;
    let round = ctx.round(now()).await;
    assert!(matches!(round, Round::Ok { .. }), "{round:?}");
    let checkin = env
        .server
        .state
        .lock()
        .unwrap()
        .last_checkin
        .clone()
        .unwrap();
    assert_eq!(checkin.server_roles.as_slice(), expected.as_slice());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn check_in_delivers_update_policy_consumes_offer_and_reports_result_over_mtls() {
    use crate::tamper::state::{RecoveryRedemption, StateStore};
    use crate::update::recovery::RecoveryGrant;
    use palisade_proto::pki::unlock::{
        Claims, Operations,
        recovery::{self, RecoveryScope},
    };
    use palisade_proto::update::{
        AgentVersion, Arch, Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateOffer,
        UpdateRoot, UpdateState,
    };

    struct AcceptVerifier;
    impl crate::update::PackageVerifier for AcceptVerifier {
        fn verify_package(
            &self,
            _path: &std::path::Path,
            _pin: &crate::update::PublisherPin,
        ) -> Result<crate::update::VerifiedPackage, crate::update::PackageSignatureError> {
            Ok(crate::update::VerifiedPackage {
                recovery_msi: None,
                publisher_cn: "Palisade Project".into(),
                signer_spki_sha256: "a".repeat(64),
                os_verified: false,
            })
        }
    }

    struct RecordingInstaller(Arc<Mutex<Vec<AgentVersion>>>);
    impl crate::update::Installer for RecordingInstaller {
        fn install(&mut self, m: &UpdateManifest) -> Result<(), String> {
            self.0.lock().unwrap().push(m.version);
            Ok(())
        }
        fn roll_back(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("checkin-update");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("update-host").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let (_, initial_trust) = anchor_of(&identity, now()).unwrap();

    // Sign an update root and publish a newer trust set pointing to it.
    let mut update_signer = SoftwareSigner::new();
    let ukid = update_signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let update_root =
        UpdateRoot::new(1, 1, vec![update_signer.public_key(&ukid).unwrap()]).unwrap();
    let update_root_bytes = update_root.encode().unwrap();
    let pointer = update_root.pointer().unwrap();

    let package_bytes = b"verified-msi-package-bytes-for-checkin-test".to_vec();
    let digests = PackageDigests::of(&package_bytes);
    let manifest = UpdateManifest {
        manifest_version: 2,
        version: "0.2.0".parse().unwrap(),
        channel: Channel::Stable,
        arch: Arch::X86_64,
        min_from_version: "0.1.0".parse().unwrap(),
        requires_reboot: false,
        sha256: digests.sha256,
        sha512: digests.sha512,
        size: digests.size,
        release_notes_url: None,
        issued_at: now(),
        expires_at: Timestamp::from_unix_micros(now().unix_micros() + 86_400 * 1_000_000).unwrap(),
    };
    let signed_manifest = SignedManifest::sign(&manifest, &update_signer, &[ukid]).unwrap();

    let initial_package = b"installed-release-msi";
    let initial_digests = PackageDigests::of(initial_package);
    let initial_manifest = UpdateManifest {
        manifest_version: 1,
        version: "0.1.0".parse().unwrap(),
        size: initial_digests.size,
        sha256: initial_digests.sha256,
        sha512: initial_digests.sha512,
        ..manifest.clone()
    };
    let initial_signed = SignedManifest::sign(&initial_manifest, &update_signer, &[ukid]).unwrap();
    let initial_query = "version=0.1.0&arch=x86_64";
    let target_query = "version=0.2.0&arch=x86_64";

    // Attach update root pointer into our shared trust handle and publish signed Auto update policy.
    let mut trust_with_pointer = initial_trust;
    trust_with_pointer.set_update_root(pointer);
    let trust = Arc::new(ArcSwap::new(Arc::new(trust_with_pointer)));
    let cache = cache(&dir, trust.clone());
    let (hash, envelope) = policy_envelope_for(
        &env.server.pki,
        5,
        palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
        |s| {
            s.policy.settings.update = Some(palisade_policy::model::UpdateSettings {
                mode: palisade_policy::model::UpdateMode::Auto,
                ..Default::default()
            });
        },
    );
    {
        let mut st = env.server.state.lock().unwrap();
        st.policy = Some((5, hash, envelope));
        st.update_root = Some(update_root_bytes);
        st.update_manifests
            .insert(target_query.into(), signed_manifest.encode().unwrap());
        st.update_manifests
            .insert(initial_query.into(), initial_signed.encode().unwrap());
        st.update_packages
            .insert(target_query.into(), package_bytes);
        st.update_packages
            .insert(initial_query.into(), vec![0; initial_package.len()]);
        st.update_offer = Some(UpdateOffer {
            version: "0.2.0".parse().unwrap(),
            rollout: uuid("019a0000-0000-7000-8000-00000000f001"),
            percent: 100,
        });
    }

    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust),
        Some(cache.clone()),
        now(),
    )
    .unwrap();
    // Re-publish the trust set carrying the update-root pointer after `context()`
    // initialised `trust` from the enrolled identity's original trust set.
    let mut trust_with_pointer = (*ctx.trust.load_full()).clone();
    trust_with_pointer.set_update_root(pointer);
    let alg = SignatureAlgorithm::EcdsaP384Sha384;
    let kid = update_signer
        .generate(KeyPurpose::UnlockToken, alg)
        .unwrap();
    trust_with_pointer
        .add_unlock_key(
            TrustedKey::new(
                update_signer.public_key(&kid).unwrap(),
                KeyPurpose::UnlockToken,
                alg,
                KeyStatus::Active,
                window(-1, 1),
            )
            .unwrap(),
        )
        .unwrap();
    ctx.trust.store(Arc::new(trust_with_pointer));
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let scope = RecoveryScope {
        transaction: recovery::rollout_transaction(
            uuid("019a0000-0000-7000-8000-00000000f001"),
            identity.device,
        ),
        arch: manifest.arch,
        source: (&manifest).into(),
        destination: (&initial_manifest).into(),
    };
    let claims = Claims {
        kid,
        tenant: identity.tenant,
        device: identity.device,
        ops: Operations::DOWNGRADE,
        not_before: manifest.issued_at,
        expires: manifest.expires_at,
        issuer: uuid(DEVICE),
        single_use: true,
        reason: "checkin test".into(),
        ticket: None,
        nonce: [17; 16],
    };
    let grant = |bound: &RecoveryScope| {
        RecoveryGrant::new(
            recovery::sign(&claims, bound, &update_signer)
                .unwrap()
                .into_bytes(),
        )
    };
    let installed = Arc::new(Mutex::new(Vec::new()));
    struct FixedClock(i64);
    impl palisade_core::platform::Clock for FixedClock {
        fn now_utc(&self) -> palisade_core::platform::UtcTime {
            palisade_core::platform::UtcTime(self.0)
        }
        fn monotonic(&self) -> palisade_core::platform::MonotonicTime {
            palisade_core::platform::MonotonicTime(1_000)
        }
    }
    struct ReadyProbe;
    impl crate::update::DeviceStateProbe for ReadyProbe {
        fn probe(
            &self,
            _data_dir: &std::path::Path,
            _now: Timestamp,
        ) -> crate::update::DeviceState {
            crate::update::DeviceState {
                local_time: Some((2, 14)),
                free_disk: 1 << 30,
                battery_pct: None,
                on_mains: true,
                reboot_pending: false,
                do_not_disturb: false,
            }
        }
    }
    let clock = Arc::new(FixedClock(now().unix_micros()));
    let mgr =
        crate::update::UpdateManager::new(&dir, identity.device, "0.1.0".parse().unwrap(), clock)
            .with_recovery(
                identity.tenant,
                ctx.trust.clone(),
                Box::new(machine.clone()),
            )
            .with_arch(Some(Arch::X86_64))
            .with_verifier(Box::new(AcceptVerifier))
            .with_installer(Box::new(RecordingInstaller(Arc::clone(&installed))))
            .with_device_probe(Box::new(ReadyProbe));
    ctx.update = Some(mgr);

    // First check-in activates signed Auto policy. The corrupt rollback MSI blocks handoff.
    let r1 = ctx.round(now()).await;
    assert!(
        matches!(
            r1,
            Round::Ok {
                policy_updated: true,
                ..
            }
        ),
        "{r1:?}"
    );
    let rollback_path = crate::update::RollbackCache::new(&dir).previous_msi_path();
    assert!(installed.lock().unwrap().is_empty());
    assert!(!rollback_path.exists());
    env.server
        .state
        .lock()
        .unwrap()
        .update_packages
        .insert(initial_query.into(), initial_package[..5].to_vec());
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert!(installed.lock().unwrap().is_empty());
    assert!(!rollback_path.exists());

    // Even with both MSIs intact, a valid signature for a different transaction blocks handoff.
    env.server.state.lock().unwrap().grant = Some((
        scope,
        grant(&RecoveryScope {
            transaction: identity.device.0,
            ..scope
        }),
    ));
    env.server
        .state
        .lock()
        .unwrap()
        .update_packages
        .insert(initial_query.into(), initial_package.to_vec());
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert!(installed.lock().unwrap().is_empty());
    assert!(
        RecoveryGrant::load(&dir, scope.transaction, &machine)
            .unwrap()
            .is_none()
    );
    for status in [409, 503] {
        env.server.state.lock().unwrap().recovery_status = Some(status);
        assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
        assert!(installed.lock().unwrap().is_empty());
    }
    env.server.state.lock().unwrap().recovery_status = None;
    let correct = grant(&scope);
    let signed_text = correct.text().unwrap().as_bytes().to_vec();
    env.server.state.lock().unwrap().grant = Some((scope, correct));
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let delivered = RecoveryGrant::load(&dir, scope.transaction, &machine)
        .unwrap()
        .unwrap();
    assert!(delivered.text().unwrap().as_bytes() == signed_text);
    assert!(RecoveryGrant::load(&dir, identity.device.0, &machine).is_err());
    assert!(!format!("{delivered:?}").contains(delivered.text().unwrap()));
    // Exercise the handoff between independently protected delivery and redemption.
    // Reopen both stores on each attempt, as a restarted updater would.
    for expected in [RecoveryRedemption::Redeemed, RecoveryRedemption::Retry] {
        let reopened = RecoveryGrant::load(&dir, scope.transaction, &machine)
            .unwrap()
            .unwrap();
        let state = StateStore::in_dir(&dir, Box::new(machine.clone())).unwrap();
        let result = state
            .redeem_recovery(
                reopened.text().unwrap(),
                &scope,
                &FixedClock(now().unix_micros()),
                |_| {
                    Ok(crate::tamper::redeem::Device {
                        tenant: identity.tenant,
                        device: identity.device,
                        trust: (*ctx.trust.load_full()).clone(),
                    })
                },
            )
            .unwrap();
        assert_eq!(result, expected);
    }
    for path in ["update/recovery.grant", "update/history.json"] {
        let on_disk = std::fs::read(dir.join(path)).unwrap();
        assert!(
            !on_disk
                .windows(signed_text.len())
                .any(|bytes| bytes == signed_text)
        );
    }
    assert_eq!(std::fs::read(rollback_path).unwrap(), initial_package);
    assert_eq!(*installed.lock().unwrap(), vec![manifest.version]);
    env.server.state.lock().unwrap().update_offer = None;
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let check_ins = env.server.state.lock().unwrap().check_ins.clone();
    assert_eq!(check_ins.len(), 7);
    assert_eq!(check_ins[0].arch, Some(Arch::X86_64));
    assert!(check_ins[0].update_report.is_none());
    for (request, reason) in [(&check_ins[1], "digest"), (&check_ins[2], "interrupted")] {
        let report = request.update_report.as_ref().unwrap();
        assert_eq!(report.state, UpdateState::Blocked);
        assert!(report.reason.as_ref().unwrap().as_str().contains(reason));
    }
    assert_eq!(
        check_ins[3].update_report.as_ref().unwrap().state,
        UpdateState::Blocked
    );
    for request in &check_ins[4..6] {
        assert_eq!(
            request.update_report.as_ref().unwrap().state,
            UpdateState::Blocked
        );
    }
    let report = check_ins[6].update_report.as_ref().unwrap();
    assert_eq!(report.version, "0.2.0".parse().unwrap());
    assert_eq!(report.state, UpdateState::Installing);
    let _ = std::fs::remove_dir_all(&dir);
}
mod mode_lifecycle;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_relay_failover_loadbalance_and_health_probe_recovery_end_to_end() {
    use palisade_policy::model::{CommsEndpoint, EndpointMode};
    use std::sync::atomic::Ordering;

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("multi-relay-failover");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("relay-client").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let upstream_addr: SocketAddr = ([127, 0, 0, 1], ctx.client.endpoint().port).into();
    let upstream =
        relay::UpstreamTarget::new("localhost", ctx.client.endpoint().port, upstream_addr);
    let clock: Arc<dyn palisade_core::platform::Clock + Send + Sync> =
        Arc::new(crate::platform::SystemClock);

    // Preferred relay (priority 0) and backup relay (priority 1), plus direct (priority 2).
    let relay1 = relay::RelayServer::spawn(
        relay::RelayConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![upstream.clone()],
        ),
        clock.clone(),
    )
    .await
    .unwrap();
    let relay1_addr = relay1.addr();
    let relay2 = relay::RelayServer::spawn(
        relay::RelayConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![upstream.clone()],
        ),
        clock.clone(),
    )
    .await
    .unwrap();
    let relay2_addr = relay2.addr();

    ctx.client
        .set_failover_cooldown(std::time::Duration::from_secs(60));
    ctx.client.configure_routes(&[
        CommsEndpoint {
            url: format!("http://{relay1_addr}"),
            priority: 0,
            mode: EndpointMode::Failover,
        },
        CommsEndpoint {
            url: format!("http://{relay2_addr}"),
            priority: 1,
            mode: EndpointMode::Failover,
        },
        CommsEndpoint {
            url: format!("https://localhost:{}", ctx.client.endpoint().port),
            priority: 2,
            mode: EndpointMode::Failover,
        },
    ]);

    // 1. Traffic flows through preferred relay 1 without TLS termination.
    let r1 = ctx
        .client
        .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
        .await
        .unwrap();
    assert_eq!(r1.status, 200);
    assert_eq!(relay1.metrics().total_tunnels.load(Ordering::Relaxed), 1);
    assert_eq!(relay2.metrics().total_tunnels.load(Ordering::Relaxed), 0);

    // 2. Shut down relay 1 -> client fails over automatically to relay 2.
    relay1.shutdown().await;
    let r2 = ctx
        .client
        .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
        .await
        .unwrap();
    assert_eq!(r2.status, 200);
    assert_eq!(relay2.metrics().total_tunnels.load(Ordering::Relaxed), 1);
    let statuses = ctx.client.route_statuses();
    assert!(!statuses[0].healthy);
    assert!(statuses[1].healthy);

    // 3. Restart relay 1 on the same address and run health probe -> recovers preferred relay 1.
    let relay1_recovered = relay::RelayServer::spawn(
        relay::RelayConfig::new(relay1_addr, vec![upstream.clone()]),
        clock.clone(),
    )
    .await
    .unwrap();
    assert_eq!(ctx.client.probe_preferred_routes().await, 1);
    assert!(ctx.client.route_statuses()[0].healthy);
    let r3 = ctx
        .client
        .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
        .await
        .unwrap();
    assert_eq!(r3.status, 200);
    assert!(
        relay1_recovered
            .metrics()
            .total_tunnels
            .load(Ordering::Relaxed)
            >= 1
    );
    assert_eq!(relay2.metrics().total_tunnels.load(Ordering::Relaxed), 1);

    // 4. Load-balance mode across both relays at equal priority samples both peers.
    ctx.client.configure_routes(&[
        CommsEndpoint {
            url: format!("http://{relay1_addr}"),
            priority: 0,
            mode: EndpointMode::Loadbalance,
        },
        CommsEndpoint {
            url: format!("http://{relay2_addr}"),
            priority: 0,
            mode: EndpointMode::Loadbalance,
        },
    ]);
    let before1 = relay1_recovered
        .metrics()
        .total_tunnels
        .load(Ordering::Relaxed);
    let before2 = relay2.metrics().total_tunnels.load(Ordering::Relaxed);
    for _ in 0..6 {
        let r = ctx
            .client
            .request("GET", palisade_proto::comms::PATH_TRUST, None, 65536)
            .await
            .unwrap();
        assert_eq!(r.status, 200);
    }
    assert!(
        relay1_recovered
            .metrics()
            .total_tunnels
            .load(Ordering::Relaxed)
            > before1
    );
    assert!(relay2.metrics().total_tunnels.load(Ordering::Relaxed) > before2);

    relay1_recovered.shutdown().await;
    relay2.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_http2_handshake_failures_fall_back_to_https_json_and_probe_recovers_grpc() {
    use palisade_proto::comms::grpc::{
        CheckInReply, CheckInReport, CommandAckBatch, CommandAckReceipt, CommandBatch,
        CommandRequest, DeltaRequest, EventReceipt, InventoryReceipt, Nudge, PolicyRequest,
        SignedPolicy, Subscribe, UploadBatch,
        agent_service_server::{AgentService, AgentServiceServer},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio_stream::wrappers::ReceiverStream;

    #[derive(Clone)]
    struct MinimalGrpc {
        hits: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl AgentService for MinimalGrpc {
        type StreamPushStream = ReceiverStream<Result<Nudge, tonic::Status>>;

        async fn check_in(
            &self,
            _request: tonic::Request<CheckInReport>,
        ) -> Result<tonic::Response<CheckInReply>, tonic::Status> {
            self.hits.fetch_add(1, Ordering::Relaxed);
            Ok(tonic::Response::new(CheckInReply {
                server_time: now().to_string(),
                trust_version: 1,
                next_checkin_s: 60,
                ..Default::default()
            }))
        }
        async fn get_policy(
            &self,
            _: tonic::Request<PolicyRequest>,
        ) -> Result<tonic::Response<SignedPolicy>, tonic::Status> {
            Err(tonic::Status::not_found("none"))
        }
        async fn get_policy_delta(
            &self,
            _: tonic::Request<DeltaRequest>,
        ) -> Result<tonic::Response<SignedPolicy>, tonic::Status> {
            Err(tonic::Status::not_found("none"))
        }
        async fn upload_events(
            &self,
            _: tonic::Request<UploadBatch>,
        ) -> Result<tonic::Response<EventReceipt>, tonic::Status> {
            Err(tonic::Status::unimplemented("none"))
        }
        async fn upload_inventory(
            &self,
            _: tonic::Request<UploadBatch>,
        ) -> Result<tonic::Response<InventoryReceipt>, tonic::Status> {
            Err(tonic::Status::unimplemented("none"))
        }
        async fn get_commands(
            &self,
            _: tonic::Request<CommandRequest>,
        ) -> Result<tonic::Response<CommandBatch>, tonic::Status> {
            Ok(tonic::Response::new(CommandBatch::default()))
        }
        async fn ack_commands(
            &self,
            _: tonic::Request<CommandAckBatch>,
        ) -> Result<tonic::Response<CommandAckReceipt>, tonic::Status> {
            Ok(tonic::Response::new(CommandAckReceipt::default()))
        }
        async fn stream_push(
            &self,
            _: tonic::Request<Subscribe>,
        ) -> Result<tonic::Response<Self::StreamPushStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("none"))
        }
    }

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("h2-fallback-recover");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (mut identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("fallback-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();

    // Dual-mode listener: initially HTTP/1.1-only (no h2 ALPN -> 3 handshake failures);
    // later flips `h2_enabled` to true so the periodic probe restores gRPC.
    let h2_enabled = Arc::new(AtomicBool::new(false));
    let h2_hits = Arc::new(AtomicUsize::new(0));
    let h1_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    identity.checkin_url = format!("https://localhost:{port}");
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();

    let h1_cfg = tls_config(&env.server.pki, Some(&env.server.pki.issuing));
    let mut h2_cfg = (*h1_cfg).clone();
    h2_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let h2_cfg = Arc::new(h2_cfg);

    let srv_h2 = Arc::clone(&h2_enabled);
    let srv_h2_hits = Arc::clone(&h2_hits);
    let srv_h1_hits = Arc::clone(&h1_hits);
    let srv_state = env.server.clone();
    tokio::spawn(async move {
        let grpc_svc = AgentServiceServer::new(MinimalGrpc { hits: srv_h2_hits });
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let cfg = if srv_h2.load(Ordering::Acquire) {
                Arc::clone(&h2_cfg)
            } else {
                Arc::clone(&h1_cfg)
            };
            let grpc = grpc_svc.clone();
            let h1_hits = Arc::clone(&srv_h1_hits);
            let server = srv_state.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = TlsAcceptor::from(cfg).accept(tcp).await else {
                    return;
                };
                if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let svc = hyper_util::service::TowerToHyperService::new(grpc);
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                } else {
                    h1_hits.fetch_add(1, Ordering::Relaxed);
                    let cert = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| c.as_ref().to_vec());
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let (head_end, len) = loop {
                        let n = tls.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                            let len = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length:"))
                                .map_or(0, |v| v.trim().parse::<usize>().unwrap());
                            break (end + 4, len);
                        }
                    };
                    while buf.len() < head_end + len {
                        let n = tls.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let line = String::from_utf8_lossy(
                        &buf[..buf.iter().position(|&b| b == b'\r').unwrap()],
                    )
                    .into_owned();
                    let body = &buf[head_end..head_end + len];
                    let (status, ctype, out, _) = server.reply(&line, body, cert.as_deref());
                    let content_length = if (100..200).contains(&status) || status == 204 {
                        String::new()
                    } else {
                        format!("Content-Length: {}\r\n", out.len())
                    };
                    let reply = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\n{content_length}Connection: close\r\n\r\n",
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    if !((100..200).contains(&status) || status == 204) {
                        let _ = tls.write_all(&out).await;
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // Starts on primary gRPC.
    assert_eq!(ctx.client.transport_mode(), transport::TransportMode::Grpc);
    // First round suffers 3 HTTP/2 ALPN handshake failures -> switches to HTTPS+JSON fallback and succeeds.
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(
        ctx.client.transport_mode(),
        transport::TransportMode::HttpsFallback
    );
    assert_eq!(h2_hits.load(Ordering::Relaxed), 0);
    assert!(h1_hits.load(Ordering::Relaxed) >= 1);

    // The installed service supplies health. Its first gRPC round must encode the snapshot.
    let detail: palisade_proto::comms::health::HealthDetail =
        serde_json::from_value(serde_json::json!({
            "state": "running", "protection": "protected", "subsystems": []
        }))
        .unwrap();
    ctx.health = Some(Arc::new(move || Some(detail.clone())));
    // Enable HTTP/2 on the server and expire the retry probe timer -> next round probes and recovers gRPC!
    h2_enabled.store(true, Ordering::Release);
    ctx.client.expire_grpc_probe_due();
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(ctx.client.transport_mode(), transport::TransportMode::Grpc);
    assert_eq!(h2_hits.load(Ordering::Relaxed), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_commands_accept_valid_and_reject_tampered_expired_unsigned_wrong_target_and_replayed()
 {
    use palisade_proto::comms::commands::{
        COMMAND_FORMAT_VERSION, CommandAckStatus, CommandAction, CommandEnvelope, CommandPayload,
    };

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("signed-commands");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("cmd-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let executed = Arc::new(Mutex::new(Vec::new()));
    let exec_log = Arc::clone(&executed);
    ctx.on_command = Some(Box::new(move |cmd| {
        exec_log.lock().unwrap().push(cmd.command_id);
    }));

    let mk_payload = |id: &str, device: HostId, nonce_byte: u8, exp_offset_s: i64| CommandPayload {
        version: COMMAND_FORMAT_VERSION,
        command_id: uuid(id),
        tenant_id: identity.tenant,
        device_id: device,
        nonce: Base64::new(vec![nonce_byte; 16]).unwrap(),
        issued_at: Timestamp::from_unix_micros(now().unix_micros() - 60_000_000).unwrap(),
        expires_at: Timestamp::from_unix_micros(now().unix_micros() + exp_offset_s * 1_000_000)
            .unwrap(),
        action: CommandAction::CollectDiagnostics,
    };

    // 1. Valid signed command
    let valid_payload = mk_payload(
        "019a0000-0000-7000-8000-000000000501",
        identity.device,
        1,
        600,
    );
    let valid_env = CommandEnvelope::sign(
        &valid_payload,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();

    // 2. Tampered command (flip a byte inside payload after signing)
    let tampered_payload = mk_payload(
        "019a0000-0000-7000-8000-000000000502",
        identity.device,
        2,
        600,
    );
    let mut tampered_env = CommandEnvelope::sign(
        &tampered_payload,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();
    let mut altered = tampered_env.payload.as_bytes().to_vec();
    if let Some(last) = altered.last_mut() {
        *last ^= 0x20;
    }
    tampered_env.payload = Base64::new(altered).unwrap();

    // 3. Expired command
    let expired_payload = mk_payload(
        "019a0000-0000-7000-8000-000000000503",
        identity.device,
        3,
        -1,
    );
    let expired_env = CommandEnvelope::sign(
        &expired_payload,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();

    // 4. Unsigned command
    let unsigned_payload = mk_payload(
        "019a0000-0000-7000-8000-000000000504",
        identity.device,
        4,
        600,
    );
    let unsigned_env = CommandEnvelope {
        payload: Base64::new(serde_json::to_vec(&unsigned_payload).unwrap()).unwrap(),
        signatures: BoundedVec::default(),
    };

    // 5. Wrong device target
    let wrong_device_payload = mk_payload(
        "019a0000-0000-7000-8000-000000000505",
        HostId(uuid("019a0000-0000-7000-8000-000000000099")),
        5,
        600,
    );
    let wrong_device_env = CommandEnvelope::sign(
        &wrong_device_payload,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();

    {
        let mut s = env.server.state.lock().unwrap();
        s.signed_commands.extend([
            valid_env.clone(),
            tampered_env,
            expired_env,
            unsigned_env,
            wrong_device_env,
        ]);
    }

    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(*executed.lock().unwrap(), vec![valid_payload.command_id]);

    let acks = env.server.state.lock().unwrap().signed_command_acks.clone();
    let find_ack = |id| acks.iter().find(|a| a.command_id == id).unwrap();
    assert_eq!(
        find_ack(valid_payload.command_id).status,
        CommandAckStatus::Executed
    );
    assert_eq!(
        find_ack(expired_payload.command_id).status,
        CommandAckStatus::Rejected
    );
    assert_eq!(
        find_ack(expired_payload.command_id)
            .detail
            .as_ref()
            .map(|d| d.as_str()),
        Some("expired")
    );
    assert_eq!(
        find_ack(unsigned_payload.command_id).status,
        CommandAckStatus::Rejected
    );
    assert_eq!(
        find_ack(unsigned_payload.command_id)
            .detail
            .as_ref()
            .map(|d| d.as_str()),
        Some("unsigned")
    );
    assert_eq!(
        find_ack(wrong_device_payload.command_id).status,
        CommandAckStatus::Rejected
    );
    assert_eq!(
        find_ack(wrong_device_payload.command_id)
            .detail
            .as_ref()
            .map(|d| d.as_str()),
        Some("wrong_target")
    );

    // 6. Re-queuing the exact same valid signed command must be rejected as replayed.
    env.server
        .state
        .lock()
        .unwrap()
        .signed_commands
        .push(valid_env);
    env.server.state.lock().unwrap().signed_command_acks.clear();
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert_eq!(
        *executed.lock().unwrap(),
        vec![valid_payload.command_id],
        "replayed command must never execute twice"
    );
    let replay_acks = env.server.state.lock().unwrap().signed_command_acks.clone();
    assert_eq!(replay_acks.len(), 1);
    assert_eq!(replay_acks[0].status, CommandAckStatus::Rejected);
    assert_eq!(
        replay_acks[0].detail.as_ref().map(|d| d.as_str()),
        Some("replayed")
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_apply_window_defers_non_emergency_updates_and_emergency_command_bypasses() {
    use palisade_policy::model::{CommsSettings, PolicyApplyWindow};
    use palisade_proto::comms::commands::{
        COMMAND_FORMAT_VERSION, CommandAction, CommandEnvelope, CommandPayload,
    };

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("apply-window");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("window-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let trust: SharedTrust = Arc::new(arc_swap::ArcSwap::from_pointee(
        TrustSet::new(1, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    let cache = cache(&dir, trust.clone());
    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust),
        Some(cache.clone()),
        now(),
    )
    .unwrap();

    let window_settings = CommsSettings {
        policy_apply_window: PolicyApplyWindow::Daily {
            start: "02:00".into(),
            end: "04:00".into(),
            jitter_s: 0,
        },
        ..Default::default()
    };
    let publish = |version| {
        let (hash, envelope) = policy_envelope_for(
            &env.server.pki,
            version,
            palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
            |s| s.policy.settings.comms = Some(window_settings.clone()),
        );
        let mut state = env.server.state.lock().unwrap();
        state.trust_version = 2;
        state.policy = Some((version, hash, envelope));
    };

    // Anchor test timestamps to today's UTC midnight so they stay within the
    // test PKI's signing-key validity window on any calendar date.
    let day_start_s = now().unix_micros().div_euclid(1_000_000).div_euclid(86_400) * 86_400;
    let at_utc = |day_offset: i64, hour: i64, min: i64| {
        Timestamp::from_unix_micros(
            (day_start_s + day_offset * 86_400 + hour * 3600 + min * 60) * 1_000_000,
        )
        .unwrap()
    };

    // 12:00 UTC (outside 02:00..04:00): initial policy v10 activates immediately.
    let noon = at_utc(0, 12, 0);
    publish(10);
    assert!(matches!(
        ctx.round(noon).await,
        Round::Ok {
            policy_updated: true,
            ..
        }
    ));
    assert_eq!(cache.current().policy_version(), 10);

    // Publish v11 at 12:05 UTC (outside daily apply window): must be deferred!
    let noon_five = at_utc(0, 12, 5);
    publish(11);
    assert!(matches!(
        ctx.round(noon_five).await,
        Round::Ok {
            policy_updated: false,
            ..
        }
    ));
    assert_eq!(cache.current().policy_version(), 10);
    assert_eq!(ctx.deferred_policy_version(), Some(11));

    // Signed emergency RefreshPolicy bypasses daily apply window at 12:10 UTC!
    let noon_ten = at_utc(0, 12, 10);
    let emergency_cmd = CommandPayload {
        version: COMMAND_FORMAT_VERSION,
        command_id: uuid("019a0000-0000-7000-8000-000000000601"),
        tenant_id: identity.tenant,
        device_id: identity.device,
        nonce: Base64::new(vec![0x77; 16]).unwrap(),
        issued_at: noon_five,
        expires_at: at_utc(0, 13, 0),
        action: CommandAction::RefreshPolicy { emergency: true },
    };
    let signed_emergency = CommandEnvelope::sign(
        &emergency_cmd,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();
    env.server
        .state
        .lock()
        .unwrap()
        .signed_commands
        .push(signed_emergency);
    assert!(matches!(
        ctx.round(noon_ten).await,
        Round::Ok {
            policy_updated: true,
            ..
        }
    ));
    assert_eq!(cache.current().policy_version(), 11);
    assert_eq!(ctx.deferred_policy_version(), None);

    // Publish v12 at 12:15 UTC -> deferred; at 02:30 UTC next day (inside window) -> activates!
    publish(12);
    let noon_fifteen = at_utc(0, 12, 15);
    assert!(matches!(
        ctx.round(noon_fifteen).await,
        Round::Ok {
            policy_updated: false,
            ..
        }
    ));
    assert_eq!(ctx.deferred_policy_version(), Some(12));

    let in_window = at_utc(1, 2, 30);
    assert!(matches!(
        ctx.round(in_window).await,
        Round::Ok {
            policy_updated: true,
            ..
        }
    ));
    assert_eq!(cache.current().policy_version(), 12);
    assert_eq!(ctx.deferred_policy_version(), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_monitor_interface_change_resets_routes_and_triggers_immediate_checkin() {
    use palisade_policy::model::{CommsEndpoint, EndpointMode};
    use std::time::Duration;

    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("net-monitor-nudge");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("net-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let trust: SharedTrust = Arc::new(arc_swap::ArcSwap::from_pointee(
        TrustSet::new(1, now(), &[SignatureAlgorithm::EcdsaP384Sha384]).unwrap(),
    ));
    let cache = cache(&dir, trust.clone());
    let mut ctx = context(
        &identity,
        store,
        &config,
        Some(trust),
        Some(cache.clone()),
        now(),
    )
    .unwrap();
    let monitor = Arc::new(network::MockNetworkMonitor::new(
        network::NetworkLocation::Domain,
    ));
    ctx.network_monitor = Some(monitor.clone());
    assert_eq!(ctx.network_location(), network::NetworkLocation::Domain);
    assert!(!ctx.is_metered());

    // Reserve a dead preferred route and deliver the 2-endpoint list via a signed
    // policy with a long check-in interval so only the network-change nudge wakes the loop.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);
    let client_handle = ctx.client.clone();
    let (hash, envelope) = policy_envelope_for(
        &env.server.pki,
        10,
        palisade_policy::bundle::TargetScope::Device(uuid(DEVICE)),
        |s| {
            s.policy.settings.comms = Some(palisade_policy::model::CommsSettings {
                checkin_interval_s: 3600,
                jitter_pct: 0,
                push_enabled: false,
                endpoints: vec![
                    CommsEndpoint {
                        url: format!("https://localhost:{dead_port}"),
                        priority: 0,
                        mode: EndpointMode::Failover,
                    },
                    CommsEndpoint {
                        url: format!("https://localhost:{}", client_handle.endpoint().port),
                        priority: 1,
                        mode: EndpointMode::Failover,
                    },
                ],
                ..Default::default()
            });
        },
    );
    {
        let mut s = env.server.state.lock().unwrap();
        s.trust_version = 2;
        s.policy = Some((10, hash, envelope));
    }
    client_handle.set_failover_cooldown(Duration::from_secs(300));
    // Bootstrap policy once so the signed endpoints are installed.
    assert!(matches!(
        ctx.round(now()).await,
        Round::Ok {
            policy_updated: true,
            ..
        }
    ));

    let (stop, exit) = tokio::sync::oneshot::channel();
    let service = tokio::spawn(run(
        ctx,
        now,
        async {
            let _ = exit.await;
        },
        None,
    ));

    // Wait for first service loop check-in (marks dead route 0 unhealthy and falls back to route 1).
    tokio::time::timeout(Duration::from_secs(15), async {
        while env.server.state.lock().unwrap().check_ins.len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!client_handle.route_statuses()[0].healthy);

    // Trigger an interface change to Metered -> resets routes and triggers immediate check-in!
    monitor.set_location(network::NetworkLocation::Metered);
    tokio::time::timeout(Duration::from_secs(15), async {
        while env.server.state.lock().unwrap().check_ins.len() < 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    use network::NetworkMonitor as _;
    assert_eq!(monitor.location(), network::NetworkLocation::Metered);

    stop.send(()).unwrap();
    service.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn resolve_config_uses_installed_msi_settings_and_ignores_pinless_server_url() {
    let dir = data_dir("resolve-msi-settings");
    let pin = format!("sha256/{}", "ab".repeat(32));
    let no_env = |_: &str| None;

    // Install with ServerUrl + CaPin + Proxy resolves cleanly into bootstrap + proxy.
    let installed_full = |name: &str| match name {
        "ServerUrl" => Ok(Some("https://ctrl.example.test:8443".into())),
        "CaPin" => Ok(Some(pin.clone())),
        "Proxy" => Ok(Some("http://proxy.example.test:3128".into())),
        "PALISADE_DATA_DIR" => Ok(Some(dir.to_string_lossy().into_owned())),
        _ => Ok(None),
    };
    let resolved = host_config(&Default::default(), &no_env, &installed_full)
        .unwrap()
        .expect("bootstrap config from MSI settings");
    let (ep, parsed_pin) = resolved.bootstrap.expect("bootstrap tuple");
    assert_eq!(ep.host, "ctrl.example.test");
    assert_eq!(ep.port, 8443);
    assert_eq!(parsed_pin.to_string(), "ab".repeat(32));
    assert_eq!(resolved.proxy.as_ref().unwrap().host, "proxy.example.test");
    assert!(resolved.enrol.is_none());

    // Install with ServerUrl alone (no CaPin, as in packaging smoke tests) stays disabled.
    let installed_no_pin = |name: &str| match name {
        "ServerUrl" => Ok(Some("https://ctrl.example.test".into())),
        "PALISADE_DATA_DIR" => Ok(Some(dir.to_string_lossy().into_owned())),
        _ => Ok(None),
    };
    assert!(
        host_config(&Default::default(), &no_env, &installed_no_pin)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn load_or_enrol_consumes_dpapi_stashed_token_and_loads_proxy_auth() {
    let env = start("STASHED12345").await;
    let root_dir = data_dir("dpapi-stashed-enrol");
    let nested_data = root_dir.join("data");
    std::fs::create_dir_all(&nested_data).unwrap();
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));

    // Stash enroll.token.dpapi and proxy.auth.dpapi in the parent install root
    // (%ProgramData%\Palisade) while data_dir points to ...\Palisade\data.
    let sealed_tok = machine
        .protect(b"STASHED12345", crate::bootstrap::TOKEN_PURPOSE)
        .unwrap();
    std::fs::write(root_dir.join(crate::bootstrap::PROTECTED_FILE), &sealed_tok).unwrap();
    let creds = crate::bootstrap::ProxyCredentials::parse("svc-user:super-pass").unwrap();
    let sealed_proxy = machine
        .protect(
            serde_json::to_vec(&serde_json::json!({
                "username": creds.username(),
                "password": creds.password(),
            }))
            .unwrap()
            .as_slice(),
            crate::bootstrap::PROXY_AUTH_PURPOSE,
        )
        .unwrap();
    std::fs::write(
        root_dir.join(crate::bootstrap::PROXY_AUTH_FILE),
        sealed_proxy,
    )
    .unwrap();

    let endpoint =
        Endpoint::parse(&format!("https://localhost:{}", env.enrol_addr.port())).unwrap();
    let config = CommsConfig {
        data_dir: nested_data.clone(),
        enrol: None,
        bootstrap: Some((endpoint, env.server.pki.pin())),
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };

    let (identity, _store) = load_or_enrol(
        &config,
        Box::new(machine.clone()),
        device_facts("stashed-host").unwrap(),
        now(),
    )
    .await
    .unwrap();
    assert!(identity.enrolled_at_secs > Some(0));
    assert!(
        !root_dir.join(crate::bootstrap::PROTECTED_FILE).exists(),
        "enroll.token.dpapi must be consumed from parent bootstrap dir after enrolment"
    );

    // Also verify recovered already-enrolled startup cleans up any leftover token.
    std::fs::write(root_dir.join(crate::bootstrap::PROTECTED_FILE), &sealed_tok).unwrap();
    let _ = load_or_enrol(
        &config,
        Box::new(machine.clone()),
        device_facts("stashed-host").unwrap(),
        now(),
    )
    .await
    .unwrap();
    assert!(
        !root_dir.join(crate::bootstrap::PROTECTED_FILE).exists(),
        "stale enroll.token.dpapi must be consumed on recovered already-enrolled startup"
    );

    // Verify Basic proxy header encoding uses the stashed credentials.
    let mut proxy = Proxy::parse("http://proxy.example.test:3128").unwrap();
    proxy.with_basic_auth(&creds);
    assert_eq!(
        proxy.authorization.as_deref(),
        Some("Basic c3ZjLXVzZXI6c3VwZXItcGFzcw==")
    );
    let _ = std::fs::remove_dir_all(&root_dir);
}

#[test]
fn collect_hardware_facts_and_device_facts_for_platform() {
    use palisade_core::platform::{Hive, PlatformError, Registry, RegistryValue};
    use std::collections::BTreeMap;

    struct TestReg(BTreeMap<(String, String), RegistryValue>);
    impl Registry for TestReg {
        fn key_exists(&self, _hive: Hive, subkey: &str) -> Result<bool, PlatformError> {
            Ok(self.0.keys().any(|(k, _)| k == subkey))
        }
        fn value(
            &self,
            _hive: Hive,
            subkey: &str,
            name: &str,
        ) -> Result<Option<RegistryValue>, PlatformError> {
            Ok(self.0.get(&(subkey.to_owned(), name.to_owned())).cloned())
        }
        fn subkeys(&self, _hive: Hive, _subkey: &str) -> Result<Vec<String>, PlatformError> {
            Ok(Vec::new())
        }
    }

    let mut map = BTreeMap::new();
    map.insert(
        (
            r"SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001".to_owned(),
            "HwProfileGuid".to_owned(),
        ),
        RegistryValue::String("{12345678-1234-5678-9abc-def012345678}".into()),
    );
    map.insert(
        (
            r"HARDWARE\DESCRIPTION\System\BIOS".to_owned(),
            "BaseBoardSerialNumber".to_owned(),
        ),
        RegistryValue::String("PALISADE-BOARD-01".into()),
    );
    let reg = TestReg(map);
    let hw = collect_hardware_facts(Some(&reg));
    assert_eq!(
        hw.smbios_uuid.as_ref().map(|t| t.as_str()),
        Some("12345678-1234-5678-9abc-def012345678")
    );
    assert_eq!(
        hw.serial.as_ref().map(|t| t.as_str()),
        Some("PALISADE-BOARD-01")
    );

    struct TestEnv;
    impl palisade_core::platform::Environment for TestEnv {
        fn hostname(&self) -> palisade_core::platform::Result<String> {
            Ok("wkstn-42".into())
        }
        fn domain(&self) -> palisade_core::platform::Result<Option<String>> {
            Ok(Some("corp.example.test".into()))
        }
        fn os_version(
            &self,
        ) -> palisade_core::platform::Result<palisade_core::platform::OsVersion> {
            Ok(palisade_core::platform::OsVersion {
                major: 10,
                minor: 0,
                build: 22631,
                revision: 3527,
            })
        }
        fn architecture(&self) -> palisade_core::platform::Architecture {
            palisade_core::platform::Architecture::X64
        }
        fn addresses(
            &self,
        ) -> palisade_core::platform::Result<Vec<palisade_core::platform::InterfaceAddress>>
        {
            Ok(Vec::new())
        }
        fn connection_type(
            &self,
        ) -> palisade_core::platform::Result<palisade_core::platform::ConnectionType> {
            Ok(palisade_core::platform::ConnectionType::Unknown)
        }
        fn var(&self, _name: &str) -> Option<String> {
            None
        }
    }

    let facts = device_facts_for_platform("wkstn-42", &[], &TestEnv, &hw).unwrap();
    assert_eq!(facts.hostname.as_str(), "wkstn-42");
    assert_eq!(
        facts.os_build.as_ref().map(|t| t.as_str()),
        Some("10.0.22631.3527")
    );
    assert_eq!(
        facts.fqdn.as_ref().map(|t| t.as_str()),
        Some("wkstn-42.corp.example.test")
    );
    assert_eq!(
        facts.domain.as_ref().map(|t| t.as_str()),
        Some("corp.example.test")
    );
    assert_eq!(facts.smbios_uuid, hw.smbios_uuid);
    assert_eq!(facts.serial, hw.serial);
}
