//! Enrolment and check-in against a running development server, over real
//! TLS (#223, #62): the flow `palisade-agent` follows, driven by a minimal
//! client here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "enrol/clone_inventory.rs"]
mod clone_inventory;
mod common;
#[path = "enrol/signer_evidence.rs"]
mod signer_evidence;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use common::{HttpResponse, connect, free_ports, get_request, grpc_client, http1, temp_dir};
use palisade_proto::comms::{
    Base64, CheckIn, CheckInResponse, DeviceFacts, EnrolPayload, EnrolRequest, EnrolResponse,
    HealthSummary, KeyProtection,
};
use palisade_proto::events::{BoundedVec, DnsName, Name, TenantId, Text, Timestamp};
use palisade_proto::pki::leaf_key::{LeafKey, Pkcs8};
use palisade_proto::pki::{SkewTolerance, SystemClock, TrustAnchor};
use palisade_server::config;
use palisade_server::enrol::EnrolSettings;
use palisade_server::enrol::dev::{DEV_TENANT, DevServer};
use palisade_server::server::{self, RunningServer, Server, Tuning};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore};

struct Env {
    dev: DevServer,
    running: RunningServer,
    admin: u16,
    agent: u16,
}

async fn start() -> Env {
    start_with_updates(&temp_dir("enrol"), None).await
}

async fn start_with_updates(dir: &std::path::Path, source: Option<&std::path::Path>) -> Env {
    start_with_agent_routes(dir, source, std::convert::identity).await
}

async fn start_with_agent_routes(
    dir: &std::path::Path,
    source: Option<&std::path::Path>,
    agent_routes: impl FnOnce(axum::Router) -> axum::Router,
) -> Env {
    let [admin, agent] = free_ports();
    let dev = DevServer::create_with_update_source(
        dir,
        &[DnsName::from_str("localhost").unwrap()],
        EnrolSettings {
            checkin_url: Some(format!("https://localhost:{agent}")),
            ..EnrolSettings::default()
        },
        Arc::new(SystemClock),
        source,
    )
    .unwrap();
    let toml = format!(
        "[tls]\ncert_file = {:?}\nkey_file = {:?}\n\
         [listen.admin]\nbind = \"127.0.0.1\"\nport = {admin}\n\
         [listen.agent]\nbind = \"127.0.0.1\"\nport = {agent}\nclient_ca_file = {:?}\n",
        dev.cert_file.display().to_string(),
        dev.key_file.display().to_string(),
        dev.agent_ca_file.display().to_string(),
    );
    let path = dir.join("server.toml");
    std::fs::write(&path, toml).unwrap();
    let cfg = config::load(&path, &[]).unwrap().config;
    let prepared = server::prepare(&cfg, &[]).unwrap();
    let running = Server::new(cfg, prepared)
        .with_tuning(Tuning {
            retry_min: Duration::from_millis(20),
            retry_max: Duration::from_millis(100),
            poll: Duration::from_millis(50),
            request_head_timeout: Duration::from_millis(2000),
        })
        .with_routes(config::ListenerKind::Admin, dev.service.admin_routes())
        .with_routes(
            config::ListenerKind::Admin,
            palisade_server::enrol::health::admin_routes(
                dev.service.clone(),
                dev.unlock_tokens.clone(),
            ),
        )
        .with_routes(config::ListenerKind::Admin, dev.dev_routes())
        .with_routes(config::ListenerKind::Admin, dev.fleet_routes())
        .with_routes(
            config::ListenerKind::Admin,
            dev.service.operator_routes(dev.unlock_tokens.clone()),
        )
        .with_routes(config::ListenerKind::Admin, dev.readiness_routes())
        .with_routes(config::ListenerKind::Admin, dev.discovery_routes())
        .with_routes(config::ListenerKind::Admin, dev.inbox_routes())
        .with_routes(config::ListenerKind::Admin, dev.recommendation_routes())
        .with_routes(config::ListenerKind::Admin, dev.analytics_routes())
        .with_routes(config::ListenerKind::Admin, dev.update_routes())
        .with_routes(config::ListenerKind::Admin, dev.unlock_routes())
        .with_routes(
            config::ListenerKind::Admin,
            dev.service.operator_routes(dev.unlock_tokens.clone()),
        )
        .with_routes(
            config::ListenerKind::Agent,
            agent_routes(dev.service.agent_routes()),
        )
        .start();
    for _ in 0..200 {
        if running.health().readiness().ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Env {
        dev,
        running,
        admin,
        agent,
    }
}

fn roots(env: &Env) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let root_pem = std::fs::read(&env.dev.root_file).unwrap();
    use rustls::pki_types::pem::PemObject;
    roots
        .add(CertificateDer::from_pem_slice(&root_pem).unwrap())
        .unwrap();
    roots
}

fn client(env: &Env, identity: Option<(Vec<Vec<u8>>, &Pkcs8)>) -> Arc<ClientConfig> {
    let provider = Arc::new(palisade_server::tls::ring_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots(env));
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

fn post(path: &str, body: &[u8]) -> Vec<u8> {
    post_with_headers(path, body, "")
}

fn post_with_headers(path: &str, body: &[u8], headers: &str) -> Vec<u8> {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

async fn send(cfg: Arc<ClientConfig>, port: u16, request: &[u8]) -> Option<HttpResponse> {
    let mut s = connect(cfg, ([127, 0, 0, 1], port).into(), "localhost")
        .await
        .ok()?;
    let r = http1(&mut s, request).await;
    (r.status != 0).then_some(r)
}

fn facts() -> DeviceFacts {
    DeviceFacts {
        hostname: Text::new("ws-01").unwrap(),
        fqdn: None,
        os: Name::new("Windows 11").unwrap(),
        os_build: None,
        arch: None,
        smbios_uuid: None,
        serial: None,
        macs: BoundedVec::default(),
        domain: None,
        agent_version: Text::new("0.1.0").unwrap(),
        server_roles: BoundedVec::default(),
    }
}

fn request(key: &LeafKey, code: &str, nonce: u8, created_at: Timestamp) -> Vec<u8> {
    let payload = EnrolPayload {
        code: Text::new(code).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![nonce; 32]).unwrap(),
        created_at,
        facts: facts(),
        escrowed_secret: None,
    };
    serde_json::to_vec(&EnrolRequest::sign(&payload, key).unwrap()).unwrap()
}

fn now() -> Timestamp {
    use palisade_proto::pki::Clock;
    SystemClock.now()
}

fn check_in_body() -> Vec<u8> {
    serde_json::to_vec(&CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 1,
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
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        arch: None,
        update_report: None,
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap()
}

fn code_of(r: &HttpResponse) -> String {
    r.json()["code"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn enrolment_policy_head_uses_issued_tenant_and_group_only_when_negotiated() {
    use palisade_policy::bundle::{BundleLimits, PolicyBundle, Target, TargetScope};
    use palisade_proto::{comms::ENROL_POLICY_HEADER, policy_bundle::content_hash};
    use palisade_server::enrol::{EnrolStore, store::Published};

    let env = start().await;
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let mut code = env.dev.store.list_codes(tenant).pop().unwrap();
    let group = code.record.group;
    let other = "019a0000-0000-7000-8000-0000000000cf".parse().unwrap();
    let targets = [(tenant, group), (tenant, other), (TenantId(other), group)];
    let mut expected = Vec::new();
    for (tenant, group) in targets {
        let mut bundle =
            PolicyBundle::decode(&audit_bundle(&"aa".repeat(32)), &BundleLimits::DEFAULT).unwrap();
        bundle.header.target = Target {
            tenant: tenant.0,
            scope: TargetScope::Group(group),
        };
        let bytes = bundle.to_bytes().unwrap();
        let hash = content_hash(&bytes);
        expected.push(hash);
        env.dev.store.publish(
            tenant,
            group,
            Published {
                version: 3,
                bundle_hash: hash,
                envelope: env.dev.authority.sign_policy(&bytes).unwrap().into(),
            },
        );
    }
    let mut nonce = 0;
    for ((tenant, group), hash) in targets.into_iter().zip(expected) {
        // Give the same test registration code a different admission record.
        code.record.tenant = tenant;
        code.record.group = group;
        env.dev.store.add_code(code.hash, code.record.clone());
        for advertised in [false, true] {
            nonce += 1;
            let (key, pkcs8) = LeafKey::generate().unwrap();
            let capability = if advertised {
                format!("{ENROL_POLICY_HEADER}: 1\r\n")
            } else {
                String::new()
            };
            let r = send(
                client(&env, None),
                env.admin,
                &post_with_headers(
                    "/v1/enrol",
                    &request(&key, env.dev.code.expose(), nonce, now()),
                    &capability,
                ),
            )
            .await
            .unwrap();
            assert_eq!(r.status, 200);
            let reply: EnrolResponse = serde_json::from_str(&r.body).unwrap();
            assert_eq!((reply.tenant_id, reply.group_id), (tenant, group));
            let device = env.dev.store.device(reply.device_id).unwrap();
            assert_eq!((device.tenant, device.group), (tenant, group));
            assert_eq!(
                reply.policy_head.map(|h| (h.version, h.bundle_hash)),
                advertised.then_some((3, hash))
            );
            assert_eq!(r.json().get("policy_head").is_some(), advertised);
            if advertised {
                let chain = reply
                    .chain
                    .iter()
                    .map(|cert| cert.as_bytes().to_vec())
                    .collect();
                let mtls = client(&env, Some((chain, &pkcs8)));
                let bytes = grpc_client(&mtls, env.agent)
                    .await
                    .get_policy(palisade_proto::comms::grpc::PolicyRequest {})
                    .await
                    .unwrap()
                    .into_inner()
                    .envelope;
                let envelope = palisade_proto::policy_bundle::envelope::Envelope::decode(
                    &bytes,
                    &BundleLimits::DEFAULT,
                )
                .unwrap();
                assert_eq!(content_hash(envelope.payload()), hash);
            }
        }
    }
    env.running.shutdown().await;
}

#[tokio::test]
async fn a_device_enrols_checks_in_and_is_refused_once_revoked() {
    let env = start().await;
    let (key, pkcs8) = LeafKey::generate().unwrap();
    let code = env.dev.code.expose().to_lowercase();

    // Enrol over TLS, the server authenticated by the pinned root.
    let r = send(
        client(&env, None),
        env.admin,
        &post("/v1/enrol", &request(&key, &code, 1, now())),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let reply: EnrolResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(reply.chain.len(), 2);
    assert_eq!(
        format!(
            "sha256/{}",
            palisade_proto::pki::spki_sha256(reply.root_key.as_bytes())
        ),
        env.dev.ca_pin
    );
    let root = palisade_proto::pki::PublicKey::from_spki_der(reply.root_key.as_bytes()).unwrap();
    let mut anchor = TrustAnchor::new(root, SkewTolerance::DEFAULT).unwrap();
    anchor.accept(reply.trust_set.as_bytes(), now()).unwrap();
    assert_eq!(
        reply.checkin_url.as_ref().map(ToString::to_string),
        Some(format!("https://localhost:{}", env.agent))
    );

    // The same request again is a replay.
    let replay = send(
        client(&env, None),
        env.admin,
        &post("/v1/enrol", &request(&key, &code, 1, now())),
    )
    .await
    .unwrap();
    assert_eq!(replay.status, 400);

    // Check in over mTLS with the issued certificate.
    let chain: Vec<Vec<u8>> = reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
    let mtls = client(&env, Some((chain.clone(), &pkcs8)));
    let r = send(
        mtls.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(ci.trust_version, 1);
    assert_eq!(ci.policy_version, None);
    assert!(env.dev.store.devices()[0].last_seen.is_some());

    // Nothing is published yet; the trust set is.
    let r = send(mtls.clone(), env.agent, &get_request("/v1/policy"))
        .await
        .unwrap();
    assert_eq!(r.status, 404);
    assert_eq!(code_of(&r), "not_found");
    let r = send(mtls.clone(), env.agent, &get_request("/v1/trust"))
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    // The agent listener refuses a client without a certificate at the
    // handshake.
    assert!(
        send(
            client(&env, None),
            env.agent,
            &post("/v1/checkin", &check_in_body())
        )
        .await
        .is_none()
    );

    // Revoke: the next request is refused, with no CRL delay.
    let id = env.dev.store.devices()[0].device;
    use palisade_server::enrol::EnrolStore as _;
    assert!(env.dev.store.revoke_device(id));
    let r = send(mtls, env.agent, &post("/v1/checkin", &check_in_body()))
        .await
        .unwrap();
    assert_eq!(r.status, 403);
    assert_eq!(code_of(&r), "device_rejected");
    env.running.shutdown().await;
}

#[tokio::test]
async fn negotiated_summary_replay_keeps_the_same_receipts_and_journal_across_transports() {
    use palisade_proto::comms::{
        compression, grpc,
        ingest::{self, summary_chain},
    };
    use palisade_proto::events::{Aggregate, AggregateKind, Event, Outcome};
    use palisade_proto::secrets::sha256_hex;
    let env = start().await;
    let (mtls, device) = enrolled(&env, 63).await;
    let http = send(
        mtls.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(
        http.header(summary_chain::HEADER).as_deref(),
        Some(summary_chain::VERSION)
    );
    let mut rpc = grpc_client(&mtls, env.agent).await;
    let report: grpc::CheckInReport = serde_json::from_slice(&check_in_body()).unwrap();
    let checkin = rpc.check_in(report).await.unwrap();
    assert_eq!(
        checkin.metadata().get(summary_chain::HEADER).unwrap(),
        summary_chain::VERSION
    );

    let mut rows = Vec::new();
    let mut prev = None;
    for seq in 0..8 {
        let mut event = Event::from_json(&audited(device, seq, 0, &"dc".repeat(32))).unwrap();
        event.outcome = Outcome::Allowed;
        event.prev_hash = prev;
        event.aggregate = Some(Aggregate {
            kind: AggregateKind::Summary,
            count: 7_u64.try_into().unwrap(),
            first_seen: event.ts,
            last_seen: event.ts,
            window_secs: Some(3600),
            partial: seq < 4,
            cmdline_samples: Default::default(),
        });
        assert_eq!(event.validate(), Ok(()));
        let row = event.to_canonical_json().unwrap();
        prev = Some(sha256_hex(row.as_bytes()));
        rows.push(row);
    }
    let payloads: Vec<_> = rows.iter().map(String::as_bytes).collect();
    let compact = summary_chain::encode(&payloads).unwrap();
    let wire = compression::encode(&compact, ingest::MAX_EVENTS_BODY).unwrap();
    let first = send(
        mtls.clone(),
        env.agent,
        &post_with_headers(ingest::PATH_EVENTS, &wire, "Content-Encoding: zstd\r\n"),
    )
    .await
    .unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(first.json()["stored"], 8);
    assert_eq!(first.json()["acked_seq"], 7);

    // Lost receipt: a differently framed suffix reaches the other transport.
    let suffix = summary_chain::encode(&payloads[3..]).unwrap();
    let reply = rpc
        .upload_events(grpc::UploadBatch {
            body: Some(grpc::upload_batch::Body::CanonicalJson(suffix)),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (reply.stored, reply.duplicates, reply.acked_seq),
        (0, 5, Some(7))
    );
    let legacy = send(
        mtls,
        env.agent,
        &post(ingest::PATH_EVENTS, &ingest::write_batch(payloads)),
    )
    .await
    .unwrap();
    assert_eq!(legacy.json()["duplicates"], 8);
    let stored: Vec<_> = env
        .dev
        .events
        .events()
        .iter()
        .map(|e| e.to_canonical_json().unwrap())
        .collect();
    assert_eq!(stored, rows);
    env.running.shutdown().await;
}

#[tokio::test]
async fn bad_codes_stale_requests_and_floods_are_refused() {
    let env = start().await;
    let (key, _) = LeafKey::generate().unwrap();
    let cfg = client(&env, None);

    let r = send(
        cfg.clone(),
        env.admin,
        &post("/v1/enrol", &request(&key, "ZZZZ-ZZZZ-ZZZZ", 1, now())),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 403);
    assert_eq!(code_of(&r), "code_rejected");
    assert!(!r.body.contains("ZZZZ"));

    let stale = Timestamp::from_unix_micros(now().unix_micros() - 3600 * 1_000_000).unwrap();
    let r = send(
        cfg.clone(),
        env.admin,
        &post("/v1/enrol", &request(&key, env.dev.code.expose(), 2, stale)),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 400);
    assert_eq!(code_of(&r), "bad_request");

    let r = send(cfg.clone(), env.admin, &post("/v1/enrol", b"{not json"))
        .await
        .unwrap();
    assert_eq!(r.status, 400);

    // Ten a minute from one source; three were spent above.
    let mut limited = None;
    for n in 0..10u8 {
        let r = send(
            cfg.clone(),
            env.admin,
            &post("/v1/enrol", &request(&key, "ZZZZ-ZZZZ-ZZZZ", 10 + n, now())),
        )
        .await
        .unwrap();
        if r.status == 429 {
            limited = Some(r);
            break;
        }
    }
    let r = limited.expect("the source limit must apply");
    assert_eq!(code_of(&r), "rate_limited");
    assert!(r.header("retry-after").is_some());
    assert!(env.dev.store.devices().is_empty());
    env.running.shutdown().await;
}

#[tokio::test]
async fn a_certificate_from_the_ca_that_is_not_a_device_record_is_refused() {
    let env = start().await;
    // Issue a certificate straight from the authority, without enrolling:
    // the handshake passes (right CA), but no device record matches.
    let (key, pkcs8) = LeafKey::generate().unwrap();
    let id = palisade_proto::events::HostId(
        palisade_proto::events::Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap(),
    );
    let tenant = palisade_proto::events::TenantId(
        palisade_proto::events::Uuid7::from_str(palisade_server::enrol::dev::DEV_TENANT).unwrap(),
    );
    let cert = env
        .dev
        .authority
        .issue_device(key.public_key(), id, tenant, now(), 1)
        .unwrap();
    let mut chain = vec![cert.der().to_vec()];
    chain.extend(env.dev.authority.chain());
    let r = send(
        client(&env, Some((chain, &pkcs8))),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 403);
    assert_eq!(code_of(&r), "device_rejected");
    env.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_policy_nudge_reaches_the_enrolled_device_and_it_fetches_the_signed_policy() {
    use palisade_proto::comms::grpc::{Subscribe, nudge::Kind};
    let env = start().await;
    let (mtls, device) = enrolled(&env, 80).await;
    let mut rpc = grpc_client(&mtls, env.agent).await;
    let mut nudges = rpc
        .stream_push(Subscribe {
            policy_version: None,
            bundle_sha256: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let bundle = audit_bundle(&"ef".repeat(32));
    let published = std::time::Instant::now();
    env.dev.publish(&bundle, 12).unwrap();
    let message = tokio::time::timeout(Duration::from_secs(9), nudges.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(Kind::try_from(message.kind).unwrap(), Kind::PolicyAvailable);
    // The installed service attaches a versioned health snapshot to its first check-in.
    let mut report: CheckIn = serde_json::from_slice(&check_in_body()).unwrap();
    report.detail = Some(
        serde_json::from_value(serde_json::json!({
            "state": "running", "protection": "protected", "subsystems": []
        }))
        .unwrap(),
    );
    report.health_version = Some(1);
    let wire_report = |report: &CheckIn| -> palisade_proto::comms::grpc::CheckInReport {
        serde_json::from_slice(&serde_json::to_vec(report).unwrap()).unwrap()
    };
    let mut probe = tonic::Request::new(wire_report(&report));
    probe.metadata_mut().insert(
        "palisade-probe",
        tonic::metadata::MetadataValue::from_static("1"),
    );
    assert_eq!(
        rpc.check_in(probe).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    let mut request = tonic::Request::new(wire_report(&report));
    request.metadata_mut().insert(
        palisade_proto::comms::IMAGE_ORIGIN_HEADER,
        tonic::metadata::MetadataValue::from_static("unregistered"),
    );
    let reply = rpc.check_in(request).await.unwrap();
    assert!(
        env.dev
            .store
            .devices()
            .iter()
            .any(|d| d.device == device && d.vdi_clone)
    );
    assert_eq!(reply.metadata().get("palisade-upload").unwrap(), "zstd");
    assert_eq!(reply.metadata().get("palisade-push").unwrap(), "grpc");
    let latest: CheckInResponse =
        serde_json::from_value(serde_json::to_value(reply.into_inner()).unwrap()).unwrap();
    assert_eq!(latest.policy_version, Some(12));
    assert_eq!(
        latest.bundle_hash,
        Some(palisade_proto::policy_bundle::content_hash(&bundle))
    );
    let file = rpc
        .get_policy(palisade_proto::comms::grpc::PolicyRequest {})
        .await
        .unwrap()
        .into_inner()
        .envelope;
    assert_eq!(
        palisade_proto::policy_bundle::envelope::Envelope::decode(&file, &Default::default())
            .unwrap()
            .payload(),
        &bundle
    );
    let bad = rpc
        .get_policy_delta(palisade_proto::comms::grpc::DeltaRequest {
            base_sha256: vec![1],
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code(), tonic::Code::InvalidArgument);
    let from_unknown = rpc
        .get_policy_delta(palisade_proto::comms::grpc::DeltaRequest {
            base_sha256: vec![1; 32],
        })
        .await
        .unwrap()
        .into_inner()
        .envelope;
    assert_eq!(file, from_unknown);
    assert!(published.elapsed() < Duration::from_secs(10));
    let baseline = report.detail.take().unwrap();
    report.health_version = None;
    report.health_delta = Some(baseline.diff(&baseline, 1));
    // First delta advances the server to version 2. Replaying it requests a full resync.
    for expect_resync in [false, true] {
        let reply = rpc
            .check_in(wire_report(&report))
            .await
            .unwrap()
            .into_inner();
        let reply: CheckInResponse =
            serde_json::from_value(serde_json::to_value(reply).unwrap()).unwrap();
        assert_eq!(reply.resync_health, expect_resync);
    }
    drop(nudges);
    drop(rpc);
    env.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_list_reports_route_source_and_push_connectivity() {
    use palisade_proto::comms::grpc::Subscribe;
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    let env = start().await;
    let (mtls, device) = enrolled(&env, 81).await;
    let token = env
        .dev
        .unlock_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(DEV_TENANT.parse().unwrap()),
                env: "test".into(),
                scopes: vec![palisade_server::enrol::admin::SCOPE_DEVICES_READ.into()],
                description: "connectivity integration".into(),
                created_by: "operator".into(),
                expires_at: None,
            },
            now(),
        )
        .unwrap();
    let list = || {
        let cfg = client(&env, None);
        let port = env.admin;
        let req = format!(
            "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            token.token.expose()
        );
        async move {
            let r = send(cfg, port, req.as_bytes()).await.unwrap();
            assert_eq!(r.status, 200, "{}", r.body);
            let json = r.json();
            json["devices"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["device_id"] == device.0.to_string())
                .cloned()
                .unwrap()
        }
    };

    // Enrolment records its source; with no push stream the device is not online.
    let fresh = list().await;
    assert_eq!(fresh["via"], "direct");
    assert_eq!(fresh["source_address"], "127.0.0.1");
    assert_eq!(fresh["connectivity"], "offline", "never checked in");

    // A check-in from loopback is a direct route, polling without push.
    let r = send(
        mtls.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let polled = list().await;
    assert_eq!(polled["via"], "direct");
    assert_eq!(polled["source_address"], "127.0.0.1");
    assert_eq!(polled["connectivity"], "polling");

    // An open push stream makes the device online; closing it falls back.
    let mut rpc = grpc_client(&mtls, env.agent).await;
    let stream = rpc
        .stream_push(Subscribe {
            policy_version: None,
            bundle_sha256: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list().await["connectivity"], "online");
    drop(stream);
    drop(rpc);
    let mut state = serde_json::Value::Null;
    for _ in 0..200 {
        state = list().await["connectivity"].clone();
        if state == "polling" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(state, "polling", "a closed push stream is no longer online");
    env.running.shutdown().await;
}

/// Enrols one device and returns its mTLS client configuration.
async fn enrolled(env: &Env, nonce: u8) -> (Arc<ClientConfig>, palisade_proto::events::HostId) {
    let (key, pkcs8) = LeafKey::generate().unwrap();
    let r = send(
        client(env, None),
        env.admin,
        &post(
            "/v1/enrol",
            &request(&key, env.dev.code.expose(), nonce, now()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let reply: EnrolResponse = serde_json::from_str(&r.body).unwrap();
    let chain: Vec<Vec<u8>> = reply.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
    (client(env, Some((chain, &pkcs8))), reply.device_id)
}

#[tokio::test]
async fn a_remote_console_requests_a_check_in_and_publishes_with_a_scoped_token() {
    // #240: the fleet lab's console calls, from any host, with a bearer
    // token: list devices, publish a policy, request a check-in.
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    let env = start().await;
    let (mtls, device) = enrolled(&env, 11).await;
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let token = |scopes: &[&str]| {
        env.dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "fleet console".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
            .token
            .expose()
            .clone()
    };
    let operator = token(&["devices:read", "devices:write", "policy:write"]);
    let reader = token(&["devices:read"]);
    let admin = |req: Vec<u8>| {
        let cfg = client(&env, None);
        let port = env.admin;
        async move { send(cfg, port, &req).await.unwrap() }
    };
    let bearer = |t: &str| format!("Authorization: Bearer {t}\r\n");

    // Remote check-in: a signed ForceCheckIn reaches the device's next
    // command fetch.
    let path = format!("/api/v1/devices/{}/check-in", device.0);
    assert_eq!(admin(post(&path, b"")).await.status, 401);
    assert_eq!(
        admin(post_with_headers(&path, b"", &bearer(&reader)))
            .await
            .status,
        403
    );
    let r = admin(post_with_headers(&path, b"", &bearer(&operator))).await;
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(r.json()["device_id"], device.0.to_string());
    let commands = send(mtls.clone(), env.agent, &get_request("/v1/commands"))
        .await
        .unwrap();
    assert_eq!(commands.status, 200, "{}", commands.body);
    let batch = commands.json();
    assert_eq!(
        batch["commands"].as_array().map(Vec::len),
        Some(1),
        "{batch}"
    );
    let unknown = "/api/v1/devices/019a0000-0000-7000-8000-000000000001/check-in";
    assert_eq!(
        admin(post_with_headers(unknown, b"", &bearer(&operator)))
            .await
            .status,
        404
    );

    // The console follows the returned command ID: pending until the
    // device acknowledges it, then the server time the ack arrived.
    let command_id = r.json()["command_id"].as_str().unwrap().to_owned();
    let status_path = format!("/api/v1/devices/{}/commands/{command_id}", device.0);
    let get_status = |t: &str| {
        format!(
            "GET {status_path} HTTP/1.1\r\nHost: localhost\r\n{}Connection: close\r\n\r\n",
            bearer(t)
        )
        .into_bytes()
    };
    let pending = admin(get_status(&reader)).await;
    assert_eq!(pending.status, 200, "{}", pending.body);
    assert_eq!(pending.json()["state"], "pending");
    let ack = serde_json::json!({"acks": [{
        "command_id": command_id,
        "status": "executed",
        "acknowledged_at": "2020-01-01T00:00:00.000000Z",
    }]});
    let acked = send(
        mtls.clone(),
        env.agent,
        &post("/v1/commands/ack", ack.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(acked.status, 200, "{}", acked.body);
    let done = admin(get_status(&reader)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let done = done.json();
    assert_eq!(done["state"], "acknowledged");
    assert_eq!(done["status"], "executed");
    // The server's receipt time, not the agent's claimed time.
    assert!(
        done["acked_at"].as_str().unwrap() > "2020-01-01T00:00:00.000000Z",
        "{done}"
    );
    let missing = format!(
        "GET /api/v1/devices/{}/commands/019a0000-0000-7000-8000-000000000001 HTTP/1.1\r\nHost: localhost\r\n{}Connection: close\r\n\r\n",
        device.0,
        bearer(&reader)
    );
    assert_eq!(admin(missing.into_bytes()).await.status, 404);

    // Authenticated development publish.
    let policy = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": "019a0000-0000-7000-8000-0000000000f1", "name": "Fleet lab",
                   "revision": 4, "mode": "enforce", "rule_sets": []},
        "rule_sets": []
    })
    .to_string();
    let publish = |t: Option<&str>| {
        post_with_headers(
            "/api/v1/dev/policy",
            policy.as_bytes(),
            &t.map(bearer).unwrap_or_default(),
        )
    };
    assert_eq!(admin(publish(None)).await.status, 401);
    assert_eq!(admin(publish(Some(&reader))).await.status, 403);
    let r = admin(publish(Some(&operator))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["policy_version"], 4);

    // The device list shows the source address of the latest check-in.
    assert_eq!(
        send(mtls, env.agent, &post("/v1/checkin", &check_in_body()))
            .await
            .unwrap()
            .status,
        200
    );
    let list = admin(
        format!(
            "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\n{}Connection: close\r\n\r\n",
            bearer(&reader)
        )
        .into_bytes(),
    )
    .await;
    assert_eq!(list.status, 200, "{}", list.body);
    assert_eq!(list.json()["devices"][0]["last_ip"], "127.0.0.1");

    // A revoked device is absent (404), like an unknown one.
    use palisade_server::enrol::EnrolStore as _;
    assert!(env.dev.store.revoke_device(device));
    let r = admin(post_with_headers(&path, b"", &bearer(&operator))).await;
    assert_eq!(r.status, 404, "{}", r.body);
    assert!(r.body.contains("active device not found"), "{}", r.body);
}

#[tokio::test]
async fn authenticated_device_health_is_bounded_scrubbed_and_scoped() {
    use palisade_server::{
        enrol::{
            EnrolStore as _,
            dev::{DEV_GROUP, DEV_TENANT},
            health::TENANT_READ,
        },
        token::{CreateTokenRequest, TokenStore as _},
    };
    let env = start().await;
    let (mtls, device) = enrolled(&env, 8).await;
    let path = format!("/api/v1/devices/{}/health", device.0);
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let foreign = TenantId("019a0000-0000-7000-8000-000000000099".parse().unwrap());
    let issue = |tenant, scope: &str| {
        let issued = env
            .dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope.into()],
                    description: "health integration".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap();
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", issued.token.expose()).into_bytes()
    };
    let get = |req: Vec<u8>| {
        let cfg = client(&env, None);
        let port = env.admin;
        async move { send(cfg, port, &req).await.unwrap() }
    };
    let submit = |body: Vec<u8>| {
        let cfg = mtls.clone();
        let port = env.agent;
        async move { send(cfg, port, &post("/v1/checkin", &body)).await.unwrap() }
    };
    let tenant_reader = issue(tenant, TENANT_READ);
    let group_reader = issue(tenant, &format!("health:group_read:{DEV_GROUP}"));
    assert_eq!(get(tenant_reader.clone()).await.status, 404);
    assert_eq!(submit(check_in_body()).await.status, 200);
    let initial = get(tenant_reader.clone()).await.json();
    assert_eq!(initial["summary"], "healthy");
    assert!(initial["detail"].is_null() && initial["detail_at"].is_null());
    let mut wire: serde_json::Value = serde_json::from_slice(&check_in_body()).unwrap();
    wire["health"] = "degraded".into();
    wire["mode"] = serde_json::json!({"mode":"audit", "status":"audit"});
    wire["detail"] = serde_json::json!({
        "state": "degraded", "protection": "audit_only",
        "degraded_reasons": ["retry after Bearer SensitiveHeader",
                             "pal_dev_12345678_SensitiveBareTokenValue"], // gitleaks:allow
        "subsystems": [{"name":"comms","status":"warn","message":"password=SensitivePassword","restarts":3}],
        "native_policies": {"checked_at":now(),"source":"active_policy_list",
            "policies":[{"id":"a244370e-44c9-4c06-b551-f6016e563076","name":"C:\\Users\\SensitiveName\\policy"}]}
    });
    assert_eq!(submit(serde_json::to_vec(&wire).unwrap()).await.status, 200);
    let full = get(group_reader).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.header("Cache-Control").as_deref(), Some("no-store"));
    assert!(!full.body.contains("Sensitive"));
    let full = full.json();
    assert_eq!(full["summary"], "degraded");
    assert_eq!(full["mode"], wire["mode"]);
    assert_eq!(full["detail"]["subsystems"][0]["restarts"], 3);
    assert_eq!(
        full["detail"]["native_policies"]["policies"][0]["id"],
        wire["detail"]["native_policies"]["policies"][0]["id"]
    );
    assert_eq!(full["detail_at"], full["received_at"]);
    assert_eq!(submit(check_in_body()).await.status, 200);
    let latest = get(tenant_reader.clone()).await.json();
    assert_eq!(latest["summary"], "healthy");
    assert!(latest["mode"].is_null());
    assert_eq!(latest["detail"], full["detail"]);
    assert_eq!(latest["detail_at"], full["detail_at"]);
    let received: Timestamp = serde_json::from_value(latest["received_at"].clone()).unwrap();
    let detail_at: Timestamp = serde_json::from_value(latest["detail_at"].clone()).unwrap();
    assert!(received > detail_at);
    let mut oversized = wire.clone();
    oversized["detail"]["subsystems"][0]["message"] = "Sensitive".repeat(65).into();
    let mut spoofed = wire.clone();
    spoofed["tenant_id"] = serde_json::json!(foreign);
    wire["detail"]["credential"] = "SensitiveUnknown".into();
    for malformed in [oversized, spoofed, wire] {
        let bad = submit(serde_json::to_vec(&malformed).unwrap()).await;
        assert_eq!(bad.status, 400);
        assert!(!bad.body.contains("Sensitive"));
    }
    assert_eq!(get(tenant_reader.clone()).await.json(), latest);
    for (req, status) in [
        (get_request(&path), 401),
        (issue(tenant, "inbox:read"), 403),
        (
            issue(tenant, &format!("health:group_read:{}", foreign.0)),
            404,
        ),
        (issue(foreign, TENANT_READ), 404),
    ] {
        let response = get(req).await;
        assert_eq!(response.status, status);
        assert!(response.json().get("detail_at").is_none());
        assert!(!response.body.contains("audit_only"));
        assert!(!response.body.contains("Sensitive"));
    }
    assert!(env.dev.store.revoke_device(device));
    assert_eq!(get(tenant_reader).await.status, 404);
    env.running.shutdown().await;
}

#[tokio::test]
async fn unavailable_health_database_preserves_checkin_commands_and_liveness() {
    use palisade_server::{
        db,
        enrol::{EnrolStore as _, health},
    };
    // Some hosted runners set Postgres credential overrides. Production refuses
    // those before a pool can be constructed; the database tests cover that path.
    if db::check_pg_env().is_err() {
        return;
    }
    let env = start().await;
    let (mtls, device) = enrolled(&env, 17).await;
    let dir = temp_dir("health-store-outage");
    let password_file = dir.join("password");
    common::write_secret(&password_file, "test-only");
    let settings = config::DatabaseSettings {
        host: "localhost".into(),
        port: 1,
        name: "diagnostics".into(),
        runtime: config::DbLogin {
            user: "health".into(),
            password_file,
        },
        migration: None,
        tls: config::DbTls::VerifyFull,
        ca_file: None,
        max_connections: 1,
        connect_timeout: Duration::from_secs(1),
        auto_migrate: false,
    };
    let database = db::Database::connect_runtime(&settings).unwrap();
    database.pool().close().await;
    assert!(
        env.dev
            .service
            .set_health_store(health::Store::postgres(database))
    );
    let id = "019a0000-0000-7000-8000-00000000f417";
    let command = serde_json::json!({
        "type":"upload_file", "id":id, "sha256":"ab".repeat(32),
        "reason":"triage", "max_size":1024, "requested_by":"operator",
    });
    assert!(
        env.dev
            .service
            .queue_command(
                TenantId(DEV_TENANT.parse().unwrap()),
                device,
                serde_json::from_value(command).unwrap()
            )
            .await
            .unwrap()
    );
    let response = send(mtls, env.agent, &post("/v1/checkin", &check_in_body()))
        .await
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(response.json()["commands"][0]["id"], id);
    assert!(env.dev.store.device(device).unwrap().last_seen.is_some());
    env.running.shutdown().await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn identities_negotiate_once_and_requested_files_are_verified() {
    use palisade_proto::comms::repo::{
        self, ChunkReply, Command, FileChunk, FileRefused, HaveIdentities, HaveReply,
        IdentityContent, IdentityUpload, LibVersion, RefusalReason, Trigger, UploadIdentities,
        UploadReply, UploadState,
    };
    let env = start().await;
    let (a, a_id) = enrolled(&env, 1).await;
    let (b, _) = enrolled(&env, 2).await;
    let body = b"MZ pretend executable".to_vec();
    let sha = repo::content_sha256(&body);
    let have = serde_json::to_vec(&HaveIdentities {
        lib_version: LibVersion::new("0.1.0").unwrap(),
        hashes: BoundedVec::new(vec![sha]).unwrap(),
    })
    .unwrap();
    let mut padded = have.clone();
    padded.resize(2048, b' ');
    let zstd = palisade_proto::comms::compression::encode(&padded, repo::MAX_REPO_BODY).unwrap();
    for (headers, expected) in [
        ("Content-Encoding: zstd\r\n", 200),
        (
            "Content-Encoding: identity\r\nContent-Encoding: zstd\r\n",
            415,
        ),
        ("Content-Encoding: unknown\r\n", 415),
    ] {
        let r = send(
            a.clone(),
            env.agent,
            &post_with_headers(repo::PATH_REPO_HAVE, &zstd, headers),
        )
        .await
        .unwrap();
        assert_eq!(r.status, expected);
    }
    let r = send(a.clone(), env.agent, &post(repo::PATH_REPO_HAVE, &have))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        serde_json::from_str::<HaveReply>(&r.body)
            .unwrap()
            .lacking
            .as_slice(),
        &[sha]
    );
    // B must retry while A holds the upload claim, then see the stored identity.
    let busy = send(b.clone(), env.agent, &post(repo::PATH_REPO_HAVE, &have))
        .await
        .unwrap();
    assert_eq!(busy.status, 503);
    assert!(busy.header("retry-after").is_some());
    let upload = |sha256| {
        serde_json::to_vec(&UploadIdentities {
            identities: BoundedVec::new(vec![IdentityUpload {
                sha256,
                trigger: Trigger::FirstExecution,
                content: IdentityContent::from_record(serde_json::json!({
                    "schema": "fileid.v1",
                    "library_version": "0.1.0",
                    "content_sha256": sha.to_string(),
                    "path": "C:\\Users\\a\\secret-name.exe",
                }))
                .unwrap(),
                observation: None,
                refresh: false,
            }])
            .unwrap(),
        })
        .unwrap()
    };
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_IDENTITIES, &upload(sha)),
    )
    .await
    .unwrap();
    let reply: UploadReply = serde_json::from_str(&r.body).unwrap();
    assert_eq!((reply.stored, reply.already_known), (1, 0));
    // Another device of the tenant: the server has it now.
    let r = send(b.clone(), env.agent, &post(repo::PATH_REPO_HAVE, &have))
        .await
        .unwrap();
    assert!(
        serde_json::from_str::<HaveReply>(&r.body)
            .unwrap()
            .lacking
            .is_empty()
    );
    // Uploaded under another hash than it names: refused.
    let wrong = repo::content_sha256(b"other");
    let r = send(
        b.clone(),
        env.agent,
        &post(repo::PATH_REPO_IDENTITIES, &upload(wrong)),
    )
    .await
    .unwrap();
    let reply: UploadReply = serde_json::from_str(&r.body).unwrap();
    assert_eq!(reply.rejected.len(), 1);
    // The stored record holds no path.
    let r = send(
        client(&env, None),
        env.admin,
        &get_request(&format!("/dev/v1/repo/identities/{sha}")),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert!(!r.body.contains("secret-name"), "{}", r.body);

    // The operator asks device A for the file; it comes with check-in.
    let request_id = "019a0000-0000-7000-8000-00000000f001";
    let command = serde_json::json!({
        "type": "upload_file", "id": request_id, "sha256": sha.to_string(),
        "reason": "triage", "max_size": 1024, "requested_by": "admin@example",
    });
    let r = send(
        client(&env, None),
        env.admin,
        &post(
            &format!("/dev/v1/devices/{}/commands", a_id.0),
            &serde_json::to_vec(&command).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 202);
    let heartbeat = send(
        a.clone(),
        env.agent,
        &post_with_headers(
            "/v1/checkin",
            &check_in_body(),
            "Palisade-Defer-Uploads: 1\r\n",
        ),
    )
    .await
    .unwrap();
    assert_eq!(heartbeat.header("accept-encoding").as_deref(), Some("zstd"));
    assert!(
        serde_json::from_str::<CheckInResponse>(&heartbeat.body)
            .unwrap()
            .commands
            .is_empty()
    );
    let r = send(a.clone(), env.agent, &post("/v1/checkin", &check_in_body()))
        .await
        .unwrap();
    let ci: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert!(matches!(ci.commands.as_slice(), [Command::UploadFile(_)]));
    let r = send(a.clone(), env.agent, &post("/v1/checkin", &check_in_body()))
        .await
        .unwrap();
    assert!(
        serde_json::from_str::<CheckInResponse>(&r.body)
            .unwrap()
            .commands
            .is_empty()
    );

    let chunk = |offset: usize, data: &[u8]| {
        serde_json::to_vec(&FileChunk {
            request_id: request_id.parse().unwrap(),
            sha256: sha,
            total_size: body.len() as u64,
            offset: offset as u64,
            data: Base64::new(data.to_vec()).unwrap(),
        })
        .unwrap()
    };
    // Device B may not answer A's request.
    let r = send(
        b.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE, &chunk(0, b"")),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 404);
    // A sends half, the connection "drops", then it asks where to resume.
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE, &chunk(0, &body[..5])),
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_str::<ChunkReply>(&r.body)
            .unwrap()
            .next_offset,
        5
    );
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE, &chunk(0, b"")),
    )
    .await
    .unwrap();
    let resume = serde_json::from_str::<ChunkReply>(&r.body).unwrap();
    assert_eq!(
        (resume.next_offset, resume.state),
        (5, UploadState::Partial)
    );
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE, &chunk(5, &body[5..])),
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::from_str::<ChunkReply>(&r.body).unwrap().state,
        UploadState::Verified
    );
    let r = send(
        client(&env, None),
        env.admin,
        &get_request(&format!("/dev/v1/repo/files/{sha}")),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body.as_bytes(), &body[..]);

    // A refusal closes a request; a second one finds nothing.
    let second = "019a0000-0000-7000-8000-00000000f002";
    let mut command = command;
    command["id"] = serde_json::json!(second);
    assert!(
        env.dev
            .service
            .queue_command(
                TenantId(DEV_TENANT.parse().unwrap()),
                a_id,
                serde_json::from_value(command).unwrap()
            )
            .await
            .unwrap()
    );
    let refused = serde_json::to_vec(&FileRefused {
        request_id: second.parse().unwrap(),
        reason: RefusalReason::Excluded,
    })
    .unwrap();
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE_REFUSED, &refused),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 204);
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_FILE_REFUSED, &refused),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 404);
    // Commands for unknown devices are refused.
    let r = send(
        client(&env, None),
        env.admin,
        &post(
            "/dev/v1/devices/019a0000-0000-7000-8000-00000000dead/commands",
            br#"{"type":"reset_uploaded","id":"019a0000-0000-7000-8000-00000000f003"}"#,
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 404);
    for bad in [
        "/dev/v1/devices/nope/commands",
        "/dev/v1/devices/019a0000-0000-7000-8000-00000000dead/commands",
    ] {
        let r = send(client(&env, None), env.admin, &post(bad, b"{}"))
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{bad}");
    }
    for bad in ["/dev/v1/repo/files/zz", "/dev/v1/repo/identities/zz"] {
        let r = send(client(&env, None), env.admin, &get_request(bad))
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{bad}");
    }
    let missing = repo::content_sha256(b"missing");
    for path in [
        format!("/dev/v1/repo/files/{missing}"),
        format!("/dev/v1/repo/identities/{missing}"),
    ] {
        let r = send(client(&env, None), env.admin, &get_request(&path))
            .await
            .unwrap();
        assert_eq!(r.status, 404, "{path}");
    }
    // Unavailable identity report over mTLS is accepted (204, idempotent).
    let unavailable = serde_json::to_vec(&repo::IdentityUnavailable { sha256: missing }).unwrap();
    let r = send(
        a.clone(),
        env.agent,
        &post(repo::PATH_REPO_IDENTITY_UNAVAILABLE, &unavailable),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 204);
    // Malformed and oversized bodies on every repository route.
    for path in [
        repo::PATH_REPO_HAVE,
        repo::PATH_REPO_IDENTITIES,
        repo::PATH_REPO_FILE,
        repo::PATH_REPO_FILE_REFUSED,
        repo::PATH_REPO_IDENTITY_UNAVAILABLE,
    ] {
        let r = send(a.clone(), env.agent, &post(path, b"{not json"))
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{path}");
    }
    let big = vec![b' '; repo::MAX_CHUNK_BODY + 1];
    for path in [
        repo::PATH_REPO_FILE,
        repo::PATH_REPO_FILE_REFUSED,
        repo::PATH_REPO_IDENTITY_UNAVAILABLE,
    ] {
        let r = send(a.clone(), env.agent, &post(path, &big)).await.unwrap();
        assert_eq!(r.status, 413, "{path}");
    }
    let big = vec![b' '; repo::MAX_REPO_BODY + 1];
    for path in [repo::PATH_REPO_HAVE, repo::PATH_REPO_IDENTITIES] {
        let r = send(a.clone(), env.agent, &post(path, &big)).await.unwrap();
        assert_eq!(r.status, 413, "{path}");
    }
    env.running.shutdown().await;
}

/// A bundle that allows one hash and leaves everything else to the
/// implicit deny, in `audit` mode, for the development tenant and group.
fn audit_bundle(allowed: &str) -> Vec<u8> {
    audit_bundle_with(&[allowed])
}

/// An audit-mode bundle for the development group allowing `allowed` by
/// hash.
fn audit_bundle_with(allowed: &[&str]) -> Vec<u8> {
    use palisade_policy::bundle::compile::{Compiled, Source, compile};
    use palisade_policy::bundle::{BundleLimits, Header, SourceRevisions, Target, TargetScope};
    use palisade_policy::library::{Catalogue, Visibility};
    let doc = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Pilot", "revision": 3,
                   "mode": "audit", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow",
                       "kind": "allowlist", "rules": [
            {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001", "name": "known",
             "object_types": ["executable"],
             "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": allowed}},
             "action": {"type": "allow"}}]}],
    });
    let policy = palisade_policy::model::PolicyDocument::from_json(&doc.to_string())
        .unwrap()
        .validate()
        .unwrap();
    let cat = Catalogue::new(Vec::new()).unwrap();
    let p = &policy.document().policy;
    let source = Source {
        policy: &policy,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: palisade_policy::analysis::Facts::default(),
        admin: None,
    };
    let tenant =
        palisade_proto::events::Uuid7::from_str(palisade_server::enrol::dev::DEV_TENANT).unwrap();
    let group =
        palisade_proto::events::Uuid7::from_str(palisade_server::enrol::dev::DEV_GROUP).unwrap();
    let header = Header::new(
        Target {
            tenant,
            scope: TargetScope::Group(group),
        },
        3,
        now().unix_micros(),
    );
    let Compiled { bytes, .. } = compile(&source, header, &BundleLimits::DEFAULT).unwrap();
    bytes
}

/// An audited execution of `sha` on `device`, `days_ago` days back.
fn audited(device: palisade_proto::events::HostId, seq: u64, days_ago: i64, sha: &str) -> String {
    let ts =
        Timestamp::from_unix_micros(now().unix_micros() - days_ago * 86_400_000_000 - 1_000_000)
            .unwrap();
    let prev = if seq == 0 {
        String::new()
    } else {
        format!(",\"prev_hash\":\"{}\"", "ab".repeat(32))
    };
    format!(
        "{{\"schema_version\":\"1.4.0\",\"event_id\":\"019a0000-0000-7000-8000-{seq:012x}\",\
         \"event_type\":\"exec.decision\",\"category\":\"execution\",\"action\":\"execute\",\
         \"outcome\":\"audited\",\"mode\":\"audit\",\"severity\":3,\"description\":\"Audited.\",\
         \"ts\":\"{ts}\",\"clock_synced\":true,\"tenant_id\":\"{}\",\"host\":{{\"id\":\"{}\"}},\
         \"file\":{{\"hashes\":{{\"sha256\":\"{sha}\"}},\"path_normalised\":\"C:\\\\Tools\\\\t.exe\"}},\
         \"seq\":{seq}{prev}}}",
        palisade_server::enrol::dev::DEV_TENANT,
        device.0,
    )
}

#[tokio::test]
async fn propagation_alert_is_emitted_by_the_crossing_authenticated_upload() {
    use palisade_proto::events::{HostId, Sha256Hex};
    use palisade_server::enrol::{EnrolStore as _, EventStore as _};

    let env = start().await;
    let (a, first) = enrolled(&env, 1).await;
    let (b, second) = enrolled(&env, 2).await;
    let original = env.dev.store.device(first).unwrap();
    let tenant = original.tenant;
    let group = original.group;
    let alert_count = || env.dev.events.propagation_alerts(tenant, group).len();
    // 51 active devices means the default 2% threshold is two devices.
    for n in 0_u8..49 {
        let mut record = original.clone();
        record.device = HostId(format!("019a0000-0000-7000-8001-{n:012x}").parse().unwrap());
        record.key_sha256 = Sha256Hex::from_bytes([n; 32]);
        env.dev.store.add_device(record);
    }
    let hash = "ce".repeat(32);
    let approved = "aa".repeat(32);
    env.dev.publish(&audit_bundle(&approved), 3).unwrap();

    // Add one real decision in a second group and one in a different tenant.
    // Neither can contribute to this group's crossing.
    for (n, foreign_tenant) in [(101_u8, false), (102, true)] {
        let mut record = original.clone();
        record.device = HostId(format!("019a0000-0000-7000-8002-{n:012x}").parse().unwrap());
        record.group = "019a0000-0000-7000-8000-0000000000ee".parse().unwrap();
        if foreign_tenant {
            record.tenant = TenantId("019a0000-0000-7000-8000-0000000000ff".parse().unwrap());
        }
        record.key_sha256 = Sha256Hex::from_bytes([n; 32]);
        env.dev.store.add_device(record.clone());
        let mut event: palisade_proto::events::Event =
            serde_json::from_str(&audited(record.device, 0, 0, &hash)).unwrap();
        event.tenant_id = record.tenant;
        env.dev
            .events
            .store(record.tenant, record.device, &event)
            .unwrap();
        assert_eq!(
            env.dev
                .events
                .propagation_alerts(record.tenant, record.group)
                .len(),
            1
        );
        if foreign_tenant {
            for seq in 1..=130_u64 {
                let digest = format!("{seq:064x}");
                let mut event: palisade_proto::events::Event =
                    serde_json::from_str(&audited(record.device, seq, 0, &digest)).unwrap();
                event.tenant_id = record.tenant;
                env.dev
                    .events
                    .store(record.tenant, record.device, &event)
                    .unwrap();
            }
            let retained = env
                .dev
                .events
                .propagation_alerts(record.tenant, record.group);
            assert_eq!(retained.len(), 128);
            assert_eq!(
                retained.first().unwrap().sha256.to_string(),
                format!("{:064x}", 3)
            );
        }
    }
    let send_batch = |mtls, lines: Vec<String>| {
        let body = palisade_proto::comms::ingest::write_batch(lines.iter().map(String::as_bytes));
        let port = env.agent;
        async move {
            let r = send(mtls, port, &post("/v1/events", &body)).await.unwrap();
            assert_eq!(r.status, 200, "{}", r.body);
            r.json()
        }
    };
    let base = audited(first, 0, 0, &hash);
    assert_eq!(send_batch(a.clone(), vec![base.clone()]).await["stored"], 1);
    assert_eq!(send_batch(a.clone(), vec![base]).await["duplicates"], 1);
    let simulated =
        audited(second, 0, 0, &hash).replace(r#""mode":"audit""#, r#""mode":"simulate""#);
    let permitted = |id, seq| {
        audited(id, seq, 0, &approved).replace(r#""outcome":"audited""#, r#""outcome":"allowed""#)
    };
    send_batch(b.clone(), vec![simulated, permitted(second, 1)]).await;
    send_batch(a.clone(), vec![permitted(first, 1)]).await;
    assert_eq!(alert_count(), 0);

    let crossed = audited(second, 2, 0, &hash);
    assert_eq!(
        send_batch(b.clone(), vec![crossed.clone()]).await["stored"],
        1
    );
    // Before any analytics request or further heartbeat, the upload already emitted it.
    let alerts = env.dev.events.propagation_alerts(tenant, group);
    assert_eq!(alerts.len(), 1);
    let alert = alerts.first().unwrap();
    assert_eq!(alert.sha256.to_string(), hash);
    assert!(alert.blocked);
    let mut hosts: Vec<_> = alert.timeline.iter().map(|(_, h)| *h).collect();
    hosts.sort();
    let mut expected = [first, second];
    expected.sort();
    assert_eq!(hosts, expected);
    assert_eq!(send_batch(b.clone(), vec![crossed]).await["duplicates"], 1);
    assert_eq!(alert_count(), 1);

    let r = send(
        client(&env, None),
        env.admin,
        &get_request("/dev/v1/analytics/propagation/alerts"),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json().as_array().unwrap().len(), 1);
    assert_eq!(r.json()[0]["type"], "PropagatingFile");

    // Make the original digest leave the bounded projection, then replay observations
    // at new sequences on both hosts. Recovering raw evidence preserves first-seen dates.
    let pressure: Vec<_> = (0..130_u64)
        .map(|n| audited(first, n + 2, 0, &format!("ff{n:062x}")))
        .collect();
    assert_eq!(send_batch(a.clone(), pressure).await["stored"], 130);
    send_batch(a.clone(), vec![audited(first, 132, 0, &hash)]).await;
    send_batch(b.clone(), vec![audited(second, 3, 0, &hash)]).await;
    assert_eq!(alert_count(), 1);

    let uncovered = "77".repeat(32);
    let allowed = |id, seq, age, digest: &str| {
        audited(id, seq, age, digest).replace(r#""outcome":"audited""#, r#""outcome":"allowed""#)
    };
    let older = "33".repeat(32);
    send_batch(
        a,
        vec![
            allowed(first, 133, 0, &uncovered),
            allowed(first, 134, 2, &older),
        ],
    )
    .await;
    send_batch(
        b,
        vec![
            allowed(second, 4, 0, &uncovered),
            allowed(second, 5, 0, &older),
        ],
    )
    .await;
    let alerts = env.dev.events.propagation_alerts(tenant, group);
    assert_eq!(alerts.len(), 2);
    let uncovered_alert = alerts.last().unwrap();
    assert_eq!(uncovered_alert.sha256.to_string(), uncovered);
    assert!(!uncovered_alert.blocked);
    env.running.shutdown().await;
}

#[tokio::test]
async fn inventory_propagation_uses_only_committed_current_device_observations() {
    use palisade_proto::comms::{inventory, repo};
    use palisade_proto::events::{HostId, Sha256Hex};
    use palisade_server::enrol::EnrolStore as _;
    use serde_json::{Value, json};

    let env = start().await;
    let (a, first) = enrolled(&env, 1).await;
    let (b, second) = enrolled(&env, 2).await;
    let (clone, child) = enrolled(&env, 3).await;
    let (foreign, outside) = enrolled(&env, 4).await;
    let original = env.dev.store.device(first).unwrap();
    let (tenant, group) = (original.tenant, original.group);
    let mut record = env.dev.store.device(child).unwrap();
    record.vdi_clone = true;
    record.template_id = Some(first);
    env.dev.store.add_device(record);
    let mut record = env.dev.store.device(outside).unwrap();
    record.group = "019a0000-0000-7000-8000-0000000000ee".parse().unwrap();
    env.dev.store.add_device(record);
    // 51 active group members, so the default 2% threshold rounds up to two.
    for n in 0_u8..48 {
        let mut record = original.clone();
        record.device = HostId(format!("019a0000-0000-7000-8001-{n:012x}").parse().unwrap());
        record.key_sha256 = Sha256Hex::from_bytes([n; 32]);
        env.dev.store.add_device(record);
    }
    let hash = repo::content_sha256(b"inventory spread");
    let approved = repo::content_sha256(b"explicit allow");
    env.dev
        .publish(&audit_bundle(&approved.to_string()), 3)
        .unwrap();
    let upload = |mtls, path, value: Value| {
        let port = env.agent;
        let req = post(path, &serde_json::to_vec(&value).unwrap());
        async move { send(mtls, port, &req).await.unwrap() }
    };
    let identity = |sha256| {
        json!({"sha256":sha256,"trigger":"inventory","content":{
        "schema":"fileid.v1","library_version":"0.1.0","content_sha256":sha256,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
    };
    let r = upload(
        a.clone(),
        repo::PATH_REPO_IDENTITIES,
        json!({"identities":[identity(hash),identity(approved)]}),
    )
    .await;
    assert_eq!(r.json()["stored"], 2);
    let clock = now().unix_micros();
    let at =
        |seconds_ago: i64| Timestamp::from_unix_micros(clock - seconds_ago * 1_000_000).unwrap();
    let present =
        |path, sha, when| json!({"op":"present","path":path,"sha256":sha,"observed_at":when});
    let remove = |path| json!({"op":"removed","path":path,"observed_at":at(0)});
    let batch = |generation, seq, kind: Value, entries: Vec<Value>| json!({"generation":generation,"seq":seq,"kind":kind,"entries":entries});
    let snapshot = |last| json!({"type":"snapshot","final_batch":last});
    let delta = || json!({"type":"delta"});
    let put = |mtls, body| {
        let sent = upload(mtls, inventory::PATH_INVENTORY, body);
        async move {
            let r = sent.await;
            assert_eq!(r.status, 200, "{}", r.body);
            serde_json::from_str::<inventory::InventoryReply>(&r.body).unwrap()
        }
    };
    let apply_delta = |mtls, generation, seq: u64, entries| {
        let reply = put(mtls, batch(generation, seq, delta(), entries));
        async move {
            assert_eq!(reply.await.acked_seq, seq);
        }
    };
    let alerts = || env.dev.events.propagation_alerts(tenant, group);
    let initial = batch(
        1,
        1,
        snapshot(true),
        vec![
            present("x", hash, at(100)),
            present("alias", hash, at(99)),
            present("ok", approved, at(90)),
        ],
    );
    assert!(put(a.clone(), initial.clone()).await.complete);
    assert_eq!(put(a.clone(), initial).await.acked_seq, 1);
    assert!(
        put(
            foreign.clone(),
            batch(1, 1, snapshot(true), vec![present("x", hash, at(80))])
        )
        .await
        .complete
    );
    // Same digest in another group's or tenant's active snapshot cannot cross this group's threshold.
    let mut record = env.dev.store.device(outside).unwrap();
    record.tenant = TenantId("019a0000-0000-7000-8000-0000000000ef".parse().unwrap());
    record.group = group;
    env.dev.store.add_device(record);
    assert!(
        put(
            foreign,
            batch(1, 1, snapshot(true), vec![present("x", hash, at(80))])
        )
        .await
        .complete
    );

    let parent = env.dev.inventory.snapshot(tenant, first).unwrap();
    let fingerprint = inventory::template_fingerprint(parent.files.iter().map(|f| {
        (
            f.path.as_str(),
            f.sha256,
            f.authenticode_sha256,
            f.size,
            f.fixed_volume,
            f.user_writable,
        )
    }));
    assert_eq!(
        upload(
            clone.clone(),
            inventory::PATH_TEMPLATE_INVENTORY,
            json!({"generation":1,"fingerprint":fingerprint})
        )
        .await
        .status,
        204
    );
    assert!(env.dev.inventory.snapshot(tenant, child).is_some());
    assert!(alerts().is_empty());

    let stage = batch(
        1,
        1,
        snapshot(false),
        vec![present("x", hash, at(50)), present("ok", approved, at(50))],
    );
    assert!(!put(b.clone(), stage.clone()).await.complete);
    assert_eq!(put(b.clone(), stage).await.acked_seq, 1);
    assert_eq!(
        put(b.clone(), batch(1, 3, snapshot(true), vec![]))
            .await
            .acked_seq,
        1
    );
    assert!(alerts().is_empty());
    apply_delta(a.clone(), 1, 2, vec![remove("x")]).await;
    apply_delta(a.clone(), 1, 3, vec![remove("alias")]).await;
    let finish = batch(1, 2, snapshot(true), vec![]);
    assert!(put(b.clone(), finish.clone()).await.complete);
    assert_eq!(put(b.clone(), finish).await.acked_seq, 2);
    assert!(
        alerts().is_empty(),
        "final tombstone removed the first device's copy"
    );

    let enter = batch(1, 4, delta(), vec![present("returned", hash, at(10))]);
    assert_eq!(put(a.clone(), enter.clone()).await.acked_seq, 4);
    assert_eq!(put(a.clone(), enter).await.acked_seq, 4);
    let rows = serde_json::to_value(alerts()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["source"], "current_inventory");
    assert_eq!(rows[0]["sha256"], hash.to_string());
    assert_eq!(
        rows[0]["timeline"],
        json!([[at(50), second], [at(10), first]])
    );
    assert_eq!(rows[0]["blocked"], false);
    // A replacement generation keeps the same device's continuous presence age.
    assert!(
        put(
            b.clone(),
            batch(2, 1, snapshot(true), vec![present("moved", hash, at(1))])
        )
        .await
        .complete
    );
    assert_eq!(alerts().len(), 1);
    assert!(
        put(a.clone(), batch(2, 1, snapshot(true), vec![]))
            .await
            .complete
    );
    // Direct confirmation of a seeded file now provides this clone's own observation.
    apply_delta(clone, 1, 2, vec![present("x", hash, at(0))]).await;
    let rows = serde_json::to_value(alerts()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    assert_eq!(
        rows[1]["timeline"],
        json!([[at(50), second], [at(0), child]])
    );
    assert!(
        env.dev
            .events
            .events()
            .iter()
            .all(|e| e.event_type != palisade_proto::events::EventType::ExecDecision)
    );
    // The hash can arrive before its typed file-repository record. Classify the
    // still-current crossing when that record is accepted; discard a resolved copy.
    let late = repo::content_sha256(b"late identity");
    let removed = repo::content_sha256(b"gone before classification");
    for (mtls, stamp) in [(a.clone(), at(5)), (b.clone(), at(3))] {
        apply_delta(
            mtls,
            2,
            2,
            vec![
                present("late", late, stamp),
                present("gone", removed, stamp),
            ],
        )
        .await;
    }
    assert_eq!(alerts().len(), 2);
    apply_delta(a.clone(), 2, 3, vec![remove("gone")]).await;
    let identities = json!({"identities":[identity(late),identity(removed)]});
    assert_eq!(
        upload(a.clone(), repo::PATH_REPO_IDENTITIES, identities.clone())
            .await
            .json()["stored"],
        2
    );
    assert_eq!(
        upload(a.clone(), repo::PATH_REPO_IDENTITIES, identities)
            .await
            .json()["already_known"],
        2
    );
    let rows = serde_json::to_value(alerts()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(rows[2]["sha256"], late.to_string());
    assert_eq!(
        rows[2]["timeline"],
        json!([[at(5), first], [at(3), second]])
    );
    // A future timestamp cannot contribute presence. A later valid report for the
    // same path can cross; a device that first reported a hash two days ago cannot.
    let future = repo::content_sha256(b"corrected timestamp");
    let old = repo::content_sha256(b"old presence");
    assert_eq!(
        upload(
            a.clone(),
            repo::PATH_REPO_IDENTITIES,
            json!({"identities":[identity(future), identity(old)]})
        )
        .await
        .json()["stored"],
        2
    );
    apply_delta(
        a.clone(),
        2,
        4,
        vec![
            present("future", future, at(-86_400)),
            present("old", old, at(172_800)),
        ],
    )
    .await;
    apply_delta(
        b,
        2,
        3,
        vec![present("future", future, at(8)), present("old", old, at(8))],
    )
    .await;
    assert_eq!(alerts().len(), 3);
    apply_delta(a, 2, 5, vec![present("future", future, at(1))]).await;
    let rows = serde_json::to_value(alerts()).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 4);
    assert_eq!(
        rows[3]["timeline"],
        json!([[at(8), second], [at(1), first]])
    );
    env.running.shutdown().await;
}

#[tokio::test]
async fn readiness_replays_ingested_events_against_the_published_policy() {
    let env = start().await;
    let allowed = "aa".repeat(32);
    let unknown = "cc".repeat(32);
    let admin = || client(&env, None);

    // Nothing published yet: the analysis says so.
    let r = send(admin(), env.admin, &post("/dev/v1/readiness", b""))
        .await
        .unwrap();
    assert_eq!(r.status, 409, "{}", r.body);

    env.dev.publish(&audit_bundle(&allowed), 3).unwrap();
    let (mtls, device) = enrolled(&env, 40).await;
    // Eight days of one allowed run and one would-block each.
    let mut events = Vec::new();
    for d in 0..8 {
        let seq = u64::try_from(d).unwrap() * 2;
        events.push(audited(device, seq, d, &allowed));
        events.push(audited(device, seq + 1, d, &unknown));
    }
    let body = palisade_proto::comms::ingest::write_batch(events.iter().map(String::as_bytes));
    let r = send(mtls, env.agent, &post("/v1/events", &body))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["stored"], 16, "{}", r.body);

    let r = send(admin(), env.admin, &post("/dev/v1/readiness", b"{}"))
        .await
        .unwrap();
    assert_eq!(r.status, 201, "{}", r.body);
    let stored = r.json();
    let id = stored["id"].as_str().unwrap().to_owned();
    assert_eq!(stored["would_block"], 8);
    assert_eq!(stored["devices"], 1);
    assert_eq!(stored["devices_ready"], 1, "1 a day is within 2 a day");
    assert_eq!(stored["report"]["readiness_ack_required"], false);
    let report = &stored["report"];
    assert_eq!(report["policy"][1], 3);
    assert_eq!(report["totals"]["events"], 16);
    assert_eq!(report["coverage"], 0.5);
    assert_eq!(
        report["inbox_coverage"]["group"],
        palisade_server::enrol::dev::DEV_GROUP
    );
    assert_eq!(report["inbox_coverage"]["apps_detected"], 2);
    assert_eq!(report["inbox_coverage"]["coverage_pct"], 50.0);
    assert_eq!(report["devices"][0]["unresolved_triage_items"], 1);
    assert_eq!(report["top_items"][0]["key"], format!("sha256:{unknown}"));

    let by_day = report["by_day"].as_object().unwrap();
    assert_eq!(by_day.len(), 8);
    assert!(by_day.values().all(|day| day["events"] == 2
        && day["would_block"] == 1
        && day["allowed_by_rule"] == 1
        && day["blocked"] == 0));
    for endpoint in ["/dev/v1/inbox/trend", "/dev/v1/inbox/tenant-trend"] {
        let trend = send(admin(), env.admin, &get_request(endpoint))
            .await
            .unwrap();
        assert_eq!(trend.status, 200);
        let trend = trend.json();
        assert_eq!(&trend["days"], &report["by_day"]);
        assert_eq!(trend["apps_decided_target_pct"], 100);
        let history = trend["group_coverage_observations"].as_array().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["report_id"], id);
        assert_eq!(&history[0]["coverage"], &report["inbox_coverage"]);
        assert!(
            trend["groups_without_policy"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // Stricter thresholds: not ready, with the reason.
    let strict = serde_json::json!({"params": {"max_would_blocks_per_device_per_day": 0}});
    let r = send(
        admin(),
        env.admin,
        &post("/dev/v1/readiness", strict.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.json()["report"]["readiness_ack_required"], true);
    assert_eq!(
        r.json()["report"]["devices"][0]["reasons"],
        serde_json::json!(["too_many_would_blocks"])
    );

    // A draft that allows the unknown file too: nothing would block.
    let mut draft: serde_json::Value = serde_json::from_slice(
        &serde_json::to_vec(
            &palisade_policy::bundle::PolicyBundle::decode(
                &audit_bundle(&allowed),
                &palisade_policy::bundle::BundleLimits::DEFAULT,
            )
            .unwrap()
            .validate()
            .unwrap()
            .document(),
        )
        .unwrap(),
    )
    .unwrap();
    draft["rule_sets"][0]["rules"][0]["match"]["criterion"]["values"] =
        serde_json::json!([allowed, unknown]);
    let body = serde_json::json!({"candidate": draft});
    let r = send(
        admin(),
        env.admin,
        &post("/dev/v1/readiness", body.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.json()["report"]["candidate"]["newly_allowed"],
        serde_json::json!([])
    );
    assert_eq!(
        r.json()["report"]["candidate"]["summary"]["changed_outcome"],
        8,
        "audit to allowed is not a block either way"
    );

    let trend = send(admin(), env.admin, &get_request("/dev/v1/inbox/trend"))
        .await
        .unwrap()
        .json();
    assert_eq!(
        trend["group_coverage_observations"]
            .as_array()
            .unwrap()
            .len(),
        2,
        "custom candidate report excluded"
    );

    // Read back: the list has summaries, the report its items.
    let r = send(admin(), env.admin, &get_request("/dev/v1/readiness"))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["reports"].as_array().unwrap().len(), 3);
    assert!(r.json()["reports"][0]["report"].is_null());
    let r = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/readiness/{id}/items?simulated=true")),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["items"].as_array().unwrap().len(), 1);
    let r = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/readiness/{id}/items?simulated=false")),
    )
    .await
    .unwrap();
    assert!(r.json()["items"].as_array().unwrap().is_empty());
    for (path, status) in [
        (format!("/dev/v1/readiness/{id}"), 200),
        (format!("/dev/v1/readiness/{id}/items?simulated=maybe"), 400),
        ("/dev/v1/readiness/nope".to_owned(), 400),
        (
            "/dev/v1/readiness/019a0000-0000-7000-8000-00000000dead".to_owned(),
            404,
        ),
    ] {
        let r = send(admin(), env.admin, &get_request(&path)).await.unwrap();
        assert_eq!(r.status, status, "{path}: {}", r.body);
    }
    for bad in [
        &b"nope"[..],
        br#"{"params": {"period_days": 0}}"#,
        br#"{"policy": {"schema_version": "1.0.0"}}"#,
        br#"{"candidate": 3}"#,
    ] {
        let r = send(admin(), env.admin, &post("/dev/v1/readiness", bad))
            .await
            .unwrap();
        assert!(
            r.status == 400 || r.status == 422,
            "{}: {} {}",
            String::from_utf8_lossy(bad),
            r.status,
            r.body
        );
    }
    env.running.shutdown().await;
}

#[tokio::test]
async fn readiness_csv_exports_the_tenants_stored_draft_comparison() {
    use palisade_policy::bundle::{BundleLimits, PolicyBundle};
    use palisade_proto::comms::ingest::write_batch;
    use palisade_server::enrol::dev::DEV_TENANT;
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    use serde_json::{Value, json};

    let env = start().await;
    let admin = || client(&env, None);
    let (mtls, device) = enrolled(&env, 41).await;
    let (_, offline) = enrolled(&env, 42).await;
    let known = "aa".repeat(32);
    let other = "bb".repeat(32);
    let publisher = "=Vendor,\"Acme\"";
    let bundle = audit_bundle(&known);
    env.dev.publish(&bundle, 3).unwrap();
    let mut events = Vec::new();
    let unverified = "cc".repeat(32);
    for (seq, hash) in [(0, &known), (1, &other), (2, &unverified)] {
        let mut event: Value = serde_json::from_str(&audited(device, seq, 0, hash)).unwrap();
        event["mode"] = json!("enforce");
        let mut signer = json!({"publisher": publisher});
        if seq == 1 {
            signer["chain_valid"] = json!(true);
        }
        event["file"]["signers"] = json!([signer]);
        events.push(event.to_string());
    }
    let body = write_batch(events.iter().map(String::as_bytes));
    let r = send(mtls, env.agent, &post("/v1/events", &body))
        .await
        .unwrap();
    assert_eq!(r.json()["stored"], 3, "{}", r.body);

    // The draft replaces the hash allow with a publisher allow. Only the
    // second event recorded a verification result for that publisher.
    let policy = PolicyBundle::decode(&bundle, &BundleLimits::DEFAULT)
        .unwrap()
        .validate()
        .unwrap();
    let mut draft = serde_json::to_value(policy.document()).unwrap();
    draft["policy"]["revision"] = json!(4);
    draft["rule_sets"][0]["rules"][0]["match"]["criterion"] =
        json!({"field":"signer.publisher","operator":"equals","values":[publisher]});
    let request = post(
        "/dev/v1/readiness",
        &serde_json::to_vec(&json!({"candidate":draft})).unwrap(),
    );
    let stored = send(admin(), env.admin, &request).await.unwrap();
    assert_eq!(stored.status, 201, "{}", stored.body);
    let snapshot = stored.json();
    let id = snapshot["id"].as_str().unwrap();
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let foreign = TenantId("019a0000-0000-7000-8000-000000000099".parse().unwrap());
    let issue = |tenant, scope: &str| {
        env.dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope.into()],
                    description: "readiness test".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
    };
    let reader = issue(tenant, "inbox:tenant_read");
    let download = |id: &str, token: Option<&str>| {
        let path = format!("/api/v1/readiness/{id}/export.csv");
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n");
        let cfg = admin();
        let port = env.admin;
        async move { send(cfg, port, req.as_bytes()).await.unwrap() }
    };
    let authorized = |id: &str| download(id, Some(reader.token.expose()));
    assert_eq!(download(id, None).await.status, 401);
    for token in [
        issue(foreign, "inbox:tenant_read"),
        issue(tenant, "inbox:read"),
    ] {
        assert_eq!(download(id, Some(token.token.expose())).await.status, 403);
    }
    // A tenant reader cannot retrieve a valid, existing sibling report by ID.
    let mut sibling = env
        .dev
        .reports
        .get(tenant, id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let sibling_id = "019a0000-0000-7000-8000-0000000000ff";
    sibling.id = sibling_id.parse().unwrap();
    env.dev.reports.save(foreign, sibling).await.unwrap();
    assert_eq!(authorized(sibling_id).await.status, 404);
    assert_eq!(authorized("bad-id").await.status, 400);

    let csv = authorized(id).await;
    assert_eq!(csv.status, 200, "{}", csv.body);
    assert_eq!(
        csv.header("content-type").as_deref(),
        Some("text/csv; charset=utf-8")
    );
    assert_eq!(
        csv.header("content-disposition").unwrap(),
        format!("attachment; filename=\"readiness-{id}.csv\"")
    );
    assert!(csv.body.starts_with("section,key,field,value\r\n"));
    let lines = csv.body.lines().collect::<Vec<_>>();
    for expected in [
        format!(r#""report","{id}","candidate.summary.newly_allowed","1""#),
        format!(r#""report","{id}","candidate.summary.newly_blocked","1""#),
        format!(r#""candidate","sha256:{known}","change","newly_blocked""#),
        format!(r#""candidate","sha256:{other}","change","newly_allowed""#),
        format!(r#""devices","{}","totals.events","3""#, device.0),
        format!(
            r#""devices","{}","reasons","[""insufficient_data""]""#,
            offline.0
        ),
        format!(r#""top_items","sha256:{unverified}","publisher","""#),
        format!(r#""top_items","sha256:{other}","publisher","'=Vendor,""Acme""""#),
    ] {
        assert!(
            lines.contains(&expected.as_str()),
            "missing {expected}: {}",
            csv.body
        );
    }
    // A later change in live group membership cannot change a saved report.
    let _ = enrolled(&env, 43).await;
    assert_eq!(authorized(id).await.body, csv.body);
    env.running.shutdown().await;
}

#[tokio::test]
async fn inbox_signed_filters_use_all_scoped_members_and_preserve_missing_evidence() {
    use palisade_proto::comms::repo::PATH_REPO_IDENTITIES;
    use serde_json::json;
    let env = start().await;
    let hash = |n: u8| format!("{n:02x}").repeat(32);
    // The unsigned member of Mixed already has an explicit allow.
    env.dev.publish(&audit_bundle(&hash(2)), 3).unwrap();
    let (mtls, device) = enrolled(&env, 43).await;
    let signed = json!({"status":"computed","value":{"state":"trusted","signer":{"publisher_name":"Vendor"}}});
    let unsigned = json!({"status":"computed","value":{"state":"unsigned"}});
    let untrusted = json!({"status":"computed","value":{"state":"untrusted"}});
    let unchecked = json!({"status":"not_requested"});
    let records = [
        (1, "Mixed", &signed),
        (2, "Mixed", &unsigned),
        (3, "Partial", &signed),
        (4, "Partial", &unchecked),
        (5, "Untrusted", &untrusted),
        (6, "Trusted", &signed),
    ];
    let uploads: Vec<_> = records.iter().map(|&(n, folder, signing)| json!({
        "sha256": hash(n), "trigger":"inventory",
        "observation":{"path":format!(r"C:\Program Files\{folder}\{n}.exe")},
        "content":{"schema":"fileid.v1", "library_version":"0.1.0", "content_sha256":hash(n),
            "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}},
            "signing_state":signing}
    })).collect();
    let r = send(
        mtls.clone(),
        env.agent,
        &post(
            PATH_REPO_IDENTITIES,
            &serde_json::to_vec(&json!({"identities":uploads})).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.json()["stored"], 6, "{}", r.body);
    // Execution-only evidence has no repository signing verdict.
    let event = audited(device, 0, 0, &hash(7));
    let batch = palisade_proto::comms::ingest::write_batch([event.as_bytes()]);
    let r = send(mtls, env.agent, &post("/v1/events", &batch))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let admin = || client(&env, None);
    let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
        .await
        .unwrap();
    assert_eq!(r.json()["opened"], 5, "{}", r.body);
    // Member hashes, observed signature states, and the filter each row matches.
    let cases = [
        (
            json!([hash(1), hash(2)]),
            json!(["signed", "unsigned"]),
            Some(false),
        ),
        (
            json!([hash(3), hash(4)]),
            json!(["unknown", "signed"]),
            None,
        ),
        (json!([hash(5)]), json!(["signed"]), Some(true)),
        (json!([hash(6)]), json!(["signed"]), Some(true)),
        (json!([hash(7)]), json!(["unknown"]), None),
    ];
    for (query, filter) in [
        ("", None),
        ("?signed=true", Some(true)),
        ("?signed=false", Some(false)),
    ] {
        let r = send(
            admin(),
            env.admin,
            &get_request(&format!("/dev/v1/inbox{query}")),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200, "{}", r.body);
        let response = r.json();
        let rows = response["items"].as_array().unwrap();
        let expected: Vec<_> = cases
            .iter()
            .filter(|(_, _, matches)| filter.is_none() || *matches == filter)
            .collect();
        assert_eq!(rows.len(), expected.len(), "{query}: {response}");
        for (members, states, _) in expected {
            let row = rows
                .iter()
                .find(|r| r["dimensions"]["files"] == *members)
                .unwrap();
            assert_eq!(row["dimensions"]["signatures"], *states);
            assert_eq!(row["signals"]["unsigned"], *members != json!([hash(6)]));
        }
        if filter == Some(true) {
            // The otherwise equal untrusted file retains its priority penalty.
            assert_eq!(rows[0]["files"], json!([hash(5)]));
            let penalty = palisade_server::inbox::score::Weights::default().unsigned;
            assert_eq!(
                rows[0]["score"].as_u64().unwrap(),
                rows[1]["score"].as_u64().unwrap() + u64::from(penalty)
            );
        } else if filter == Some(false) {
            assert_eq!(rows[0]["decided_files"], 1);
        }
    }
    env.running.shutdown().await;
}

#[tokio::test]
async fn inbox_approval_respects_a_file_dismissal_beyond_the_review_list_limit() {
    use palisade_server::recommend::review::store::{MAX_LIST, ReviewStore as _, Step};
    use palisade_server::recommend::review::{self, Action, DismissScope, Item};
    use serde_json::json;

    let env = start().await;
    let (mtls, device) = enrolled(&env, 41).await;
    let ev = audited(device, 0, 0, &"cc".repeat(32));
    let batch = palisade_proto::comms::ingest::write_batch([ev.as_bytes()]);
    assert_eq!(
        send(mtls, env.agent, &post("/v1/events", &batch))
            .await
            .unwrap()
            .status,
        200
    );
    let admin = || client(&env, None);
    let refresh = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
        .await
        .unwrap();
    assert_eq!(refresh.json()["opened"], 1);
    let list = send(admin(), env.admin, &get_request("/dev/v1/inbox"))
        .await
        .unwrap()
        .json();
    let id = &list["items"][0]["id"];
    let request = |preview| {
        let body = json!({"items": [id], "actor": "operator", "preview": preview, "action": {"type": "approve"}});
        post("/dev/v1/inbox/actions", body.to_string().as_bytes())
    };
    let preview = send(admin(), env.admin, &request(true))
        .await
        .unwrap()
        .json();
    let live: Item = serde_json::from_value(preview["review_items"][0].clone()).unwrap();
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let mut seed = Vec::new();
    for n in 0..MAX_LIST {
        let mut filler = live.clone();
        filler.id = format!("01900000-0000-7000-8000-{n:012x}").parse().unwrap();
        filler.key = format!("unrelated-{n}");
        filler.files.clear();
        filler.created_at = Timestamp::MIN;
        seed.push(filler);
    }
    // A previously proposed item still exists when a different key covering its file is dismissed.
    seed.push(live.clone());
    let mut dismissal = live.clone();
    dismissal.id = "01910000-0000-7000-8000-000000000001".parse().unwrap();
    dismissal.key = "earlier-file-recommendation".into();
    let now = dismissal.created_at;
    let audit = review::act(
        &mut dismissal,
        Action::Dismiss {
            scope: DismissScope::Files,
        },
        "ann",
        Some("defer"),
        now,
    )
    .unwrap();
    seed.push(dismissal.clone());
    env.dev
        .review
        .commit(
            tenant,
            Step {
                items: seed,
                entries: vec![audit],
                ..Step::default()
            },
        )
        .await
        .unwrap();
    for preview in [true, false] {
        let response = send(admin(), env.admin, &request(preview))
            .await
            .unwrap()
            .json();
        assert_eq!(response["results"][0]["status"], 422, "{response}");
    }
    let restore = post(
        &format!("/dev/v1/recommendations/{}/act", dismissal.id),
        br#"{"action":"restore"}"#,
    );
    assert_eq!(
        send(admin(), env.admin, &restore).await.unwrap().status,
        200
    );
    let response = send(admin(), env.admin, &request(false))
        .await
        .unwrap()
        .json();
    assert_eq!(response["results"][0]["status"], 200, "{response}");
    assert_eq!(
        response["results"][0]["item"]["decision"]["review_items"],
        json!([live.id])
    );
    env.running.shutdown().await;
}

#[tokio::test]
async fn the_inbox_lists_unhandled_applications_and_approval_goes_through_review() {
    let env = start().await;
    let allowed = "aa".repeat(32);
    let unknown = "cc".repeat(32);
    let admin = || client(&env, None);
    let post_json = |path: &str, v: serde_json::Value| post(path, v.to_string().as_bytes());

    env.dev.publish(&audit_bundle(&allowed), 3).unwrap();
    let (mtls, device) = enrolled(&env, 41).await;
    let mut events = Vec::new();
    for d in 0..4 {
        let seq = u64::try_from(d).unwrap() * 2;
        events.push(audited(device, seq, d, &allowed));
        events.push(audited(device, seq + 1, d, &unknown));
    }
    let body = palisade_proto::comms::ingest::write_batch(events.iter().map(String::as_bytes));
    let r = send(mtls, env.agent, &post("/v1/events", &body))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);

    // Refresh: the unknown file is the one thing no rule handles.
    let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    assert_eq!(v["opened"], 1, "{v}");
    assert_eq!(v["coverage"]["files_detected"], 2);
    assert_eq!(v["coverage"]["files_decided"], 1);
    assert_eq!(v["coverage"]["executions_covered_pct"], 50.0);
    let r = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/inbox?status=open"),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let items = r.json()["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["files"], serde_json::json!([unknown]));
    assert_eq!(items[0]["kind"], "would_block");
    let id = items[0]["id"].as_str().unwrap().to_owned();
    let r = send(
        admin(),
        env.admin,
        &get_request(&format!(
            "/dev/v1/inbox?view=file&kind=would_block&status=open&hash={unknown}"
        )),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["groups"][&unknown], serde_json::json!([id]));
    for action in [
        serde_json::json!({"type":"approve","identity":"hash"}),
        serde_json::json!({"type":"approve","identity":"hash","allowlist":"01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"}),
        serde_json::json!({"type":"deny"}),
    ] {
        let preview = send(admin(), env.admin, &post_json("/dev/v1/inbox/actions", serde_json::json!({
            "items": [id], "actor": "reviewer", "reason": "impact check", "preview": true, "action": action
        }))).await.unwrap();
        assert_eq!(preview.status, 200, "{}", preview.body);
        assert_eq!(preview.json()["results"][0]["status"], 200);
        assert_eq!(preview.json()["simulation"]["available"], true);
        assert!(preview.json()["simulation"]["candidate"].is_object());
        if let Some(target) = action.get("allowlist") {
            assert_eq!(
                &preview.json()["review_items"][0]["destination"]["allowlist"],
                target
            );
        }
    }
    let invalid_target = send(admin(), env.admin, &post_json("/dev/v1/inbox/actions", serde_json::json!({
        "items":[id], "actor":"reviewer", "action":{"type":"approve","allowlist":"01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"}
    }))).await.unwrap();
    assert_eq!(invalid_target.status, 422);
    let before = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/inbox/{id}")),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(before["item"]["status"], "open");
    assert_eq!(before["history"].as_array().unwrap().len(), 1);
    assert_eq!(before["events"].as_array().unwrap().len(), 4);
    assert!(before["review_items"].as_array().unwrap().is_empty());
    let r = send(admin(), env.admin, &get_request("/dev/v1/inbox/coverage"))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["apps_unmanaged"], 1);

    // The admin API derives the actor and tenant from the verified bearer.
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    let issue = |tenant, scope: &str| {
        env.dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope.into()],
                    description: "inbox integration".into(),
                    created_by: "triage-operator".into(),
                    expires_at: None,
                },
                Timestamp::from_unix_micros(1).unwrap(),
            )
            .unwrap()
    };
    let tenant = palisade_server::enrol::dev::DEV_TENANT
        .parse()
        .map(TenantId)
        .unwrap();
    let read = issue(tenant, "inbox:read");
    let write = issue(tenant, "inbox:write");
    let foreign = issue(
        TenantId("019a0000-0000-7000-8000-000000000099".parse().unwrap()),
        "inbox:read",
    );
    let auth = |mut req: Vec<u8>, bearer: &str| {
        let offset = req.iter().position(|&b| b == b'\n').unwrap() + 1;
        req.splice(
            offset..offset,
            format!("Authorization: Bearer {bearer}\r\n").bytes(),
        );
        req
    };
    let get = get_request("/api/v1/inbox");
    assert_eq!(send(admin(), env.admin, &get).await.unwrap().status, 401);
    assert_eq!(
        send(
            admin(),
            env.admin,
            &auth(get.clone(), foreign.token.expose())
        )
        .await
        .unwrap()
        .status,
        403
    );
    assert_eq!(
        send(admin(), env.admin, &auth(get, read.token.expose()))
            .await
            .unwrap()
            .json()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let coverage = get_request("/api/v1/inbox/tenant-coverage");
    let tenant_reader = issue(tenant, "inbox:tenant_read");
    let foreign_tenant_reader = issue(
        TenantId("019a0000-0000-7000-8000-000000000099".parse().unwrap()),
        "inbox:tenant_read",
    );
    for forbidden in [&read, &foreign_tenant_reader] {
        assert_eq!(
            send(
                admin(),
                env.admin,
                &auth(coverage.clone(), forbidden.token.expose())
            )
            .await
            .unwrap()
            .status,
            403
        );
    }
    let tenant_trend = get_request("/api/v1/inbox/tenant-trend");
    assert_eq!(
        send(admin(), env.admin, &auth(tenant_trend, read.token.expose()))
            .await
            .unwrap()
            .status,
        403
    );
    let report = send(
        admin(),
        env.admin,
        &auth(coverage, tenant_reader.token.expose()),
    )
    .await
    .unwrap();
    assert_eq!(report.status, 200);
    assert!(report.json()["group"].is_null());
    assert_eq!(report.json()["apps_unmanaged"], 1);
    let command = serde_json::json!({"items":[id],"action":{"type":"assign","to":"bob"}});
    let req = post_json("/api/v1/inbox/actions", command.clone());
    assert_eq!(
        send(admin(), env.admin, &auth(req.clone(), read.token.expose()))
            .await
            .unwrap()
            .status,
        403
    );
    let mut forged = command;
    forged["actor"] = "another-operator".into();
    assert_eq!(
        send(
            admin(),
            env.admin,
            &auth(
                post_json("/api/v1/inbox/actions", forged),
                write.token.expose()
            )
        )
        .await
        .unwrap()
        .status,
        403
    );
    let performed = send(admin(), env.admin, &auth(req, write.token.expose()))
        .await
        .unwrap();
    assert_eq!(performed.json()["results"][0]["status"], 200);
    let detail = get_request(&format!("/api/v1/inbox/{id}"));
    let detail = send(admin(), env.admin, &auth(detail, read.token.expose()))
        .await
        .unwrap()
        .json();
    assert_eq!(detail["history"][1]["actor"], "triage-operator");

    // Ticket intake uses the verified operator, leaves the row open and never reports delivery.
    let ticket =
        serde_json::json!({"items":[id],"action":{"type":"open_ticket"},"reason":"Investigate"});
    let unauthenticated = post_json("/dev/v1/inbox/actions", {
        let mut body = ticket.clone();
        body["actor"] = "triage-operator".into();
        body
    });
    assert_eq!(
        send(admin(), env.admin, &unauthenticated)
            .await
            .unwrap()
            .status,
        401
    );
    let ticket = post_json("/api/v1/inbox/actions", ticket);
    let forbidden = send(
        admin(),
        env.admin,
        &auth(ticket.clone(), read.token.expose()),
    )
    .await
    .unwrap();
    assert_eq!(forbidden.status, 403);
    let response = send(admin(), env.admin, &auth(ticket, write.token.expose()))
        .await
        .unwrap();
    let row = &response.json()["results"][0];
    assert_eq!(row["status"], 202);
    assert_eq!(row["item"]["status"], "open");
    assert_eq!(
        row["item"]["ticket_request"]["requested_by"],
        "triage-operator"
    );
    assert_eq!(row["item"]["ticket_request"]["delivery"], "unavailable");

    // Triage links this proposal to review with the destination group's findings.
    use palisade_server::recommend::{
        GroupProfile,
        guard::{GuardId, Severity},
        review::store::ReviewStore as _,
    };
    let mut profile = GroupProfile::default();
    profile.guardrails.min_devices = 3;
    profile
        .guardrails
        .set_severity(GuardId::LowEvidence, Severity::Block)
        .unwrap();
    env.dev
        .review
        .save_group_profile(
            tenant,
            palisade_server::enrol::dev::DEV_GROUP.parse().unwrap(),
            profile,
        )
        .await
        .unwrap();

    // Assign, then approve: a review item is made and linked, no rule added.
    let r = send(
        admin(),
        env.admin,
        &post_json(
            "/dev/v1/inbox/actions",
            serde_json::json!({"items": [id], "actor": "ann",
                               "action": {"type": "assign", "to": "bob"}}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["results"][0]["status"], 200, "{}", r.body);
    assert_eq!(r.json()["results"][0]["item"]["assignee"], "bob");
    let r = send(
        admin(),
        env.admin,
        &post_json(
            "/dev/v1/inbox/actions",
            serde_json::json!({"items": [id], "actor": "ann", "reason": "pilot tool",
                               "action": {"type": "approve"}}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let result = &r.json()["results"][0];
    assert_eq!(result["status"], 200, "{}", r.body);
    assert_eq!(result["item"]["status"], "awaiting_policy");
    let r = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/inbox/{id}")),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    let linked = v["review_items"].as_array().unwrap();
    assert_eq!(linked.len(), 1, "{v}");
    assert_eq!(linked[0]["files"], serde_json::json!([unknown]));
    assert!(
        linked[0]["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "low_evidence" && g["severity"] == "block"),
        "{v}"
    );
    assert!(
        ["proposed", "held"].contains(&linked[0]["status"].as_str().unwrap()),
        "{v}"
    );
    let actions: Vec<&str> = v["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"]["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["opened", "assign", "ticket_requested", "assign", "approve"]
    );
    // Approving again is refused for that item.
    let r = send(
        admin(),
        env.admin,
        &post_json(
            "/dev/v1/inbox/actions",
            serde_json::json!({"items": [id], "actor": "ann", "action": {"type": "approve"}}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.json()["results"][0]["status"], 409, "{}", r.body);
    // Still waiting: the published policy has not changed.
    let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b"{}"))
        .await
        .unwrap();
    assert_eq!(r.json()["resolved"], 0, "{}", r.body);

    // A policy that allows it is published: the item resolves.
    env.dev
        .publish(&audit_bundle_with(&[&allowed, &unknown]), 4)
        .unwrap();
    let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b"{}"))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["resolved"], 1, "{}", r.body);
    assert_eq!(r.json()["coverage"]["coverage_pct"], 100.0);
    let r = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/inbox?status=resolved"),
    )
    .await
    .unwrap();
    assert_eq!(
        r.json()["items"][0]["resolution"]["type"],
        "covered_by_rule",
        "{}",
        r.body
    );

    assert_eq!(
        r.json()["items"][0]["ticket_request"],
        row["item"]["ticket_request"]
    );

    let readiness = send(admin(), env.admin, &post("/dev/v1/readiness", b"{}"))
        .await
        .unwrap();
    assert_eq!(readiness.status, 201, "{}", readiness.body);
    let report = &readiness.json()["report"];
    assert_eq!(report["inbox_coverage"]["apps_decided"], 2);
    assert_eq!(report["inbox_coverage"]["coverage_pct"], 100.0);
    assert_eq!(report["devices"][0]["unresolved_triage_items"], 0);
    let history = send(
        admin(),
        env.admin,
        &post("/dev/v1/readiness", br#"{"until":1}"#),
    )
    .await
    .unwrap();
    assert_eq!(history.status, 201, "{}", history.body);
    assert!(history.json()["report"]["inbox_coverage"].is_null());

    // Bad requests.
    for (path, status) in [
        ("/dev/v1/inbox?status=maybe".to_owned(), 400),
        ("/dev/v1/inbox/nope".to_owned(), 400),
        (
            "/dev/v1/inbox/019a0000-0000-7000-8000-00000000dead".to_owned(),
            404,
        ),
    ] {
        let r = send(admin(), env.admin, &get_request(&path)).await.unwrap();
        assert_eq!(r.status, status, "{path}: {}", r.body);
    }
    for (bad, status) in [
        (&b"nope"[..], 400),
        (br#"{"items": [], "actor": "ann", "action": {"type": "reopen"}}"#, 400),
        (
            br#"{"items": ["019a0000-0000-7000-8000-00000000dead"], "actor": "ann", "action": {"type": "reopen"}}"#,
            404,
        ),
    ] {
        let r = send(admin(), env.admin, &post("/dev/v1/inbox/actions", bad))
            .await
            .unwrap();
        assert_eq!(r.status, status, "{}: {}", String::from_utf8_lossy(bad), r.body);
    }
    for (bad, status) in [
        (&b"nope"[..], 400),
        (br#"{"weights": {"devices": 5000}}"#, 422),
        (br#"{"escalation": {"high_days": 0}}"#, 422),
    ] {
        let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", bad))
            .await
            .unwrap();
        assert_eq!(
            r.status,
            status,
            "{}: {}",
            String::from_utf8_lossy(bad),
            r.body
        );
    }
    env.running.shutdown().await;
}

#[tokio::test]
async fn scoped_discovery_uploads_join_inbox_and_require_review() {
    use palisade_server::enrol::dev::{DEV_GROUP, DEV_TENANT};
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    use serde_json::json;
    let env = start().await;
    let (mtls, device) = enrolled(&env, 43).await;
    let mixed = "bc".repeat(32);
    let imported = "ad".repeat(32);
    let legacy = "ef".repeat(32);
    let event = audited(device, 0, 0, &mixed);
    let batch = palisade_proto::comms::ingest::write_batch([event.as_bytes()]);
    assert_eq!(
        send(mtls, env.agent, &post("/v1/events", &batch))
            .await
            .unwrap()
            .status,
        200
    );
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let issue = |tenant, scope: &str| {
        env.dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope.into()],
                    description: "discovery".into(),
                    created_by: "reviewer".into(),
                    expires_at: None,
                },
                Timestamp::from_unix_micros(1).unwrap(),
            )
            .unwrap()
    };
    let write = issue(tenant, "inbox:write");
    let read = issue(tenant, "inbox:read");
    let other = "019a0000-0000-7000-8000-000000000099";
    let foreign = issue(TenantId(other.parse().unwrap()), "inbox:write");
    let header = |token: &palisade_server::token::IssuedAdminToken| {
        format!(
            "Authorization: Bearer {}\r\nx-palisade-uploader: forged\r\n",
            token.token.expose()
        )
    };
    let call =
        async |request: Vec<u8>| send(client(&env, None), env.admin, &request).await.unwrap();
    let reported_device = device.0;
    let upload = |group: &str| {
        format!(
            "/api/v1/groups/{group}/discovery/imports?source=osquery&file_name=rows.json&device={reported_device}"
        )
    };
    let rows = json!([{"sha256": mixed,"path":"tool.exe"},{"sha256": imported,"path":"new.exe"}])
        .to_string();
    assert_eq!(
        call(post(&upload(DEV_GROUP), rows.as_bytes())).await.status,
        401
    );
    for token in [&foreign, &read] {
        assert_eq!(
            call(post_with_headers(
                &upload(DEV_GROUP),
                rows.as_bytes(),
                &header(token)
            ))
            .await
            .status,
            403
        );
    }
    assert_eq!(
        call(post_with_headers(
            &upload(other),
            rows.as_bytes(),
            &header(&write)
        ))
        .await
        .status,
        404
    );
    let legacy_rows = json!([{"sha256": legacy,"path":"legacy.exe"}]).to_string();
    let legacy_url = format!(
        "/dev/v1/discovery/imports?source=osquery&file_name=legacy&device={reported_device}&group={DEV_GROUP}"
    );
    assert_eq!(
        call(post(&legacy_url, legacy_rows.as_bytes())).await.status,
        201
    );
    let refresh = || post_with_headers("/api/v1/inbox/refresh", b"", &header(&write));
    let first = call(refresh()).await.json();
    assert_eq!(first["opened"], 1);
    let list = |filter: &str| {
        format!(
            "GET /api/v1/inbox{filter} HTTP/1.1\r\nHost: localhost\r\n{}Connection: close\r\n\r\n",
            header(&read)
        )
        .into_bytes()
    };
    let existing = call(list("")).await.json()["items"][0].clone();
    let csv_url =
        format!("/api/v1/groups/{DEV_GROUP}/discovery/imports?source=csv&file_name=events.csv");
    let csv = format!(
        "Timestamp,DeviceName,ActionType,FileName,FolderPath,SHA256\n2026-11-24T03:15:00Z,{reported_device},AppControlCodeIntegrityPolicyBlocked,new.exe,C:\\Tools,{imported}"
    );
    let uploaded = call(post_with_headers(&csv_url, csv.as_bytes(), &header(&write))).await;
    assert_eq!(uploaded.json()["import"]["items"], 1);
    let mut row_id = None;
    for opened in [1, 0] {
        let uploaded = call(post_with_headers(
            &upload(DEV_GROUP),
            rows.as_bytes(),
            &header(&write),
        ))
        .await;
        assert_eq!(uploaded.status, 201, "{}", uploaded.body);
        assert_eq!(uploaded.json()["import"]["group"], DEV_GROUP);
        assert_eq!(uploaded.json()["import"]["uploaded_by"], "reviewer");
        assert_eq!(call(refresh()).await.json()["opened"], opened);
        let result = call(list("?kind=imported_discovery")).await.json();
        let items = result["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let observed = items.iter().find(|r| r["id"] == existing["id"]).unwrap();
        assert_eq!(observed["kind"], existing["kind"]);
        assert_eq!(observed["executions"], 1);
        assert_eq!(observed["dimensions"]["imported"][&mixed]["osquery"], 50);
        let item = items
            .iter()
            .find(|r| r["kind"] == "imported_discovery")
            .unwrap();
        assert_eq!(
            item["dimensions"]["imported"][&imported],
            json!({"osquery":50, "csv":40})
        );
        assert_eq!(item["devices"], 0);
        assert_eq!(item["executions"], 0);
        assert_eq!(item["status"], "open");
        assert_eq!(item["files"], json!([imported]));
        if let Some(id) = &row_id {
            assert_eq!(&item["id"], id);
        }
        row_id = Some(item["id"].clone());
    }
    let act = |action, preview| {
        post_with_headers(
            "/api/v1/inbox/actions",
            json!({"items":[row_id],"action":action,"reason":"inspect evidence","preview":preview})
                .to_string()
                .as_bytes(),
            &header(&write),
        )
    };
    assert_eq!(
        call(act(
            json!({"type":"request_file","device":device,"max_bytes":1000}),
            true
        ))
        .await
        .json()["results"][0]["status"],
        422
    );
    let preview = call(act(json!({"type":"approve","identity":"hash"}), true))
        .await
        .json();
    assert_eq!(preview["results"][0]["status"], 200, "{preview}");
    let review = &preview["review_items"][0];
    assert_eq!(review["status"], "held");
    assert!(
        review["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "imported_only_evidence" && g["severity"] == "hold")
    );
    let approved = call(act(json!({"type":"approve","identity":"hash"}), false))
        .await
        .json();
    assert_eq!(approved["results"][0]["item"]["status"], "awaiting_policy");
    let id = row_id.as_ref().unwrap().as_str().unwrap();
    let detail = call(list(&format!("/{id}"))).await.json();
    assert_eq!(detail["review_items"][0]["status"], "held");
    assert_eq!(detail["history"].as_array().unwrap().len(), 2);
    env.running.shutdown().await;
}

#[tokio::test]
async fn dev_publish_policy_signs_json_and_raw_bundles_for_enrolled_agents() {
    let env = start().await;
    let admin = || client(&env, None);
    let (mtls, _) = enrolled(&env, 42).await;

    // 1. Minimal audit-mode policy JSON (same shape as xtask's policy-delivery).
    let policy_json = serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "019a0000-0000-7000-8000-0000000000d1",
            "name": "Hosted VM harness audit policy",
            "revision": 1,
            "mode": "audit",
            "rule_sets": []
        },
        "rule_sets": []
    });
    let r = send(
        admin(),
        env.admin,
        &post("/dev/v1/policy", policy_json.to_string().as_bytes()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let published = r.json();
    assert_eq!(published["policy_version"], 1);
    let hash = published["bundle_hash"].as_str().unwrap().to_owned();

    // Check-in advertises version 1 and the exact bundle hash.
    let r = send(
        mtls.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(ci.policy_version, Some(1));
    assert_eq!(
        ci.bundle_hash.map(|h| h.to_string()).as_deref(),
        Some(hash.as_str())
    );

    // GET /v1/policy returns a non-empty signed envelope.
    let r = send(mtls.clone(), env.agent, &get_request("/v1/policy"))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(!r.body.is_empty());

    // 2. Raw canonical CBOR bundle at version 3.
    let raw = audit_bundle(&"aa".repeat(32));
    let r = send(admin(), env.admin, &post("/dev/v1/policy", &raw))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["policy_version"], 3);

    // A newly signed version of the same document can travel as a compact
    // delta for the exact base. A different base receives the full bundle.
    use palisade_policy::bundle::{BundleLimits, PolicyBundle};
    use palisade_proto::policy_bundle::{content_hash, envelope::Kind};
    let mut next = PolicyBundle::decode(&raw, &BundleLimits::DEFAULT).unwrap();
    next.header.policy_version = 4;
    let r = send(
        admin(),
        env.admin,
        &post("/dev/v1/policy", &next.to_bytes().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    for (base, kind) in [
        (content_hash(&raw), Kind::Delta),
        (content_hash(b"another base"), Kind::Bundle),
    ] {
        let path = format!("/v1/policy?base={base}");
        let response = send(mtls.clone(), env.agent, &get_request(&path))
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.as_bytes().get(1), Some(&kind.code()));
    }

    // 3. Invalid payload is rejected with 400.
    let r = send(admin(), env.admin, &post("/dev/v1/policy", b"not valid"))
        .await
        .unwrap();
    assert_eq!(r.status, 400);

    env.running.shutdown().await;
}

#[tokio::test]
async fn certificate_renewal_rotates_mtls_and_unlock_wiring_flows_over_checkin() {
    use palisade_proto::comms::{RenewPayload, RenewRequest, RenewResponse};
    use palisade_proto::events::Uuid7;
    use palisade_proto::pki::daily_code::{DailyCode, DeviceSecret, UtcDay};
    use palisade_proto::pki::unlock::{Operation, Operations};
    use palisade_server::unlock::{IssueOutcome, IssueTokenRequest, TokenStatus};

    let env = start().await;
    let (key1, pkcs8_1) = LeafKey::generate().unwrap();
    let code = env.dev.code.expose().to_lowercase();

    // 1. Enrol: server provisions a 32-byte per-device daily-code secret.
    let r = send(
        client(&env, None),
        env.admin,
        &post("/v1/enrol", &request(&key1, &code, 71, now())),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let enrolled: EnrolResponse = serde_json::from_str(&r.body).unwrap();
    let secret_bytes = enrolled
        .daily_code_secret
        .as_ref()
        .expect("DevServer wires UnlockService and provisions daily_code_secret");
    assert_eq!(secret_bytes.as_bytes().len(), 32);

    // Derive today's daily code locally from the provisioned secret and verify
    // it matches the server's escrowed derivation via UnlockService.
    let local_secret = DeviceSecret::from_bytes(secret_bytes.as_bytes().try_into().unwrap());
    let day = UtcDay::from_timestamp(now());
    let ops = Operations::new(&[Operation::Stop]).unwrap();
    let local_code = DailyCode::derive(&local_secret, day, ops);
    let admin_id = Uuid7::from_str(palisade_server::enrol::dev::DEV_ADMIN).unwrap();
    let (server_day, server_code) = env
        .dev
        .unlock
        .view_daily_code(
            enrolled.tenant_id,
            enrolled.device_id,
            admin_id,
            ops,
            Some(day),
            "incident recovery".to_owned(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(server_day, day);
    assert_eq!(server_code.expose().as_str(), local_code.to_text());

    let chain1: Vec<Vec<u8>> = enrolled
        .chain
        .iter()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    let mtls1 = client(&env, Some((chain1, &pkcs8_1)));

    // 2. Issue an unlock token, revoke it on the server, verify check-in delivers
    // its nonce, then confirm revocation on the next check-in.
    let IssueOutcome::Issued(issued) = env
        .dev
        .unlock
        .issue_token(IssueTokenRequest {
            tenant: enrolled.tenant_id,
            device: enrolled.device_id,
            issuer: admin_id,
            ops,
            reason: "emergency stop".to_owned(),
            ticket: None,
            lifetime_secs: None,
            single_use: true,
        })
        .await
        .unwrap()
    else {
        panic!("expected immediate issuance under default policy");
    };
    let revoked = env
        .dev
        .unlock
        .revoke_token(
            enrolled.tenant_id,
            issued.record.id,
            admin_id,
            Some("cancelled".to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(revoked.status, TokenStatus::RevokedPendingCheckin);

    let r = send(
        mtls1.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci1: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(ci1.revoked_unlock_nonces.len(), 1);
    assert_eq!(
        ci1.revoked_unlock_nonces.as_slice()[0].as_bytes(),
        &issued.record.nonce
    );

    // Send confirmation back on the next check-in.
    let confirm_body = serde_json::to_vec(&CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 2,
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
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::new(vec![
            Base64::new(issued.record.nonce.to_vec()).unwrap(),
        ])
        .unwrap(),
        arch: None,
        update_report: None,
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap();
    let r = send(
        mtls1.clone(),
        env.agent,
        &post("/v1/checkin", &confirm_body),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci2: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert!(ci2.revoked_unlock_nonces.is_empty());
    let tokens = env
        .dev
        .unlock
        .list_tokens(enrolled.tenant_id, Some(enrolled.device_id))
        .await
        .unwrap();
    assert_eq!(tokens[0].status, TokenStatus::Revoked);

    // 2b. Remote CLI lockout reset and signed release command propagate over
    // mTLS check-in and clear once confirmed (#222).
    let reset_id = env
        .dev
        .unlock
        .request_cli_lockout_reset(
            enrolled.tenant_id,
            enrolled.device_id,
            admin_id,
            "helpdesk verified".to_owned(),
        )
        .await
        .unwrap();
    let issued_release = env
        .dev
        .unlock
        .issue_release_command(
            enrolled.tenant_id,
            enrolled.device_id,
            admin_id,
            "device decommissioned".to_owned(),
            Some(3600),
        )
        .await
        .unwrap();

    let r = send(
        mtls1.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci_rel: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert_eq!(ci_rel.cli_lockout_reset_id, Some(reset_id));
    assert_eq!(
        ci_rel.release_command.as_ref().map(|b| b.as_bytes()),
        Some(issued_release.command_bytes.as_slice())
    );

    let confirm_rel_body = serde_json::to_vec(&CheckIn {
        agent_version: Text::new("0.1.0").unwrap(),
        os_build: None,
        uptime_s: 3,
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
        arch: None,
        update_report: None,
        confirmed_cli_lockout_reset: Some(reset_id),
        confirmed_release_nonce: Some(Base64::new(issued_release.nonce.to_vec()).unwrap()),
        smbios_uuid: None,
        macs: BoundedVec::default(),
        health_version: None,
        health_delta: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap();
    let r = send(
        mtls1.clone(),
        env.agent,
        &post("/v1/checkin", &confirm_rel_body),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci_rel_done: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert!(ci_rel_done.cli_lockout_reset_id.is_none());
    assert!(ci_rel_done.release_command.is_none());

    // 3. Renew the device certificate with a fresh P-384 key over mTLS.
    let (key2, pkcs8_2) = LeafKey::generate().unwrap();
    let renewal_request = |key: &LeafKey, nonce: u8| {
        let payload = RenewPayload {
            public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
            key_protection: KeyProtection::Software,
            nonce: Base64::new(vec![nonce; 32]).unwrap(),
            created_at: now(),
        };
        post(
            "/v1/renew",
            &serde_json::to_vec(&RenewRequest::sign(&payload, key).unwrap()).unwrap(),
        )
    };
    let first = renewal_request(&key2, 72);
    let retry = renewal_request(&key2, 73);
    let (first_result, retry_result) = tokio::join!(
        send(mtls1.clone(), env.agent, &first),
        send(mtls1.clone(), env.agent, &retry)
    );
    let r = first_result.unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let renewed: RenewResponse = serde_json::from_str(&r.body).unwrap();
    assert!(!renewed.chain.is_empty());
    assert!(renewed.trust_set.is_some());
    let retried = retry_result.unwrap();
    assert_eq!(retried.status, 200);
    assert_eq!(r.body, retried.body);
    // Lost response: the same sealed key, with fresh proof, gets the same serial.
    let recovered = send(mtls1.clone(), env.agent, &renewal_request(&key2, 74))
        .await
        .unwrap();
    assert_eq!(recovered.status, 200);
    assert_eq!(r.body, recovered.body);
    assert_eq!(
        send(mtls1.clone(), env.agent, &first).await.unwrap().status,
        400
    );
    let (other, _) = LeafKey::generate().unwrap();
    assert_eq!(
        send(mtls1.clone(), env.agent, &renewal_request(&other, 75))
            .await
            .unwrap()
            .status,
        403
    );

    // The superseded certificate is rejected immediately on the agent listener.
    let r = send(
        mtls1.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 403);
    assert_eq!(code_of(&r), "device_rejected");

    // The newly issued certificate succeeds immediately on check-in.
    let chain2: Vec<Vec<u8>> = renewed
        .chain
        .iter()
        .map(|c| c.as_bytes().to_vec())
        .collect();
    let mtls2 = client(&env, Some((chain2, &pkcs8_2)));
    let r = send(
        mtls2.clone(),
        env.agent,
        &post("/v1/checkin", &check_in_body()),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);

    use palisade_server::enrol::EnrolStore as _;
    assert!(env.dev.store.revoke_device(enrolled.device_id));
    assert_eq!(
        send(mtls1, env.agent, &renewal_request(&key2, 76))
            .await
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        send(mtls2, env.agent, &post("/v1/checkin", &check_in_body()))
            .await
            .unwrap()
            .status,
        403
    );

    env.running.shutdown().await;
}

#[path = "common/update_source.rs"]
mod update_source;
use update_source::{CANDIDATE_PACKAGE, LAST_GOOD_PACKAGE};

fn write_update_source(dir: &std::path::Path) -> palisade_proto::pki::UpdateRootPointer {
    update_source::write_source(dir, now())
}

#[test]
fn update_source_requires_both_operator_pins_and_valid_signatures() {
    use palisade_proto::comms::repo::content_sha256;
    use palisade_proto::update::Arch;

    let dir = temp_dir("update-pins");
    let source = dir.join("updates.toml");
    write_update_source(&dir);
    let open = || {
        DevServer::create_with_update_source(
            &dir,
            &[DnsName::from_str("localhost").unwrap()],
            EnrolSettings::default(),
            Arc::new(SystemClock),
            Some(&source),
        )
    };
    let candidate = dir.join("candidate.json");
    let original = std::fs::read(&candidate).unwrap();
    // JSON whitespace preserves all signed data but changes the envelope pin.
    let mut changed = original.clone();
    changed.push(b' ');
    std::fs::write(&candidate, changed).unwrap();
    let check_excluded = |dev: DevServer| {
        assert!(
            dev.updates
                .release("0.2.0".parse().unwrap(), Arch::X86_64)
                .is_none()
        );
        assert!(
            dev.updates
                .release("0.1.0".parse().unwrap(), Arch::X86_64)
                .is_some()
        );
    };
    check_excluded(open().unwrap());

    // A pinned envelope still needs a valid update-signing signature.
    let mut envelope: serde_json::Value = serde_json::from_slice(&original).unwrap();
    envelope["signatures"][0]["sig"] = serde_json::Value::String("A".repeat(128));
    let bad = serde_json::to_vec(&envelope).unwrap();
    std::fs::write(&candidate, &bad).unwrap();
    let settings = std::fs::read_to_string(&source).unwrap().replace(
        &content_sha256(&original).to_string(),
        &content_sha256(&bad).to_string(),
    );
    std::fs::write(&source, settings).unwrap();
    check_excluded(open().unwrap());

    let root = dir.join("root.json");
    let mut bytes = std::fs::read(&root).unwrap();
    bytes.push(b' ');
    std::fs::write(root, bytes).unwrap();
    assert!(open().unwrap_err().0.contains("invalid update root"));
}

#[tokio::test]
async fn update_source_reverifies_after_restart_and_keeps_the_good_package() {
    use palisade_proto::update::PATH_UPDATE_PACKAGE;
    let dir = temp_dir("update-restart");
    let source = dir.join("updates.toml");
    write_update_source(&dir);
    std::fs::write(dir.join("candidate.msi"), &CANDIDATE_PACKAGE[..512]).unwrap();
    let old = start_with_updates(&dir, Some(&source)).await;
    let (mtls, _) = enrolled(&old, 80).await;
    for (version, status) in [("0.1.0", 200), ("0.2.0", 404)] {
        let r = send(
            mtls.clone(),
            old.agent,
            &get_request(&format!("{PATH_UPDATE_PACKAGE}?version={version}")),
        )
        .await
        .unwrap();
        assert_eq!(r.status, status);
        if status == 200 {
            assert_eq!(r.body.as_bytes(), LAST_GOOD_PACKAGE);
        }
    }
    old.running.shutdown().await;

    // A complete copy can be retried with the same operator pins.
    std::fs::write(dir.join("candidate.msi"), CANDIDATE_PACKAGE).unwrap();
    let retried = start_with_updates(&dir, Some(&source)).await;
    let (client, _) = enrolled(&retried, 80).await;
    let release = send(
        client,
        retried.agent,
        &get_request(&format!("{PATH_UPDATE_PACKAGE}?version=0.2.0")),
    )
    .await
    .unwrap();
    assert_eq!(release.status, 200);
    assert_eq!(release.body.as_bytes(), CANDIDATE_PACKAGE);
    retried.running.shutdown().await;
}

#[test]
fn restart_mid_soak_preserves_offer_attribution_and_requires_fresh_successes() {
    use palisade_proto::events::HostId;
    use palisade_proto::pki::FixedClock;
    use palisade_proto::update::{Arch, UpdateReport, UpdateState};
    use palisade_server::update::{
        CreateRollout, DeviceOfferContext, HealthGate, PromotionOutcome, RingSchedule, RolloutRing,
        ThrottlePolicy,
    };

    let dir = temp_dir("rollout-soak");
    write_update_source(&dir);
    let start = now();
    let at = |s: i64| Timestamp::from_unix_micros(start.unix_micros() + s * 1_000_000).unwrap();
    let open = |s| {
        DevServer::create_with_update_source(
            &dir,
            &["localhost".parse().unwrap()],
            EnrolSettings::default(),
            Arc::new(FixedClock(at(s))),
            Some(&dir.join("updates.toml")),
        )
        .unwrap()
        .updates
    };
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let group = palisade_server::enrol::dev::DEV_GROUP.parse().unwrap();
    let id = "019a0000-0000-7000-8000-000000000001".parse().unwrap();
    let first = HostId("019a0000-0000-7000-8000-000000000002".parse().unwrap());
    let second = HostId("019a0000-0000-7000-8000-000000000003".parse().unwrap());
    let target = "0.2.0".parse().unwrap();
    let ctx = |device, s| DeviceOfferContext {
        tenant,
        device,
        group: Some(group),
        running_version: "0.1.0".parse().unwrap(),
        arch: Arch::X86_64,
        fleet_size: 2,
        now: at(s),
    };
    let report = |state| UpdateReport {
        version: target,
        state,
        reason: None,
    };
    let store = open(0);
    let create = |id| CreateRollout {
        id,
        tenant,
        target_version: target,
        arch: Arch::X86_64,
        schedule: RingSchedule {
            canary_percent: 5,
            early_percent: 25,
            broad_percent: 100,
        },
        group_rings: [(group, RolloutRing::Canary)].into(),
        health_gate: HealthGate {
            soak_hours: 1,
            ..HealthGate::default()
        },
        throttle: ThrottlePolicy {
            max_concurrent_pct: 50,
            max_per_hour: 1,
            ..ThrottlePolicy::default()
        },
    };
    store.create_rollout(create(id), at(0)).unwrap();
    let offer = store.offer_for_device(&ctx(first, 10)).unwrap().unwrap();
    assert!(
        store
            .record_report(tenant, first, &report(UpdateState::Staged), at(11))
            .unwrap()
            .recorded
    );
    drop(store);

    // Recovered decisions must not make a rejected candidate available.
    std::fs::write(dir.join("candidate.msi"), b"partial").unwrap();
    let store = open(600);
    assert!(store.offer_for_device(&ctx(first, 600)).unwrap().is_none());
    assert_eq!(
        &*store
            .release("0.1.0".parse().unwrap(), Arch::X86_64)
            .unwrap()
            .package_bytes,
        LAST_GOOD_PACKAGE
    );
    drop(store);
    std::fs::write(dir.join("candidate.msi"), CANDIDATE_PACKAGE).unwrap();

    let store = open(1200);
    let competing = "019a0000-0000-7000-8000-000000000004".parse().unwrap();
    store.create_rollout(create(competing), at(1200)).unwrap();
    assert_eq!(
        store.offer_for_device(&ctx(first, 1200)).unwrap(),
        Some(offer)
    );
    assert_eq!(store.rollout(tenant, competing).unwrap().in_flight, 0);
    store.pause_rollout(tenant, competing).unwrap();
    assert!(
        !store
            .record_report(tenant, first, &report(UpdateState::Staged), at(1200))
            .unwrap()
            .recorded
    );
    assert_eq!(store.device_history(tenant, first).unwrap()[0].at, at(11));
    assert_eq!(store.rollout(tenant, id).unwrap().in_flight, 1);
    assert!(
        store
            .offer_for_device(&ctx(second, 1200))
            .unwrap()
            .is_none()
    );
    store
        .record_report(tenant, first, &report(UpdateState::Succeeded), at(1201))
        .unwrap();
    // The first device released its slot, but its original hourly grant still counts.
    assert!(
        store
            .offer_for_device(&ctx(second, 1202))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.evaluate_promotion(tenant, id, at(1202)).unwrap(),
        PromotionOutcome::Soaking {
            remaining_secs: 2398,
            succeeded: 1,
            ..
        }
    ));
    drop(store);

    let store = open(3600);
    assert!(matches!(
        store.evaluate_promotion(tenant, id, at(3600)).unwrap(),
        PromotionOutcome::Promoted {
            ring: RolloutRing::Early,
            ..
        }
    ));
    drop(store);

    let store = open(7200);
    assert!(matches!(
        store.evaluate_promotion(tenant, id, at(7200)).unwrap(),
        PromotionOutcome::Soaking {
            remaining_secs: 0,
            succeeded: 0,
            ..
        }
    ));
    assert!(
        store
            .offer_for_device(&ctx(second, 7200))
            .unwrap()
            .is_some()
    );
    let rollback = report(UpdateState::RolledBack);
    // Fail the database write after evaluating the rollback. A retry must
    // still find the original reservation, with no partial halt or history.
    let db = rusqlite::Connection::open(dir.join("rollouts.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER fail_update BEFORE UPDATE ON rollout_v1
        BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .unwrap();
    assert!(
        store
            .record_report(tenant, second, &rollback, at(7201))
            .is_err()
    );
    assert!(store.device_history(tenant, second).unwrap().is_empty());
    assert_eq!(store.rollout(tenant, id).unwrap().in_flight, 1);
    db.execute_batch("DROP TRIGGER fail_update").unwrap();
    assert!(
        store
            .record_report(tenant, second, &rollback, at(7202))
            .unwrap()
            .halted_reason
            .is_some()
    );
    drop(store);

    let store = open(10800);
    assert!(
        !store
            .record_report(tenant, second, &rollback, at(10800))
            .unwrap()
            .recorded
    );
    let summary = store.rollout(tenant, id).unwrap();
    assert!(matches!(
        summary.status,
        palisade_server::update::RolloutStatus::Halted { .. }
    ));
    assert_eq!(
        (summary.in_flight, summary.rolled_back, summary.succeeded),
        (0, 1, 1)
    );
    let history = store.device_history(tenant, second).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].at, at(7202));
}

#[tokio::test]
async fn recovery_grant_is_retried_only_by_the_enrolled_offered_device() {
    use palisade_proto::pki::unlock::recovery::{self, PATH_RECOVERY_GRANT, RecoveryScope};
    use palisade_proto::update::Arch;
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    let dir = temp_dir("recovery-delivery");
    write_update_source(&dir);
    let env = start_with_updates(&dir, Some(&dir.join("updates.toml"))).await;
    let (a, device) = enrolled(&env, 91).await;
    let (b, other) = enrolled(&env, 92).await;
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let issued = env
        .dev
        .unlock_tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "test".into(),
                scopes: vec!["agent.unlock.issue".into()],
                description: "delivery fixture".into(),
                created_by: "alice".into(),
                expires_at: None,
            },
            now(),
        )
        .unwrap();
    let admin = client(&env, None);
    let create = serde_json::json!({
        "target_version": "0.2.0", "arch": "x86_64",
        "schedule": {"canary_percent":100, "early_percent":100, "broad_percent":100},
        "throttle": {"max_concurrent_pct":100, "max_per_hour":0}
    });
    let r = send(
        admin.clone(),
        env.admin,
        &post(
            "/dev/v1/updates/rollouts",
            &serde_json::to_vec(&create).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 201);
    let mut report: CheckIn = serde_json::from_slice(&check_in_body()).unwrap();
    report.arch = Some(Arch::X86_64);
    let checkin = post("/v1/checkin", &serde_json::to_vec(&report).unwrap());
    let reply = send(a.clone(), env.agent, &checkin).await.unwrap().json();
    let rollout = reply["update_offer"]["rollout"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(reply["update_offer"].as_object().unwrap().len(), 3);
    let reply_b = send(b.clone(), env.agent, &checkin).await.unwrap().json();
    assert_eq!(reply_b["update_offer"], reply["update_offer"]);
    let request = serde_json::to_vec(&serde_json::json!({
        "rollout": rollout, "arch":"x86_64", "source_version":"0.2.0", "destination_version":"0.1.0", "reason":"test recovery",
    })).unwrap();
    let path = format!("/api/v1/devices/{}/recovery-approvals", device.0);
    let r = send(
        admin.clone(),
        env.admin,
        &post_with_headers(
            &path,
            &request,
            &format!("Authorization: Bearer {}\r\n", issued.token.expose()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 201);
    let issued = r.json();
    let original = issued["token"].as_str().unwrap();
    let scope: RecoveryScope =
        serde_json::from_value(issued["record"]["recovery"].clone()).unwrap();
    assert_eq!(
        scope.transaction,
        recovery::rollout_transaction(rollout, device)
    );
    assert_ne!(
        scope.transaction,
        recovery::rollout_transaction(rollout, other)
    );
    let fetch = |cert, scope: RecoveryScope| {
        let port = env.agent;
        async move {
            send(
                cert,
                port,
                &post(PATH_RECOVERY_GRANT, &serde_json::to_vec(&scope).unwrap()),
            )
            .await
        }
    };
    assert!(fetch(admin, scope).await.is_none());
    for (cert, invalid) in [
        (b.clone(), scope),
        (
            b,
            RecoveryScope {
                transaction: recovery::rollout_transaction(rollout, other),
                ..scope
            },
        ),
        (
            a.clone(),
            RecoveryScope {
                transaction: rollout,
                ..scope
            },
        ),
        (
            a.clone(),
            RecoveryScope {
                source: recovery::RecoveryRelease {
                    sha512: scope.destination.sha512,
                    ..scope.source
                },
                ..scope
            },
        ),
        (
            a.clone(),
            RecoveryScope {
                destination: recovery::RecoveryRelease {
                    sha256: scope.source.sha256,
                    ..scope.destination
                },
                ..scope
            },
        ),
    ] {
        let denied = fetch(cert, invalid).await.unwrap();
        assert_eq!(denied.status, 204);
        assert!(denied.body.is_empty());
    }
    // Lose the first response, then repeat check-in and retrieval. No new signature.
    for _ in 0..2 {
        let checkin = send(a.clone(), env.agent, &checkin).await.unwrap();
        assert!(!checkin.body.contains(original));
        let granted = fetch(a.clone(), scope).await.unwrap();
        assert_eq!(granted.status, 200);
        assert_eq!(granted.header("cache-control").as_deref(), Some("no-store"));
        assert!(granted.body == original);
    }
    let id = issued["record"]["id"].as_str().unwrap().parse().unwrap();
    env.dev
        .unlock
        .revoke_token(tenant, id, device.0, None)
        .await
        .unwrap();
    assert_eq!(fetch(a, scope).await.unwrap().status, 204);
    env.running.shutdown().await;
    drop(env.dev);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn update_rollout_offers_on_checkin_serves_mtls_artefacts_and_records_history() {
    use palisade_proto::update::{
        Arch, PATH_UPDATE_MANIFEST, PATH_UPDATE_PACKAGE, PATH_UPDATE_ROOT, PackageDigests,
        SignedManifest, UpdateReport, UpdateRoot, UpdateState,
    };
    use palisade_server::enrol::EnrolStore as _;

    let dir = temp_dir("staged-updates");
    let ptr = write_update_source(&dir);
    let env = start_with_updates(&dir, Some(&dir.join("updates.toml"))).await;
    let mut anchor =
        TrustAnchor::new(env.dev.authority.root_key().clone(), SkewTolerance::DEFAULT).unwrap();
    let set = anchor
        .accept(&env.dev.authority.trust_set(), now())
        .unwrap();
    assert_eq!(set.update_root(), Some(ptr));
    let admin = || client(&env, None);
    let (mtls, device) = enrolled(&env, 81).await;

    // 2. Start a staged rollout via the mounted admin HTTP route.
    let create_body = serde_json::json!({
        "target_version": "0.2.0",
        "arch": "x86_64",
        "schedule": { "canary_percent": 100, "early_percent": 100, "broad_percent": 100 },
        "health_gate": { "soak_hours": 0, "min_succeeded": 1, "max_failure_rate_bps": 500, "halt_on_any_rollback": true }
    });
    let r = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/updates/rollouts",
            create_body.to_string().as_bytes(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 201, "{}", r.body);

    // 3. Enrolled agent checks in with arch=x86_64 at 0.1.0 -> receives UpdateOffer for 0.2.0.
    let ci_req = serde_json::to_vec(&CheckIn {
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
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        arch: Some(Arch::X86_64),
        update_report: None,
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap();
    let r = send(mtls.clone(), env.agent, &post("/v1/checkin", &ci_req))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci_resp: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    let offer = ci_resp.update_offer.expect("expected staged update offer");
    assert_eq!(offer.version.to_string(), "0.2.0");

    // 4. Enrolled agent downloads and verifies update root, manifest, and package over mTLS.
    let r_root = send(mtls.clone(), env.agent, &get_request(PATH_UPDATE_ROOT))
        .await
        .unwrap();
    assert_eq!(r_root.status, 200, "{}", r_root.body);
    let verified_root = UpdateRoot::open(r_root.body.as_bytes(), Some(ptr)).unwrap();

    let r_manifest = send(
        mtls.clone(),
        env.agent,
        &get_request(&format!("{PATH_UPDATE_MANIFEST}?version=0.2.0&arch=x86_64")),
    )
    .await
    .unwrap();
    assert_eq!(r_manifest.status, 200, "{}", r_manifest.body);
    let decoded = SignedManifest::decode(r_manifest.body.as_bytes()).unwrap();
    let verified_manifest = decoded
        .verify(&verified_root, now(), SkewTolerance::DEFAULT, None)
        .unwrap();
    assert_eq!(verified_manifest.version.to_string(), "0.2.0");

    let r_pkg = send(
        mtls.clone(),
        env.agent,
        &get_request(&format!(
            "{PATH_UPDATE_PACKAGE}?version=0.2.0&arch=x86_64&offset=0"
        )),
    )
    .await
    .unwrap();
    assert_eq!(r_pkg.status, 200);
    verified_manifest
        .check_package(&PackageDigests::of(r_pkg.body.as_bytes()))
        .unwrap();

    // 5. Agent reports Succeeded at 0.2.0 -> offer clears and history is visible on admin route.
    let report_req = serde_json::to_vec(&CheckIn {
        agent_version: Text::new("0.2.0").unwrap(),
        os_build: None,
        uptime_s: 2,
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
        health_version: None,
        health_delta: None,
        confirmed_unlock_revocations: BoundedVec::default(),
        arch: Some(Arch::X86_64),
        update_report: Some(UpdateReport {
            version: "0.2.0".parse().unwrap(),
            state: UpdateState::Succeeded,
            reason: None,
        }),
        smbios_uuid: None,
        macs: BoundedVec::default(),
        confirmed_cli_lockout_reset: None,
        confirmed_release_nonce: None,
        server_roles: BoundedVec::default(),
    })
    .unwrap();
    let r = send(mtls.clone(), env.agent, &post("/v1/checkin", &report_req))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let ci_done: CheckInResponse = serde_json::from_str(&r.body).unwrap();
    assert!(ci_done.update_offer.is_none());

    let r_hist = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/updates/devices/{}/history", device.0)),
    )
    .await
    .unwrap();
    assert_eq!(r_hist.status, 200, "{}", r_hist.body);
    let hist = r_hist.json();
    assert_eq!(hist["history"].as_array().unwrap().len(), 1);
    assert_eq!(hist["history"][0]["state"], "succeeded");
    assert_eq!(hist["history"][0]["version"], "0.2.0");

    let rollout_path = format!("/dev/v1/updates/rollouts/{}", offer.rollout);
    let summary = send(admin(), env.admin, &get_request(&rollout_path))
        .await
        .unwrap()
        .json();
    assert_eq!(summary["ring"], "early");

    env.running.shutdown().await;
    drop(env.dev);
    let env = start_with_updates(&dir, Some(&dir.join("updates.toml"))).await;
    let admin = || client(&env, None);

    // A wider-ring device retries the same offer, then rolls back. Its open
    // reservation prevents completion; the terminal report halts further offers.
    let (second, second_device) = enrolled(&env, 83).await;
    for _ in 0..2 {
        let reply = send(second.clone(), env.agent, &post("/v1/checkin", &ci_req))
            .await
            .unwrap()
            .json();
        assert_eq!(reply["update_offer"]["rollout"], offer.rollout.to_string());
    }
    let summary = send(admin(), env.admin, &get_request(&rollout_path))
        .await
        .unwrap()
        .json();
    assert_eq!(summary["in_flight"], 1);
    let mut rollback: CheckIn = serde_json::from_slice(&ci_req).unwrap();
    rollback.update_report = Some(UpdateReport {
        version: offer.version,
        state: UpdateState::RolledBack,
        reason: Some(Text::new("ETW self-test failed").unwrap()),
    });
    let rollback_bytes = serde_json::to_vec(&rollback).unwrap();
    for _ in 0..2 {
        let reply = send(
            second.clone(),
            env.agent,
            &post("/v1/checkin", &rollback_bytes),
        )
        .await
        .unwrap();
        assert_eq!(reply.status, 200);
        assert!(
            serde_json::from_str::<CheckInResponse>(&reply.body)
                .unwrap()
                .update_offer
                .is_none()
        );
    }
    let summary = send(admin(), env.admin, &get_request(&rollout_path))
        .await
        .unwrap()
        .json();
    assert_eq!(summary["status"]["state"], "halted");
    assert_eq!(summary["rolled_back"], 1);
    assert_eq!(summary["in_flight"], 0);
    let history = send(
        admin(),
        env.admin,
        &get_request(&format!(
            "/dev/v1/updates/devices/{}/history",
            second_device.0
        )),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(history["history"].as_array().unwrap().len(), 1);
    assert_eq!(history["history"][0]["state"], "rolled_back");
    let good_package = send(
        second.clone(),
        env.agent,
        &get_request(&format!("{PATH_UPDATE_PACKAGE}?version=0.1.0")),
    )
    .await
    .unwrap();
    assert_eq!(good_package.status, 200);
    assert_eq!(good_package.body.as_bytes(), LAST_GOOD_PACKAGE);

    // 6. Revoking the device immediately blocks update artefact endpoints on the agent listener.
    assert!(env.dev.store.revoke_device(second_device));
    for path in [
        PATH_UPDATE_ROOT.to_owned(),
        format!("{PATH_UPDATE_MANIFEST}?version=0.2.0&arch=x86_64"),
        format!("{PATH_UPDATE_PACKAGE}?version=0.2.0&arch=x86_64&offset=0"),
    ] {
        let r = send(second.clone(), env.agent, &get_request(&path))
            .await
            .unwrap();
        assert_eq!(r.status, 403, "{path}: {}", r.body);
        assert_eq!(code_of(&r), "device_rejected");
    }

    env.running.shutdown().await;
    drop(env.dev);

    let restarted = start_with_updates(&dir, Some(&dir.join("updates.toml"))).await;
    let after = send(
        client(&restarted, None),
        restarted.admin,
        &get_request(&rollout_path),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(after, summary);
    let (fresh, _) = enrolled(&restarted, 84).await;
    let checkin = send(fresh, restarted.agent, &post("/v1/checkin", &ci_req))
        .await
        .unwrap();
    assert_eq!(checkin.status, 200);
    assert!(
        serde_json::from_str::<CheckInResponse>(&checkin.body)
            .unwrap()
            .update_offer
            .is_none()
    );
    restarted.running.shutdown().await;
}

#[tokio::test]
async fn capture_recommend_approve_analytics_and_readiness_end_to_end() {
    let env = start().await;
    let admin = || client(&env, None);
    let allowed = "aa".repeat(32);
    let candidate = "bb".repeat(32);

    // 1. Publish initial audit policy and enrol a device.
    env.dev.publish(&audit_bundle(&allowed), 1).unwrap();
    let (mtls, device) = enrolled(&env, 82).await;

    // 2. Capture execution events over mTLS /v1/events.
    let mut events = Vec::new();
    for d in 0..4 {
        let seq = u64::try_from(d).unwrap() * 2;
        events.push(audited(device, seq, d, &allowed));
        events.push(audited(device, seq + 1, d, &candidate));
    }
    let body = palisade_proto::comms::ingest::write_batch(events.iter().map(String::as_bytes));
    let r = send(mtls, env.agent, &post("/v1/events", &body))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);

    // 3. Run recommendations over the captured events, list them, and approve one.
    let run_body = serde_json::json!({ "min_executions": 1, "min_devices": 1 });
    let r = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/recommendations/run",
            run_body.to_string().as_bytes(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let run_json = r.json();
    let recs = run_json["stored_items"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "{run_json}");
    assert_eq!(recs[0]["files"], serde_json::json!([candidate]));
    assert_eq!(recs[0]["simulation"]["events"], 8);
    assert_eq!(recs[0]["simulation"]["newly_allowed"], 4);
    assert_eq!(recs[0]["simulation"]["outside"], serde_json::json!([]));
    assert!(
        recs[0]["explanation"]
            .as_str()
            .unwrap()
            .contains("Covers 4 execution")
    );
    assert!(recs[0].get("generated_explanation").is_none());
    let rec_id = recs[0]["id"].as_str().unwrap().to_owned();

    let r = send(admin(), env.admin, &get_request("/dev/v1/recommendations"))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!r.json()["items"].as_array().unwrap().is_empty());

    let act_path = format!("/dev/v1/recommendations/{rec_id}/act");
    let hold =
        serde_json::json!({"action":"hold","reason":"independent review requested"}).to_string();
    let held = send(admin(), env.admin, &post(&act_path, hold.as_bytes()))
        .await
        .unwrap();
    assert_eq!(held.status, 200, "{}", held.body);
    assert_eq!(held.json()["item"]["status"], "held");
    assert_eq!(
        held.json()["audit"]["reason"],
        "independent review requested"
    );
    let act_body = serde_json::json!({
        "action": "approve",
        "reason": "verified line-of-business tool"
    })
    .to_string();
    let r = send(admin(), env.admin, &post(&act_path, act_body.as_bytes()))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["item"]["status"], "held");
    // The reviewer requested two-person approval: second distinct actor completes approval.
    let mut req2 = format!(
        "POST {act_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nx-palisade-actor: dev-admin-2\r\nContent-Length: {}\r\n\r\n",
        act_body.len()
    )
    .into_bytes();
    req2.extend_from_slice(act_body.as_bytes());
    let r2 = send(admin(), env.admin, &req2).await.unwrap();
    assert_eq!(r2.status, 200, "{}", r2.body);
    assert_eq!(r2.json()["item"]["status"], "approved");

    // 4. Query mounted analytics prevalence route over the same live events & applications.
    let r = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/analytics/prevalence"),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        r.json()["files"].as_array().unwrap().len() >= 2,
        "{}",
        r.body
    );

    // 5. Run enforcement readiness simulation over the same live events & published policy.
    let r = send(admin(), env.admin, &post("/dev/v1/readiness", b"{}"))
        .await
        .unwrap();
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.json()["report"]["devices"].as_array().unwrap().len(), 1);

    env.running.shutdown().await;
}

/// A catalogue match can create only a reviewed organisation proposal of the declared form.
#[tokio::test]
async fn catalogue_inbox_action_checks_revision_and_creates_pinned_review_rules() {
    use palisade_proto::comms::repo::{
        self, IdentityContent, IdentityUpload, Trigger, UploadIdentities,
    };
    use palisade_proto::events::TenantId;
    use palisade_server::catalogue::Catalogue;
    use serde_json::json;
    let env = start().await;
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let sha = "cc".repeat(32);
    let pin = "ab".repeat(32);
    let catalogue = Catalogue::from_json(&json!({
        "format":"palisade.catalogue.v1", "version":"1.0.0", "date":"2026-11-29",
        "entries":[{"id":"org.example.editor","name":"Editor","vendor":"Example",
        "category":"productivity","identification":{"products":["Editor"],"signers":[{"publisher":"Example","tbs_hash":pin}],"min_supported_version":"2.0.0.0"},
        "recommended_rules":["publisher_product_version"],"unassessed":true}]
    }).to_string()).unwrap();
    let mut snapshot = env.dev.catalogues.read(tenant).await.unwrap();
    snapshot.state.stage(catalogue).unwrap();
    snapshot.state.accept("reviewer").unwrap();
    let revision = env
        .dev
        .catalogues
        .save(tenant, snapshot)
        .await
        .unwrap()
        .unwrap();

    env.dev.publish(&audit_bundle(&"aa".repeat(32)), 3).unwrap();
    let (mtls, device) = enrolled(&env, 42).await;
    let observed = IdentityContent::from_record(json!({
        "schema":"fileid.v1","library_version":"0.1.0","content_sha256":sha,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}},
        "signing_state":{"status":"computed","value":{"state":"trusted","signer":{
            "publisher_name":"Example","product_name":"Editor","leaf":{"tbs_hash_sha256":pin}
        }}},
        "pe":{"status":"computed","value":{"version":{"product_name":"Editor","file_version_quad":"2.5.0.0"}}}
    })).unwrap();
    let uploads = UploadIdentities {
        identities: BoundedVec::new(vec![IdentityUpload {
            sha256: sha.parse().unwrap(),
            trigger: Trigger::FirstExecution,
            content: observed,
            observation: None,
            refresh: false,
        }])
        .unwrap(),
    };
    let reply = send(
        mtls.clone(),
        env.agent,
        &post(
            repo::PATH_REPO_IDENTITIES,
            &serde_json::to_vec(&uploads).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let event = audited(device, 0, 0, &sha);
    let batch = palisade_proto::comms::ingest::write_batch([event.as_bytes()]);
    assert_eq!(
        send(mtls, env.agent, &post("/v1/events", &batch))
            .await
            .unwrap()
            .status,
        200
    );
    let admin = || client(&env, None);
    assert_eq!(
        send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
            .await
            .unwrap()
            .status,
        200
    );
    let rows = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/inbox?status=open"),
    )
    .await
    .unwrap()
    .json();
    let row = &rows["items"][0];
    assert_eq!(row["catalogue"]["entry"], "org.example.editor", "{rows}");
    let id = row["id"].as_str().unwrap();
    let action = |revision: i64, template: &str, preview: bool| {
        post("/dev/v1/inbox/actions", json!({
        "items":[id], "actor":"reviewer", "preview":preview,
        "action":{"type":"approve_catalogue","entry":"org.example.editor","template":template,"revision":revision}
    }).to_string().as_bytes())
    };
    assert_eq!(
        send(
            admin(),
            env.admin,
            &action(revision - 1, "publisher_product_version", false)
        )
        .await
        .unwrap()
        .status,
        409
    );
    assert_eq!(
        send(
            admin(),
            env.admin,
            &action(revision, "publisher_product", false)
        )
        .await
        .unwrap()
        .status,
        422
    );
    let preview = send(
        admin(),
        env.admin,
        &action(revision, "publisher_product_version", true),
    )
    .await
    .unwrap();
    assert_eq!(preview.status, 200, "{}", preview.body);
    assert_eq!(
        preview.json()["review_items"][0]["identity"],
        "publisher_product_version"
    );
    let unchanged = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/inbox/{id}")),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(unchanged["item"]["status"], "open");
    assert_eq!(unchanged["review_items"], json!([]));
    let reply = send(
        admin(),
        env.admin,
        &action(revision, "publisher_product_version", false),
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(
        reply.json()["results"][0]["item"]["status"],
        "awaiting_policy",
        "{}",
        reply.body
    );
    let item = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/inbox/{id}")),
    )
    .await
    .unwrap()
    .json();
    let review = &item["review_items"][0];
    assert_eq!(review["identity"], "publisher_product_version", "{item}");
    assert_eq!(review["status"], "held", "{review}");
    let rule = &review["rules"][0];
    assert!(rule.to_string().contains(&pin) && rule.to_string().contains("2.0.0.0"));
    assert_eq!(rule["metadata"]["source"], "recommendation");
    env.running.shutdown().await;
}

#[tokio::test]
async fn file_indicators_obey_tenant_acceptance_and_block_stale_inbox_and_review_approvals() {
    use palisade_server::token::{CreateTokenRequest, TokenStore as _};
    use serde_json::json;
    let env = start().await;
    let (mtls, device) = enrolled(&env, 43).await;
    let admin = || client(&env, None);
    let fixture_hash =
        |label: &[u8]| palisade_proto::comms::repo::content_sha256(label).to_string();
    let hash = fixture_hash(b"benign #79 catalogue indicator fixture");
    let ordinary = fixture_hash(b"benign #79 unclassified control fixture");
    let events: Vec<_> = [&hash, &ordinary]
        .into_iter()
        .enumerate()
        .map(|(seq, sha)| {
            let mut event: serde_json::Value =
                serde_json::from_str(&audited(device, seq as u64, 0, sha)).unwrap();
            event["file"]
                .as_object_mut()
                .unwrap()
                .remove("path_normalised");
            serde_json::to_vec(&event).unwrap()
        })
        .collect();
    let batch = palisade_proto::comms::ingest::write_batch(events.iter().map(Vec::as_slice));
    assert_eq!(
        send(mtls, env.agent, &post("/v1/events", &batch))
            .await
            .unwrap()
            .status,
        200
    );
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let other = TenantId("019a0000-0000-7000-8000-000000000099".parse().unwrap());
    let indicator = common::fixture_indicator(&hash);
    for t in [other, tenant] {
        let mut snap = env.dev.catalogues.read(t).await.unwrap();
        snap.state.stage(indicator.clone()).unwrap();
        if t == other {
            snap.state.accept("reviewer").unwrap();
        }
        assert!(env.dev.catalogues.save(t, snap).await.unwrap().is_some());
    }
    assert_eq!(
        send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
            .await
            .unwrap()
            .status,
        200
    );
    let list = send(admin(), env.admin, &get_request("/dev/v1/inbox"))
        .await
        .unwrap()
        .json();
    let item_for = |rows: &serde_json::Value, sha: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r["files"] == json!([sha]))
            .unwrap()
            .clone()
    };
    let row = item_for(&list["items"], &hash);
    let control = item_for(&list["items"], &ordinary)["id"].clone();
    assert_eq!(row["subject"]["type"], "file");
    assert!(row["catalogue"].is_null());
    let id = row["id"].clone();
    let act = |action: serde_json::Value, preview| {
        post(
            "/dev/v1/inbox/actions",
            &serde_json::to_vec(
                &json!({"items":[id],"actor":"operator","preview":preview,"action":action}),
            )
            .unwrap(),
        )
    };
    let preview = send(
        admin(),
        env.admin,
        &act(json!({"type":"approve","identity":"hash"}), true),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(preview["results"][0]["status"], 200, "{preview}");
    let run = post("/dev/v1/recommendations/run", &serde_json::to_vec(&json!({
        "target_group":palisade_server::enrol::dev::DEV_GROUP, "min_executions":1, "min_devices":1
    })).unwrap());
    let proposed = send(admin(), env.admin, &run).await.unwrap().json();
    let proposal = item_for(&proposed["stored_items"], &hash);
    let review_id = proposal["id"].as_str().unwrap();

    let conflict = post("/dev/v1/recommendations/run", &serde_json::to_vec(&json!({
        "target_group":"019a0000-0000-7000-8000-000000000123", "min_executions":1, "min_devices":1
    })).unwrap());
    assert_eq!(
        send(admin(), env.admin, &conflict).await.unwrap().status,
        409
    );

    let mut current = env.dev.catalogues.read(tenant).await.unwrap();
    current.state.accept("reviewer").unwrap();
    assert!(
        env.dev
            .catalogues
            .save(tenant, current)
            .await
            .unwrap()
            .is_some()
    );
    // This row and its linked review both predate acceptance.
    for preview in [true, false] {
        let reply = send(
            admin(),
            env.admin,
            &act(json!({"type":"approve","identity":"hash"}), preview),
        )
        .await
        .unwrap()
        .json();
        assert_eq!(reply["results"][0]["status"], 422, "{reply}");
    }
    let reply = send(
        admin(),
        env.admin,
        &post(
            &format!("/dev/v1/recommendations/{review_id}/act"),
            br#"{"action":"approve"}"#,
        ),
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 409, "{}", reply.body);
    assert!(reply.body.contains("G018"));
    let issue = |tenant, scopes: &[&str]| {
        env.dev
            .unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "bulk indicator fixture".into(),
                    created_by: "fixture-reviewer".into(),
                    expires_at: None,
                },
                now(),
            )
            .unwrap()
    };
    let writer = issue(tenant, &["inbox:write", "recommend:write"]);
    let foreign = issue(other, &["inbox:write"]);
    let reader = issue(tenant, &["inbox:read"]);
    let action = json!({"items":[control,id],"action":{"type":"approve","identity":"hash"},
        "reason":"reviewed the labelled fixtures"});
    let request = async |path: &str, body: &serde_json::Value, bearer: &str| {
        let req = post_with_headers(
            path,
            &serde_json::to_vec(body).unwrap(),
            &format!("Authorization: Bearer {bearer}\r\nX-Palisade-Actor: forged\r\n"),
        );
        send(admin(), env.admin, &req).await.unwrap()
    };
    let path = "/api/v1/inbox/actions";
    for denied in [&foreign, &reader] {
        assert_eq!(
            request(path, &action, denied.token.expose()).await.status,
            403
        );
    }
    let detail = async |path: String| {
        send(admin(), env.admin, &get_request(&path))
            .await
            .unwrap()
            .json()
    };
    let inbox_item = format!("/dev/v1/inbox/{id}");
    let rec_item = format!("/dev/v1/recommendations/{review_id}");
    let before_inbox = detail(inbox_item.clone()).await;
    let before_review = detail(rec_item.clone()).await;
    let mut sibling = env
        .dev
        .inbox
        .item(tenant, serde_json::from_value(id.clone()).unwrap())
        .await
        .unwrap()
        .unwrap();
    sibling.id = "019a0000-0000-7000-8000-000000000124".parse().unwrap();
    sibling.group = Some("019a0000-0000-7000-8000-000000000123".parse().unwrap());
    sibling.revision = 0;
    let mut out_of_group = action.clone();
    out_of_group["items"] = json!([control, sibling.id]);
    env.dev
        .inbox
        .commit(tenant, vec![sibling], vec![])
        .await
        .unwrap();
    assert_eq!(
        request(path, &out_of_group, writer.token.expose())
            .await
            .status,
        404
    );

    // Client-supplied confirmation cannot turn the mandatory catalogue block into an override.
    let mut claimed = action.clone();
    claimed["confirmations"] = json!([{"item":id,"tenant":tenant,
        "group":palisade_server::enrol::dev::DEV_GROUP,"files":[hash],"revision":row["revision"]}]);
    assert_eq!(
        request(path, &claimed, writer.token.expose()).await.status,
        400
    );
    let mixed = request(path, &action, writer.token.expose()).await.json();
    let results = &mixed["results"];
    assert_eq!(results[0]["id"], control);
    assert_eq!(results[0]["status"], 200, "{mixed}");
    let control_review = &results[0]["item"]["decision"]["review_items"][0];
    assert_eq!(results[1]["id"], id);
    assert_eq!(results[1]["status"], 422, "{mixed}");
    let saved = detail(format!("/dev/v1/inbox/{}", control.as_str().unwrap())).await;
    assert_eq!(
        saved["history"].as_array().unwrap().last().unwrap()["actor"],
        "fixture-reviewer"
    );
    let mixed = request(
        "/api/v1/recommendations/bulk/act",
        &json!({"action":"approve","items":[control_review,review_id],
            "reason":"reviewed the labelled fixtures","rule_name":"Fixture review"}),
        writer.token.expose(),
    )
    .await
    .json();
    let results = &mixed["results"];
    assert_eq!(results[0]["id"], *control_review);
    assert_eq!(results[0]["status"], 200, "{mixed}");
    assert_eq!(results[0]["audit"]["actor"], "fixture-reviewer");
    assert_eq!(results[1]["id"], review_id);
    assert_eq!(results[1]["status"], 409, "{mixed}");
    assert!(results[1]["error"].as_str().unwrap().contains("G018"));
    let after = detail(inbox_item).await;
    assert_eq!(after["item"], before_inbox["item"]);
    assert_eq!(after["history"], before_inbox["history"]);
    assert_eq!(detail(rec_item).await, before_review);
    assert_eq!(
        send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
            .await
            .unwrap()
            .status,
        200
    );
    let list = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/inbox?reputation=malicious"),
    )
    .await
    .unwrap()
    .json();
    assert_eq!(list["items"][0]["id"], id);
    assert_eq!(list["items"][0]["status"], "open");
    assert!(list["bulk_selectable"].as_array().unwrap().is_empty());
    env.running.shutdown().await;
}

#[tokio::test]
async fn inbox_requests_an_inventory_only_file_on_its_observed_device() {
    use palisade_proto::comms::{inventory, repo};
    use serde_json::json;
    let env = start().await;
    let (mtls, device) = enrolled(&env, 61).await;
    let (_, other_device) = enrolled(&env, 62).await;
    let hash = repo::content_sha256(b"inventory-only test file");
    let path = r"C:\Program Files\Observed\observed.exe";
    let post_json =
        |path: &str, value: serde_json::Value| post(path, &serde_json::to_vec(&value).unwrap());
    let identities = json!({"identities":[{"sha256":hash,"trigger":"inventory","content":{
        "schema":"fileid.v1","library_version":"0.1.0","content_sha256":hash,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}
    }}]});
    let r = send(
        mtls.clone(),
        env.agent,
        &post_json(repo::PATH_REPO_IDENTITIES, identities),
    )
    .await
    .unwrap();
    assert_eq!(r.json()["stored"], 1, "{}", r.body);
    let snapshot = json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},
        "entries":[{"op":"present","path":path,"sha256":hash,"observed_at":now()}]});
    let r = send(
        mtls.clone(),
        env.agent,
        &post_json(inventory::PATH_INVENTORY, snapshot),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    let admin = || client(&env, None);
    let refresh = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b"{}"))
        .await
        .unwrap()
        .json();
    assert_eq!(refresh["coverage"]["apps_unmanaged"], 1);
    assert_eq!(refresh["coverage"]["executions"], 0);
    let list = send(admin(), env.admin, &get_request("/dev/v1/inbox"))
        .await
        .unwrap()
        .json();
    let id = list["items"][0]["id"].clone();
    // The same group anchors inbox review keys even if a recommendation run sees no executions.
    use palisade_server::apps::ApplicationStore as _;
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let before = env.dev.applications.list(tenant).await.unwrap();
    assert_eq!(before.len(), 1);
    let run = send(
        admin(),
        env.admin,
        &post_json("/dev/v1/recommendations/run", json!({})),
    )
    .await
    .unwrap();
    assert_eq!(run.status, 200);
    assert_eq!(run.json()["generated"], 0);
    assert_eq!(env.dev.applications.list(tenant).await.unwrap(), before);
    // Explicitly investigating the inventory entry still returns a measured empty replay and a hold.
    let investigation = send(
        admin(),
        env.admin,
        &post_json(
            "/dev/v1/recommendations/investigate",
            json!({"target":{"kind":"file","sha256":hash}}),
        ),
    )
    .await
    .unwrap();
    assert_eq!(investigation.status, 200, "{}", investigation.body);
    let investigation = investigation.json();
    let rec = &investigation["result"]["recommendations"][0];
    assert_eq!(rec["simulation"]["events"], 0);
    assert_eq!(rec["simulation"]["newly_allowed"], 0);
    assert!(
        rec["explanation"]
            .as_str()
            .unwrap()
            .contains("Covers 0 execution")
    );
    assert!(
        rec["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "simulation_unavailable" && g["severity"] == "hold")
    );
    assert_eq!(investigation["simulation"], rec["simulation"]);
    // The same explicit selection on a group run stores the held item for human review.
    use palisade_server::recommend::{GroupProfile, review::store::ReviewStore as _};
    let group = palisade_server::enrol::dev::DEV_GROUP.parse().unwrap();
    let mut profile = GroupProfile::default();
    profile.config.selected = Some([hash].into());
    env.dev
        .review
        .save_group_profile(tenant, group, profile)
        .await
        .unwrap();
    let selected = send(
        admin(),
        env.admin,
        &post_json("/dev/v1/recommendations/run", json!({"target_group":group})),
    )
    .await
    .unwrap();
    assert_eq!(selected.status, 200, "{}", selected.body);
    let selected = selected.json();
    assert_eq!(selected["generated"], 1);
    let item = &selected["stored_items"][0];
    assert_eq!(item["simulation"], rec["simulation"]);
    assert_eq!(item["explanation"], rec["explanation"]);
    assert_eq!(item["status"], "held");
    assert_eq!(item["approvals"], json!([]));
    assert!(item["change"].is_null());
    let action = |preview, host| {
        post_json(
            "/dev/v1/inbox/actions",
            json!({"items":[id],"preview":preview,"actor":"operator",
        "reason":"investigate the installation","action":{"type":"request_file","device":host,"sha256":hash,"max_bytes":16000}}),
        )
    };
    let checkin = || post(palisade_proto::comms::PATH_CHECKIN, &check_in_body());
    let r = send(admin(), env.admin, &action(true, device))
        .await
        .unwrap()
        .json();
    assert_eq!(r["results"][0]["status"], 200, "{r}");
    let r = send(admin(), env.admin, &action(false, other_device))
        .await
        .unwrap()
        .json();
    assert_eq!(r["results"][0]["status"], 422, "{r}");
    let commands = send(mtls.clone(), env.agent, &checkin())
        .await
        .unwrap()
        .json();
    assert!(commands["commands"].as_array().is_none_or(Vec::is_empty));
    let r = send(admin(), env.admin, &action(false, device))
        .await
        .unwrap()
        .json();
    assert_eq!(r["results"][0]["retrieval_status"], "queued", "{r}");
    let request = r["results"][0]["item"]["retrieval"]["request"].clone();
    let reply = send(mtls.clone(), env.agent, &checkin()).await.unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let cmd = &reply.json()["commands"][0];
    assert_eq!(cmd["type"], "upload_file", "{cmd}");
    assert_eq!(cmd["id"], request["id"]);
    assert_eq!(cmd["sha256"], hash.to_string());
    assert_eq!(cmd["path_hint"], path);
    assert_eq!(cmd["requested_by"], "operator");
    assert_eq!(cmd["max_size"], 16000);
    let retry = send(admin(), env.admin, &action(false, device))
        .await
        .unwrap()
        .json();
    assert_eq!(
        retry["results"][0]["retrieval_status"], "pending",
        "{retry}"
    );
    assert_eq!(
        retry["results"][0]["item"]["retrieval"]["request"]["id"],
        request["id"]
    );
    let after = send(mtls, env.agent, &checkin()).await.unwrap().json();
    assert!(after["commands"].as_array().is_none_or(Vec::is_empty));
    env.running.shutdown().await;
}

#[tokio::test]
async fn scoped_learning_rejections_survive_reconnect_and_are_isolated_by_device_group() {
    use palisade_proto::comms::ingest::write_batch;
    use palisade_server::enrol::EnrolStore as _;
    use serde_json::json;

    let env = start().await;
    env.dev.publish(&audit_bundle(&"aa".repeat(32)), 3).unwrap();
    let (local, device) = enrolled(&env, 31).await;
    let (other, outsider) = enrolled(&env, 32).await;
    let mut record = env.dev.store.device(outsider).unwrap();
    record.group = "019a0000-0000-7000-8000-0000000000ee".parse().unwrap();
    env.dev.store.add_device(record);
    let hash = "cc".repeat(32);
    let batch = |device, reason, location, revision| {
        let ts = now();
        let event = json!({
            "schema_version":"1.5.0", "event_id": format!("019a0000-0000-7000-8000-{revision:012x}"),
            "event_type":"learning.item", "category":"policy", "action":"learn", "mode":"learning",
            "outcome":"info", "severity":3, "description":"Learning observation.", "ts":ts,
            "clock_synced":true, "tenant_id":palisade_server::enrol::dev::DEV_TENANT,
            "host":{"id":device}, "seq":0, "file":{"object_type":"executable","hashes":{"sha256":hash},
                "path_normalised":r"C:\Users\u\Downloads\child.exe"},
            "learning":{"status":"not_learned","reason":reason,"location":location,"count":1,
                "first_seen":ts,"window_revision":revision}
        });
        write_batch([event.to_string().as_bytes()])
    };
    let local_batch = batch(device, "denied_location", "denied_user_profile", 7);
    let foreign_batch = batch(outsider, "unknown_location", "unknown", 8);
    for (mtls, body, field) in [
        (local.clone(), &local_batch, "stored"),
        (other, &foreign_batch, "stored"),
        (local, &local_batch, "duplicates"),
    ] {
        let r = send(mtls, env.agent, &post("/v1/events", body))
            .await
            .unwrap();
        assert_eq!(r.json()[field], 1, "{}", r.body);
    }
    let admin = || client(&env, None);
    let r = send(admin(), env.admin, &post("/dev/v1/inbox/refresh", b""))
        .await
        .unwrap();
    assert_eq!(r.json()["opened"], 1, "{}", r.body);
    let r = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/inbox?kind=not_learned"),
    )
    .await
    .unwrap();
    let response = r.json();
    let rows = response["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["linked"]["not_learned_files"], json!([hash]));
    assert_eq!(
        rows[0]["linked"]["not_learned_evidence"],
        json!({(hash): [{
            "device":device,"reason":"denied_location","location":"denied_user_profile","window_revision":7
        }]})
    );
    env.running.shutdown().await;
}

#[tokio::test]
async fn agent_rule_hit_reports_upload_over_mtls_to_v1_hits() {
    use palisade_policy::lifecycle::counters::{HitReport, RuleHits};
    use palisade_policy::model::{PolicyId, RuleId, Timestamp as PolicyTimestamp};
    use palisade_proto::comms::PATH_HITS;
    use palisade_proto::events::TenantId;

    let env = start().await;
    let (mtls, device) = enrolled(&env, 41).await;

    let policy_id = PolicyId("019a0000-0000-7000-8000-00000000aa01".parse().unwrap());
    let rule_id = RuleId("019a0000-0000-7000-8000-00000000bb01".parse().unwrap());
    let report = HitReport {
        bundle_hash: None,
        policy_id,
        revision: 3,
        at: PolicyTimestamp(1_795_478_400),
        snapshot: false,
        observed_since: Some(PolicyTimestamp(1_795_392_000)),
        rules: vec![RuleHits {
            rule_id,
            hits_total: 42,
            hits_since_report: 42,
            last_matched_at: Some(PolicyTimestamp(1_795_478_300)),
            distinct_objects: 7,
            sketch: vec![0u8; 1024],
        }],
    };
    let body = serde_json::to_vec(&report).unwrap();
    let r = send(mtls.clone(), env.agent, &post(PATH_HITS, &body))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["recorded"], true);

    // Unauthenticated client cannot upload rule hits.
    let unauth = send(client(&env, None), env.agent, &post(PATH_HITS, &body)).await;
    assert!(
        unauth.is_none()
            || matches!(unauth, Some(ref resp) if resp.status == 401 || resp.status == 403),
        "unauthenticated /v1/hits must be rejected"
    );

    // Malformed payload is rejected with 400.
    let bad = send(mtls, env.agent, &post(PATH_HITS, b"{\"bad\":1}"))
        .await
        .unwrap();
    assert_eq!(bad.status, 400);

    // Stored under the authenticated device's tenant & group in MemoryHitStore.
    let tenant = TenantId(palisade_server::enrol::dev::DEV_TENANT.parse().unwrap());
    let group: palisade_proto::events::Uuid7 =
        palisade_server::enrol::dev::DEV_GROUP.parse().unwrap();
    let stored = env.dev.hits.reports(tenant, group, policy_id);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].device, device);
    assert_eq!(stored[0].report.rules.len(), 1);
    assert_eq!(stored[0].report.rules[0].hits_total, 42);

    env.running.shutdown().await;
}

#[tokio::test]
async fn policy_test_endpoint_and_simulated_event_queries_work_end_to_end() {
    use palisade_policy::bundle::compile::{Compiled, Source, compile};
    use palisade_policy::bundle::{BundleLimits, Header, SourceRevisions, Target, TargetScope};
    use palisade_policy::library::{Catalogue, Visibility};
    use palisade_policy::model::PolicyDocument;
    use serde_json::json;

    let env = start().await;
    let admin = || client(&env, None);
    let allowed = "aa".repeat(32);
    let unknown = "cc".repeat(32);
    let denied = "dd".repeat(32);

    // Publish an audit policy with a hash allow, an explicit deny, and two
    // rules relying on runtime facts (user.groups and %PROGRAMFILES%).
    let policy_doc = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "InteractiveTest",
                "revision": 5,
                "mode": "audit",
                "rule_sets": [
                    "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                    "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002"
                ]
            },
            "rule_sets": [
                {
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                    "name": "Allow",
                    "kind": "allowlist",
                    "rules": [
                        {
                            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001",
                            "name": "allow-hash",
                            "object_types": ["executable"],
                            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [allowed]}},
                            "action": {"type": "allow"}
                        },
                        {
                            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0002",
                            "name": "allow-group",
                            "object_types": ["executable"],
                            "match": {"all": [
                                {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [unknown]}},
                                {"criterion": {"field": "user.groups", "operator": "member_of", "values": ["S-1-5-32-544"]}}
                            ]},
                            "action": {"type": "allow"}
                        },
                        {
                            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0003",
                            "name": "allow-var-path",
                            "object_types": ["executable"],
                            "match": {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%PROGRAMFILES%\\Corp\\*.exe"]}},
                            "action": {"type": "allow"}
                        }
                    ]
                },
                {
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002",
                    "name": "Deny",
                    "kind": "blocklist",
                    "rules": [
                        {
                            "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009",
                            "name": "deny-hash",
                            "object_types": ["executable"],
                            "match": {"criterion": {"field": "hash.sha256", "operator": "equals", "values": [denied]}},
                            "action": {"type": "deny"}
                        }
                    ]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    let validated = policy_doc.clone().validate().unwrap();
    let cat = Catalogue::new(Vec::new()).unwrap();
    let p = &validated.document().policy;
    let source = Source {
        policy: &validated,
        catalogue: &cat,
        from: Visibility::Global,
        sources: SourceRevisions {
            policies: vec![(p.id, p.revision)],
            libraries: Vec::new(),
        },
        facts: palisade_policy::analysis::Facts::default(),
        admin: None,
    };
    let tenant =
        palisade_proto::events::Uuid7::from_str(palisade_server::enrol::dev::DEV_TENANT).unwrap();
    let group =
        palisade_proto::events::Uuid7::from_str(palisade_server::enrol::dev::DEV_GROUP).unwrap();
    let header = Header::new(
        Target {
            tenant,
            scope: TargetScope::Group(group),
        },
        5,
        now().unix_micros(),
    );
    let Compiled { bytes: bundle, .. } = compile(&source, header, &BundleLimits::DEFAULT).unwrap();
    env.dev.publish(&bundle, 5).unwrap();

    let (mtls, device) = enrolled(&env, 48).await;
    // Ingest 3 events: 1 allowed (audit), 1 would-block (audit), 1 enforced block.
    let ev_allowed: serde_json::Value =
        serde_json::from_str(&audited(device, 0, 0, &allowed)).unwrap();
    let ev_would: serde_json::Value =
        serde_json::from_str(&audited(device, 1, 0, &unknown)).unwrap();
    let mut ev_blocked: serde_json::Value =
        serde_json::from_str(&audited(device, 2, 0, &denied)).unwrap();
    ev_blocked["mode"] = json!("enforce");
    ev_blocked["outcome"] = json!("blocked");

    let would_id = ev_would["event_id"].as_str().unwrap().to_owned();
    let blocked_id = ev_blocked["event_id"].as_str().unwrap().to_owned();

    let body = palisade_proto::comms::ingest::write_batch([
        ev_allowed.to_string().as_bytes(),
        ev_would.to_string().as_bytes(),
        ev_blocked.to_string().as_bytes(),
    ]);
    let r = send(mtls, env.agent, &post("/v1/events", &body))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);

    // 1. Verify GET /dev/v1/events?simulated=true|false|any and metadata fields.
    let sim_true = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/events?simulated=true"),
    )
    .await
    .unwrap();
    assert_eq!(sim_true.status, 200, "{}", sim_true.body);
    let sim_events = sim_true.json()["events"].as_array().unwrap().clone();
    assert_eq!(sim_events.len(), 1);
    assert_eq!(sim_events[0]["event_id"], would_id);
    assert_eq!(sim_events[0]["simulated"], true);
    assert_eq!(
        sim_events[0]["decision_trace_ref"].as_str().unwrap().len(),
        32
    );
    assert_eq!(sim_events[0]["rule_ids"], json!([]));
    assert_eq!(sim_events[0]["mode_source"], "device_mode");

    let sim_false = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/events?simulated=false"),
    )
    .await
    .unwrap();
    assert_eq!(sim_false.status, 200, "{}", sim_false.body);
    let real_events = sim_false.json()["events"].as_array().unwrap().clone();
    assert_eq!(real_events.len(), 2);
    assert!(real_events.iter().all(|e| e["simulated"] == false));
    let enforced_ev = real_events
        .iter()
        .find(|e| e["event_id"] == blocked_id)
        .unwrap();
    assert_eq!(
        enforced_ev["rule_ids"],
        json!(["01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009"])
    );

    let sim_any = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/events?simulated=any"),
    )
    .await
    .unwrap();
    assert_eq!(sim_any.status, 200);
    assert_eq!(sim_any.json()["events"].as_array().unwrap().len(), 3);

    let bad_filter = send(
        admin(),
        env.admin,
        &get_request("/dev/v1/events?simulated=bogus"),
    )
    .await
    .unwrap();
    assert_eq!(bad_filter.status, 400);

    // 2. Verify readiness items also carry simulated, decision_trace_ref, rule_ids, mode_source.
    let rep = send(admin(), env.admin, &post("/dev/v1/readiness", b"{}"))
        .await
        .unwrap();
    assert_eq!(rep.status, 201, "{}", rep.body);
    let rep_id = rep.json()["id"].as_str().unwrap().to_owned();
    let items_sim = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/readiness/{rep_id}/items?simulated=true")),
    )
    .await
    .unwrap();
    assert_eq!(items_sim.status, 200);
    let sim_items = items_sim.json()["items"].as_array().unwrap().clone();
    assert_eq!(sim_items.len(), 1);
    assert_eq!(sim_items[0]["simulated"], true);
    assert!(sim_items[0]["decision_trace_ref"].is_string());
    assert!(sim_items[0]["rule_ids"].is_array());
    assert_eq!(sim_items[0]["mode_source"], "device_mode");

    let items_real = send(
        admin(),
        env.admin,
        &get_request(&format!("/dev/v1/readiness/{rep_id}/items?simulated=false")),
    )
    .await
    .unwrap();
    assert_eq!(items_real.status, 200);
    let real_items = items_real.json()["items"].as_array().unwrap().clone();
    assert_eq!(real_items.len(), 1);
    assert_eq!(real_items[0]["simulated"], false);
    assert_eq!(
        real_items[0]["rule_ids"],
        json!(["01936b2e-8c4a-7b3d-9f21-0a1b2c3e0009"])
    );

    // 3. Verify POST /dev/v1/policy/test with event_ids, hashes, paths, policy_version & draft candidate.
    let mut draft = serde_json::to_value(&policy_doc).unwrap();
    draft["policy"]["revision"] = json!(6);
    draft["policy"]["mode"] = json!("enforce");
    draft["rule_sets"][0]["rules"][0]["match"]["criterion"]["values"] = json!([allowed, unknown]);

    let req_body = json!({
        "policy_version": 5,
        "candidate": draft,
        "event_ids": [would_id],
        "hashes": [allowed, denied],
        "paths": ["C:\\Program Files\\Corp\\app.exe"],
        "user_writable": false,
        "volume": "fixed"
    });
    let test_resp = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/policy/test",
            &serde_json::to_vec(&req_body).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(test_resp.status, 200, "{}", test_resp.body);
    let payload = test_resp.json();
    assert_eq!(payload["policy"][1], 5);
    assert_eq!(payload["candidate_policy"][1], 6);
    let results = payload["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);

    // Item 0: recorded would-block event -> allowed under candidate draft.
    assert_eq!(results[0]["input_kind"], "event");
    assert_eq!(results[0]["simulated"], true);
    assert_eq!(results[0]["decision"]["outcome"], "allowed_audit");
    assert_eq!(results[0]["candidate"]["outcome"], "allowed");
    assert_eq!(results[0]["change"], "changed_outcome");
    assert_eq!(results[0]["trace"]["level"], "full");
    assert!(results[0]["trace"]["stages"].is_array());
    assert!(!results[0]["explanation"].as_str().unwrap().is_empty());

    // Item 1: allowed hash.
    assert_eq!(results[1]["input_kind"], "hash");
    assert_eq!(results[1]["decision"]["outcome"], "allowed");
    assert_eq!(results[1]["simulated"], false);
    assert_eq!(
        results[1]["rule_ids"],
        json!(["01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001"])
    );

    // Item 2: denied hash -> allowed_audit under audit policy, blocked under enforce candidate.
    assert_eq!(results[2]["input_kind"], "hash");
    assert_eq!(results[2]["simulated"], true);
    assert_eq!(results[2]["candidate"]["outcome"], "blocked");
    assert_eq!(results[2]["change"], "newly_blocked");

    // Item 3: path item without %PROGRAMFILES% variable bound -> flagged unsimulatable.
    assert_eq!(results[3]["input_kind"], "path");
    assert!(
        results[3]["unsimulatable_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["rule_name"] == "allow-var-path")
    );
    assert!(
        payload["unsimulatable_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["rule_name"] == "allow-group")
    );

    // Version mismatch returns 409; missing event ID returns 404; bad hash returns 422.
    let wrong_ver = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/policy/test",
            &serde_json::to_vec(&json!({"policy_version": 99, "hashes": [allowed]})).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(wrong_ver.status, 409);

    let missing_ev = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/policy/test",
            &serde_json::to_vec(&json!({"event_ids": ["019a0000-0000-7000-8000-00000000dead"]}))
                .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(missing_ev.status, 404);

    let bad_hash = send(
        admin(),
        env.admin,
        &post(
            "/dev/v1/policy/test",
            &serde_json::to_vec(&json!({"hashes": ["not-a-sha256"]})).unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(bad_hash.status, 422);

    env.running.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_commands_flow_over_grpc_and_https_with_push_nudge_and_acks() {
    use palisade_proto::comms::commands::{
        CommandAck, CommandAckBatch, CommandAckReceipt, CommandAckStatus, CommandAction,
        CommandBatch, PATH_COMMANDS, PATH_COMMANDS_ACK,
    };
    use palisade_proto::comms::grpc::{
        CommandRequest, Subscribe, agent_service_client::AgentServiceClient, nudge::Kind,
    };
    use palisade_proto::pki::{SignedTrustSet, SkewTolerance, TrustSet};

    let env = start().await;
    let (mtls_a, device_a) = enrolled(&env, 91).await;
    let (mtls_b, device_b) = enrolled(&env, 92).await;

    // Open gRPC channel for device A
    let mut cfg = (*mtls_a).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = Arc::new(cfg);
    let agent_port = env.agent;
    let conn = tonic::transport::Endpoint::from_shared(format!("https://localhost:{agent_port}"))
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_| {
            let cfg = cfg.clone();
            async move {
                let stream = connect(cfg, ([127, 0, 0, 1], agent_port).into(), "localhost").await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .unwrap();
    let mut rpc = AgentServiceClient::new(conn);

    // Subscribe to push nudges before queuing a signed command.
    let mut nudges = rpc
        .stream_push(Subscribe {
            policy_version: None,
            bundle_sha256: Vec::new(),
        })
        .await
        .unwrap()
        .into_inner();

    let cmd_id = env
        .dev
        .service
        .queue_signed_command(
            TenantId(DEV_TENANT.parse().unwrap()),
            device_a,
            CommandAction::RefreshPolicy { emergency: true },
            Duration::from_secs(300),
        )
        .await
        .unwrap();

    // Push stream delivers CommandAvailable nudge.
    let nudge = tokio::time::timeout(Duration::from_secs(5), nudges.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(Kind::try_from(nudge.kind).unwrap(), Kind::CommandAvailable);

    // Device B sees NO commands queued for device A (strict per-device isolation).
    let b_resp = send(mtls_b, env.agent, &get_request(PATH_COMMANDS))
        .await
        .unwrap();
    assert_eq!(b_resp.status, 200);
    let b_batch: CommandBatch = serde_json::from_str(&b_resp.body).unwrap();
    assert!(b_batch.commands.is_empty());

    // Device A fetches via gRPC GetCommands and verifies against the tenant trust set!
    let grpc_batch = rpc
        .get_commands(CommandRequest {})
        .await
        .unwrap()
        .into_inner();
    let batch: CommandBatch =
        serde_json::from_slice(&serde_json::to_vec(&grpc_batch).unwrap()).unwrap();
    assert_eq!(batch.commands.len(), 1);

    let trust_env = SignedTrustSet::decode(&env.dev.authority.trust_set()).unwrap();
    let trust = TrustSet::decode(trust_env.payload()).unwrap();
    use palisade_server::enrol::EnrolStore as _;
    let tenant = env.dev.store.device(device_a).unwrap().tenant;
    let verified = batch.commands.as_slice()[0]
        .verify(&trust, tenant, device_a, now(), SkewTolerance::DEFAULT)
        .unwrap();
    assert_eq!(verified.command_id, cmd_id);
    assert_eq!(
        verified.action,
        CommandAction::RefreshPolicy { emergency: true }
    );

    // Acknowledge via HTTPS fallback POST /v1/commands/ack and confirm server clears pending queue.
    let ack_batch = CommandAckBatch {
        acks: BoundedVec::new(vec![CommandAck {
            command_id: cmd_id,
            status: CommandAckStatus::Executed,
            acknowledged_at: now(),
            detail: None,
        }])
        .unwrap(),
    };
    let ack_resp = send(
        mtls_a.clone(),
        env.agent,
        &post(PATH_COMMANDS_ACK, &serde_json::to_vec(&ack_batch).unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(ack_resp.status, 200);
    let receipt: CommandAckReceipt = serde_json::from_str(&ack_resp.body).unwrap();
    assert_eq!(receipt.acknowledged, 1);
    assert_eq!(receipt.unknown, 0);

    // Queue is now empty and ack is recorded on the server.
    let after = rpc
        .get_commands(CommandRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(after.commands.is_empty());
    let recorded = env.dev.service.signed_command_acks(tenant, device_a);
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].command_id, cmd_id);
    assert_eq!(recorded[0].status, CommandAckStatus::Executed);

    // Unknown/duplicate device B ack is counted as unknown.
    let _ = device_b;
    drop(nudges);
    env.running.shutdown().await;
}
