//! Enrolment and check-in against a running development server, over real
//! TLS (#223, #62): the flow `palisade-agent` follows, driven by a minimal
//! client here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use common::{HttpResponse, connect, free_ports, get_request, http1, temp_dir};
use palisade_proto::comms::{
    Base64, CheckIn, CheckInResponse, DeviceFacts, EnrolPayload, EnrolRequest, EnrolResponse,
    HealthSummary, KeyProtection,
};
use palisade_proto::events::{BoundedVec, DnsName, Name, Text, Timestamp};
use palisade_proto::pki::leaf_key::{LeafKey, Pkcs8};
use palisade_proto::pki::{SkewTolerance, SystemClock, TrustAnchor};
use palisade_server::config;
use palisade_server::enrol::EnrolSettings;
use palisade_server::enrol::dev::DevServer;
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
    let dir = temp_dir("enrol");
    let [admin, agent] = free_ports();
    let dev = DevServer::create(
        &dir,
        &[DnsName::from_str("localhost").unwrap()],
        EnrolSettings {
            checkin_url: Some(format!("https://localhost:{agent}")),
            ..EnrolSettings::default()
        },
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
        .with_routes(config::ListenerKind::Admin, dev.dev_routes())
        .with_routes(config::ListenerKind::Agent, dev.service.agent_routes())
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
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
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
        trust_version: 1,
        health: HealthSummary::Healthy,
        ips: BoundedVec::default(),
        mode: None,
        identity_room: None,
        detail: None,
    })
    .unwrap()
}

fn code_of(r: &HttpResponse) -> String {
    r.json()["code"].as_str().unwrap_or_default().to_owned()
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
            .queue_command(a_id, serde_json::from_value(command).unwrap())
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
    // Malformed and oversized bodies on every repository route.
    for path in [
        repo::PATH_REPO_HAVE,
        repo::PATH_REPO_IDENTITIES,
        repo::PATH_REPO_FILE,
        repo::PATH_REPO_FILE_REFUSED,
    ] {
        let r = send(a.clone(), env.agent, &post(path, b"{not json"))
            .await
            .unwrap();
        assert_eq!(r.status, 400, "{path}");
    }
    let big = vec![b' '; repo::MAX_CHUNK_BODY + 1];
    for path in [repo::PATH_REPO_FILE, repo::PATH_REPO_FILE_REFUSED] {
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
