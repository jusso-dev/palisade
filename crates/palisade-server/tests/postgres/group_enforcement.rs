//! Scoped operator publication against real, tenant-isolated PostgreSQL tables.
use super::baseline_http::call;
use super::*;
use axum::http::{Method, StatusCode};
use palisade_policy::{
    bundle::{BundleLimits, PolicyBundle},
    trace::simulate::{SimOutcome, Simulator, read_snapshots},
};
use palisade_proto::{
    comms::KeyProtection,
    events::{HostId, TenantId, Uuid7},
    pki::leaf_key::LeafKey,
    policy_bundle::{content_hash, envelope::Envelope},
};
use palisade_proto::{
    events::Timestamp,
    pki::{Clock, SystemClock},
};
use palisade_server::{
    enrol::production::ProductionEnrol,
    enrol::{
        DeviceRecord, EnrolStore, PgEnrolStore,
        dev::{DEV_GROUP, DEV_TENANT, DevServer},
    },
    lookback::store::PgReports,
    server::{self, RunningServer, Server},
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use std::sync::{Arc, atomic::AtomicI64};

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

async fn listeners(dev: &DevServer, dir: &Path) -> (RunningServer, u16, u16) {
    let [admin, agent] = common::free_ports();
    let settings = format!(
        "[tls]\ncert_file = {:?}\nkey_file = {:?}\n\
         [listen.admin]\nbind = \"127.0.0.1\"\nport = {admin}\n\
         [listen.agent]\nbind = \"127.0.0.1\"\nport = {agent}\nclient_ca_file = {:?}\n",
        dev.cert_file, dev.key_file, dev.agent_ca_file
    );
    let config = config::load_str(&settings, "test", dir, &[])
        .unwrap()
        .config;
    let prepared = server::prepare(&config, &[]).unwrap();
    let stack = ProductionEnrol {
        service: dev.service.clone(),
        authority: dev.authority.clone(),
        tokens: dev.unlock_tokens.clone(),
        unlock: None,
        catalogue_keys: Vec::new(),
        catalogue_refresh_url: String::new(),
        discovery_limits: palisade_proto::discovery::Limits::DEFAULT,
    };
    let running = stack.mount(Server::new(config, prepared)).start();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !running.health().readiness().ready {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (running, admin, agent)
}

// Persist a historical request using the pre-0032 wire type and retry digest.
async fn seed_legacy_retry(
    db: &Database,
    writer: &palisade_server::token::AdminTokenSummary,
    group: Uuid7,
    mut draft: Value,
) -> (Value, Value) {
    #[derive(serde::Serialize)]
    struct LegacyPromotion {
        report_id: Uuid7,
        base_hash: palisade_proto::events::Sha256Hex,
        draft: palisade_policy::model::PolicyDocument,
        readiness_ack: bool,
        reason: Option<String>,
        ticket: Option<String>,
    }
    draft["policy"]["mode"] = "enforce".into();
    draft["policy"]["revision"] = 2.into();
    let request = LegacyPromotion {
        report_id: Uuid7::from_bytes(*id(72).as_bytes()).unwrap(),
        base_hash: content_hash(b"historical base"),
        draft: serde_json::from_value(draft).unwrap(),
        readiness_ack: false,
        reason: None,
        ticket: None,
    };
    let digest =
        content_hash(&serde_json::to_vec(&(&writer.id, &writer.created_by, &request)).unwrap());
    let receipt = json!({"tenant_id":writer.tenant,"group_id":group,"version":2,
        "report_id":request.report_id,"base_hash":request.base_hash,"actor":writer.created_by,
        "token_id":writer.id,"old_mode":"audit","new_mode":"enforce","readiness_acked":false});
    let mut tx = db
        .tenant_tx(&TenantScope::one(Uuid::from_bytes(
            *writer.tenant.0.as_bytes(),
        )))
        .await
        .unwrap();
    sqlx::query(
        "WITH saved AS (
            INSERT INTO palisade.readiness_report
                (tenant_id,group_id,id,policy_id,policy_revision,window_from,window_until,
                 devices,devices_ready,would_block,report)
            VALUES ($1,$2,$3,$4,1,now()-interval '8 days',now()-interval '1 day',1,1,0,'{}')
            RETURNING tenant_id,group_id,id,created_at
         ) INSERT INTO palisade.group_enforcement
              (tenant_id,group_id,report_id,report_created_at,version,request_hash,receipt)
           SELECT tenant_id,group_id,id,created_at,2,$5,$6 FROM saved",
    )
    .bind(Uuid::from_bytes(*writer.tenant.0.as_bytes()))
    .bind(Uuid::from_bytes(*group.as_bytes()))
    .bind(Uuid::from_bytes(*request.report_id.as_bytes()))
    .bind(Uuid::from_bytes(*request.draft.policy.id.0.as_bytes()))
    .bind(digest.as_bytes().as_slice())
    .bind(&receipt)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    (serde_json::to_value(request).unwrap(), receipt)
}

#[tokio::test]
async fn scoped_group_enforcement_commits_the_signed_bundle_and_override_once() {
    let Some(f) = Fixture::new("enforce").await else {
        return;
    };
    let mut owner = f.owner_conn().await;
    db::migrator().run_to(30, &mut owner).await.unwrap();
    owner.close().await.unwrap();
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let group: Uuid7 = DEV_GROUP.parse().unwrap();
    let uid = |n| Uuid7::from_bytes(*id(n).as_bytes()).unwrap();
    seed(
        &f,
        id(1),
        DEV_TENANT.parse().unwrap(),
        DEV_GROUP.parse().unwrap(),
        "pilot",
    )
    .await;
    let foreign = TenantId(uid(98));
    seed(&f, id(1), id(98), id(99), "other").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(SystemClock.now().unix_micros())));
    let mut dev = DevServer::create_with_clock(
        &f.dir,
        &["localhost".parse().unwrap()],
        Default::default(),
        clock.clone(),
    )
    .unwrap();
    dev.reports = Arc::new(PgReports::new(db.clone()));
    let now = dev.clock.now();
    let (key, device_key) = LeafKey::generate().unwrap();
    let device = HostId(uid(52));
    let cert = dev
        .authority
        .issue_device(key.public_key(), device, tenant, now, 1)
        .unwrap();
    dev.store.add_device(DeviceRecord {
        device,
        tenant,
        group,
        hostname: "pilot".into(),
        key_protection: KeyProtection::Software,
        serial: cert.serial().to_vec(),
        key_sha256: key.public_key().spki_sha256(),
        enrolled_at: now,
        vdi_clone: false,
        template_id: None,
        last_seen: None,
        revoked: false,
        quarantined: false,
        duplicate_suspected: false,
        smbios_uuid: None,
        macs: vec![],
        last_ip: None,
        cert_expires_at: None,
        stale_at: None,
        replaced_by: None,
    });
    let mut draft = json!({"schema_version":"1.0.0","policy":{"id":uid(60),"name":"Pilot","revision":3,"mode":"audit",
        "rule_sets":[uid(61), uid(63)],"metadata":{"tags":["pilot"]}},
        "rule_sets":[{"id":uid(61),"name":"Protected","kind":"blocklist","mandatory":true,"read_only":true,
        "rules":[{"id":uid(62),"name":"Deny control","object_types":["executable"],
        "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":["ff".repeat(32)]}},
        "action":{"type":"deny"}}]},
        {"id":uid(63),"name":"Reviewed","kind":"allowlist",
         "rules":[{"id":uid(64),"name":"Reviewed updater","object_types":["executable"],
         "metadata":{"approved_by":"reviewer"},
         "match":{"all":[
            {"criterion":{"field":"hash.sha256","operator":"equals","values":["dd".repeat(32)]}},
            {"criterion":{"field":"parent.file_name","operator":"equals","values":["suite-updater.exe"]}}
         ]},"action":{"type":"allow"}}]}]});
    dev.publish_input(draft.to_string().as_bytes()).unwrap();
    let base = dev.store.published(tenant, group).unwrap();
    let pg = PgEnrolStore::new(db.clone());
    pg.publish(tenant, group, &base, now).await.unwrap();
    assert!(dev.service.set_policy_database(db.clone()));
    let (running, admin_port, agent_port) = listeners(&dev, &f.dir).await;
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    };
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(dev.authority.root_der().to_vec()))
        .unwrap();
    let tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
    let admin_tls = Arc::new(tls.clone().with_no_client_auth());
    let issue = |owner, scope: String, actor: &str| {
        dev.unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant: owner,
                    env: "test".into(),
                    scopes: vec![scope],
                    description: "test".into(),
                    created_by: actor.into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let writer = issue(tenant, format!("policy:group_publish:{group}"), "Alice");
    let other = issue(tenant, "policy:tenant_publish".into(), "Bob");
    let read = issue(tenant, "policy:read".into(), "reader");
    let wrong_group = issue(tenant, format!("policy:group_publish:{}", uid(99)), "other");
    let wrong_tenant = issue(foreign, "policy:tenant_publish".into(), "foreign");
    let path = format!("/api/v1/groups/{group}/policy/enforce");
    let api = async |method: &str, path: &str, token: Option<&str>, body: Option<&Value>| {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let body = body.map(ToString::to_string).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = common::connect(
            admin_tls.clone(),
            ([127, 0, 0, 1], admin_port).into(),
            "localhost",
        )
        .await
        .unwrap();
        let reply = common::http1(&mut stream, request.as_bytes()).await;
        (StatusCode::from_u16(reply.status).unwrap(), reply.json())
    };
    let submit =
        async |token: Option<&str>, body: &Value| api("POST", &path, token, Some(body)).await;
    let alice = Some(writer.token.expose().as_str());
    let bob = Some(other.token.expose().as_str());
    let readiness = dev.readiness_routes();
    let run = async |params: Value| {
        let (status, report) =
            call(&readiness, Method::POST, "/dev/v1/readiness", None, &params).await;
        assert_eq!(status, StatusCode::CREATED, "{report}");
        report
    };
    // A group report can carry the correct policy ID and revision while the
    // bytes it evaluated differ from those in the device-facing database.
    let mut moved_source = draft.clone();
    moved_source["policy"]["name"] = "Different source at revision 3".into();
    dev.publish_input(moved_source.to_string().as_bytes())
        .unwrap();
    let moved_report = run(json!({"params":{"max_unresolved_triage_items":0}})).await;
    let (archived_request, archived_receipt) =
        seed_legacy_retry(&db, &writer.summary, group, draft.clone()).await;
    f.migrate().await;
    assert_eq!(
        submit(alice, &archived_request).await,
        (StatusCode::OK, archived_receipt.clone())
    );
    assert_eq!(submit(bob, &archived_request).await.0, StatusCode::CONFLICT);
    let migrated = dev
        .reports
        .get(
            tenant,
            moved_report["id"].as_str().unwrap().parse().unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(migrated).unwrap()["report"],
        moved_report["report"]
    );
    // Existing live reports were gathered over 14 days. They remain usable
    // for a group configured for that interval, with all thresholds attested.
    let mut tx = db
        .tenant_tx(&TenantScope::one(DEV_TENANT.parse().unwrap()))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.computer_group SET enforce_period_days=14 WHERE id=$1")
        .bind(DEV_GROUP.parse::<Uuid>().unwrap())
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_ne!(
        moved_report["report"]["publication_base_hash"],
        json!(base.bundle_hash)
    );
    dev.store.publish(tenant, group, base.clone());
    let mut proposed = draft.clone();
    proposed["policy"]["mode"] = "enforce".into();
    proposed["policy"]["revision"] = 4.into();
    let moved = json!({"draft":proposed,"report_id":moved_report["id"], "base_hash":base.bundle_hash,
        "readiness_ack":true, "reason":"Pilot approved"});
    assert_eq!(submit(alice, &moved).await.0, StatusCode::CONFLICT);
    let stale = run(json!({})).await;
    let stored = run(json!({"params":{"max_unresolved_triage_items":0}})).await;
    assert_eq!(stored["report"]["readiness_ack_required"], true);
    assert_eq!(
        stored["report"]["publication_base_hash"],
        json!(base.bundle_hash)
    );
    let custom = run(json!({"devices":[]})).await;
    assert!(custom["report"].get("publication_base_hash").is_none());
    draft["policy"]["mode"] = "enforce".into();
    draft["policy"]["revision"] = 4.into();
    let body = json!({"draft":draft,"report_id":stored["id"],"base_hash":base.bundle_hash,
        "readiness_ack":true,"reason":"Pilot approved","ticket":"CHANGE-69"});
    for (token, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(read.token.expose().as_str()), StatusCode::FORBIDDEN),
        (
            Some(wrong_group.token.expose().as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            Some(wrong_tenant.token.expose().as_str()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(submit(token, &body).await.0, status);
    }
    for (pointer, value) in [
        ("/reason", json!(" ")),
        ("/readiness_ack", json!(false)),
        ("/report_id", stale["id"].clone()),
        ("/report_id", custom["id"].clone()),
        ("/base_hash", json!("12".repeat(32))),
        ("/draft/policy/revision", json!(5)),
        ("/draft/policy/id", json!(uid(90))),
    ] {
        let mut wrong = body.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            submit(alice, &wrong).await.0,
            StatusCode::CONFLICT,
            "{pointer}"
        );
    }
    for (pointer, value) in [
        ("/draft/rule_sets/0/mandatory", json!(false)),
        ("/draft/policy/metadata/tags", json!(["other"])),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        assert!(!submit(alice, &changed).await.0.is_success());
    }
    // A publish grant and copied review metadata cannot authorize new rule text.
    let mut edited = body.clone();
    edited["draft"]["rule_sets"][1]["rules"][0]["match"]["all"][1]["criterion"]["values"] =
        json!(["another-updater.exe"]);
    assert_eq!(
        submit(alice, &edited).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    clock
        .0
        .store(now.unix_micros() + 15 * 86_400_000_000, Ordering::SeqCst);
    assert_eq!(submit(alice, &body).await.0, StatusCode::CONFLICT);
    clock.0.store(now.unix_micros(), Ordering::SeqCst);
    let member = dev.store.device(device).unwrap();
    dev.store.add_device(DeviceRecord {
        group: uid(99),
        ..member.clone()
    });
    assert_eq!(submit(alice, &body).await.0, StatusCode::CONFLICT);
    dev.store.add_device(member);
    // Even a tenant-wide publisher cannot use evidence stored in a different tenant.
    let mut elsewhere = dev
        .reports
        .get(tenant, stored["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    elsewhere.id = uid(85);
    elsewhere.group = Some(uid(99));
    dev.reports.save(foreign, elsewhere).await.unwrap();
    let mut foreign_report = body.clone();
    foreign_report["report_id"] = json!(uid(85));
    assert_eq!(submit(bob, &foreign_report).await.0, StatusCode::CONFLICT);
    let mut forged = body.clone();
    forged["actor"] = "different actor".into();
    assert!(submit(alice, &forged).await.0.is_client_error());
    let mut owner = f.owner_conn().await;
    sqlx::query(
        "ALTER TABLE palisade.group_enforcement ADD CONSTRAINT fixture_failure CHECK (false) NOT VALID",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    assert_eq!(
        submit(alice, &body).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    sqlx::query("ALTER TABLE palisade.group_enforcement DROP CONSTRAINT fixture_failure")
        .execute(&mut owner)
        .await
        .unwrap();
    let ((a, ar), (b, br)) = tokio::join!(submit(alice, &body), submit(bob, &body));
    let (winner, receipt, actor) = if a == StatusCode::OK {
        assert_eq!(b, StatusCode::CONFLICT);
        (alice, ar, "Alice")
    } else {
        assert_eq!((a, b), (StatusCode::CONFLICT, StatusCode::OK));
        (bob, br, "Bob")
    };
    assert_eq!(receipt["actor"], actor);
    assert_eq!(receipt["old_mode"], "audit");
    assert_eq!(receipt["new_mode"], "enforce");
    assert_eq!(receipt["readiness_acked"], true);
    assert_eq!(receipt["ticket"], body["ticket"]);
    assert_eq!(receipt["reason"], body["reason"]);
    assert_eq!(receipt["version"], 4);
    let (first, second) = tokio::join!(submit(winner, &body), submit(winner, &body));
    assert_eq!(first, (StatusCode::OK, receipt.clone()));
    assert_eq!(second, first);
    let mut changed = body.clone();
    changed["reason"] = "different intent".into();
    assert_eq!(submit(winner, &changed).await.0, StatusCode::CONFLICT);
    assert!(pg.publish(tenant, group, &base, now).await.is_err());
    let mut tx = db
        .tenant_tx(&TenantScope::one(DEV_TENANT.parse().unwrap()))
        .await
        .unwrap();
    let rows: Vec<Value> =
        sqlx::query_scalar("SELECT receipt FROM palisade.group_enforcement ORDER BY version")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    assert_eq!(rows, vec![archived_receipt.clone(), receipt.clone()]);
    tx.commit().await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let chain = std::iter::once(cert.der().to_vec())
        .chain(dev.authority.chain())
        .map(CertificateDer::from)
        .collect();
    let device_tls = tls
        .with_client_auth_cert(
            chain,
            PrivatePkcs8KeyDer::from(device_key.expose().to_vec()).into(),
        )
        .unwrap();
    let mut stream = common::connect(
        Arc::new(device_tls),
        ([127, 0, 0, 1], agent_port).into(),
        "localhost",
    )
    .await
    .unwrap();
    stream
        .write_all(&common::get_request("/v1/policy"))
        .await
        .unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(common::parse_response(&reply).status, 200);
    let start = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let bytes = &reply[start..];
    let published = pg.published(tenant, group).await.unwrap().unwrap();
    assert_eq!(published.envelope.as_ref(), bytes);
    let envelope = Envelope::decode(bytes, &BundleLimits::DEFAULT).unwrap();
    assert_eq!(
        json!(content_hash(envelope.payload())),
        receipt["bundle_hash"]
    );
    let bundle = PolicyBundle::decode(envelope.payload(), &BundleLimits::DEFAULT).unwrap();
    let validated = bundle.validate().unwrap();
    let facts=read_snapshots(&json!({"facts_schema_version":"1.0.0","snapshots":[{"event_id":"control","object_type":"executable",
        "facts":{"values":{"hash.sha256":"ff".repeat(32)}}}]}).to_string()).unwrap();
    let decisions = Simulator::new(&validated)
        .unwrap()
        .decide_all(&facts.snapshots)
        .unwrap();
    let deny = decisions[0].as_ref().unwrap();
    assert_eq!(
        deny.matched_rule().unwrap().rule_id.to_string(),
        uid(62).to_string()
    );
    assert_eq!(SimOutcome::of(Some(deny)), SimOutcome::Blocked);
    // Provision another signed Audit base. A later report with eight observed
    // days passes normally, without consuming an acknowledgement or reason.
    draft["policy"]["mode"] = "audit".into();
    draft["policy"]["revision"] = 5.into();
    // The reviewed pilot file has an explicit allow and no unresolved inbox item.
    draft["rule_sets"][1]["rules"][0]["match"] = json!({
        "criterion":{"field":"hash.sha256","operator":"equals","values":["aa".repeat(32)]}
    });
    dev.publish_input(draft.to_string().as_bytes()).unwrap();
    let next = dev.store.published(tenant, group).unwrap();
    pg.publish(tenant, group, &next, now).await.unwrap();
    use palisade_proto::events::Event;
    use palisade_server::enrol::EventStore as _;
    for day in 1..=8 {
        let ts = Timestamp::from_unix_micros(now.unix_micros() - day * 86_400_000_000).unwrap();
        let event = json!({
            "schema_version":"1.4.0", "event_id":format!("019a0000-0000-7000-8000-{day:012x}"),
            "event_type":"exec.decision", "category":"execution", "action":"execute", "outcome":"audited",
            "severity":3, "description":"Pilot observation", "ts":ts, "clock_synced":true,
            "mode":"audit", "tenant_id":tenant, "host":{"id":device},
            "file":{"hashes":{"sha256":"aa".repeat(32)},"path_normalised":r"C:\Tools\pilot.exe"},
            "seq":day, "prev_hash":"ab".repeat(32)
        });
        dev.events
            .store(
                tenant,
                device,
                &Event::from_json(&event.to_string()).unwrap(),
            )
            .unwrap();
    }
    draft["policy"]["mode"] = "enforce".into();
    draft["policy"]["revision"] = 6.into();
    let legacy = run(json!({})).await;
    let request = |id: &Value| json!({"draft":draft,"report_id":id,"base_hash":next.bundle_hash});
    assert_eq!(legacy["report"]["readiness_ack_required"], false);
    assert!(
        legacy["report"]["params"]
            .get("max_unresolved_triage_items")
            .is_none()
    );
    assert_eq!(
        submit(alice, &request(&legacy["id"])).await.0,
        StatusCode::CONFLICT
    );

    // The declared period and all thresholds match, but the actual replay
    // interval was shorter. A ready flag must not authorize this observation.
    let mut short = dev
        .reports
        .get(tenant, legacy["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    short.id = uid(86);
    short.report["params"]["max_unresolved_triage_items"] = json!(0);
    short.window.0 += 86_400;
    short.report["window"] = json!(short.window);
    dev.reports.save(tenant, short).await.unwrap();
    assert_eq!(
        submit(alice, &request(&json!(uid(86)))).await.0,
        StatusCode::CONFLICT
    );
    let ready = run(json!({"params":{"max_unresolved_triage_items":0}})).await;
    assert_eq!(ready["report"]["readiness_ack_required"], false);
    let clean = request(&ready["id"]);
    let (left, right) = tokio::join!(submit(alice, &clean), submit(alice, &clean));
    assert_eq!(left.0, StatusCode::OK);
    assert_eq!(right, left);
    assert_eq!(left.1["version"], 6);
    assert_eq!(left.1["readiness_acked"], false);
    assert_eq!(
        submit(winner, &body).await,
        (StatusCode::OK, receipt.clone())
    );
    assert_eq!(
        pg.published(tenant, group).await.unwrap().unwrap().version,
        6
    );

    // Interleave the two action ledgers with ordinary signed publications.
    // All requests share the same clock. Only signed policy version orders them.
    let sec = now.unix_micros().div_euclid(1_000_000);
    draft["policy"]["revision"] = json!(7);
    draft["policy"]["mode_options"] = json!({"time_box": {
        "mode":"learning", "from":palisade_policy::model::Timestamp(sec-60),
        "until":palisade_policy::model::Timestamp(sec+7200), "reason":"Pilot inventory"
    }});
    dev.publish_input(draft.to_string().as_bytes()).unwrap();
    let window = dev.store.published(tenant, group).unwrap();
    pg.publish(tenant, group, &window, now).await.unwrap();
    let end = format!("/api/v1/groups/{group}/policy/learning/end");
    let close =
        json!({"base_hash":window.bundle_hash, "reason":"Inventory complete", "ticket":"CHG-69"});
    let ended = api("POST", &end, alice, Some(&close)).await;
    assert_eq!(ended.0, StatusCode::OK, "{}", ended.1);
    assert_eq!(ended.1["published_at"], json!(now));
    assert_eq!(api("POST", &end, alice, Some(&close)).await, ended);

    let reader = issue(tenant, format!("policy:group_read:{group}"), "auditor");
    let history = format!("/api/v1/groups/{group}/policy/mode-history");
    let get = async |suffix: &str| {
        api(
            "GET",
            &format!("{history}{suffix}"),
            Some(reader.token.expose()),
            None,
        )
        .await
    };
    assert_eq!(
        get("").await,
        (
            StatusCode::OK,
            json!({"group_id":group,"transitions":[
                {"version":8,"action":"learning_end","receipt":ended.1},
                {"version":6,"action":"enforce","receipt":left.1},
                {"version":4,"action":"enforce","receipt":receipt},
                {"version":2,"action":"enforce","receipt":archived_receipt}
            ]})
        )
    );
    // A legacy omission survives alongside modern explicit nulls.
    assert!(archived_receipt.get("published_at").is_none());
    assert!(archived_receipt.get("reason").is_none());
    assert!(archived_receipt.get("ticket").is_none());
    assert_eq!(left.1.get("ticket"), Some(&Value::Null));
    assert_eq!(
        get("?before_version=4").await.1["transitions"],
        json!([{"version":2,"action":"enforce","receipt":archived_receipt}])
    );
    assert_eq!(get("?before_version=2").await.1["transitions"], json!([]));
    assert_eq!(get("?before_version=0").await.0, StatusCode::BAD_REQUEST);
    running.shutdown().await;
    db.close().await;
}
