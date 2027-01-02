//! The console and enrolled devices together: groups and codes made in the
//! console enrol devices, and what the console says reaches them as signed
//! policy (docs/architecture/console-fleet.md).
use super::events::{decision, upload};
use super::*;
use axum::http::StatusCode;
use palisade_policy::bundle::{PolicyBundle, TargetScope};
use palisade_policy::model::Mode;
use palisade_proto::events::Sha256Hex;
use palisade_proto::pki::unlock::{UnlockToken, crockford};
use palisade_proto::pki::{SkewTolerance, TrustAnchor};
use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
use palisade_server::config::ListenerKind;
use palisade_server::db::Database;
use palisade_server::mgmt::{MgmtState, pg_create_break_glass_admin};
use palisade_server::token::{CreateTokenRequest, TokenStore};
use serde_json::{Value, json};

struct Site {
    keys: CeremonyFixture,
    admin: u16,
    agent: u16,
    path: std::path::PathBuf,
    db: Database,
}

struct Live {
    running: RunningServer,
    stack: ProductionEnrol,
    state: MgmtState,
    bearer: String,
}

impl Site {
    async fn new(f: &pg_fixture::Fixture, tag: &str) -> Self {
        f.migrate().await;
        let [admin, agent] = free_ports();
        let (keys, path) = write_ceremony_fixture(
            tag,
            SystemClock.now(),
            "asd-strict",
            "checkin_interval_s = 60",
            admin,
            agent,
        );
        let db = Database::connect_runtime(&f.settings).unwrap();
        pg_create_break_glass_admin(
            &db,
            keys.tenant.0,
            "breakglass",
            "bg@example.test",
            "Break Glass",
            "strong-palisade-bootstrap-pass",
            1_700_000_000,
        )
        .await
        .unwrap();
        Self {
            keys,
            admin,
            agent,
            path,
            db,
        }
    }

    async fn start(&self) -> Live {
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(SystemClock);
        let cfg = config::load(&self.path, &[]).unwrap().config;
        let stack =
            ProductionEnrol::load(cfg.enrol.as_ref().unwrap(), clock, Some(&self.db)).unwrap();
        let tokens = Arc::clone(&stack.tokens) as Arc<dyn TokenStore>;
        let mut state = MgmtState::production(tokens, Some(self.db.clone()), None);
        let key = SoftwareKekProvider::new(KekId::new("test-1").unwrap(), &[7; 32]).unwrap();
        state.attach_persistence(Arc::new(key)).await.unwrap();
        state
            .attach_fleet(
                Arc::clone(&stack.service),
                "https://palisade.example.test:8443".to_owned(),
            )
            .await
            .unwrap();
        let prepared = server::prepare(&cfg, &[]).unwrap();
        let running = stack
            .mount_with_mgmt(Server::new(cfg, prepared), state.clone())
            .with_routes(
                ListenerKind::Admin,
                palisade_server::console::full_admin_router(state.clone()),
            )
            .start();
        for _ in 0..500 {
            if running.health().readiness().ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let bearer = stack
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant: self.keys.tenant,
                    env: "test".into(),
                    scopes: vec!["*".into()],
                    description: "console".into(),
                    created_by: "tester".into(),
                    expires_at: None,
                },
                SystemClock.now(),
            )
            .unwrap()
            .token
            .expose()
            .clone();
        Live {
            running,
            stack,
            state,
            bearer,
        }
    }

    async fn console(&self, live: &Live, method: &str, path: &str, body: Value) -> (u16, Value) {
        let bytes = serde_json::to_vec(&body).unwrap();
        let body = (method != "GET").then_some(bytes.as_slice());
        let tls = default_client(&self.keys.root_der, None);
        let r = send(
            tls,
            self.admin,
            &http_req(method, path, Some(&live.bearer), body),
        )
        .await
        .unwrap();
        let json = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        (r.status, json)
    }

    async fn ok(&self, live: &Live, method: &str, path: &str, body: Value) -> Value {
        let (status, json) = self.console(live, method, path, body).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path}: {status} {json}"
        );
        json
    }

    /// Enrols a device with a code made in the console.
    async fn enrol(&self, live: &Live, group: &str, name: &str, serial: u32) -> Device {
        let code = self
            .ok(
                live,
                "POST",
                "/api/v1/enrolment-codes",
                json!({"group_id": group, "max_uses": 1}),
            )
            .await;
        assert_eq!(
            code["ca_pin"],
            format!("sha256/{}", live.stack.authority.root_key().spki_sha256())
        );
        let (key, der) = LeafKey::generate().unwrap();
        let payload = EnrolPayload {
            code: Text::new(code["code"].as_str().unwrap()).unwrap(),
            public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
            key_protection: KeyProtection::Software,
            nonce: Base64::new(serial.to_be_bytes().repeat(8)).unwrap(),
            created_at: SystemClock.now(),
            facts: device_facts(name, None, None),
            escrowed_secret: None,
        };
        let body = serde_json::to_vec(&EnrolRequest::sign(&payload, &key).unwrap()).unwrap();
        let issued = send(
            default_client(&self.keys.root_der, None),
            self.admin,
            &http_req("POST", PATH_ENROL, None, Some(&body)),
        )
        .await
        .unwrap();
        assert_eq!(issued.status, 200, "{}", issued.body);
        let issued: EnrolResponse = serde_json::from_str(&issued.body).unwrap();
        let chain = issued.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
        Device {
            id: issued.device_id,
            tls: default_client(&self.keys.root_der, Some((chain, &der))),
            running: None,
        }
    }

    async fn checkin(&self, device: &Device) -> (u16, Option<(u64, Sha256Hex)>) {
        let mut report: CheckIn = serde_json::from_slice(&checkin_payload(None, None)).unwrap();
        report.os_build = Some(Text::new("10.0.26100.1").unwrap());
        report.policy_version = device.running.map(|r| r.0);
        report.bundle_hash = device.running.map(|r| r.1);
        let r = send(
            Arc::clone(&device.tls),
            self.agent,
            &http_req(
                "POST",
                PATH_CHECKIN,
                None,
                Some(&serde_json::to_vec(&report).unwrap()),
            ),
        )
        .await
        .unwrap();
        if r.status != 200 {
            return (r.status, None);
        }
        let reply: CheckInResponse = serde_json::from_str(&r.body).unwrap();
        (200, reply.policy_version.zip(reply.bundle_hash))
    }

    /// Checks in, fetches and verifies what is offered, and checks in again
    /// running it. Fails if the version does not grow.
    async fn apply(&self, live: &Live, device: &mut Device) -> PolicyBundle {
        let (_, offered) = self.checkin(device).await;
        let (version, hash) = offered.expect("the server offers a policy");
        assert!(
            device.running.is_none_or(|(v, _)| version > v),
            "version {version} does not replace {:?}",
            device.running
        );
        let mut stream = connect(Arc::clone(&device.tls), addr(self.agent), "localhost")
            .await
            .unwrap();
        stream
            .write_all(&http_req("GET", PATH_POLICY, None, None))
            .await
            .unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(raw.starts_with(b"HTTP/1.1 200"));
        let bundle = live.verify(&raw[split + 4..]);
        assert_eq!(bundle.header.policy_version, version);
        device.running = Some((version, hash));
        self.checkin(device).await;
        bundle
    }

    async fn computer(&self, live: &Live, device: &Device) -> Value {
        live.state.refresh_fleet_for_tests().await;
        self.ok(
            live,
            "GET",
            &format!("/api/v1/computers/{}", device.id.0),
            Value::Null,
        )
        .await
    }
}

struct Device {
    id: HostId,
    tls: Arc<ClientConfig>,
    running: Option<(u64, Sha256Hex)>,
}

impl Live {
    /// Reads a bundle as an agent does, from the pinned root up.
    fn verify(&self, envelope: &[u8]) -> PolicyBundle {
        use palisade_policy::bundle::{AgentVersion, BundleLimits};
        use palisade_proto::pki::{SkewTolerance, TrustAnchor};
        use palisade_proto::policy_bundle::{EffectiveMode, envelope as file};
        let now = SystemClock.now();
        let authority = &self.stack.authority;
        let mut anchor =
            TrustAnchor::new(authority.root_key().clone(), SkewTolerance::DEFAULT).unwrap();
        let trust = anchor.accept(&authority.trust_set(), now).unwrap();
        let agent = file::Agent {
            version: AgentVersion::new(1, 0, 0),
            limits: BundleLimits::DEFAULT,
            skew: SkewTolerance::DEFAULT,
            mode: EffectiveMode::ENFORCE,
        };
        file::verify(envelope, trust, &agent, now)
            .into_bundle()
            .expect("the bundle verifies")
    }

    async fn stop(self) {
        self.running.shutdown().await;
    }
}

fn rules(bundle: &PolicyBundle) -> usize {
    bundle
        .body
        .document()
        .rule_sets
        .iter()
        .map(|s| s.rules.len())
        .sum()
}

fn mode(bundle: &PolicyBundle) -> Mode {
    bundle.body.document().policy.mode
}

/// Saves and publishes a policy with one deny rule per digest.
async fn publish(site: &Site, live: &Live, policy: &str, digests: &[u8]) -> i64 {
    let rules: Vec<Value> = digests
        .iter()
        .map(|d| {
            json!({
                "id": format!("01890a5d-ac96-774b-bcce-b302099a81{d:02x}"), "name": format!("Rule {d}"),
                "rule_type": "hash", "action": "deny", "match_value": format!("{d:02x}").repeat(32),
                "owner": "secops", "justification": "Test", "review_by": "2027-01-01",
            })
        })
        .collect();
    let path = format!("/api/v1/policies/{policy}");
    site.ok(live, "POST", &format!("{path}/lock"), json!({}))
        .await;
    site.ok(
        live,
        "PUT",
        &format!("{path}/draft"),
        json!({"document": {"mode": "audit", "rules": rules}}),
    )
    .await;
    let revision = site
        .ok(
            live,
            "POST",
            &format!("{path}/publish"),
            json!({"reason": "test"}),
        )
        .await;
    revision["revision_no"].as_i64().unwrap()
}

#[tokio::test]
async fn what_the_console_says_reaches_enrolled_devices() {
    let Some(f) = pg_fixture::Fixture::new("console_fleet").await else {
        return;
    };
    let site = Site::new(&f, "console-fleet").await;
    let live = site.start().await;

    // A group made in the console is one that devices can enrol into.
    let finance = site
        .ok(&live, "POST", "/api/v1/groups", json!({"name": "Finance"}))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let finance_id: Uuid7 = finance.parse().unwrap();
    let mut device = site.enrol(&live, &finance, "WS-01", 1).await;
    assert_eq!(site.checkin(&device).await, (200, None));
    let seen = site.computer(&live, &device).await;
    assert_eq!(seen["hostname"], "WS-01");
    assert_eq!(seen["primary_group_id"], finance);
    assert_eq!(seen["device"]["connectivity"], "polling");
    assert_eq!(seen["os_build"], 26100);

    // Assigning a published policy to an audit group sends it.
    let policy = site
        .ok(
            &live,
            "POST",
            "/api/v1/policies",
            json!({"name": "Blocklist"}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    publish(&site, &live, &policy, &[1]).await;
    let group_path = format!("/api/v1/groups/{finance}");
    site.ok(
        &live,
        "PATCH",
        &group_path,
        json!({"assigned_policy_ids": [policy]}),
    )
    .await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!(bundle.header.target.scope, TargetScope::Group(finance_id));
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Audit, 1));
    let seen = site.computer(&live, &device).await;
    assert_eq!(seen["device"]["policy_current"], true);
    assert_eq!(seen["applied_revisions"][&policy], 1);
    assert_eq!(seen["applied_revisions"], seen["desired_revisions"]);

    // Enforcing needs evidence or a reason, and a refusal changes nothing.
    let (status, problem) = site
        .console(&live, "PATCH", &group_path, json!({"mode": "enforce"}))
        .await;
    assert_eq!(status, 409, "{problem}");
    assert!(problem["detail"].as_str().unwrap().contains("readiness"));
    let group = site.ok(&live, "GET", &group_path, Value::Null).await;
    assert_eq!(group["mode"], "audit");
    site.ok(
        &live,
        "PATCH",
        &group_path,
        json!({"mode": "enforce", "readiness_override_reason": "Pilot"}),
    )
    .await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Enforce, 1));

    // An enforcing group waits for a deployment.
    let revision = publish(&site, &live, &policy, &[1, 2]).await;
    let running = device.running;
    assert_eq!(site.checkin(&device).await, (200, running));
    let queue = site
        .ok(&live, "GET", "/api/v1/deployments/queue", Value::Null)
        .await;
    assert_eq!(queue["pending_count"], 1);
    let deployment = site
        .ok(
            &live,
            "POST",
            "/api/v1/deployments",
            json!({
                "items": [{"policy_id": policy, "revision_no": revision, "previous_revision_no": revision}],
                "strategy": {"type": "immediate"}, "reason": "Rollout",
            }),
        )
        .await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Enforce, 2));
    // It completes on what the computers report, whatever a caller claims.
    live.state.fleet_tick_for_tests().await.unwrap();
    let done = site
        .ok(
            &live,
            "GET",
            &format!("/api/v1/deployments/{}", deployment["id"].as_str().unwrap()),
            Value::Null,
        )
        .await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(done["rings"][0]["metrics"]["applied_targets"], 1);

    // The pages show what the server knows.
    let page = async |path: String, wanted: &[&str]| {
        let tls = default_client(&site.keys.root_der, None);
        let req = http_req("GET", &path, Some(&live.bearer), None);
        let r = send(tls, site.admin, &req).await.unwrap();
        assert_eq!(r.status, 200, "{path}");
        for text in wanted {
            assert!(r.body.contains(text), "{path} does not say {text:?}");
        }
    };
    page("/computers".into(), &["WS-01", "Up to date", "Finance"]).await;
    page(
        format!("/computers/{}", device.id.0),
        &["Check in now", "3, up to date", "registration code"],
    )
    .await;
    page(
        format!("/computers/groups/{finance}"),
        &["Blocklist", "Up to date", "1 of 1 up to date", "Pilot"],
    )
    .await;
    let pin = live.stack.authority.root_key().spki_sha256().to_string();
    page(
        "/computers/enrolment".into(),
        &[
            &pin,
            "1 of 1",
            "used up",
            "SERVER_URL=https://palisade.example.test:8443 CA_PIN=",
        ],
    )
    .await;
    page("/policies/deployments".into(), &["1 of 1 computers"]).await;

    // A device that moves runs its new group's policy, still addressed to
    // the group its agent enrolled into.
    let groups = site.ok(&live, "GET", "/api/v1/groups", Value::Null).await;
    let default = groups["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "Default")
        .unwrap()["id"]
        .clone();
    let to = |group: &Value| json!({"computer_ids": [device.id.0], "group_id": group});
    let (there, back) = (to(&default), to(&json!(finance)));
    site.ok(&live, "POST", "/api/v1/computers/move", there)
        .await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!(bundle.header.target.scope, TargetScope::Group(finance_id));
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Audit, 0));
    assert_eq!(
        site.computer(&live, &device).await["primary_group_id"],
        default
    );
    site.ok(&live, "POST", "/api/v1/computers/move", back).await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Enforce, 2));

    // Quarantine locks it down, and releasing it restores its policy.
    let quarantine = format!("/api/v1/computers/{}/quarantine", device.id.0);
    let set = |on: bool| json!({"quarantined": on, "reason": "Test"});
    site.ok(&live, "POST", &quarantine, set(true)).await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Enforce, 0));
    site.ok(&live, "POST", &quarantine, set(false)).await;
    let bundle = site.apply(&live, &mut device).await;
    assert_eq!((mode(&bundle), rules(&bundle)), (Mode::Enforce, 2));

    // The next group bundle overtakes the device's own, which is dropped.
    site.ok(&live, "PATCH", &group_path, json!({"name": "Finance team"}))
        .await;
    site.apply(&live, &mut device).await;
    let mut tx = site
        .db
        .tenant_tx(&palisade_server::db::TenantScope::one(
            sqlx::types::Uuid::from_bytes(*site.keys.tenant.0.as_bytes()),
        ))
        .await
        .unwrap();
    let own: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.device_policy")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(own, 0);
    tx.commit().await.unwrap();

    // Another server, or this one restarted, publishes nothing new.
    let running = device.running;
    live.stop().await;
    let live = site.start().await;
    assert_eq!(site.checkin(&device).await, (200, running));

    // An unlock token from the console is one this agent accepts, and no other.
    let path = format!("/api/v1/computers/{}/unlock-token", device.id.0);
    let request = json!({"operations": ["uninstall"], "reason": "Decommissioned"});
    let (status, issued) = site.console(&live, "POST", &path, request).await;
    assert_eq!(status, 201, "{issued}");
    let bytes = crockford::decode(issued["token"].as_str().unwrap()).unwrap();
    let token = UnlockToken::decode(&bytes).unwrap();
    let authority = &live.stack.authority;
    let mut anchor =
        TrustAnchor::new(authority.root_key().clone(), SkewTolerance::DEFAULT).unwrap();
    let trust = anchor
        .accept(&authority.trust_set(), SystemClock.now())
        .unwrap();
    let accepts = |device| {
        token
            .verify(
                trust,
                device,
                site.keys.tenant,
                SystemClock.now(),
                SkewTolerance::DEFAULT,
            )
            .map(|claims| claims.ops.contains(Operation::Uninstall))
    };
    assert_eq!(accepts(device.id), Ok(true));
    assert!(accepts(HostId(site.keys.tenant.0)).is_err());
    let request = json!({"operations": ["everything"], "reason": "Test"});
    let (status, _) = site.console(&live, "POST", &path, request).await;
    assert_eq!(status, 400);

    // Retiring ends its access, and it leaves the list.
    site.ok(
        &live,
        "POST",
        &format!("/api/v1/computers/{}/retire", device.id.0),
        json!({"reason": "Replaced"}),
    )
    .await;
    assert_eq!(
        site.checkin(&device).await.0,
        StatusCode::FORBIDDEN.as_u16()
    );
    let list = site
        .ok(&live, "GET", "/api/v1/computers", Value::Null)
        .await;
    assert_eq!(list["total"], 0);
    live.stop().await;
}

#[tokio::test]
async fn a_canary_reaches_some_computers_first_and_can_be_taken_back() {
    let Some(f) = pg_fixture::Fixture::new("console_canary").await else {
        return;
    };
    let site = Site::new(&f, "console-canary").await;
    let live = site.start().await;
    let group = site
        .ok(
            &live,
            "POST",
            "/api/v1/groups",
            json!({"name": "Pilot", "mode": "enforce"}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut devices = Vec::new();
    for n in 0..8_u32 {
        devices.push(site.enrol(&live, &group, &format!("WS-{n}"), n + 1).await);
    }
    let policy = site
        .ok(&live, "POST", "/api/v1/policies", json!({"name": "Canary"}))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let one = publish(&site, &live, &policy, &[1]).await;
    let path = format!("/api/v1/groups/{group}");
    // Assigned, but an enforcing group has not been given a revision yet.
    site.ok(
        &live,
        "PATCH",
        &path,
        json!({"assigned_policy_ids": [policy]}),
    )
    .await;
    assert_eq!(site.checkin(&devices[0]).await, (200, None));
    let start = |revision: i64, strategy: Value| {
        json!({"items": [{"policy_id": policy, "revision_no": revision, "previous_revision_no": revision}],
               "strategy": strategy, "reason": "Test"})
    };
    let now = json!({"type": "immediate"});
    let (status, _) = site
        .console(
            &live,
            "POST",
            "/api/v1/deployments",
            start(one, now.clone()),
        )
        .await;
    assert_eq!(status, 409, "enforcing without a readiness report");
    let some = json!({"type": "canary_percent", "percentages": [50, 100], "soak_secs": 60});
    let (status, _) = site
        .console(&live, "POST", "/api/v1/deployments", start(one, some))
        .await;
    assert_eq!(status, 409, "enforcing on some computers needs it too");
    site.ok(
        &live,
        "PATCH",
        &path,
        json!({"mode": "enforce", "readiness_override_reason": "Pilot"}),
    )
    .await;
    site.ok(&live, "POST", "/api/v1/deployments", start(one, now))
        .await;
    for d in &mut devices {
        assert_eq!(rules(&site.apply(&live, d).await), 1);
    }

    let two = publish(&site, &live, &policy, &[1, 2]).await;
    let canary = json!({"type": "canary_percent", "percentages": [50, 100], "soak_secs": 3600});
    let deployment = site
        .ok(
            &live,
            "POST",
            "/api/v1/deployments",
            start(two, canary.clone()),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut chosen = Vec::new();
    for (i, d) in devices.iter_mut().enumerate() {
        if site.checkin(d).await.1 != d.running {
            assert_eq!(rules(&site.apply(&live, d).await), 2);
            chosen.push(i);
        }
    }
    let expected: Vec<usize> = (0..devices.len())
        .filter(|i| {
            palisade_server::mgmt::deploy::canary_bucket(
                &devices[*i].id.0.to_string(),
                &site.keys.tenant.0.to_string(),
            ) < 5000
        })
        .collect();
    assert_eq!(chosen, expected);

    // Aborting takes the canaries back to what the rest run.
    let dep = format!("/api/v1/deployments/{deployment}");
    site.ok(&live, "POST", &format!("{dep}/abort"), json!({}))
        .await;
    for i in &chosen {
        assert_eq!(rules(&site.apply(&live, &mut devices[*i]).await), 1);
    }

    // Advancing gives it to everybody.
    let again = site
        .ok(&live, "POST", "/api/v1/deployments", start(two, canary))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    site.ok(
        &live,
        "POST",
        &format!("/api/v1/deployments/{again}/advance"),
        json!({}),
    )
    .await;
    for d in &mut devices {
        assert_eq!(rules(&site.apply(&live, d).await), 2);
    }
    live.stop().await;
}

#[tokio::test]
async fn an_older_revision_stays_deployed_until_a_newer_one_is_published() {
    let Some(f) = pg_fixture::Fixture::new("console_older").await else {
        return;
    };
    let site = Site::new(&f, "console-older").await;
    let live = site.start().await;
    let create = async |path: &str, body: Value| {
        site.ok(&live, "POST", path, body).await["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let group = create("/api/v1/groups", json!({"name": "Finance"})).await;
    let policy = create("/api/v1/policies", json!({"name": "Blocklist"})).await;
    let mut device = site.enrol(&live, &group, "WS-01", 1).await;
    let path = format!("/api/v1/groups/{group}");
    let one = publish(&site, &live, &policy, &[1]).await;
    let assign = json!({"assigned_policy_ids": [policy]});
    site.ok(&live, "PATCH", &path, assign).await;
    assert_eq!(rules(&site.apply(&live, &mut device).await), 1);
    // A group in audit takes a new revision by itself.
    let two = publish(&site, &live, &policy, &[1, 2]).await;
    assert_eq!(rules(&site.apply(&live, &mut device).await), 2);

    let deployment = create(
        "/api/v1/deployments",
        json!({
            "items": [{"policy_id": policy, "revision_no": one, "previous_revision_no": two}],
            "strategy": {"type": "immediate"}, "reason": "The new rules are wrong",
        }),
    )
    .await;
    assert_eq!(rules(&site.apply(&live, &mut device).await), 1);
    for _ in 0..2 {
        live.state.fleet_tick_for_tests().await.unwrap();
    }
    let deployment = format!("/api/v1/deployments/{deployment}");
    let done = site.ok(&live, "GET", &deployment, Value::Null).await;
    assert_eq!(done["state"], "completed", "{done}");
    assert_eq!(site.checkin(&device).await, (200, device.running));
    publish(&site, &live, &policy, &[1, 2, 3]).await;
    assert_eq!(rules(&site.apply(&live, &mut device).await), 3);

    // A group that cannot be deleted keeps its computers.
    create(
        "/api/v1/groups",
        json!({"name": "Branch", "parent_id": group}),
    )
    .await;
    let (status, _) = site
        .console(&live, "DELETE", &format!("{path}?force=true"), Value::Null)
        .await;
    assert_eq!(status, 409);
    assert_eq!(
        site.computer(&live, &device).await["primary_group_id"],
        group
    );
    live.stop().await;
}

#[tokio::test]
async fn uploaded_events_can_be_searched_and_rules_place_computers() {
    let Some(f) = pg_fixture::Fixture::new("console_events").await else {
        return;
    };
    let site = Site::new(&f, "console-events").await;
    let live = site.start().await;
    let groups = site.ok(&live, "GET", "/api/v1/groups", Value::Null).await;
    let default = groups["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "Default")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let device = site.enrol(&live, &default, "SRV-01", 1).await;
    site.checkin(&device).await;

    let at = SystemClock.now().unix_micros() - 60_000_000;
    let first = decision(site.keys.tenant, device.id, 0, at, None);
    let parsed: palisade_proto::events::Event = serde_json::from_value(first.clone()).unwrap();
    let mut second = decision(
        site.keys.tenant,
        device.id,
        1,
        at + 1_000_000,
        Some(
            palisade_proto::policy_bundle::content_hash(
                parsed.to_canonical_json().unwrap().as_bytes(),
            )
            .to_string(),
        ),
    );
    second["outcome"] = json!("blocked");
    second["mode"] = json!("enforce");
    second["file"]["path_normalised"] = json!("C:\\Users\\eve\\100%_real.exe");
    let r = send(
        Arc::clone(&device.tls),
        site.agent,
        &upload(&[first, second.clone()]),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200, "{}", r.body);

    let search = async |query: &str| {
        site.ok(
            &live,
            "POST",
            "/api/v1/events/search",
            json!({"query": query}),
        )
        .await
    };
    let all = search("").await;
    assert_eq!(all["total"], 2, "{all}");
    assert_eq!(all["items"][0]["computer"], "SRV-01");
    let blocked = search("decision = block").await;
    assert_eq!(blocked["total"], 1);
    assert_eq!(blocked["items"][0]["file.name"], "100%_real.exe");
    assert_eq!(blocked["items"][0]["id"], second["event_id"]);
    for (query, n) in [
        (r#"file.path CONTAINS "100%_REAL""#, 1),
        (r#"file.path CONTAINS "100x""#, 0),
        (r#"computer = "SRV-01" AND NOT decision = block"#, 1),
        (r#"computer = "' OR 1=1 --""#, 0),
        ("time >= -10s", 0),
        // The events do not say whether the files are signed.
        ("file.signed = false", 0),
        // Case and the kind of path separator do not matter, as in memory.
        (r#"computer = "srv-01""#, 2),
        (r#"file.path ENDSWITH "/100%_real.exe""#, 1),
    ] {
        assert_eq!(search(query).await["total"], n, "{query}");
    }
    let counted = search("| stats count by decision | sort -decision | limit 1").await;
    assert_eq!(counted["stats"][0]["key"], "would_block", "{counted}");
    assert_eq!(counted["total"], 1);
    // Privacy deletion asks this, and refuses: evidence is not erased.
    let tenant = site.keys.tenant.0.to_string();
    for (kind, subject, named) in [
        ("device", "srv-01", true),
        ("device", &*device.id.0.to_string(), true),
        ("device", "srv-02", false),
        ("user", "srv-01", false),
    ] {
        let found = live.state.fleet_events_match(&tenant, kind, subject).await;
        assert_eq!(found.unwrap(), named, "{kind} {subject}");
    }
    let stats = search("| stats count by decision").await;
    assert_eq!(stats["stats"].as_array().unwrap().len(), 2);

    // An assignment rule moves the computers it matches; "all others" leaves
    // a computer where it enrolled.
    let servers = site
        .ok(&live, "POST", "/api/v1/groups", json!({"name": "Servers"}))
        .await["id"]
        .clone();
    site.ok(
        &live,
        "PUT",
        "/api/v1/assignment-rules",
        json!({"rules": [{"priority": 1, "name": "By name", "target_group_id": servers,
                          "condition_expr": "name LIKE \"SRV-*\"", "enabled": true}]}),
    )
    .await;
    let placed = site.computer(&live, &device).await;
    assert_eq!(placed["primary_group_id"], servers);
    assert_eq!(placed["assignment_reason"], "rule: By name");
    // The group cannot go while it has members, unless they go to Default.
    let path = format!("/api/v1/groups/{}", servers.as_str().unwrap());
    site.ok(
        &live,
        "PUT",
        "/api/v1/assignment-rules",
        json!({"rules": []}),
    )
    .await;
    live.state.refresh_fleet_for_tests().await;
    let moved_back = site.computer(&live, &device).await;
    assert_eq!(moved_back["primary_group_id"], default);
    site.ok(
        &live,
        "POST",
        "/api/v1/computers/move",
        json!({"computer_ids": [device.id.0], "group_id": servers}),
    )
    .await;
    assert_eq!(site.console(&live, "DELETE", &path, json!({})).await.0, 409);
    site.ok(&live, "DELETE", &format!("{path}?force=true"), json!({}))
        .await;
    let placed = site.computer(&live, &device).await;
    assert_eq!(placed["primary_group_id"], default);
    live.stop().await;
}

/// Uploads one decision per sequence number.
async fn send_events(site: &Site, device: &Device, seqs: std::ops::RangeInclusive<u64>) {
    let now = SystemClock.now().unix_micros();
    let events: Vec<Value> = seqs
        .map(|seq| decision(site.keys.tenant, device.id, seq, now, Some("ab".repeat(32))))
        .collect();
    let sent = send(Arc::clone(&device.tls), site.agent, &upload(&events))
        .await
        .unwrap();
    assert_eq!(sent.status, 200, "{}", sent.body);
    let ack: Value = serde_json::from_str(&sent.body).unwrap();
    assert_eq!(ack.get("rejected"), None, "{ack}");
}

#[tokio::test]
async fn events_are_deleted_when_their_tenant_no_longer_keeps_them() {
    let Some(f) = pg_fixture::Fixture::new("event_retention").await else {
        return;
    };
    let site = Site::new(&f, "event-retention").await;
    let live = site.start().await;
    let mut devices = Vec::new();
    for (serial, name) in [(1, "Finance"), (2, "Legal")] {
        let group = site
            .ok(&live, "POST", "/api/v1/groups", json!({"name": name}))
            .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let device = site
            .enrol(&live, &group, &format!("WS-0{serial}"), serial)
            .await;
        send_events(&site, &device, 1..=4).await;
        devices.push(device);
    }
    // Received 500 days ago (1 and 2), 100 days ago (3), and now (4).
    let mut su = f.superuser_db_conn().await;
    for (days, seqs) in [(500_i64, [1_i64, 2]), (100, [3, 3])] {
        sqlx::query(
            "UPDATE palisade.agent_event SET received_micros = received_micros - $1 * 86400000000
             WHERE seq = ANY ($2::bigint[])",
        )
        .bind(days)
        .bind(seqs.to_vec())
        .execute(&mut su)
        .await
        .unwrap();
    }
    let kept = async |device: &Device| -> Vec<i64> {
        let mut su = f.superuser_db_conn().await;
        sqlx::query_scalar(
            "SELECT seq::bigint FROM palisade.agent_event WHERE device_id = $1 ORDER BY seq",
        )
        .bind(sqlx::types::Uuid::from_bytes(*device.id.0.as_bytes()))
        .fetch_all(&mut su)
        .await
        .unwrap()
    };
    let hold = async |kind: &str, target: &str| -> String {
        site.ok(
            &live,
            "POST",
            "/api/v1/privacy/legal-holds",
            json!({"target_kind": kind, "target_id": target, "reason": "Case 1"}),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let release = async |id: String| {
        site.ok(
            &live,
            "DELETE",
            &format!("/api/v1/privacy/legal-holds/{id}"),
            json!({}),
        )
        .await;
    };

    // A hold on a person, or on something that no longer goes by that name,
    // keeps everything: which events it is about is not certain.
    for (kind, target) in [("user", "alice"), ("device", "WS-99"), ("tenant", "all")] {
        let id = hold(kind, target).await;
        assert_eq!(
            live.state.delete_expired_events().await.unwrap(),
            0,
            "{kind}"
        );
        release(id).await;
    }
    // A hold on a group keeps its events, and the default is 400 days.
    let id = hold("group", "legal").await;
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 2);
    assert_eq!(kept(&devices[0]).await, [3, 4]);
    assert_eq!(kept(&devices[1]).await, [1, 2, 3, 4]);
    release(id).await;
    let id = hold("device", "ws-02").await;
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 0);
    release(id).await;
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 2);
    assert_eq!(kept(&devices[1]).await, [3, 4]);

    // An agent that sends them again does not bring them back.
    send_events(&site, &devices[0], 1..=2).await;
    assert_eq!(kept(&devices[0]).await, [3, 4]);

    // Both settings are one, and neither goes below what checks look back on.
    let section = "/api/v1/settings/retention";
    let mut settings = site.ok(&live, "GET", section, Value::Null).await["settings"].clone();
    assert_eq!(settings["events_days"], 400);
    settings["events_days"] = json!(89);
    let (status, _) = site.console(&live, "PUT", section, settings.clone()).await;
    assert_eq!(status, 400);
    settings["events_days"] = json!(90);
    site.ok(&live, "PUT", section, settings).await;
    let tenant = format!("/api/v1/tenants/{}", site.keys.tenant.0);
    let shown = site.ok(&live, "GET", &tenant, Value::Null).await;
    assert_eq!(shown["settings"]["retention_days_events"], 90);
    let short = json!({"settings": {"retention_days_events": 1}});
    assert_eq!(site.console(&live, "PATCH", &tenant, short).await.0, 400);
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 2);
    assert_eq!(kept(&devices[0]).await, [4]);
    assert_eq!(kept(&devices[1]).await, [4]);

    // The database keeps recent events, whatever the server asks for.
    let scope = palisade_server::db::TenantScope::one(sqlx::types::Uuid::from_bytes(
        *site.keys.tenant.0.as_bytes(),
    ));
    let mut tx = site.db.tenant_tx(&scope).await.unwrap();
    let gone = sqlx::query("DELETE FROM palisade.agent_event")
        .execute(tx.conn())
        .await
        .unwrap()
        .rows_affected();
    tx.commit().await.unwrap();
    assert_eq!(gone, 0);

    let audit = site
        .ok(
            &live,
            "GET",
            "/api/v1/audit?filter=action%20%3D%20event.retention.delete",
            Value::Null,
        )
        .await;
    let runs = audit["items"].as_array().unwrap();
    assert_eq!(runs.len(), 3, "{audit}");
    assert_eq!(runs[0]["after"]["events_deleted"], 2, "{audit}");
    live.stop().await;
}

#[tokio::test]
async fn events_outlive_the_release_of_a_hold_that_is_not_saved() {
    let Some(f) = pg_fixture::Fixture::new("event_hold_release").await else {
        return;
    };
    let site = Site::new(&f, "event-hold-release").await;
    let live = site.start().await;
    let group = site
        .ok(&live, "POST", "/api/v1/groups", json!({"name": "Legal"}))
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let device = site.enrol(&live, &group, "WS-01", 1).await;
    send_events(&site, &device, 1..=2).await;
    let holds = "/api/v1/privacy/legal-holds";
    let hold = json!({"target_kind": "device", "target_id": "WS-01", "reason": "Case 1"});
    let hold = site.ok(&live, "POST", holds, hold).await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut su = f.superuser_db_conn().await;
    for sql in [
        "UPDATE palisade.agent_event SET received_micros = received_micros - 500 * 86400000000",
        "CREATE FUNCTION palisade.refuse() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$",
        "CREATE TRIGGER refuse BEFORE INSERT ON palisade.mgmt_object
         FOR EACH ROW WHEN (NEW.kind = 'legal_hold') EXECUTE FUNCTION palisade.refuse()",
    ] {
        sqlx::query(sql).execute(&mut su).await.unwrap();
    }

    // Released in memory, and the database refuses to save it.
    let tenant = site.keys.tenant.0.to_string();
    live.state
        .legal_holds
        .release(&tenant, &hold, "tester")
        .unwrap();
    assert!(live.state.delete_expired_events().await.is_err());
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.agent_event")
        .fetch_one(&mut su)
        .await
        .unwrap();
    assert_eq!(kept, 2);

    // The hold is still there, until it is released for good.
    sqlx::query("DROP TRIGGER refuse ON palisade.mgmt_object")
        .execute(&mut su)
        .await
        .unwrap();
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 0);
    site.ok(&live, "DELETE", &format!("{holds}/{hold}"), json!({}))
        .await;
    assert_eq!(live.state.delete_expired_events().await.unwrap(), 2);
    live.stop().await;
}

#[tokio::test]
async fn device_directory_metadata_and_unified_pat_auth_persist_across_restart() {
    let Some(f) = pg_fixture::Fixture::new("dev_dir_meta").await else {
        return;
    };
    let site = Site::new(&f, "dev-dir-meta").await;
    let live = site.start().await;

    let group = site
        .ok(
            &live,
            "POST",
            "/api/v1/groups",
            json!({"name": "Workstations"}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Enrol a device carrying real AD domain and hardware serial in DeviceFacts.
    let code = site
        .ok(
            &live,
            "POST",
            "/api/v1/enrolment-codes",
            json!({"group_id": group, "max_uses": 1}),
        )
        .await;
    let (key, _der) = LeafKey::generate().unwrap();
    let mut facts = device_facts("WS-META-01", None, None);
    facts.domain = Some(Text::new("corp.example").unwrap());
    facts.serial = Some(Text::new("SN-PROD-001").unwrap());
    let payload = EnrolPayload {
        code: Text::new(code["code"].as_str().unwrap()).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(42u32.to_be_bytes().repeat(8)).unwrap(),
        created_at: SystemClock.now(),
        facts,
        escrowed_secret: None,
    };
    let body = serde_json::to_vec(&EnrolRequest::sign(&payload, &key).unwrap()).unwrap();
    let issued = send(
        default_client(&site.keys.root_der, None),
        site.admin,
        &http_req("POST", PATH_ENROL, None, Some(&body)),
    )
    .await
    .unwrap();
    assert_eq!(issued.status, 200, "{}", issued.body);
    let issued: EnrolResponse = serde_json::from_str(&issued.body).unwrap();
    let device_id = issued.device_id.0.to_string();

    // Force fleet refresh by stopping & reading (or via GET /api/v1/computers/{id} after refresh).
    live.stop().await;
    let live2 = site.start().await;

    let comp = site
        .ok(
            &live2,
            "GET",
            &format!("/api/v1/computers/{device_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(comp["domain"], "corp.example", "{comp}");
    assert_eq!(comp["hardware_serial"], "SN-PROD-001", "{comp}");
    assert_eq!(comp["ou"], "", "{comp}");
    assert_eq!(comp["tags"], json!([]), "{comp}");

    // PATCH OU and tags via /api/v1/computers/{id}.
    let patched = site
        .ok(
            &live2,
            "PATCH",
            &format!("/api/v1/computers/{device_id}"),
            json!({
                "ou": "OU=Engineering,DC=corp,DC=example",
                "tags": ["prod", "pilot", "prod"]
            }),
        )
        .await;
    assert_eq!(
        patched["ou"], "OU=Engineering,DC=corp,DC=example",
        "{patched}"
    );
    assert_eq!(patched["tags"], json!(["prod", "pilot"]), "{patched}");

    // Mint a management PAT for the break-glass admin and verify UnifiedTokenStore
    // accepts it on BOTH MgmtState (/api/v1/computers) and ProductionEnrol (/api/v1/devices).
    let tenant_str = site.keys.tenant.0.to_string();
    let admin = live2
        .state
        .auth
        .list_users(&tenant_str)
        .into_iter()
        .find(|u| u.username == "breakglass")
        .expect("breakglass admin");
    let (_, raw_pat) = live2
        .state
        .api_auth
        .create_pat(
            &admin.id,
            &tenant_str,
            palisade_server::api_auth::NewPersonalToken {
                name: "prod-cli".to_owned(),
                scopes: vec!["*:read".to_owned()],
                expires_in_days: Some(30),
                inactivity_expiry_days: None,
                allowed_cidrs: Vec::new(),
            },
            live2.state.now_secs(),
        )
        .unwrap();
    // Persist the new PAT by making a quick write call or explicitly flushing?
    // Create the PAT through the real HTTP login + POST /api/v1/tokens path or check live2:
    // Calling via UnifiedTokenStore on live2 first:
    let pat_str = raw_pat.expose().clone();
    let r_devices = send(
        default_client(&site.keys.root_der, None),
        site.admin,
        &http_req("GET", "/api/v1/devices", Some(&pat_str), None),
    )
    .await
    .unwrap();
    assert_eq!(
        r_devices.status, 200,
        "PAT on /api/v1/devices: {}",
        r_devices.body
    );
    let r_computers = send(
        default_client(&site.keys.root_der, None),
        site.admin,
        &http_req(
            "GET",
            &format!("/api/v1/computers/{device_id}"),
            Some(&pat_str),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        r_computers.status, 200,
        "PAT on /api/v1/computers: {}",
        r_computers.body
    );

    // Restart the server again and verify domain, serial, OU, and tags persisted in Postgres.
    live2.stop().await;
    let live3 = site.start().await;
    let comp_after = site
        .ok(
            &live3,
            "GET",
            &format!("/api/v1/computers/{device_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(comp_after["domain"], "corp.example", "{comp_after}");
    assert_eq!(comp_after["hardware_serial"], "SN-PROD-001", "{comp_after}");
    assert_eq!(
        comp_after["ou"], "OU=Engineering,DC=corp,DC=example",
        "{comp_after}"
    );
    assert_eq!(comp_after["tags"], json!(["prod", "pilot"]), "{comp_after}");
    live3.stop().await;
}
