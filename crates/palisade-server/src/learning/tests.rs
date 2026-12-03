#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use palisade_policy::learning::{DeniedLocationException, LearnAs};
use palisade_policy::model::{GenerationStyle, LearningScope, ObjectType, ProcessScope};
use palisade_proto::comms::repo::{IdentityContent, IdentityUpload, LibVersion, Trigger};
use palisade_proto::events::{
    BoundedVec, DeviceType, Event, EventMode, File, Hashes, HostId, Learning, LearningStatus,
    LongText, Sha256Hex, Sid, TenantId, Timestamp, Token, User, Uuid7,
};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::routes::{
    LearningRoutes, TENANT_READ, TENANT_WRITE, USER_END, group_read_scope, group_write_scope,
};
use super::store::MemoryLearningStore;
use super::*;
use crate::apps::MemoryApplications;
use crate::catalogue::{
    BusinessValue, Catalogue, Category, Entry, EntryStatus, Identification, RiskFactors,
    RuleTemplate, Signer,
};
use crate::enrol::events::EventStore as _;
use crate::enrol::{
    DeviceRecord, EnrolStore as _, FileRepository as _, MemoryEvents, MemoryRepository, MemoryStore,
};
use crate::recommend::Identity;
use crate::token::{CreateTokenRequest, MemoryTokenStore, TokenStore};

#[derive(Debug)]
struct FixedClock(Timestamp);

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
}

fn uuid(n: u8) -> Uuid7 {
    Uuid7::from_bytes([
        0x01, 0x93, 0x6b, 0x2e, 0x8c, 0x4a, 0x7b, 0x3d, 0x9f, 0x21, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, n,
    ])
    .unwrap()
}

fn sha(n: u8) -> Sha256Hex {
    Sha256Hex::from_bytes([n; 32])
}

fn identity_upload(
    hash: Sha256Hex,
    kind: &str,
    sub: &str,
    publisher: Option<&str>,
    product: Option<&str>,
    version: Option<&str>,
    masquerade: u8,
) -> IdentityUpload {
    let mut map = serde_json::Map::new();
    map.insert("schema".to_owned(), json!("fileid.v1"));
    map.insert("content_sha256".to_owned(), json!(hash.to_string()));
    map.insert(
        "kind".to_owned(),
        json!({
            "status": "computed",
            "value": { "content_kind": kind, "pe_sub_kind": sub }
        }),
    );
    map.insert(
        "hashes".to_owned(),
        json!({
            "status": "computed",
            "value": { "sha256": hash.to_string(), "empty": false }
        }),
    );
    if let Some(pub_name) = publisher {
        map.insert(
            "signing_state".to_owned(),
            json!({
                "status": "computed",
                "value": {
                    "state": "trusted",
                    "signer": {
                        "publisher_name": pub_name,
                        "product_name": product.unwrap_or("Acme Suite"),
                        "leaf": { "tbs_hash_sha256": "a".repeat(64) }
                    }
                }
            }),
        );
    }
    if let Some(prod) = product {
        map.insert(
            "pe".to_owned(),
            json!({
                "status": "computed",
                "value": {
                    "is_kernel_driver": sub == "driver",
                    "version": {
                        "product_name": prod,
                        "file_version_quad": version.unwrap_or("1.2.3.4"),
                        "product_version_quad": version.unwrap_or("1.2.3.4"),
                    }
                }
            }),
        );
    }
    if masquerade > 0 {
        map.insert("masquerade".to_owned(), json!({ "score": masquerade }));
    }
    IdentityUpload {
        sha256: hash,
        trigger: Trigger::Inventory,
        content: IdentityContent::from_record(Value::Object(map)).unwrap(),
        observation: None,
        refresh: false,
    }
}

fn lib_ver() -> LibVersion {
    LibVersion::new("0.1.0").unwrap()
}

#[expect(clippy::too_many_arguments, reason = "test helper builder")]
fn learning_event(
    event_n: u8,
    tenant: TenantId,
    host: HostId,
    hostname: &str,
    path: &str,
    hash: Sha256Hex,
    obj: ObjectType,
    writable: bool,
    status: LearningStatus,
    learn_as: Option<&str>,
    reason: Option<&str>,
    location: &str,
    ancestry: &[&str],
    written_by_window_process: bool,
    window_rev: u64,
) -> Event {
    let mut raw = json!({
        "schema_version": "1.9.0",
        "event_id": uuid(event_n).to_string(),
        "event_type": "learning.item",
        "category": "policy",
        "action": "learn",
        "outcome": "info",
        "severity": 2,
        "description": "Learning observation.",
        "ts": "2026-11-27T00:00:00.000000Z",
        "clock_synced": true,
        "tenant_id": tenant.0.to_string(),
        "host": { "id": host.0.to_string(), "name": hostname },
        "seq": u64::from(event_n),
        "file": { "path_normalised": path },
        "learning": {
            "status": "not_learned",
            "location": "unknown",
            "count": 1,
            "first_seen": "2026-11-27T00:00:00.000000Z"
        }
    });
    if event_n > 0 {
        raw["prev_hash"] = json!("00".repeat(32));
    }
    let mut e = Event::from_json(&raw.to_string()).unwrap();
    e.mode = Some(EventMode::Learning);
    e.file = Some(File {
        path_normalised: Some(LongText::new(path).unwrap()),
        object_type: Some(obj),
        hashes: Hashes {
            sha256: Some(hash),
            ..Hashes::default()
        },
        device_type: Some(DeviceType::Fixed),
        user_writable_location: Some(writable),
        ..File::default()
    });
    e.user = Some(User {
        sid: Some("S-1-5-21-1-2-3-1001".parse::<Sid>().unwrap()),
        ..User::default()
    });
    let ancestry_items: Vec<LongText> = ancestry
        .iter()
        .map(|s| LongText::new(*s).unwrap())
        .collect();
    e.learning = Some(Learning {
        status,
        learn_as: learn_as.map(|s| s.parse::<Token>().unwrap()),
        reason: reason.map(|s| s.parse::<Token>().unwrap()),
        location: location.parse::<Token>().unwrap(),
        ancestry: BoundedVec::new(ancestry_items).unwrap(),
        count: core::num::NonZeroU64::MIN,
        first_seen: ts(1_764_201_600),
        window_revision: Some(window_rev),
        written_by_window_process,
        denied_location_exception: None,
        trigger: None,
    });
    e
}

fn sample_catalogue(entries: Vec<Entry>) -> Catalogue {
    Catalogue {
        format: crate::catalogue::FORMAT.to_owned(),
        version: "2026.11.27".to_owned(),
        date: "2026-11-27".to_owned(),
        entries,
    }
}

fn catalogue_entry(
    id: &str,
    name: &str,
    category: Category,
    publisher: &str,
    product: &str,
) -> Entry {
    Entry {
        id: id.to_owned(),
        name: name.to_owned(),
        vendor: publisher.to_owned(),
        homepage: None,
        category,
        subcategories: Vec::new(),
        platforms: vec!["windows".to_owned()],
        status: EntryStatus::Active,
        identification: Identification {
            signers: vec![Signer {
                publisher: publisher.to_owned(),
                tbs_hash: None,
            }],
            products: vec![product.to_owned()],
            ..Identification::default()
        },
        recommended_rules: if category == Category::KnownMalicious {
            vec![RuleTemplate::DenyHash]
        } else {
            vec![RuleTemplate::PublisherProduct]
        },
        unassessed: false,
        risk: Some(RiskFactors::default()),
        business_value: Some(BusinessValue {
            score: 8,
            rationale: "Standard productivity tool".to_owned(),
        }),
        members: Vec::new(),
        cpe: Vec::new(),
        advisories: Vec::new(),
        references: if category == Category::KnownMalicious {
            vec!["https://example.invalid/advisory".to_owned()]
        } else {
            Vec::new()
        },
        notes: None,
        maintainers: Vec::new(),
        last_reviewed: Some("2026-11-27".to_owned()),
    }
}

struct TestHarness {
    tenant_a: TenantId,
    tenant_b: TenantId,
    group_a: Uuid7,
    group_b: Uuid7,
    device_a: HostId,
    events: Arc<MemoryEvents>,
    repo: Arc<MemoryRepository>,
    catalogues: Arc<crate::catalogue::store::Store>,
    tokens: Arc<MemoryTokenStore>,
    clock: Arc<FixedClock>,
    router: Router,
}

impl TestHarness {
    fn new() -> Self {
        let now = ts(1_764_201_600); // 2025-11-27T00:00:00Z
        let tenant_a = TenantId(uuid(1));
        let tenant_b = TenantId(uuid(2));
        let group_a = uuid(10);
        let group_b = uuid(11);
        let device_a = HostId(uuid(20));

        let devices = Arc::new(MemoryStore::default());
        devices.add_device(DeviceRecord {
            device: device_a,
            tenant: tenant_a,
            group: group_a,
            key_sha256: sha(1),
            serial: vec![1],
            key_protection: palisade_proto::comms::KeyProtection::Software,
            hostname: "WS-FINANCE-01".to_owned(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: now,
            last_seen: Some(now),
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        });

        let events = Arc::new(MemoryEvents::default());
        let repo = Arc::new(MemoryRepository::default());
        let applications = Arc::new(MemoryApplications::default());
        let catalogues = Arc::new(crate::catalogue::store::Store::default());
        let tokens = Arc::new(MemoryTokenStore::default());
        let clock = Arc::new(FixedClock(now));
        let store = Arc::new(MemoryLearningStore::new());

        let router = LearningRoutes {
            store,
            devices: Arc::clone(&devices),
            events: Arc::clone(&events),
            repo: Arc::clone(&repo),
            applications: Arc::clone(&applications),
            catalogues: Arc::clone(&catalogues),
            tokens: Arc::clone(&tokens) as Arc<dyn TokenStore>,
            clock: Arc::clone(&clock) as Arc<dyn Clock + Send + Sync>,
        }
        .routes();

        Self {
            tenant_a,
            tenant_b,
            group_a,
            group_b,
            device_a,
            events,
            repo,
            catalogues,
            tokens,
            clock,
            router,
        }
    }

    fn issue_token(&self, tenant: TenantId, actor: &str, scopes: &[&str]) -> String {
        self.tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "test token".to_owned(),
                    created_by: actor.to_owned(),
                    expires_at: None,
                },
                self.clock.now(),
            )
            .unwrap()
            .token
            .expose()
            .clone()
    }

    async fn send(
        &self,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(tok) = bearer {
            req = req.header(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {tok}")).unwrap(),
            );
        }
        let body = match body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = self
            .router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, parsed)
    }
}

#[tokio::test]
async fn scoped_window_msi_and_per_user_acceptance_end_to_end() {
    let h = TestHarness::new();
    let admin = h.issue_token(
        h.tenant_a,
        "alice.admin@example.test",
        &[TENANT_READ, TENANT_WRITE],
    );

    // Register curated catalogue containing an opted-in tool (`com.acme.helper`)
    // and a `KnownMalicious` entry (`com.badvendor.bad-tool`) that must NEVER be exempted.
    let mut bad = catalogue_entry(
        "com.badvendor.bad-tool",
        "Bad Tool",
        Category::KnownMalicious,
        "BadVendor",
        "Bad Tool",
    );
    bad.identification.deny_hashes = vec![sha(99).to_string()];
    let cat = sample_catalogue(vec![
        catalogue_entry(
            "com.acme.helper",
            "Acme Helper",
            Category::DeveloperTools,
            "Acme Corp",
            "Acme Helper",
        ),
        bad,
    ]);
    let mut snap = h.catalogues.read(h.tenant_a).await.unwrap();
    snap.state.stage(cat).unwrap();
    snap.state.accept("test").unwrap();
    h.catalogues.save(h.tenant_a, snap).await.unwrap();

    // Register authoritative file identities in the server repository.
    let msi_app_sha = sha(10);
    let msi_dll_sha = sha(11);
    let per_user_exe_sha = sha(12);
    let per_user_dll_sha = sha(13);
    let unexempted_dl_sha = sha(14);
    let catalogue_dl_sha = sha(15);
    let unrelated_sha = sha(16);
    let malicious_dl_sha = sha(99);

    for (hash, sub, pub_name, prod) in [
        (msi_app_sha, "exe", Some("Acme Corp"), Some("Acme ERP")),
        (msi_dll_sha, "dll", Some("Acme Corp"), Some("Acme ERP")),
        (
            per_user_exe_sha,
            "exe",
            Some("Contoso Dev"),
            Some("PerUser Tool"),
        ),
        (
            per_user_dll_sha,
            "dll",
            Some("Contoso Dev"),
            Some("PerUser Tool"),
        ),
        (unexempted_dl_sha, "exe", None, Some("Random Download")),
        (
            catalogue_dl_sha,
            "exe",
            Some("Acme Corp"),
            Some("Acme Helper"),
        ),
        (unrelated_sha, "exe", Some("Noise Inc"), Some("Noise")),
        (malicious_dl_sha, "exe", Some("BadVendor"), Some("Bad Tool")),
    ] {
        let _ = h.repo.put_identity(
            h.tenant_a,
            h.device_a,
            &identity_upload(hash, "pe", sub, pub_name, prod, Some("2.0.0.0"), 0),
            lib_ver(),
            h.clock.now(),
        );
    }

    // 1. Create an MSI + per-user scoped learning window via authenticated API.
    let (status, created) = h
        .send(
            "POST",
            "/api/v1/learning/windows",
            Some(&admin),
            Some(json!({
                "scope": { "kind": "group", "group_id": h.group_a.to_string() },
                "target": {
                    "kind": "new_application",
                    "name": "Acme ERP + PerUser Rollout",
                    "scope": "group"
                },
                "learning_scope": {
                    "processes": [
                        { "path": "%SYSTEM32%\\msiexec.exe", "descendants": true },
                        { "path": "**\\peruser_setup.exe", "descendants": true }
                    ],
                    "capture_modules": true,
                    "generation_style": "recommended_rules"
                },
                "policy_revision": 42,
                "duration_secs": 3600,
                "reason": "Controlled rollout of Acme ERP MSI and Contoso PerUser app",
                "ticket_ref": "CHG-2026-42",
                "permit_user_end": false,
                "notify_user": true,
                "denied_location_exceptions": {
                    "catalogue_entry_ids": ["com.acme.helper", "com.badvendor.bad-tool"]
                }
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "create response: {created}");
    let win_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["created_by"], "alice.admin@example.test");
    assert_eq!(created["ticket_ref"], "CHG-2026-42");
    assert_eq!(created["status"], "active");

    // 2. Upload learning.item events representing:
    //    - MSI installer descendant writing app.exe and helper.dll into Program Files
    //    - Per-user installer writing client.exe and plugin.dll into %LOCALAPPDATA%\Programs
    //    - Unexempted binary run by installer in Downloads (must go to NotLearned)
    //    - Opted-in curated catalogue binary in Downloads (must be learned as flagged HashOrPublisher)
    //    - KnownMalicious catalogue binary in Downloads (must NEVER be exempted -> NotLearned)
    //    - Unrelated concurrent process writing into Program Files (server audit drops as OutOfScope)
    let events = vec![
        learning_event(
            30,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Program Files\Acme\app.exe",
            msi_app_sha,
            ObjectType::Executable,
            false,
            LearningStatus::Learned,
            Some("path_publisher_or_hash"),
            None,
            "protected",
            &[
                r"C:\Windows\Temp\custom_action.exe",
                r"C:\Windows\System32\msiexec.exe",
            ],
            true,
            42,
        ),
        learning_event(
            31,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Program Files\Acme\helper.dll",
            msi_dll_sha,
            ObjectType::Library,
            false,
            LearningStatus::Learned,
            Some("path_publisher_or_hash"),
            None,
            "protected",
            &[
                r"C:\Program Files\Acme\app.exe",
                r"C:\Windows\System32\msiexec.exe",
            ],
            true,
            42,
        ),
        learning_event(
            32,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Users\alice\AppData\Local\Programs\PerUserTool\client.exe",
            per_user_exe_sha,
            ObjectType::Executable,
            true,
            LearningStatus::Learned,
            Some("hash_or_publisher"),
            None,
            "per_user_programs",
            &[r"C:\Install\peruser_setup.exe"],
            true,
            42,
        ),
        learning_event(
            33,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Users\alice\AppData\Local\Programs\PerUserTool\plugin.dll",
            per_user_dll_sha,
            ObjectType::Library,
            true,
            LearningStatus::Learned,
            Some("hash_or_publisher"),
            None,
            "per_user_programs",
            &[
                r"C:\Users\alice\AppData\Local\Programs\PerUserTool\client.exe",
                r"C:\Install\peruser_setup.exe",
            ],
            false,
            42,
        ),
        learning_event(
            34,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Users\alice\Downloads\random.exe",
            unexempted_dl_sha,
            ObjectType::Executable,
            true,
            LearningStatus::NotLearned,
            None,
            Some("denied_location"),
            "denied_user_profile",
            &[r"C:\Windows\System32\msiexec.exe"],
            false,
            42,
        ),
        learning_event(
            35,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Users\alice\Downloads\acme_helper.exe",
            catalogue_dl_sha,
            ObjectType::Executable,
            true,
            LearningStatus::NotLearned,
            None,
            Some("denied_location"),
            "denied_user_profile",
            &[r"C:\Windows\System32\msiexec.exe"],
            false,
            42,
        ),
        learning_event(
            36,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Users\alice\Downloads\bad_tool.exe",
            malicious_dl_sha,
            ObjectType::Executable,
            true,
            LearningStatus::Learned,
            Some("hash_or_publisher"),
            None,
            "denied_user_profile",
            &[r"C:\Windows\System32\msiexec.exe"],
            false,
            42,
        ),
        learning_event(
            37,
            h.tenant_a,
            h.device_a,
            "WS-FINANCE-01",
            r"C:\Program Files\Noise\noise.exe",
            unrelated_sha,
            ObjectType::Executable,
            false,
            LearningStatus::Learned,
            Some("path_publisher_or_hash"),
            None,
            "protected",
            &[r"C:\Windows\System32\notepad.exe"],
            true,
            42,
        ),
    ];
    for ev in events {
        h.events.store(h.tenant_a, h.device_a, &ev).unwrap();
    }

    // 3. End the window and verify the returned end-of-window LearningReport.
    let (status, ended) = h
        .send(
            "POST",
            &format!("/api/v1/learning/windows/{win_id}/end"),
            Some(&admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "end response: {ended}");
    assert_eq!(ended["window"]["status"], "ended");
    let report = &ended["report"];

    // Learned: msi app + msi dll + per-user exe + per-user dll + opted-in catalogue dl = 5.
    // Not learned: random.exe (denied_location) + bad_tool.exe (denied_location, malicious never exempted) = 2.
    // Excluded by server audit re-evaluation: noise.exe (unrelated notepad.exe writer).
    assert_eq!(report["learned_count"], 5, "report: {report}");
    assert_eq!(report["not_learned_count"], 2, "report: {report}");
    assert_eq!(report["written_by_window_process_count"], 3);
    assert_eq!(report["flagged_for_review_count"], 1);
    assert_eq!(report["not_learned_by_reason"]["denied_location"], 2);
    assert_eq!(report["counts_by_location"]["protected"], 2);
    assert_eq!(report["counts_by_location"]["per_user_programs"], 2);
    assert_eq!(report["counts_by_location"]["denied_user_profile"], 3);

    // Verify flagged item is strictly hash_or_publisher and cites catalogue entry.
    let flagged = report["flagged_items"].as_array().unwrap();
    assert_eq!(flagged.len(), 1);
    assert_eq!(flagged[0]["exception"], "catalogue_entry");
    assert_eq!(flagged[0]["catalogue_entry_id"], "com.acme.helper");
    assert_eq!(flagged[0]["learn_as"], "hash_or_publisher");

    // Verify server audit re-evaluation caught the unrelated writer and malicious file.
    let overrides = report["audit_overrides"].as_array().unwrap();
    assert!(
        overrides
            .iter()
            .any(|o| o["server_status"] == "out_of_scope"),
        "expected unrelated writer to be dropped by server audit: {overrides:?}"
    );
    assert!(
        overrides
            .iter()
            .any(|o| o["server_status"] == "not_learned:denied_location"),
        "expected KnownMalicious Downloads item to be demoted: {overrides:?}"
    );

    // Verify recommendations were produced directly from captured evidence
    // and that NO recommendation covering the exempted or per-user files uses `path`.
    let recs = report["recommendations"]["recommendations"]
        .as_array()
        .unwrap();
    assert!(
        !recs.is_empty(),
        "expected recommendations from learning report"
    );
    for rec in recs {
        let files: Vec<&str> = rec["evidence"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        if files.contains(&catalogue_dl_sha.to_string().as_str()) {
            assert_ne!(rec["chosen"]["identity"], "path");
            let alts = rec["alternatives"].as_array().unwrap();
            assert!(alts.iter().all(|a| a["identity"] != "path"));
            let risks = rec["chosen"]["risks"].as_array().unwrap();
            assert!(
                risks
                    .iter()
                    .any(|r| r["code"] == "denied_location_exception"),
                "expected denied_location_exception review risk: {risks:?}"
            );
        }
        if files.contains(&per_user_exe_sha.to_string().as_str()) {
            assert_ne!(rec["chosen"]["identity"], "path");
        }
    }

    // 4. GET /api/v1/learning/windows/{id}/report returns the stored report.
    let (status, fetched) = h
        .send(
            "GET",
            &format!("/api/v1/learning/windows/{win_id}/report"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched["window_id"], win_id);
    assert_eq!(fetched["learned_count"], 5);
}

#[tokio::test]
async fn routes_enforce_auth_tenant_group_isolation_and_permit_user_end() {
    let h = TestHarness::new();
    let group_a_admin = h.issue_token(
        h.tenant_a,
        "group-a-admin",
        &[&group_read_scope(h.group_a), &group_write_scope(h.group_a)],
    );
    let group_b_admin = h.issue_token(
        h.tenant_a,
        "group-b-admin",
        &[&group_read_scope(h.group_b), &group_write_scope(h.group_b)],
    );
    let tenant_b_admin = h.issue_token(h.tenant_b, "tenant-b-admin", &[TENANT_READ, TENANT_WRITE]);
    let user_end_tok = h.issue_token(h.tenant_a, "end-user-tray", &[USER_END]);

    // Unauthenticated request -> 401.
    let (status, _) = h.send("GET", "/api/v1/learning/windows", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Group B admin cannot create a window for Group A -> 403.
    let create_body = |permit_user_end: bool| {
        json!({
            "scope": { "kind": "group", "group_id": h.group_a.to_string() },
            "target": { "kind": "auto_per_device" },
            "duration_secs": 3600,
            "reason": "Baseline learning",
            "permit_user_end": permit_user_end
        })
    };
    let (status, _) = h
        .send(
            "POST",
            "/api/v1/learning/windows",
            Some(&group_b_admin),
            Some(create_body(false)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Group A admin creates a window with permit_user_end = false.
    let (status, w1) = h
        .send(
            "POST",
            "/api/v1/learning/windows",
            Some(&group_a_admin),
            Some(create_body(false)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let w1_id = w1["id"].as_str().unwrap();

    // Group B admin sees 0 windows in list and gets 403 on GET / GET report / POST end.
    let (status, list_b) = h
        .send(
            "GET",
            "/api/v1/learning/windows",
            Some(&group_b_admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list_b["windows"].as_array().unwrap().len(), 0);

    let (status, _) = h
        .send(
            "GET",
            &format!("/api/v1/learning/windows/{w1_id}"),
            Some(&group_b_admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Tenant B admin gets 404 (never leaks Tenant A window existence).
    let (status, _) = h
        .send(
            "GET",
            &format!("/api/v1/learning/windows/{w1_id}"),
            Some(&tenant_b_admin),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .send(
            "POST",
            &format!("/api/v1/learning/windows/{w1_id}/end"),
            Some(&tenant_b_admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // End-user cannot end w1 because permit_user_end is false -> 403.
    let (status, _) = h
        .send(
            "POST",
            &format!("/api/v1/learning/windows/{w1_id}/end"),
            Some(&user_end_tok),
            Some(json!({ "ended_by_user": true })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Window w2 with permit_user_end = true CAN be ended by the end-user token.
    let (status, w2) = h
        .send(
            "POST",
            "/api/v1/learning/windows",
            Some(&group_a_admin),
            Some(create_body(true)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let w2_id = w2["id"].as_str().unwrap();

    let (status, ended) = h
        .send(
            "POST",
            &format!("/api/v1/learning/windows/{w2_id}/end"),
            Some(&user_end_tok),
            Some(json!({ "ended_by_user": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "ended: {ended}");
    assert_eq!(ended["window"]["status"], "ended");
    assert_eq!(ended["window"]["ended_by"], "end-user-tray");

    // Ending an already-ended window returns 409 Conflict.
    let (status, _) = h
        .send(
            "POST",
            &format!("/api/v1/learning/windows/{w2_id}/end"),
            Some(&group_a_admin),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[test]
fn targets_auto_per_device_system_only_and_hashes_only_generation_style() {
    let tenant = TenantId(uuid(1));
    let device = HostId(uuid(20));
    let group = uuid(10);
    let now = ts(1_764_201_600); // 2025-11-27

    let mut devices = BTreeMap::new();
    devices.insert(
        device,
        DeviceMeta {
            hostname: "LAPTOP-42".to_owned(),
            group_id: Some(group),
        },
    );

    let repo = MemoryRepository::default();
    let driver_sha = sha(50);
    let app_sha = sha(51);
    let masq_sha = sha(52);
    let _ = repo.put_identity(
        tenant,
        device,
        &identity_upload(
            driver_sha,
            "pe",
            "driver",
            Some("Hardware Vendor"),
            Some("NetDriver"),
            Some("1.0.0.0"),
            0,
        ),
        lib_ver(),
        now,
    );
    let _ = repo.put_identity(
        tenant,
        device,
        &identity_upload(
            app_sha,
            "pe",
            "exe",
            Some("ThirdParty Inc"),
            Some("CustomApp"),
            Some("3.1.0.0"),
            0,
        ),
        lib_ver(),
        now,
    );
    let _ = repo.put_identity(
        tenant,
        device,
        &identity_upload(
            masq_sha,
            "pe",
            "exe",
            Some("ThirdParty Inc"),
            Some("Fake"),
            Some("1.0.0.0"),
            90,
        ),
        lib_ver(),
        now,
    );

    let events = vec![
        learning_event(
            60,
            tenant,
            device,
            "LAPTOP-42",
            r"C:\Windows\System32\drivers\netdrv.sys",
            driver_sha,
            ObjectType::Driver,
            false,
            LearningStatus::Learned,
            Some("hash_or_publisher"),
            None,
            "protected",
            &[],
            false,
            1,
        ),
        learning_event(
            61,
            tenant,
            device,
            "LAPTOP-42",
            r"C:\Program Files\ThirdParty\app.exe",
            app_sha,
            ObjectType::Executable,
            false,
            LearningStatus::Learned,
            Some("path_publisher_or_hash"),
            None,
            "protected",
            &[],
            false,
            1,
        ),
        learning_event(
            62,
            tenant,
            device,
            "LAPTOP-42",
            r"C:\Program Files\ThirdParty\fake.exe",
            masq_sha,
            ObjectType::Executable,
            false,
            LearningStatus::Learned,
            Some("path_publisher_or_hash"),
            None,
            "protected",
            &[],
            false,
            1,
        ),
    ];

    let vars = default_windows_variables();
    let inputs = EvaluationInputs {
        events: &events,
        devices: &devices,
        repo: &repo,
        catalogue: None,
        current_policy: None,
        existing_applications: &[],
        variables: &vars,
    };

    // 1. AutoPerDevice + HashesOnly -> names app `$hostname/Learned-YYYY-MM-DD`,
    //    demotes masquerade, and recommends Hash rules only.
    let auto_win = LearningWindow {
        id: uuid(70),
        tenant_id: tenant,
        scope: WindowScope::Device {
            device_id: device,
            group_id: Some(group),
        },
        target: LearningTarget::AutoPerDevice,
        learning_scope: LearningScope {
            generation_style: GenerationStyle::HashesOnly,
            ..LearningScope::default()
        },
        policy_revision: Some(1),
        arm_window_secs: DEFAULT_ARM_WINDOW_SECS,
        reason: "Auto device baseline".to_owned(),
        ticket_ref: None,
        created_by: "admin".to_owned(),
        permit_user_end: false,
        notify_user: false,
        denied_location_exceptions: DeniedLocationExceptionConfig::default(),
        status: WindowStatus::Ended,
        created_at: now,
        ends_at: now,
        ended_at: Some(now),
        ended_by: Some("admin".to_owned()),
    };
    let mut seq = 100u8;
    let mut next_id = || {
        seq = seq.wrapping_add(1);
        uuid(seq)
    };
    let report = build_learning_report(&auto_win, &inputs, now, &mut next_id);
    assert_eq!(report.learned_count, 2);
    assert_eq!(report.not_learned_count, 1);
    assert_eq!(report.not_learned_by_reason["masquerade"], 1);
    assert_eq!(report.discovered_applications.len(), 1);
    assert_eq!(
        report.discovered_applications[0].name,
        "LAPTOP-42/Learned-2025-11-27"
    );
    assert!(!report.recommendations.recommendations.is_empty());
    for rec in &report.recommendations.recommendations {
        assert_eq!(rec.chosen.identity, Identity::Hash);
    }

    // 2. SystemOnly -> keeps driver, demotes third-party executable as `target_mismatch`.
    let sys_win = LearningWindow {
        id: uuid(71),
        target: LearningTarget::SystemOnly,
        learning_scope: LearningScope {
            processes: vec![ProcessScope {
                path: "**".to_owned(),
                descendants: true,
            }],
            ..LearningScope::default()
        },
        ..auto_win
    };
    // Clear process filter so SystemOnly target filter is isolated cleanly.
    let sys_win = LearningWindow {
        learning_scope: LearningScope::default(),
        ..sys_win
    };
    let sys_report = build_learning_report(&sys_win, &inputs, now, &mut next_id);
    assert_eq!(sys_report.learned_count, 1);
    assert_eq!(sys_report.learned[0].sha256, Some(driver_sha));
    assert_eq!(sys_report.not_learned_by_reason["target_mismatch"], 1);
    assert_eq!(sys_report.not_learned_by_reason["masquerade"], 1);

    // 3. Trusted publisher exception exempts a denied-location binary strictly
    //    as HashOrPublisher and flags it for review.
    let dl_sha = sha(53);
    let _ = repo.put_identity(
        tenant,
        device,
        &identity_upload(
            dl_sha,
            "pe",
            "exe",
            Some("TrustedVendor Ltd"),
            Some("Helper"),
            Some("1.0.0.0"),
            0,
        ),
        lib_ver(),
        now,
    );
    let dl_events = vec![learning_event(
        63,
        tenant,
        device,
        "LAPTOP-42",
        r"C:\Users\alice\Downloads\helper.exe",
        dl_sha,
        ObjectType::Executable,
        true,
        LearningStatus::NotLearned,
        None,
        Some("denied_location"),
        "denied_user_profile",
        &[],
        false,
        2,
    )];
    let dl_inputs = EvaluationInputs {
        events: &dl_events,
        ..inputs
    };
    let exc_win = LearningWindow {
        id: uuid(72),
        target: LearningTarget::AutoPerGroup,
        policy_revision: Some(2),
        denied_location_exceptions: DeniedLocationExceptionConfig {
            trusted_publishers: BTreeSet::from(["TrustedVendor Ltd".to_owned()]),
            ..DeniedLocationExceptionConfig::default()
        },
        ..sys_win
    };
    let exc_report = build_learning_report(&exc_win, &dl_inputs, now, &mut next_id);
    assert_eq!(exc_report.learned_count, 1);
    assert_eq!(exc_report.flagged_for_review_count, 1);
    assert_eq!(
        exc_report.learned[0].denied_location_exception,
        Some(DeniedLocationException::TrustedPublisher)
    );
    assert_eq!(exc_report.learned[0].learn_as, LearnAs::HashOrPublisher);
    assert!(exc_report.learned[0].flagged_for_review);
}
