//! Operator device list and authenticated mode reports through production TLS listeners.
use super::*;
use palisade_policy::{
    bundle::{Body, Header, PolicyBundle, Target, TargetScope},
    model::PolicyDocument,
};
use palisade_proto::policy_bundle::content_hash;
use palisade_server::{
    db::Database,
    enrol::{PgEnrolStore, store::Published},
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use sqlx::types::Uuid;

pub(super) fn signed_policy(
    stack: &ProductionEnrol,
    tenant: TenantId,
    group: Uuid7,
    version: u64,
    now: Timestamp,
) -> Published {
    let doc: PolicyDocument = serde_json::from_value(json!({
        "schema_version":"1.0.0",
        "policy": {"id":group, "name":"Staged", "revision":version, "mode":"enforce",
            "settings":{"dll_control":"off"},
            "mode_options":{"initial_learning_hours":1,"wait_for_baseline":false,
                "mode_by_type":{"script.powershell":"audit"}}}
    }))
    .unwrap();
    let bundle = PolicyBundle::new(
        Header::new(
            Target {
                tenant: tenant.0,
                scope: TargetScope::Group(group),
            },
            version,
            now.unix_micros(),
        ),
        Body::new(doc, Vec::new(), Default::default()).unwrap(),
    )
    .to_bytes()
    .unwrap();
    Published {
        version,
        bundle_hash: content_hash(&bundle),
        envelope: stack.authority.sign_policy(&bundle).unwrap().into(),
    }
}

#[tokio::test]
async fn production_list_reports_mode_with_receipt_and_scope() {
    exercise(None).await;
}

#[tokio::test]
async fn postgres_list_reports_mode_and_verified_desired_classes() {
    let Some(f) = pg_fixture::Fixture::new("device_modes").await else {
        return;
    };
    f.migrate().await;
    exercise(Some(&f)).await;
}

#[path = "console_mode_report.rs"]
mod console_mode_report;

#[path = "learning_end.rs"]
mod learning_end;

async fn exercise(f: Option<&pg_fixture::Fixture>) {
    let [admin, agent] = free_ports();
    let clock = MutableClock::new(SystemClock.now());
    let (keys, path) =
        write_ceremony_fixture("device-modes", clock.now(), "asd-strict", "", admin, agent);
    let other = Uuid7::from_bytes(*pg_fixture::id(7).as_bytes()).unwrap();
    let foreign = TenantId(Uuid7::from_bytes(*pg_fixture::id(8).as_bytes()).unwrap());
    let db = if let Some(f) = f {
        pg_fixture::seed(
            f,
            pg_fixture::id(1),
            Uuid::from_bytes(*keys.tenant.0.as_bytes()),
            Uuid::from_bytes(*keys.group.as_bytes()),
            "mode",
        )
        .await;
        Some(Database::connect_runtime(&f.settings).unwrap())
    } else {
        None
    };
    let (running, stack, _) = start_with_db(&path, Arc::new(clock.clone()), db.as_ref()).await;
    let issue = |tenant, scopes: Vec<&str>| {
        stack
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    scopes: scopes.into_iter().map(String::from).collect(),
                    env: "test".into(),
                    description: "mode list".into(),
                    created_by: "test".into(),
                    expires_at: None,
                },
                clock.now(),
            )
            .unwrap()
            .token
    };
    let reader = issue(
        keys.tenant,
        vec![
            "devices:read",
            "policy:read",
            &format!("health:group_read:{}", keys.group),
        ],
    );
    let tls = default_client(&keys.root_der, None);
    let list = async |token: &str| {
        let r = send(
            tls.clone(),
            admin,
            &http_req("GET", "/api/v1/devices", Some(token), None),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("Cache-Control").as_deref(), Some("no-store"));
        r.json()["devices"].as_array().unwrap().clone()
    };
    let (device, mtls) =
        enroll_test_device(&keys, admin, &keys.operator_token, keys.group, 1).await;
    let row = async |token: &str| {
        let rows = list(token).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["device_id"], json!(device));
        rows.into_iter().next().unwrap()
    };
    let pg = db.as_ref().map(|db| PgEnrolStore::new(db.clone()));
    let publication = signed_policy(&stack, keys.tenant, keys.group, 1, clock.now());
    if let Some(pg) = &pg {
        pg.publish(keys.tenant, keys.group, &publication, clock.now())
            .await
            .unwrap();
    }
    let before = row(reader.expose()).await;
    assert_eq!(before.get("last_reported_mode"), Some(&Value::Null));
    let desired = &before["desired_policy_mode"];
    if pg.is_some() {
        assert_eq!(
            desired,
            &json!({"source":"group", "policy_version":1, "bundle_hash":publication.bundle_hash,
            "base_mode":"enforce", "mode_by_type":{"script.powershell":"audit"}})
        );
    } else {
        assert!(desired.is_null());
    }

    let mut checkin: Value = serde_json::from_slice(&checkin_payload(None, None)).unwrap();
    let legacy = checkin.clone();
    let submit = async |payload: &Value| {
        let body = serde_json::to_vec(payload).unwrap();
        assert_eq!(
            send(
                mtls.clone(),
                agent,
                &http_req("POST", PATH_CHECKIN, None, Some(&body))
            )
            .await
            .unwrap()
            .status,
            200
        );
    };
    checkin["mode"] = json!({"mode":"learning", "status":"learning", "time_box_held":true});
    let aggregate = checkin.clone();
    checkin["policy_version"] = json!(1);
    checkin["bundle_hash"] = json!(publication.bundle_hash);
    let boundary = Timestamp::from_unix_micros(clock.now().unix_micros() + 1_000_000).unwrap();
    let classes = json!({"policy_version":1, "bundle_hash":publication.bundle_hash, "next_change_at":boundary,
        "modes":[{"object_type":"script.powershell","mode":"audit"}]});
    checkin["mode"]["class_defaults"] = classes.clone();
    submit(&checkin).await;
    let health = async |token: &str| {
        send(
            tls.clone(),
            admin,
            &http_req(
                "GET",
                &format!("/api/v1/devices/{}/health", device.0),
                Some(token),
                None,
            ),
        )
        .await
        .unwrap()
    };
    let h = health(reader.expose()).await;
    assert_eq!(h.status, 200);
    assert_eq!(h.json()["mode"], checkin["mode"]);
    assert_eq!(h.json()["mode_stale"], false);
    let observed = row(reader.expose()).await;
    assert_eq!(observed["desired_policy_mode"], *desired);
    assert_eq!(
        observed["last_reported_mode"],
        json!({"mode":"learning","status":"learning",
        "time_box_held":true,"received_at":clock.now(),"stale":false,"class_defaults":classes})
    );
    for token in [
        keys.readonly_token.clone(),
        issue(
            keys.tenant,
            vec!["devices:read", &format!("health:group_read:{other}")],
        )
        .expose()
        .to_owned(),
    ] {
        assert!(matches!(health(&token).await.status, 403 | 404));
        let restricted = row(&token).await;
        assert!(restricted["last_reported_mode"].is_null());
        assert!(restricted["desired_policy_mode"].is_null());
    }
    let health_only = issue(keys.tenant, vec!["devices:read", "health:tenant_read"]);
    let health_row = row(health_only.expose()).await;
    assert_eq!(
        health_row["last_reported_mode"],
        observed["last_reported_mode"]
    );
    assert!(health_row["desired_policy_mode"].is_null());
    let policy_only = issue(keys.tenant, vec!["devices:read", "policy:read"]);
    let policy_row = row(policy_only.expose()).await;
    assert!(policy_row["last_reported_mode"].is_null());
    assert_eq!(policy_row["desired_policy_mode"], *desired);
    let foreign_read = issue(
        foreign,
        vec!["devices:read", "health:tenant_read", "policy:read"],
    );
    assert!(list(foreign_read.expose()).await.is_empty());
    assert_eq!(health(foreign_read.expose()).await.status, 404);
    for case in 0..3 {
        let mut bad = checkin.clone();
        let defaults = &mut bad["mode"]["class_defaults"];
        match case {
            0 => defaults["policy_version"] = json!(2),
            1 => defaults["modes"] = json!(vec![classes["modes"][0].clone(); 2]),
            _ => defaults["modes"] = json!(vec![classes["modes"][0].clone(); 22]),
        }
        let body = serde_json::to_vec(&bad).unwrap();
        assert_eq!(
            send(
                mtls.clone(),
                agent,
                &http_req("POST", PATH_CHECKIN, None, Some(&body))
            )
            .await
            .unwrap()
            .status,
            400
        );
    }
    // Within a single poll interval, a scheduled change alone ages the receipt.
    *clock.0.lock().unwrap() = boundary;
    let stale = row(reader.expose()).await;
    assert_eq!(health(reader.expose()).await.json()["mode_stale"], true);
    assert_eq!(stale["last_reported_mode"]["stale"], true);
    assert_eq!(
        stale["last_reported_mode"]["received_at"],
        observed["last_reported_mode"]["received_at"]
    );
    if let Some(f) = f {
        // A released reader sees only the aggregate. A released writer updates
        // received_us without knowing about the extension columns.
        let mut conn = f.superuser_db_conn().await;
        let stored: Value = sqlx::query_scalar(
            "UPDATE palisade.device_health SET received_us = received_us + 1
             WHERE tenant_id = $1 AND device_id = $2 RETURNING mode",
        )
        .bind(Uuid::from_bytes(*keys.tenant.0.as_bytes()))
        .bind(Uuid::from_bytes(*device.0.as_bytes()))
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(stored, aggregate["mode"]);
        assert_eq!(
            health(reader.expose()).await.json()["mode"],
            aggregate["mode"]
        );
    }
    submit(&aggregate).await;
    assert_eq!(
        health(reader.expose()).await.json()["mode"],
        aggregate["mode"]
    );
    assert!(
        row(reader.expose()).await["last_reported_mode"]
            .get("class_defaults")
            .is_none()
    );
    clock.advance_days(1);
    let mut rpc = common::grpc_client(&mtls, agent).await;
    let wire = |v: &Value| {
        serde_json::from_value::<palisade_proto::comms::grpc::CheckInReport>(v.clone()).unwrap()
    };
    let response = rpc.check_in(wire(&legacy)).await.unwrap();
    assert_eq!(
        response
            .metadata()
            .get(palisade_proto::comms::CLASS_MODES_HEADER)
            .unwrap(),
        palisade_proto::comms::CLASS_MODES_VERSION
    );
    assert!(health(reader.expose()).await.json()["mode"].is_null());
    let latest = row(reader.expose()).await;
    assert!(latest["last_reported_mode"].is_null());
    assert_eq!(latest["desired_policy_mode"], *desired);

    if let Some(pg) = &pg {
        // A valid signature addressed to a different group cannot supply this group's desired mode.
        let wrong = signed_policy(&stack, keys.tenant, other, 2, clock.now());
        pg.publish(keys.tenant, keys.group, &wrong, clock.now())
            .await
            .unwrap();
        assert!(row(reader.expose()).await["desired_policy_mode"].is_null());
        let mut damaged = signed_policy(&stack, keys.tenant, keys.group, 3, clock.now());
        let mut bytes = damaged.envelope.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        damaged.envelope = bytes.into();
        pg.publish(keys.tenant, keys.group, &damaged, clock.now())
            .await
            .unwrap();
        assert!(row(reader.expose()).await["desired_policy_mode"].is_null());
    }
    let change = async |action: &str| {
        let req = http_req(
            "POST",
            &format!("/api/v1/devices/{}/{action}", device.0),
            Some(&keys.operator_token),
            None,
        );
        assert_eq!(send(tls.clone(), admin, &req).await.unwrap().status, 200);
    };
    change("quarantine").await;
    assert!(row(reader.expose()).await["desired_policy_mode"].is_null());
    clock.advance_days(1);
    rpc.check_in(wire(&checkin)).await.unwrap();
    assert_eq!(
        health(reader.expose()).await.json()["mode"]["class_defaults"],
        classes
    );
    let quarantined = row(reader.expose()).await;
    assert_eq!(quarantined["desired_policy_mode"]["source"], "quarantine");
    assert_eq!(quarantined["desired_policy_mode"]["base_mode"], "enforce");
    assert_eq!(quarantined["last_reported_mode"]["mode"], "learning");
    change("revoke").await;
    let revoked = row(reader.expose()).await;
    assert!(revoked["revoked"].as_bool().unwrap());
    assert!(revoked["last_reported_mode"].is_null());
    assert!(revoked["desired_policy_mode"].is_null());
    running.shutdown().await;
    if let Some(db) = db {
        db.close().await;
    }
    std::fs::remove_dir_all(keys.dir).unwrap();
}
