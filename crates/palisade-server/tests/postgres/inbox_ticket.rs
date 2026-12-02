//! Idempotent ticket intake through the scoped admin API and a disposable PgInbox.
use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use palisade_proto::events::TenantId;
use palisade_server::{
    enrol::dev::{DEV_GROUP, DEV_TENANT, DevServer},
    inbox::store::{InboxStore, PgInbox},
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt as _;

async fn submit(app: &Router, bearer: &str, body: &Value) -> (StatusCode, Value) {
    let req = Request::post("/api/v1/inbox/actions")
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn ticket_request_is_scoped_atomic_and_idempotent_after_reconnect() {
    let Some(f) = Fixture::new("ticket").await else {
        return;
    };
    f.migrate().await;
    let group = DEV_GROUP.parse().unwrap();
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    seed(&f, id(1), DEV_TENANT.parse().unwrap(), group, "pilot").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let sibling = id(0x110);
    let mut tx = db
        .tenant_tx(&TenantScope::one(DEV_TENANT.parse().unwrap()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1, $2, 'other group')",
    )
    .bind(sibling)
    .bind(DEV_TENANT.parse::<Uuid>().unwrap())
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let store = PgInbox::new(db.clone());
    let item = inbox_item(0x100, Some(group), "file:x");
    let other = inbox_item(0x101, Some(sibling), "file:x");
    let second = inbox_item(0x102, Some(group), "file:y");
    store
        .commit(
            tenant,
            vec![item.clone(), second.clone(), other.clone()],
            vec![],
        )
        .await
        .unwrap();
    let mut dev =
        DevServer::create(&f.dir, &["localhost".parse().unwrap()], Default::default()).unwrap();
    dev.inbox = Arc::new(store);
    let issue = |tenant| {
        dev.unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec!["inbox:write".into()],
                    description: "test ticket".into(),
                    created_by: "analyst".into(),
                    expires_at: None,
                },
                dev.clock.now(),
            )
            .unwrap()
    };
    let writer = issue(tenant);
    let foreign = issue(TenantId(id(88).to_string().parse().unwrap()));
    let bearer = writer.token.expose().as_str();
    let app = dev.inbox_routes();
    let body = json!({"items":[item.id, second.id], "reason":"investigate", "action":{"type":"open_ticket"}});
    assert_eq!(
        submit(&app, foreign.token.expose(), &body).await.0,
        StatusCode::FORBIDDEN
    );
    let mut denied = body.clone();
    denied["actor"] = "forged".into();
    assert_eq!(submit(&app, bearer, &denied).await.0, StatusCode::FORBIDDEN);
    let mut mixed = body.clone();
    mixed["items"][1] = json!(other.id);
    assert_eq!(submit(&app, bearer, &mixed).await.0, StatusCode::NOT_FOUND);
    let mut preview = body.clone();
    preview["preview"] = true.into();
    let (_, projected) = submit(&app, bearer, &preview).await;
    assert_eq!(projected["simulation"]["policy_change"], false);
    assert_eq!(projected["results"][0]["status"], 200);
    assert_eq!(
        projected["results"][0]["item"]["ticket_request"]["delivery"],
        "unavailable"
    );
    // Reject the audit insert after the item update; neither write may survive.
    let mut owner = f.owner_conn().await;
    sqlx::query("ALTER TABLE palisade.inbox_audit ADD CONSTRAINT fixture_reject_audit CHECK (actor <> 'analyst')")
        .execute(&mut owner).await.unwrap();
    let (_, failed) = submit(&app, bearer, &body).await;
    assert_eq!(failed["results"][0]["status"], 500);
    sqlx::query("ALTER TABLE palisade.inbox_audit DROP CONSTRAINT fixture_reject_audit")
        .execute(&mut owner)
        .await
        .unwrap();
    owner.close().await.unwrap();
    for id in [item.id, second.id, other.id] {
        assert_eq!(
            dev.inbox.item(tenant, id).await.unwrap().unwrap().revision,
            1
        );
        assert!(dev.inbox.history(tenant, id).await.unwrap().is_empty());
    }
    let ((status, a), (_, b)) =
        tokio::join!(submit(&app, bearer, &body), submit(&app, bearer, &body));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a, b);
    for result in a["results"].as_array().unwrap() {
        assert_eq!(result["status"], 202);
        assert_eq!(result["item"]["revision"], 2);
    }
    drop(app);
    db.close().await;
    dev.inbox = Arc::new(PgInbox::new(
        Database::connect_runtime(&f.settings).unwrap(),
    ));
    assert_eq!(submit(&dev.inbox_routes(), bearer, &body).await.1, a);
    for id in [item.id, second.id] {
        let history = dev.inbox.history(tenant, id).await.unwrap();
        assert_eq!(history.len(), 1);
        let audit = &history[0];
        assert_eq!(audit.actor, "analyst");
        assert_eq!(audit.reason.as_deref(), Some("investigate"));
        assert_eq!(
            audit.action,
            palisade_server::inbox::Action::TicketRequested
        );
        assert_eq!(audit.from, Some(audit.to));
        let saved = dev.inbox.item(tenant, id).await.unwrap().unwrap();
        let request = saved.ticket_request.unwrap();
        assert_eq!(saved.revision, 2);
        assert_eq!(request.requested_at, audit.at);
        assert_eq!(request.requested_by, audit.actor);
    }
}
