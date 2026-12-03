//! The scoped rule proposal operates only on pending review state and audit.
use super::{baseline_http::call, *};
use axum::http::{Method, StatusCode};
use palisade_proto::{
    events::{TenantId, Uuid7},
    pki::{Clock, SystemClock},
};
use palisade_server::{
    recommend::{
        authored,
        guard::{GuardId, Severity},
        profile::GroupProfile,
        review::{
            self, Action, Status,
            store::{PgReview, ReviewStore, Step},
        },
    },
    token::{CreateTokenRequest, MemoryTokenStore, TokenStore},
};
use serde_json::{Value, json};
use std::sync::Arc;

#[tokio::test]
async fn propose_match_is_scoped_revision_checked_and_atomic() {
    let Some(f) = Fixture::new("authmatch").await else {
        return;
    };
    f.migrate().await;
    let uid = |n| Uuid7::from_bytes(*id(n).as_bytes()).unwrap();
    let tenant = TenantId(uid(10));
    let foreign = TenantId(uid(20));
    let group = uid(11);
    let sibling = uid(12);
    seed(&f, id(1), id(10), id(11), "first").await;
    seed(&f, id(1), id(20), id(21), "second").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(id(10))).await.unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'sibling')")
        .bind(id(10))
        .bind(id(12))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let store = PgReview::new(db.clone());
    let mut settings = GroupProfile::default();
    settings
        .guardrails
        .blocked_parents
        .insert("pilot.exe".into());
    store
        .save_group_profile(tenant, group, settings)
        .await
        .unwrap();
    let mut item = review_item(100);
    item.destination.group = Some(group);
    let rule = uid(200);
    let original =
        json!({"criterion":{"field":"hash.sha256","operator":"equals","values":["ab".repeat(32)]}});
    let mut body = json!({"id":rule,"name":"test","action":{"type":"allow"},"match":original});
    item.rules
        .push(serde_json::from_value(body.clone()).unwrap());
    body["id"] = json!(uid(201));
    item.rules.push(serde_json::from_value(body).unwrap());
    item.simulation = Some(Default::default());
    let mut applied = item.clone();
    applied.id = uid(101);
    applied.key = "applied".into();
    applied.status = Status::Applied;
    let mut unscoped = item.clone();
    unscoped.id = uid(102);
    unscoped.key = "unscoped".into();
    unscoped.destination.group = None;
    store
        .commit(
            tenant,
            Step {
                items: vec![item.clone(), applied.clone(), unscoped.clone()],
                ..Step::default()
            },
        )
        .await
        .unwrap();

    let tokens = Arc::new(MemoryTokenStore::default());
    let app = authored::routes(db.clone(), tokens.clone(), Arc::new(SystemClock));
    let issue = |owner, scope: String, actor: &str| {
        tokens
            .issue(
                CreateTokenRequest {
                    tenant: owner,
                    env: "test".into(),
                    scopes: vec![scope],
                    description: "test".into(),
                    created_by: actor.into(),
                    expires_at: None,
                },
                SystemClock.now(),
            )
            .unwrap()
    };
    let writer = issue(tenant, format!("recommend:group_write:{group}"), "Alicia");
    let reader = issue(tenant, format!("recommend:group_read:{group}"), "Reader");
    let sibling_writer = issue(
        tenant,
        format!("recommend:group_write:{sibling}"),
        "Sibling",
    );
    let foreign_writer = issue(foreign, "recommend:write".into(), "Foreign");
    let engine = issue(tenant, "recommend:write".into(), "engine");
    let path = |g, i| format!("/api/v1/groups/{g}/recommendations/{i}/rules/{rule}");
    let target = path(group, item.id);
    let proposed = json!({"all":[original,{"criterion":{"field":"parent.path","operator":"equals","values":[r"C:\Tools\pilot.exe"]}}]});
    let req = json!({"base_revision":1,"match":proposed});
    let post = async |p: &str, token: Option<&str>, data: &Value| {
        call(&app, Method::POST, p, token, data).await
    };
    let w = Some(writer.token.expose().as_str());
    for (p, t, status) in [
        (target.clone(), None, StatusCode::UNAUTHORIZED),
        (
            target.clone(),
            Some(reader.token.expose().as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            target.clone(),
            Some(engine.token.expose().as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            target.clone(),
            Some(sibling_writer.token.expose().as_str()),
            StatusCode::FORBIDDEN,
        ),
        (
            path(sibling, item.id),
            Some(sibling_writer.token.expose().as_str()),
            StatusCode::NOT_FOUND,
        ),
        (
            target.clone(),
            Some(foreign_writer.token.expose().as_str()),
            StatusCode::NOT_FOUND,
        ),
        (path(group, unscoped.id), w, StatusCode::NOT_FOUND),
        (path(group, applied.id), w, StatusCode::CONFLICT),
    ] {
        assert_eq!(post(&p, t, &req).await.0, status);
    }
    for invalid in [
        json!({"base_revision":1,"match":proposed,"actor":"spoofed"}),
        json!({"base_revision":1,"match":{"all":[]}}),
    ] {
        assert_eq!(
            post(&target, w, &invalid).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let before = call(
        &app,
        Method::GET,
        &target,
        Some(reader.token.expose()),
        &Value::Null,
    )
    .await;
    assert_eq!(before.0, StatusCode::OK);
    assert_eq!(before.1["revision"], 1);
    assert_eq!(before.1["rule"]["match"], original);

    // Force the audit insert (after the item update) to fail, then retry the same revision.
    let mut owner = f.owner_conn().await;
    owner
        .execute("ALTER TABLE palisade.recommendation_audit ADD CONSTRAINT reject_test_audit CHECK (actor <> 'Alicia')")
        .await
        .unwrap();
    assert_eq!(
        post(&target, w, &req).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let untouched = store.item(tenant, item.id).await.unwrap().unwrap();
    assert_eq!(untouched.revision, 1);
    assert_eq!(untouched.approvals, item.approvals);
    assert_eq!(untouched.rules, item.rules);
    assert!(store.history(tenant, item.id).await.unwrap().is_empty());
    owner
        .execute("ALTER TABLE palisade.recommendation_audit DROP CONSTRAINT reject_test_audit")
        .await
        .unwrap();

    let (a, b) = tokio::join!(post(&target, w, &req), post(&target, w, &req));
    assert!(
        matches!(
            (a.0, b.0),
            (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
        ),
        "{a:?} {b:?}"
    );
    assert_eq!(post(&target, w, &req).await.0, StatusCode::CONFLICT);
    let mut saved = store.item(tenant, item.id).await.unwrap().unwrap();
    assert_eq!(saved.revision, 2);
    assert_eq!(saved.status, Status::Held);
    assert!(saved.approvals.is_empty());
    assert!(saved.simulation.is_none());
    assert_eq!(saved.rules[1], item.rules[1]);
    for id in [
        GuardId::ShellOrInterpreterParent,
        GuardId::SimulationUnavailable,
    ] {
        assert!(
            saved
                .guardrails
                .iter()
                .any(|g| g.id == id && g.severity == Severity::Block)
        );
    }
    assert!(review::act(&mut saved, Action::Approve, "Bob", None, SystemClock.now()).is_err());
    assert!(review::auto_approve(&mut saved, SystemClock.now()).is_err());
    let history = store.history(tenant, item.id).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].actor, "Alicia");
    let action = serde_json::to_value(&history[0].match_edit).unwrap();
    assert_eq!(action["previous"], original);
    assert_eq!(action["proposed"], proposed);
    assert_eq!(action["base_revision"], 1);
    // A later correction may remove a rule-text block. Evidence for either old match
    // cannot authorize this one, and the first revision's audit must stay intact.
    let corrected =
        json!({"criterion":{"field":"hash.sha256","operator":"equals","values":["cd".repeat(32)]}});
    assert_eq!(
        post(&target, w, &json!({"base_revision":2,"match":corrected}))
            .await
            .0,
        StatusCode::OK
    );
    let mut corrected_item = store.item(tenant, item.id).await.unwrap().unwrap();
    assert_eq!(corrected_item.revision, 3);
    assert!(
        corrected_item
            .guardrails
            .iter()
            .all(|g| g.id != GuardId::ShellOrInterpreterParent)
    );
    assert!(
        review::act(
            &mut corrected_item,
            Action::Approve,
            "Bob",
            None,
            SystemClock.now()
        )
        .is_err()
    );
    let edits = store.history(tenant, item.id).await.unwrap();
    assert_eq!(edits.len(), 2);
    assert_eq!(edits[0], history[0]);
    assert_eq!(
        serde_json::to_value(&edits[1].match_edit).unwrap()["previous"],
        proposed
    );
    let mut tx = db.tenant_tx(&TenantScope::one(id(10))).await.unwrap();
    let published: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM palisade.published_policy),
                (SELECT count(*) FROM palisade.recommendation_change)",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(published, (0, 0));
    tx.commit().await.unwrap();
    assert_eq!(
        store.item(tenant, applied.id).await.unwrap().unwrap().rules,
        applied.rules
    );
}
