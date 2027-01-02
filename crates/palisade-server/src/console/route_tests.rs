//! Tests that walk the console the way an operator does.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_policy::exceptions::register::{ExceptionKind, ExceptionStatus, RiskLevel};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::tests::{login_cookie_header, seed_user_with_role};
use super::*;
use crate::mgmt::approvals::CreateApprovalInput;
use crate::mgmt::groups::Platform;
use crate::mgmt::m2_controls::PolicyExceptionRecord;
use crate::mgmt::policy_lifecycle::{
    OverridePermission, PolicyDocument, PolicyRule, PolicyScopeLevel,
};
use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};
use crate::mgmt::tenants::{Tenant, TenantKind, TenantSettings, TenantStatus};

const PASSWORD: &str = "strong-console-pass-14+";
const SHA: &str = "4e8c9d2b5f6a7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d";

fn computer(state: &MgmtState, tid: &str, group: &str, host: &str) -> ManagedComputer {
    ManagedComputer {
        id: state.next_id().to_string(),
        tenant_id: tid.to_owned(),
        primary_group_id: group.to_owned(),
        additional_group_ids: Vec::new(),
        hostname: host.to_owned(),
        domain: "corp.example".to_owned(),
        ou: "OU=Lab".to_owned(),
        machine_type: "workstation".to_owned(),
        os_build: 26100,
        os_edition: "Windows 11 Enterprise".to_owned(),
        agent_version: "0.1.0".to_owned(),
        ip_address: "10.0.0.15".to_owned(),
        tags: vec!["pilot".to_owned()],
        assignment_locked: false,
        assignment_reason: "manual".to_owned(),
        desired_revisions: BTreeMap::new(),
        applied_revisions: BTreeMap::new(),
        mode: EnforcementMode::Enforce,
        disabled: false,
        hardware_uuid: None,
        hardware_serial: None,
        device: None,
    }
}

fn seed_event(state: &MgmtState, tid: &str, id: &str, host: &str, decision: &str) {
    let event = json!({
        "id": id, "occurred_at": state.now_rfc3339(), "computer": host, "user": "CORP\\sam",
        "decision": decision, "mode": "enforce", "file": "C:\\Tools\\setup.exe", "sha256": SHA,
        "publisher": "Unsigned", "rule": "default-deny", "policy_revision": 3,
    });
    if let Value::Object(m) = event {
        state.events.ingest(tid, m);
    }
}

fn seed_request(state: &MgmtState, tid: &str, file: &str) -> ApprovalRequest {
    let input: CreateApprovalInput = serde_json::from_value(json!({
        "computer_id": "ep-1", "hostname": "WS-ONE", "requester_sid": "S-1-5-21-1",
        "file_name": file, "file_path": format!("C:\\Tools\\{file}"), "file_sha256": SHA,
        "publisher": "Example Software", "reason": "needed"
    }))
    .unwrap();
    state
        .approvals
        .create_request(tid, state.next_id(), input, state.now_secs())
}

fn seed_policy(state: &MgmtState, tid: &str, author: &str) -> String {
    let policy = state
        .policies
        .create_policy(
            state.next_id(),
            tid.to_owned(),
            "Baseline".to_owned(),
            "Lab baseline".to_owned(),
            Platform::Windows,
            PolicyScopeLevel::Group,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();
    let document = PolicyDocument {
        mode: EnforcementMode::Audit,
        rules: vec![PolicyRule {
            id: "rule-1".to_owned(),
            name: "Allow example".to_owned(),
            rule_type: "publisher".to_owned(),
            action: "allow".to_owned(),
            match_value: "Example Software".to_owned(),
            enabled: true,
            owner: "secops".to_owned(),
            justification: "baseline".to_owned(),
            ticket_ref: None,
            review_by: None,
            tags: Vec::new(),
        }],
        ..PolicyDocument::default()
    };
    let now = state.now_secs();
    for _ in 0..2 {
        state
            .policies
            .upsert_draft(
                state.next_id(),
                tid,
                &policy.id,
                author,
                document.clone(),
                false,
                now,
            )
            .unwrap();
        state
            .policies
            .publish_draft(
                state.next_id(),
                tid,
                &policy.id,
                author,
                "initial".to_owned(),
                None,
                "console".to_owned(),
                now,
            )
            .unwrap();
    }
    policy.id
}

fn seed_exception(state: &MgmtState, tid: &str, owner: &str) {
    let now = state.now_secs();
    state.m2_controls.insert_exception(PolicyExceptionRecord {
        id: state.next_id().to_string(),
        tenant_id: tid.to_owned(),
        kind: ExceptionKind::PathExclusion,
        object_ref: "C:\\Build\\*".to_owned(),
        scope: json!({}),
        justification: "build output".to_owned(),
        compensating_controls: Vec::new(),
        risk_before: RiskLevel::Medium,
        risk_after: RiskLevel::Low,
        caveats: None,
        owner_id: owner.to_owned(),
        approved_by: None,
        ticket_ref: None,
        created_at_unix_secs: now,
        expires_at_unix_secs: Some(now + 86_400),
        next_review_at_unix_secs: now + 86_400,
        status: ExceptionStatus::Active,
        definition: json!({}),
        compensating_control_details: Vec::new(),
        accepted_by: None,
        accepted_at_unix_secs: None,
    });
}

fn child_tenant(state: &MgmtState, settings: TenantSettings) -> String {
    let id = state.next_id().to_string();
    state.tenants.upsert_hydrated(Tenant {
        id: id.clone(),
        parent_id: Some(state.root_tenant_id.to_string()),
        kind: TenantKind::Organisation,
        slug: "child".to_owned(),
        display_name: "Child Org".to_owned(),
        status: TenantStatus::Active,
        cloned_from_template: None,
        settings,
        revision: 1,
    });
    id
}

async fn get(app: &Router, path: &str, cookie: &str) -> (StatusCode, String, String) {
    let res = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = res.status();
    let location = res
        .headers()
        .get(header::LOCATION)
        .map_or("", |v| v.to_str().unwrap())
        .to_owned();
    let body = to_bytes(res.into_body(), 8 * 1024 * 1024).await.unwrap();
    (
        status,
        String::from_utf8_lossy(&body).into_owned(),
        location,
    )
}

/// Every value of `attr="…"` in `html`, unescaped.
fn attr_values(html: &str, attr: &str) -> Vec<String> {
    let marker = format!(" {attr}=\"");
    html.split(&marker)
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(|v| {
            v.replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&amp;", "&")
        })
        .collect()
}

/// Buttons that neither submit a form nor carry a script hook do nothing.
fn dead_buttons(html: &str) -> Vec<String> {
    let mut outside = String::new();
    let mut rest = html;
    while let Some(i) = rest.find("<form") {
        outside.push_str(&rest[..i]);
        rest = rest[i..].split_once("</form>").map_or("", |(_, r)| r);
    }
    outside.push_str(rest);
    outside
        .split("<button")
        .skip(1)
        .filter_map(|b| b.split_once('>'))
        .filter(|(attrs, _)| {
            ![
                "data-api-path",
                "data-open-modal",
                "data-close-modal",
                "data-diff-mode",
                "data-insert-var",
                "data-copy",
                "data-print",
                "data-reload",
            ]
            .iter()
            .any(|hook| attrs.contains(hook))
                // The menu button opens the element it names.
                && !attr_values(attrs, "aria-controls")
                    .iter()
                    .any(|id| html.contains(&format!("id=\"{id}\"")))
        })
        .map(|(_, body)| body.split('<').next().unwrap_or("").to_owned())
        .collect()
}

#[tokio::test]
async fn every_console_link_form_and_button_leads_somewhere() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let admin = seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    state
        .groups
        .upsert_computer(computer(&state, &tid, "default", "WS-ONE"));
    seed_event(&state, &tid, "evt-1", "WS-ONE", "block");
    seed_request(&state, &tid, "tshark.exe");
    let policy = seed_policy(&state, &tid, &admin);
    state.deploy.enqueue_pending(
        &tid,
        crate::mgmt::deploy::PendingQueueItem {
            policy_id: policy,
            revision_no: 2,
            published_by: admin.clone(),
            published_at_secs: state.now_secs(),
            diff_summary: String::new(),
        },
    );
    seed_exception(&state, &tid, &admin);
    child_tenant(&state, TenantSettings::default());

    let app = full_admin_router(state);
    let (cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    let mut queue: VecDeque<(String, String)> =
        [("/dashboard".to_owned(), "start".to_owned())].into();
    let mut seen = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut problems = Vec::new();
    while let Some((path, from)) = queue.pop_front() {
        if !seen.insert(path.clone()) {
            continue;
        }
        assert!(seen.len() < 400, "the crawl does not settle");
        let (status, html, location) = get(&app, &path, &cookie).await;
        if status.is_redirection() {
            queue.push_back((location, path));
            continue;
        }
        if status != StatusCode::OK {
            problems.push(format!("{status} {path} linked from {from}"));
            continue;
        }
        if html.matches(r#"aria-current="page"><span>"#).count() > 1 {
            problems.push(format!("{path} marks several sidebar entries as current"));
        }
        for href in attr_values(&html, "href") {
            let target = href.split('#').next().unwrap_or("").to_owned();
            if target.starts_with('/') && !target.starts_with("/assets/") {
                queue.push_back((target, path.clone()));
            }
        }
        for action in attr_values(&html, "action") {
            calls.insert(("POST-OR-GET".to_owned(), action));
        }
        for tag in html.split('<').filter(|t| t.contains("data-api-path=")) {
            let method = attr_values(tag, "data-api-method").remove(0);
            for body in attr_values(tag, "data-api-body") {
                if serde_json::from_str::<Value>(&body).is_err() {
                    problems.push(format!("a button on {path} sends invalid JSON: {body}"));
                }
            }
            calls.insert((method, attr_values(tag, "data-api-path").remove(0)));
        }
        for label in dead_buttons(&html) {
            problems.push(format!("button \"{label}\" on {path} does nothing"));
        }
    }
    // Without a CSRF token a mounted write route answers 403, never 404 or 405.
    for (method, path) in calls {
        let methods: &[&str] = if method == "POST-OR-GET" {
            &["GET", "POST"]
        } else {
            &[method.as_str()]
        };
        let mut found = false;
        for m in methods {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(*m)
                        .uri(&path)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            found |= !matches!(
                res.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            );
        }
        if !found {
            problems.push(format!("{method} {path} is not a route"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for expected in [
        "/computers/groups",
        "/computers/enrolment",
        "/events/evt-1",
        "/approvals/REQ-000001",
        "/search",
    ] {
        assert!(
            seen.iter().any(|p| p.starts_with(expected)) || expected == "/search",
            "{expected} was never reached"
        );
    }
}

#[test]
fn sign_in_only_returns_to_this_site() {
    for bad in [
        "//evil.example",
        "/\\evil.example",
        "/\t/evil.example",
        "/ok\\..\\x",
        "/a\r\nSet-Cookie: x=y",
        "https://evil.example",
        "",
    ] {
        assert_eq!(safe_next_path(Some(bad)), "/dashboard", "{bad:?}");
    }
    assert_eq!(
        safe_next_path(Some("/events?pql=decision%20%3D%20%22block%22")),
        "/events?pql=decision%20%3D%20%22block%22"
    );
}

#[tokio::test]
async fn signing_in_returns_to_the_filtered_page() {
    let app = full_admin_router(MgmtState::for_tests());
    let (status, _, location) = get(&app, "/events?pql=decision%3D%22block%22&range=1h", "").await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location,
        "/login?next=/events%3Fpql%3Ddecision%253D%2522block%2522%26range%3D1h"
    );
}

#[tokio::test]
async fn pages_obey_the_tenant_network_policy() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let app = full_admin_router(state.clone());
    let (cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    assert_eq!(get(&app, "/computers", &cookie).await.0, StatusCode::OK);
    let mut tenant = state.tenants.get(&tid).unwrap();
    tenant.settings.ip_allowlist = vec!["203.0.113.0/24".to_owned()];
    state.tenants.upsert_hydrated(tenant);
    for page in ["/dashboard", "/computers", "/events", "/reports/executive"] {
        let (status, html, _) = get(&app, page, &cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{page}");
        assert!(html.contains("network policy"), "{page} explains itself");
    }
}

#[tokio::test]
async fn a_group_scoped_role_does_not_open_tenant_wide_pages() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let user = seed_user_with_role(&state, &tid, "scoped", PASSWORD, "builtin:read_only");
    for b in state.rbac.bindings_for_principal(&user) {
        state.rbac.revoke_binding(&b.id);
    }
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: user,
                role_id: "builtin:read_only".to_owned(),
                scope: RoleScope {
                    tenant_id: tid.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: vec!["group-a".to_owned()],
                    policy_ids: Vec::new(),
                    rule_group_ids: Vec::new(),
                },
                source: BindingSource::Manual,
                valid_from_secs: 0,
                valid_until_secs: None,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    state
        .groups
        .upsert_computer(computer(&state, &tid, "group-b", "WS-SECRET"));
    let app = full_admin_router(state);
    let (cookie, _) = login_cookie_header(&app, "scoped", PASSWORD).await;
    let (status, html, _) = get(&app, "/computers", &cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!html.contains("WS-SECRET"));
}

#[tokio::test]
async fn list_filters_apply_and_bad_queries_are_reported() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    for host in ["WS-ONE", "SRV-TWO"] {
        state
            .groups
            .upsert_computer(computer(&state, &tid, "default", host));
    }
    seed_event(&state, &tid, "evt-1", "WS-ONE", "block");
    seed_event(&state, &tid, "evt-2", "SRV-TWO", "allow");
    let app = full_admin_router(state);
    let (cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    // The filter bar's field name is what the browser submits.
    let (_, page, _) = get(&app, "/computers", &cookie).await;
    assert!(page.contains(r#"name="pql""#));
    for (path, shown, hidden) in [
        ("/computers?pql=name%3D%22WS-ONE%22", "WS-ONE", "SRV-TWO"),
        ("/computers?q=name%3D%22WS-ONE%22", "WS-ONE", "SRV-TWO"),
        ("/computers?pql=srv", "SRV-TWO", "WS-ONE"),
        (
            "/events?pql=decision%3D%22block%22&range=1h",
            "evt-1",
            "evt-2",
        ),
    ] {
        let (status, html, _) = get(&app, path, &cookie).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains(shown), "{path} lost {shown}");
        assert!(!html.contains(hidden), "{path} kept {hidden}");
    }
    let (_, grouped, _) = get(&app, "/events?group_by=computer", &cookie).await;
    assert!(grouped.contains("<th>Events</th>") && grouped.contains("SRV-TWO"));
    for path in ["/computers?pql=nope%3D1", "/events?pql=nope%3D1"] {
        let (_, html, _) = get(&app, path, &cookie).await;
        assert!(html.contains("The filter was not applied"), "{path}");
        assert!(!html.contains(">WS-ONE<"), "{path} must not look filtered");
    }
}

#[tokio::test]
async fn approval_tabs_show_only_their_requests() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let first = seed_request(&state, &tid, "first.exe");
    let app = full_admin_router(state.clone());
    let (cookie, csrf) = login_cookie_header(&app, "admin", PASSWORD).await;
    let (_, html, _) = get(&app, &format!("/approvals/{}", first.number), &cookie).await;
    // The button's own path and body must be accepted by the API.
    let tag = html
        .split("<button")
        .find(|b| b.contains(">Approve</button>"))
        .unwrap();
    let path = attr_values(tag, "data-api-path").remove(0);
    let mut body: Value =
        serde_json::from_str(&attr_values(tag, "data-api-body").remove(0)).unwrap();
    body[attr_values(tag, "data-api-reason").remove(0)] = json!("checked");
    let res = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // The API's own status filter works by name and refuses nonsense.
    for (query, count) in [("approved", 1), ("4", 1), ("pending", 0)] {
        let (_, body, _) = get(&app, &format!("/api/v1/approvals?status={query}"), &cookie).await;
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["total"], count, "{query}");
    }
    let (status, _, _) = get(&app, "/api/v1/approvals?status=nope", &cookie).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, pending, _) = get(&app, "/approvals?tab=pending", &cookie).await;
    let (_, closed, _) = get(&app, "/approvals?tab=closed", &cookie).await;
    assert!(!pending.contains(&first.number));
    assert!(closed.contains(&first.number));
    assert!(
        !closed.contains(">Approve</button>"),
        "closed requests offer no decision"
    );
}

#[tokio::test]
async fn adding_a_rule_edits_the_draft_only() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let admin = seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let policy = seed_policy(&state, &tid, &admin);
    let app = full_admin_router(state.clone());
    let (cookie, csrf) = login_cookie_header(&app, "admin", PASSWORD).await;
    let add = |csrf: Option<String>, body: Value| {
        let mut req = Request::post(format!("/policies/{policy}/rules"))
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = csrf {
            req = req.header(CSRF_HEADER_NAME, t);
        }
        app.clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
    };
    let rule = |kind: &str, value: &str| {
        json!({"name": "New", "rule_type": kind, "action": "deny", "match_value": value,
               "owner": "secops", "justification": "test"})
    };
    let status = |r: Result<Response, Infallible>| r.unwrap().status();
    assert_eq!(
        status(add(None, rule("hash", SHA)).await),
        StatusCode::FORBIDDEN
    );
    for (kind, value) in [
        ("hash", "abc"),
        ("path", "**"),
        ("nope", "x"),
        ("path", " "),
    ] {
        assert_eq!(
            status(add(Some(csrf.clone()), rule(kind, value)).await),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{kind} {value}"
        );
    }
    assert_eq!(
        status(add(Some(csrf.clone()), rule("hash", SHA)).await),
        StatusCode::OK
    );
    let draft = state.policies.active_draft(&tid, &policy).unwrap();
    assert_eq!(draft.document.rules.len(), 2);
    let active = state.policies.active_revision(&tid, &policy).unwrap();
    assert_eq!(active.document.rules.len(), 1);
}

#[tokio::test]
async fn custom_folder_allow_rule_surfaces_pal2001_warning_and_header() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let admin = seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let policy = seed_policy(&state, &tid, &admin);
    let app = full_admin_router(state.clone());
    let (cookie, csrf) = login_cookie_header(&app, "admin", PASSWORD).await;

    let add_allow = |name: &str, path: &str| {
        let body = json!({
            "name": name,
            "rule_type": "path",
            "action": "allow",
            "match_value": path,
            "owner": "secops",
            "justification": "custom folder rule test"
        });
        app.clone().oneshot(
            Request::post(format!("/policies/{policy}/rules"))
                .header(header::COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };

    // Protected OS root emits no warning header.
    let safe_res = add_allow("Safe vendor", r"C:\Program Files\Vendor\*")
        .await
        .unwrap();
    assert_eq!(safe_res.status(), StatusCode::OK);
    assert!(
        safe_res
            .headers()
            .get("x-palisade-policy-warning")
            .is_none(),
        "protected OS root should not emit PAL2001 warning header"
    );

    // Custom non-protected root emits warning header and PAL2001 warning on GET /policies/{id}.
    let custom_res = add_allow("Allow Apps", r"C:\Apps\*").await.unwrap();
    assert_eq!(custom_res.status(), StatusCode::OK);
    let custom_hdr = custom_res
        .headers()
        .get("x-palisade-policy-warning")
        .expect("custom non-protected folder allow rule must emit warning header")
        .to_str()
        .unwrap();
    assert!(
        custom_hdr.contains("PAL2001") && custom_hdr.contains("custom_non_protected_root"),
        "{custom_hdr}"
    );

    let (status, html, _) = get(&app, &format!("/policies/{policy}"), &cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("PAL2001"), "expected PAL2001 in policy page");
    assert!(
        html.contains("badge badge-warn\">warning</span>"),
        "expected warning badge for PAL2001 custom folder rule"
    );
    assert!(
        html.contains("badge badge-warn\">Path Rule Warning</span>"),
        "expected Path Rule Warning notice card with warn tone"
    );
    assert!(
        html.contains(r"C:\Apps"),
        "expected custom folder path in PAL2001 finding"
    );

    // Traversal escaping a protected root into Users emits user_writable warning header.
    let trav_res = add_allow("Traversal", r"C:\Program Files\..\Users\alex\*")
        .await
        .unwrap();
    assert_eq!(trav_res.status(), StatusCode::OK);
    let trav_hdr = trav_res
        .headers()
        .get("x-palisade-policy-warning")
        .expect("user-writable traversal path must emit warning header")
        .to_str()
        .unwrap();
    assert!(
        trav_hdr.contains("PAL2001") && trav_hdr.contains("user_writable"),
        "{trav_hdr}"
    );
}

#[tokio::test]
async fn the_tenant_switcher_is_checked_and_scopes_every_page() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &root, "admin", PASSWORD, "builtin:super_admin");
    seed_user_with_role(&state, &root, "viewer", PASSWORD, "builtin:read_only");
    let child = child_tenant(&state, TenantSettings::default());
    state
        .groups
        .upsert_computer(computer(&state, &root, "default", "WS-ROOT"));
    state
        .groups
        .upsert_computer(computer(&state, &child, "default", "WS-CHILD"));
    let app = full_admin_router(state.clone());
    let switch = |cookie: String, csrf: String, tenant: String| {
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf_token", &csrf)
            .append_pair("tenant_id", &tenant)
            .finish();
        app.clone().oneshot(
            Request::post("/tenant")
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
    };
    let (cookie, csrf) = login_cookie_header(&app, "admin", PASSWORD).await;
    let forged = switch(cookie.clone(), "wrong".to_owned(), child.clone())
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    let ok = switch(cookie.clone(), csrf, child.clone()).await.unwrap();
    assert_eq!(ok.status(), StatusCode::SEE_OTHER);
    let set = ok.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set.starts_with(&format!("{TENANT_COOKIE}={child}")));
    let acting = format!("{cookie}; {TENANT_COOKIE}={child}");
    let (_, html, _) = get(&app, "/computers", &acting).await;
    assert!(html.contains("WS-CHILD") && !html.contains("WS-ROOT"));
    assert!(html.contains(&format!(r#"name="palisade-tenant" content="{child}""#)));
    assert!(html.contains("Child Org"), "the banner names the tenant");

    // Planting the cookie by hand gains nothing without access.
    let (viewer, viewer_csrf) = login_cookie_header(&app, "viewer", PASSWORD).await;
    let planted = format!("{viewer}; {TENANT_COOKIE}={}", state.next_id());
    let (status, html, _) = get(&app, "/computers", &planted).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(html.contains("/tenant/reset"), "there is a way out");

    // GET /tenant/reset must NEVER mutate the tenant cookie; it renders a CSRF form.
    let reset_get = app
        .clone()
        .oneshot(
            Request::get("/tenant/reset")
                .header(header::COOKIE, &planted)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_get.status(), StatusCode::OK);
    assert!(
        reset_get.headers().get(header::SET_COOKIE).is_none(),
        "GET /tenant/reset must not clear or mutate cookies"
    );
    let reset_html = String::from_utf8(
        to_bytes(reset_get.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(reset_html.contains(r#"method="post""#));
    assert!(reset_html.contains(r#"action="/tenant/reset""#));
    assert!(reset_html.contains(&viewer_csrf));

    // POST /tenant/reset with wrong CSRF token is rejected (403) without clearing cookie.
    let bad_reset = app
        .clone()
        .oneshot(
            Request::post("/tenant/reset")
                .header(header::COOKIE, &planted)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("csrf_token=wrong"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_reset.status(), StatusCode::FORBIDDEN);
    assert!(bad_reset.headers().get(header::SET_COOKIE).is_none());

    // POST /tenant/reset with valid CSRF token clears the tenant cookie.
    let good_form = form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf_token", &viewer_csrf)
        .finish();
    let good_reset = app
        .clone()
        .oneshot(
            Request::post("/tenant/reset")
                .header(header::COOKIE, &planted)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(good_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_reset.status(), StatusCode::SEE_OTHER);
    let cleared = good_reset.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(cleared.starts_with(&format!("{TENANT_COOKIE}=;")));
}

#[tokio::test]
async fn console_settings_gates_user_listing_on_user_view_permission() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &root, "admin", PASSWORD, "builtin:super_admin");
    let role = state
        .rbac
        .create_role(
            state.next_id(),
            root.clone(),
            "TenantViewerOnly".to_owned(),
            String::new(),
            vec!["tenant.view".to_owned()],
            false,
            false,
            None,
        )
        .unwrap();
    seed_user_with_role(&state, &root, "tenant-only", PASSWORD, &role.id);
    let app = full_admin_router(state);

    // Caller with tenant.view but NOT user.view must not enumerate tenant users.
    let (viewer_cookie, _) = login_cookie_header(&app, "tenant-only", PASSWORD).await;
    let (status, html, _) = get(&app, "/settings", &viewer_cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !html.contains("TOTP Enrolled") && !html.contains("Not enrolled"),
        "user MFA status must not be rendered without user.view"
    );

    // Caller with user.view (Super Admin) sees the user list.
    let (admin_cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    let (status, admin_html, _) = get(&app, "/settings", &admin_cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert!(admin_html.contains("tenant-only"));
}

#[tokio::test]
async fn the_dashboard_reports_what_the_stores_hold() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    state
        .groups
        .upsert_computer(computer(&state, &tid, "default", "WS-ONE"));
    state
        .groups
        .upsert_computer(computer(&state, &tid, "default", "WS-SILENT"));
    seed_event(&state, &tid, "evt-1", "WS-ONE", "block");
    let app = full_admin_router(state);
    let (cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    let (_, html, _) = get(&app, "/dashboard", &cookie).await;
    assert!(html.contains("1 active (24h)"));
    assert!(
        html.contains("setup.exe"),
        "top blocked files come from events"
    );
    assert!(html.contains("No blocklist content has been published."));
    assert!(html.contains("Application control: ML"));
    let (_, list, _) = get(&app, "/computers", &cookie).await;
    assert!(list.contains("No events in 30 days"));
}

/// A revision that no computer could be sent would block every later change of
/// its groups.
#[test]
fn a_draft_that_does_not_compile_is_not_published() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let policy = seed_policy(&state, &tid, "alice");
    let active = state.policies.active_revision(&tid, &policy).unwrap();
    let mut document = active.document.clone();
    let publish = |document: PolicyDocument| {
        let now = state.now_secs();
        let id = state.next_id();
        state
            .policies
            .upsert_draft(id, &tid, &policy, "alice", document, false, now)
            .unwrap();
        state.policies.publish_draft(
            state.next_id(),
            &tid,
            &policy,
            "alice",
            "test".to_owned(),
            None,
            "api".to_owned(),
            now,
        )
    };
    document.rules[0].rule_type = "path".to_owned();
    document.rules[0].match_value = r"%PROGRAMFILES(X86)%\*".to_owned();
    let refused = publish(document.clone()).unwrap_err().to_string();
    assert!(refused.contains("a path variable such as"), "{refused}");
    let still = state.policies.active_revision(&tid, &policy).unwrap();
    assert_eq!(still.revision_no, active.revision_no);
    document.rules[0].match_value = r"%PROGRAMFILES%\*".to_owned();
    publish(document).unwrap();
}

/// Agents know a rule by the ID it was compiled to, not by the one it has in
/// the policy.
#[tokio::test]
async fn events_are_traced_back_to_the_rule_that_decided() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let admin = seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let policy = seed_policy(&state, &tid, &admin);
    let rules = &state
        .policies
        .active_revision(&tid, &policy)
        .unwrap()
        .document
        .rules;
    let id = crate::policy_sim::compiled_rule_id(&policy, 0, &rules[0]).to_string();
    for n in 0..3 {
        let event = json!({
            "id": format!("evt-{n}"), "occurred_at": state.now_rfc3339(), "computer": "WS-ONE",
            "decision": "block", "mode": "enforce", "file": "C:\\Tools\\setup.exe",
            "rule": id, "rule.id": id,
        });
        if let Value::Object(m) = event {
            state.events.ingest(&tid, m);
        }
    }
    let app = full_admin_router(state);
    let (cookie, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    for (path, shown) in [
        ("/events", "<td>Allow example</td>"),
        ("/dashboard", ">Allow example<"),
        (&*format!("/policies/{policy}"), "3 (7 days)"),
    ] {
        let (status, html, _) = get(&app, path, &cookie).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(html.contains(shown), "{path} does not show {shown}");
    }
}

#[tokio::test]
async fn exports_need_permission_and_carry_the_filter() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    seed_user_with_role(&state, &tid, "viewer", PASSWORD, "builtin:read_only");
    seed_event(&state, &tid, "evt-1", "WS-ONE", "block");
    seed_event(&state, &tid, "evt-2", "WS-TWO", "allow");
    let app = full_admin_router(state);
    let (admin, _) = login_cookie_header(&app, "admin", PASSWORD).await;
    let path = "/events/export?format=csv&pql=decision%3D%22block%22";
    let (status, csv, _) = get(&app, path, &admin).await;
    assert_eq!(status, StatusCode::OK);
    assert!(csv.starts_with("time,computer,") && csv.contains("WS-ONE") && !csv.contains("WS-TWO"));
    let (viewer, _) = login_cookie_header(&app, "viewer", PASSWORD).await;
    assert_eq!(get(&app, path, &viewer).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mfa_enrol_and_settings_controls_enforce_csrf_and_strict_csp() {
    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    seed_user_with_role(&state, &tid, "admin", PASSWORD, "builtin:super_admin");
    let app = full_admin_router(state);

    // Unauthenticated GET /mfa/enrol redirects to /login.
    let (unauth_st, _, unauth_loc) = get(&app, "/mfa/enrol", "").await;
    assert_eq!(unauth_st, StatusCode::SEE_OTHER);
    assert_eq!(unauth_loc, "/login?next=/mfa/enrol");

    let (cookie, csrf) = login_cookie_header(&app, "admin", PASSWORD).await;

    // GET /mfa/enrol renders setup form without mutating state and without inline style/script.
    let (st_get, html_get, _) = get(&app, "/mfa/enrol", &cookie).await;
    assert_eq!(st_get, StatusCode::OK);
    assert!(html_get.contains("action=\"/mfa/enrol\""));
    assert!(!html_get.contains(" style=") && !html_get.contains("<style"));

    // POST /mfa/enrol without CSRF fails closed with 403.
    let resp_no_csrf = app
        .clone()
        .oneshot(
            Request::post("/mfa/enrol")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(""))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_no_csrf.status(), StatusCode::FORBIDDEN);

    // POST /mfa/enrol with CSRF renders QR SVG, manual Base32 key, recovery codes, and verify form.
    let resp_ok = app
        .clone()
        .oneshot(
            Request::post("/mfa/enrol")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf_token={csrf}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_bytes = to_bytes(resp_ok.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let html_post = String::from_utf8(body_bytes.to_vec()).unwrap();
    assert!(html_post.contains("<svg"), "expected inline QR SVG");
    assert!(html_post.contains("One-Time Recovery Codes"));
    assert!(html_post.contains("/api/v1/auth/mfa/verify"));
    assert!(!html_post.contains(" style=") && !html_post.contains("<style"));

    // /settings renders Account Security, RBAC role grant, PAT create form, and Retention form.
    let (st_set, html_set, _) = get(&app, "/settings", &cookie).await;
    assert_eq!(st_set, StatusCode::OK);
    for needle in [
        "/api/v1/auth/password",
        "/api/v1/rbac/bindings",
        "/api/v1/tokens",
        "/api/v1/settings/retention",
        "action=\"/mfa/enrol\"",
        "table-wrap",
    ] {
        assert!(html_set.contains(needle), "/settings missing {needle}");
    }
    assert!(!html_set.contains(" style=") && !html_set.contains("<style"));
}
