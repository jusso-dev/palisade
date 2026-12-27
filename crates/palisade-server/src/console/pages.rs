//! Console pages beyond the main lists: details, groups, deployments, saved
//! searches, admin audit, exports, global search and the tenant switcher.
//! Every page reads the live management stores and says so when the server
//! holds no data, instead of showing a placeholder value.

use std::collections::{BTreeMap, BTreeSet};

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use palisade_console::html::{el, url_encode};
use palisade_console::pages::approvals::ApprovalsSection;
use palisade_console::pages::computers::{
    AssignmentRuleRow, ComputerDetailTab, ComputerDetailView, DeviceFacts, EffectiveRuleEntry,
    EnrolmentCodeRow, EnrolmentView, GroupDetailView, GroupPolicyRow, GroupTreeNode,
    render_computer_detail_page, render_enrolment_page, render_group_detail_page,
    render_groups_and_assignment_page,
};
use palisade_console::pages::events::{
    AdminAuditRow, EventDetailView, SavedSearchRow, render_admin_audit_page,
    render_event_detail_page, render_saved_searches_page,
};
use palisade_console::pages::files::{
    ApplicationRow, FileDetailView, FileRow, PublisherRow, SignerChainCert,
    render_file_detail_page, render_publishers_and_apps_page,
};
use palisade_console::pages::policies::{
    DeploymentRow, FeedSection, PendingDeployRow, PolicyDiffItem, PolicyEditorView,
    PolicyRevisionEntry, PolicyRuleRow, RuleGroupRow, render_deployments_and_feeds_page,
    render_policy_editor_page,
};
use palisade_console::pages::search::{SearchHit, render_catalogue_page, render_search_page};
use palisade_console::shell::{Breadcrumb, render_app_shell};
use palisade_policy::model::Timestamp as PolicyTimestamp;
use palisade_policy::static_lint::{
    FolderAllowRisk, LintConfig, LintContext, classify_folder_allow_risk, lint_policy,
};
use palisade_proto::events::TenantId;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    approvals_page, build_console_context, computer_row, event_row, html_response,
    parse_form_fields, policy_row, reports, require_console_page, tenant_cookie, unix_rfc3339,
};
use crate::api_catalogue::TrustState;
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    AuditCategory, AuditEntry, AuditOutcome, AuditSeverity, ChainVerification, pg_list_audit,
};
use crate::mgmt::auth::{CSRF_HEADER_NAME, Principal};
use crate::mgmt::deploy::{DeploymentState, PolicyDeployment, RingState};
use crate::mgmt::groups::{ComputerGroup, EnforcementMode};
use crate::mgmt::policy_lifecycle::{PolicyRule, RuleGroup};
use crate::mgmt::pql::{self, PqlDomain, StatsBucket};
use crate::mgmt::rbac::{PermSet, ResourceRef};
use crate::mgmt::routes::{
    RouteAccess, audit_action, authenticate_request_context, authorize_object_request,
    authorize_request, decode_json_body, next_id_or_500, parse_query_map, policies_save_draft,
    problem_resp, verify_audit_chain,
};

/// Most rows any one list page renders.
const MAX_LIST_ROWS: usize = 500;
/// Most rows one export returns.
const MAX_EXPORT_ROWS: usize = 50_000;

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

/// The audit chain's verdict, at most a minute old. Checking rehashes every
/// entry, too much work for each page load; the API and the `audit_verify`
/// job always check afresh. A chain that cannot be read is not "verified".
pub(super) async fn chain_status(state: &MgmtState, tid: &str) -> ChainVerification {
    let now = state.now_secs();
    if let Some(v) = state.audit.recent_verification(tid, now, 60) {
        return v;
    }
    let verdict = verify_audit_chain(state, tid)
        .await
        .unwrap_or_else(|e| ChainVerification {
            tenant_id: tid.to_owned(),
            valid: false,
            checked_count: 0,
            latest_seq: 0,
            latest_hash: None,
            first_broken_seq: None,
            error: Some(format!("the audit chain could not be read: {e}")),
        });
    state.audit.remember_verification(now, &verdict);
    verdict
}

/// Up to the latest 10,000 audit entries, from the database when there is
/// one: this process's memory only holds what it wrote since it started.
async fn recent_audit(
    state: &MgmtState,
    tid: &str,
    latest_seq: i64,
) -> Result<Vec<AuditEntry>, String> {
    // Room for entries written since `latest_seq` was read.
    let after = Some(latest_seq.saturating_sub(9_000).max(0));
    match (&state.database, tid.parse()) {
        (Some(db), Ok(tenant)) => pg_list_audit(db, tenant, after, 10_000)
            .await
            .map_err(|e| e.to_string()),
        _ => Ok(state.audit.list(tid, after, 10_000)),
    }
}

fn not_found(state: &MgmtState, headers: &HeaderMap, what: &str) -> Response {
    super::console_error(
        state,
        headers,
        StatusCode::NOT_FOUND,
        "Not found",
        &format!("That {what} does not exist, or belongs to another tenant."),
    )
}

// ============================================================================
// Filtering
// ============================================================================

/// The filter text of a list page. `pql` is the filter bar; `q` is accepted
/// for links written before it existed.
pub(super) fn filter_text(q: &BTreeMap<String, String>) -> String {
    q.get("pql")
        .or_else(|| q.get("q"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Keeps the items a filter matches. Text with no query operators is matched
/// as a case-insensitive substring; anything else must be valid PQL, and the
/// error is returned with no items, so a typo never looks like "all clear".
pub(super) fn filter_items<T>(
    domain: PqlDomain,
    query: &str,
    perms: &PermSet,
    now_secs: i64,
    items: Vec<T>,
    record: impl Fn(&T) -> Map<String, Value>,
) -> (Vec<T>, Option<String>) {
    if query.is_empty() {
        return (items, None);
    }
    match pql::parse_and_validate(query, domain, perms) {
        Ok(parsed) if !parsed.pipes.is_empty() => (
            Vec::new(),
            Some("`|` stages only work on the Events page".to_owned()),
        ),
        Ok(parsed) => {
            let kept = items
                .into_iter()
                .filter(|item| {
                    parsed
                        .filter
                        .as_ref()
                        .is_none_or(|expr| pql::eval_expr(expr, &record(item), now_secs))
                })
                .collect();
            (kept, None)
        }
        Err(_) if !query.contains(['=', '<', '>', '!', '(', ')', '"', '|', '~']) => {
            let needle = query.to_ascii_lowercase();
            let kept = items
                .into_iter()
                .filter(|item| {
                    record(item).values().any(|v| match v {
                        Value::String(s) => s.to_ascii_lowercase().contains(&needle),
                        Value::Array(a) => a
                            .iter()
                            .filter_map(Value::as_str)
                            .any(|s| s.to_ascii_lowercase().contains(&needle)),
                        _ => false,
                    })
                })
                .collect();
            (kept, None)
        }
        Err(e) => (Vec::new(), Some(e.to_string())),
    }
}

/// Splits a PQL query at its first `|` outside a quoted string.
fn split_pipes(query: &str) -> (&str, &str) {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in query.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (quote, c) {
            (Some(_), '\\') => escaped = true,
            (Some(q), _) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '|') => return (query[..i].trim(), query[i..].trim()),
            _ => {}
        }
    }
    (query.trim(), "")
}

/// Without a filter, the ends of processes only repeat their starts.
const ENDS_LEFT_OUT: &str = r#"NOT event_type = "process.exited""#;

/// Combines the filter bar's query, time range and grouping. A time predicate
/// or `|` stage typed by the operator wins over the drop-downs.
pub(super) fn compose_event_query(
    query: &str,
    range: &str,
    group_by: &str,
    perms: &PermSet,
) -> String {
    let (filter, pipes) = split_pipes(query);
    let typed_time = !filter.is_empty()
        && pql::parse_and_validate(filter, PqlDomain::Event, perms)
            .is_ok_and(|p| !p.default_time_bound_applied);
    let mut out = if typed_time {
        filter.to_owned()
    } else if filter.is_empty() {
        format!("time >= -{range} AND {ENDS_LEFT_OUT}")
    } else {
        format!("time >= -{range} AND ({filter})")
    };
    if !pipes.is_empty() {
        out.push(' ');
        out.push_str(pipes);
    } else if let Some(field) = match group_by {
        "file" => Some("file.name"),
        "rule" => Some("rule.id"),
        "computer" => Some("computer"),
        _ => None,
    } {
        out.push_str(" | stats count by ");
        out.push_str(field);
    }
    out
}

/// Grouped counts in the shape the Events page renders.
pub(super) fn stats_rows(field: String, buckets: Vec<StatsBucket>) -> (String, Vec<(String, u64)>) {
    (
        field,
        buckets.into_iter().map(|b| (b.key, b.count)).collect(),
    )
}

// ============================================================================
// Tenant switcher & live badges
// ============================================================================

/// `POST /tenant`: changes the tenant the console acts on. The target is
/// checked by the same code as the API's `Palisade-Tenant` header, and again
/// on every later request.
pub(super) async fn console_tenant_post(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = parse_form_fields(&body);
    let mut scoped = headers.clone();
    scoped.remove("palisade-tenant");
    scoped.remove("x-palisade-tenant");
    if let Some(v) = form
        .get("csrf_token")
        .and_then(|t| HeaderValue::from_str(t).ok())
    {
        scoped.insert(CSRF_HEADER_NAME, v);
    }
    let requested = form.get("tenant_id").map_or("", |s| s.trim());
    if !requested.is_empty() {
        let Ok(v) = HeaderValue::from_str(requested) else {
            return not_found(&state, &headers, "tenant");
        };
        scoped.insert("palisade-tenant", v);
    }
    let ctx = match authenticate_request_context(&state, &scoped, &Method::POST) {
        Ok(c) => c,
        Err(r) => return super::console_denied(&state, &headers, "/dashboard", None, *r),
    };
    let principal = ctx.principal;
    let switched = principal.acting_tenant != principal.home_tenant;
    audit_action(
        &state,
        &principal,
        &headers,
        "console.tenant_switched",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "tenant",
        &principal.acting_tenant,
        &principal.acting_tenant,
        None,
        None,
        None,
        None,
    )
    .await;
    let cookie = tenant_cookie(switched.then_some(principal.acting_tenant.as_str()));
    ([(header::SET_COOKIE, cookie)], Redirect::to("/dashboard")).into_response()
}

/// `GET /tenant/reset`: renders a CSRF-protected confirmation form to clear the
/// tenant selection cookie without mutating cookies on `GET`.
pub(super) async fn console_tenant_reset_get(
    State(state): State<MgmtState>,
    headers: HeaderMap,
) -> Response {
    // Authenticate against the caller's home tenant (without `with_selected_tenant`)
    // so an operator whose selected tenant was revoked can still render this form.
    let Some(principal) = super::try_authenticate_console(&state, &headers) else {
        return Redirect::to("/login?next=/tenant/reset").into_response();
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/tenant/reset",
        vec![Breadcrumb::current("Reset tenant")],
        BTreeMap::new(),
    );
    let body = el("section")
        .class("card")
        .child(el("h1").text("Return to your home tenant").build())
        .child(
            el("p")
                .text(
                    "Confirm to clear your active tenant selection and return to your home tenant.",
                )
                .build(),
        )
        .child(
            el("form")
                .attr("method", "post")
                .attr("action", "/tenant/reset")
                .child(
                    el("input")
                        .attr("type", "hidden")
                        .attr("name", "csrf_token")
                        .attr("value", &ctx.csrf_token)
                        .build(),
                )
                .child(
                    el("button")
                        .class("btn btn-primary")
                        .attr("type", "submit")
                        .text("Return to my tenant")
                        .build(),
                )
                .build(),
        )
        .build();
    html_response(
        StatusCode::OK,
        render_app_shell(&ctx, "Reset tenant selection", body),
    )
}

/// `POST /tenant/reset`: verifies session and CSRF token, then drops the tenant
/// selection cookie so an operator returns to their home tenant.
pub(super) async fn console_tenant_reset_post(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = parse_form_fields(&body);
    let mut scoped = headers.clone();
    scoped.remove("palisade-tenant");
    scoped.remove("x-palisade-tenant");
    if let Some(v) = form
        .get("csrf_token")
        .and_then(|t| HeaderValue::from_str(t).ok())
    {
        scoped.insert(CSRF_HEADER_NAME, v);
    }
    let ctx = match authenticate_request_context(&state, &scoped, &Method::POST) {
        Ok(c) => c,
        Err(r) => return super::console_denied(&state, &headers, "/dashboard", None, *r),
    };
    let principal = ctx.principal;
    audit_action(
        &state,
        &principal,
        &headers,
        "console.tenant_reset",
        AuditCategory::Auth,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "tenant",
        &principal.home_tenant,
        &principal.home_tenant,
        None,
        None,
        None,
        None,
    )
    .await;
    (
        [(header::SET_COOKIE, tenant_cookie(None))],
        Redirect::to("/dashboard"),
    )
        .into_response()
}

/// `GET /live/summary`: the counts behind the live badges.
pub(super) async fn console_live_summary(
    State(state): State<MgmtState>,
    headers: HeaderMap,
) -> Response {
    let scoped = super::with_selected_tenant(&headers);
    let principal =
        match authorize_request(&state, &scoped, &Method::GET, perm("tenant.view"), None).await {
            Ok(p) => p,
            Err(r) => return *r,
        };
    let tid = &principal.acting_tenant;
    let mut out = Map::new();
    if principal.permissions.contains("approval.view") {
        out.insert(
            "pending_approvals".to_owned(),
            json!(state.approvals.count_open(tid)),
        );
    }
    if principal.permissions.contains("deploy.view") {
        out.insert(
            "pending_deploys".to_owned(),
            json!(state.deploy.list_pending(tid).len()),
        );
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        axum::Json(Value::Object(out)),
    )
        .into_response()
}

// ============================================================================
// Global search
// ============================================================================

pub(super) async fn console_search(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal =
        match require_console_page(&state, &headers, "/search", raw_q.as_deref(), "tenant.view")
            .await
        {
            Ok(p) => p,
            Err(r) => return r,
        };
    let q = parse_query_map(raw_q.as_deref());
    let query = q.get("q").map(|s| s.trim().to_owned()).unwrap_or_default();
    let needle = query.to_ascii_lowercase();
    let tid = &principal.acting_tenant;
    let mut hits = Vec::new();
    let has = |s: &str| s.to_ascii_lowercase().contains(&needle);
    let can = |p: &str| principal.permissions.contains(p);
    if !needle.is_empty() {
        if can("computer.view") {
            for c in state.groups.list_computers(tid) {
                if has(&c.hostname) || has(&c.ip_address) || c.tags.iter().any(|t| has(t)) {
                    hits.push(SearchHit {
                        kind: "Computer".to_owned(),
                        label: c.hostname,
                        detail: c.ip_address,
                        href: format!("/computers/{}", url_encode(&c.id)),
                    });
                }
            }
        }
        if can("policy.view") {
            for p in state.policies.list_policies(tid, false) {
                if has(&p.name) || has(&p.description) {
                    hits.push(SearchHit {
                        kind: "Policy".to_owned(),
                        label: p.name,
                        detail: p.description,
                        href: format!("/policies/{}", url_encode(&p.id)),
                    });
                }
            }
        }
        if can("file.view") {
            for f in collect_files(&state, tid, exact_hash(&query)).await {
                if has(&f.name) || has(&f.sha256) || has(&f.publisher) {
                    hits.push(SearchHit {
                        kind: "File".to_owned(),
                        label: f.name,
                        detail: f.sha256.clone(),
                        href: format!("/files/{}", url_encode(&f.sha256)),
                    });
                }
            }
        }
        if can("approval.view") {
            for r in state.approvals.list_requests(tid, None) {
                let file = r
                    .file_identity
                    .as_ref()
                    .map_or("", |f| f.file_name.as_str());
                if has(&r.number) || has(file) || has(&r.device.hostname) {
                    hits.push(SearchHit {
                        kind: "Request".to_owned(),
                        detail: format!("{file} on {}", r.device.hostname),
                        href: format!("/approvals/{}", url_encode(&r.number)),
                        label: r.number,
                    });
                }
            }
        }
    }
    let total = hits.len();
    hits.truncate(MAX_LIST_ROWS);
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        "/search",
        vec![Breadcrumb::current("Search")],
        q,
    );
    html_response(
        StatusCode::OK,
        render_search_page(&ctx, &query, total, &hits),
    )
}

// ============================================================================
// Computers & groups
// ============================================================================

pub(super) async fn console_computer_detail(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = format!("/computers/{}", url_encode(&id));
    let principal = match require_console_page(
        &state,
        &headers,
        &path,
        raw_q.as_deref(),
        "computer.view",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let tid = &principal.acting_tenant;
    let Some(computer) = state.groups.get_computer(tid, &id) else {
        return not_found(&state, &headers, "computer");
    };
    let active_tab = match q.get("tab").map(String::as_str) {
        Some("effective-policy") => ComputerDetailTab::EffectivePolicy,
        Some("events") => ComputerDetailTab::Events,
        Some("inventory") => ComputerDetailTab::Inventory,
        Some("check-ins") => ComputerDetailTab::CheckIns,
        Some("commands") => ComputerDetailTab::Commands,
        Some("requests") => ComputerDetailTab::Requests,
        Some("audit") => ComputerDetailTab::Audit,
        _ => ComputerDetailTab::Overview,
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        &path,
        vec![
            Breadcrumb::link("Computers", "/computers"),
            Breadcrumb::current(computer.hostname.clone()),
        ],
        q,
    );
    let host = computer.hostname.to_ascii_lowercase();

    let mut effective_rules = Vec::new();
    if active_tab == ComputerDetailTab::EffectivePolicy {
        let ancestors = state.tenants.ancestors_of(tid);
        let globals = state.policies.global_policies_for_ancestors(&ancestors);
        if let Ok(summary) = state.groups.effective_policy(tid, &id, &globals) {
            for source in summary.sources {
                let owner = if source.layer.starts_with("global") {
                    source.source_id.as_str()
                } else {
                    tid.as_str()
                };
                let policy = state.policies.get_policy(owner, &source.policy_id);
                let label = policy.map_or_else(|| source.policy_id.clone(), |p| p.name);
                let origin = format!(
                    "{label} ({}{})",
                    source.layer.replace('_', " "),
                    if source.inherited { ", inherited" } else { "" }
                );
                let rules = state
                    .policies
                    .active_revision(owner, &source.policy_id)
                    .map(|r| r.document.rules)
                    .unwrap_or_default();
                for rule in rules.into_iter().filter(|r| r.enabled) {
                    effective_rules.push(EffectiveRuleEntry {
                        rule_name: rule.name,
                        action: rule.action,
                        source_policy: origin.clone(),
                        precedence: u32::try_from(effective_rules.len() + 1).unwrap_or(u32::MAX),
                    });
                }
            }
        }
    }

    let can = |p: &str| principal.permissions.contains(p);
    let mut records = Vec::new();
    match active_tab {
        ComputerDetailTab::Events if can("event.view") => {
            for item in reports::events_for_host(&state, &principal, &host) {
                let row = event_row(&item, &BTreeMap::new());
                records.push((
                    row.timestamp,
                    row.file,
                    row.decision,
                    format!("/events/{}", url_encode(&row.id)),
                ));
            }
        }
        ComputerDetailTab::Requests if can("approval.view") => {
            for r in state.approvals.list_requests(tid, None) {
                if r.computer_id == id || r.device.hostname.eq_ignore_ascii_case(&host) {
                    records.push((
                        unix_rfc3339(r.created_at_unix_secs),
                        r.number.clone(),
                        r.status.as_str().to_owned(),
                        format!("/approvals/{}", url_encode(&r.number)),
                    ));
                }
            }
        }
        ComputerDetailTab::Audit if can("audit.view") => {
            let latest = chain_status(&state, tid).await.latest_seq;
            let entries = recent_audit(&state, tid, latest).await.unwrap_or_default();
            for e in entries {
                if e.target_id == id {
                    records.push((e.occurred_at, e.action, e.outcome, String::new()));
                }
            }
        }
        _ => {}
    }
    records.sort_by(|a, b| b.0.cmp(&a.0));
    records.truncate(MAX_LIST_ROWS);

    let now = state.now_secs();
    let windows = state
        .m2_controls
        .list_windows(tid)
        .into_iter()
        .filter(|w| super::window_open(w) && w.window.targets.contains(&id))
        .count();
    let overrides = state
        .m2_controls
        .list_override_grants(tid)
        .into_iter()
        .filter(|g| g.endpoint_id == id && super::override_open(g, now))
        .count();
    let groups = group_names(&state, tid);
    let activity = reports::host_activity(&state, &principal);
    let device = computer.device.as_ref().map(|d| {
        let version = |v: Option<i64>| v.map_or_else(|| "none".to_owned(), |v| v.to_string());
        DeviceFacts {
            name: computer.hostname.clone(),
            mode: mode_name(computer.mode).to_owned(),
            last_seen: d
                .last_checkin
                .clone()
                .unwrap_or_else(|| "Not checked in yet".to_owned()),
            enrolled_at: d.enrolled_at.clone(),
            health: d
                .health
                .clone()
                .unwrap_or_else(|| "Not reported".to_owned()),
            health_reasons: d.health_reasons.clone(),
            policy_versions: if d.desired_policy_version.is_none() {
                "None assigned".to_owned()
            } else if d.policy_current {
                format!("Version {}, up to date", version(d.policy_version))
            } else {
                format!(
                    "Version {}, waiting for {}",
                    version(d.policy_version),
                    version(d.desired_policy_version)
                )
            },
            placement: computer.assignment_reason.clone(),
            quarantined: d.quarantined,
            groups: movable_groups(&state, tid),
            group_id: computer.primary_group_id.clone(),
        }
    });
    let view = ComputerDetailView {
        device,
        computer: computer_row(&ctx.active_tenant_name, computer, &groups, &activity),
        active_tab,
        clock_skew: String::new(),
        maintenance_state: if windows + overrides == 0 {
            "None active".to_owned()
        } else {
            format!("{windows} windows and {overrides} override codes active")
        },
        effective_rules,
        checkin_history: Vec::new(),
        commands: Vec::new(),
        records,
    };
    html_response(StatusCode::OK, render_computer_detail_page(&ctx, &view))
}

/// Groups that can hold computers: `(ID, name, mode)`, by name.
fn movable_groups(state: &MgmtState, tid: &str) -> Vec<(String, String, String)> {
    let mut groups: Vec<(String, String, String)> = state
        .groups
        .list_groups(tid)
        .into_iter()
        .filter(|g| !g.staging_only)
        .map(|g| (g.id, g.name, mode_name(g.mode).to_owned()))
        .collect();
    groups.sort_by(|a, b| a.1.cmp(&b.1));
    groups
}

const fn mode_name(mode: EnforcementMode) -> &'static str {
    match mode {
        EnforcementMode::PassThrough => "pass_through",
        EnforcementMode::Audit => "audit",
        EnforcementMode::Enforce => "enforce",
    }
}

pub(super) async fn console_group_detail(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = format!("/computers/groups/{}", url_encode(&id));
    let principal =
        match require_console_page(&state, &headers, &path, raw_q.as_deref(), "group.view").await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let tid = &principal.acting_tenant;
    let Some(group) = state.groups.get_group(tid, &id) else {
        return not_found(&state, &headers, "group");
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        &path,
        vec![
            Breadcrumb::link("Computers", "/computers"),
            Breadcrumb::link("Groups", "/computers/groups"),
            Breadcrumb::current(group.name.clone()),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let (effective, applies) = crate::mgmt::fleet::publish::applies_to(&state, tid, &group);
    let rollout = state.deploy.rollout(&group.id);
    let names = group_names(&state, tid);
    let mut policies: Vec<GroupPolicyRow> = applies
        .into_iter()
        .filter_map(|(policy, owner, from)| {
            let p = state
                .policies
                .get_policy(&owner, &policy)
                .filter(|p| p.deleted_at_secs.is_none())?;
            let global = owner != *tid;
            Some(GroupPolicyRow {
                assigned: from.is_none(),
                inherited_from: from.map(|g| {
                    names
                        .get(&g)
                        .cloned()
                        .unwrap_or_else(|| "A tenant above this one".to_owned())
                }),
                // A policy from above is sent as soon as it is published.
                given: if global {
                    p.active_revision_no
                } else {
                    rollout.revisions.get(&policy).copied()
                },
                published: p.active_revision_no,
                canary: rollout
                    .canary
                    .as_ref()
                    .and_then(|c| Some((*c.revisions.get(&policy)?, c.percent))),
                id: policy,
                name: p.name,
            })
        })
        .collect();
    for p in state.policies.list_policies(tid, false) {
        if !policies.iter().any(|row| row.id == p.id) {
            policies.push(GroupPolicyRow {
                published: p.active_revision_no,
                id: p.id,
                name: p.name,
                ..GroupPolicyRow::default()
            });
        }
    }
    let members: Vec<_> = state
        .groups
        .list_computers(tid)
        .into_iter()
        .filter(|c| c.primary_group_id == group.id)
        .collect();
    let view = GroupDetailView {
        mode: mode_name(group.mode).to_owned(),
        effective_mode: mode_name(effective).to_owned(),
        member_count: members.len() as u64,
        current_count: members
            .iter()
            .filter(|c| c.device.as_ref().is_some_and(|d| d.policy_current))
            .count() as u64,
        built_in: group.built_in,
        readiness_override: group.readiness_override.map(|o| o.reason),
        policies,
        id: group.id,
        name: group.name,
        description: group.description,
    };
    html_response(StatusCode::OK, render_group_detail_page(&ctx, &view))
}

pub(super) async fn console_enrolment(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = "/computers/enrolment";
    let principal = match require_console_page(
        &state,
        &headers,
        path,
        raw_q.as_deref(),
        "group.manage_enrolment_key",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let selected_group = q.get("group").cloned().unwrap_or_default();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Computers", "/computers"),
            Breadcrumb::current("Enrol Computers"),
        ],
        q,
    );
    let tid = &principal.acting_tenant;
    let names = group_names(&state, tid);
    let mut view = EnrolmentView {
        groups: movable_groups(&state, tid),
        selected_group,
        ..EnrolmentView::default()
    };
    match (state.fleet.get(), tid.parse()) {
        (Some(link), Ok(tenant)) => {
            link.server_url().clone_into(&mut view.server_url);
            view.ca_pin = link.ca_pin();
            match crate::mgmt::fleet::routes::codes(link, TenantId(tenant)).await {
                Ok(codes) => {
                    view.codes = codes
                        .into_iter()
                        .take(MAX_LIST_ROWS)
                        .map(|c| EnrolmentCodeRow {
                            group: names.get(&c.group_id).cloned().unwrap_or(c.group_id),
                            status: c.status.to_owned(),
                            uses: c.max_uses.map_or_else(
                                || c.uses.to_string(),
                                |m| format!("{} of {m}", c.uses),
                            ),
                            expires_at: c.expires_at.unwrap_or_else(|| "Never".to_owned()),
                            hash: c.hash,
                        })
                        .collect();
                }
                Err(e) => {
                    tracing::error!(error = %e, "enrolment codes could not be read");
                    view.unavailable =
                        Some("The enrolment codes cannot be read right now. Try again.".to_owned());
                }
            }
        }
        _ => {
            view.unavailable = Some(
                "Computers cannot enrol with this server: its configuration has no [enrol] section \
                 or no [database] section."
                    .to_owned(),
            );
        }
    }
    html_response(StatusCode::OK, render_enrolment_page(&ctx, &view))
}

pub(super) fn group_names(state: &MgmtState, tid: &str) -> BTreeMap<String, String> {
    state
        .groups
        .list_groups(tid)
        .into_iter()
        .map(|g| (g.id, g.name))
        .collect()
}

/// Groups in tree order with their depth; a group whose parent is missing is
/// listed at the top level rather than dropped.
fn group_tree(groups: &[ComputerGroup]) -> Vec<(usize, &ComputerGroup)> {
    fn walk<'a>(
        parent: Option<&str>,
        depth: usize,
        by_parent: &BTreeMap<Option<&'a str>, Vec<&'a ComputerGroup>>,
        out: &mut Vec<(usize, &'a ComputerGroup)>,
    ) {
        if depth > 32 {
            return;
        }
        for g in by_parent.get(&parent).into_iter().flatten() {
            out.push((depth, g));
            walk(Some(g.id.as_str()), depth + 1, by_parent, out);
        }
    }
    let ids: BTreeSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
    let mut by_parent: BTreeMap<Option<&str>, Vec<&ComputerGroup>> = BTreeMap::new();
    for g in groups {
        let parent = g.parent_id.as_deref().filter(|p| ids.contains(p));
        by_parent.entry(parent).or_default().push(g);
    }
    let mut out = Vec::with_capacity(groups.len());
    walk(None, 0, &by_parent, &mut out);
    out
}

pub(super) async fn console_groups(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let (path, title, need) = if uri.path().ends_with("/assignment-rules") {
        (
            "/computers/assignment-rules",
            "Assignment Rules",
            "assignment_rule.view",
        )
    } else {
        ("/computers/groups", "Groups", "computer.view")
    };
    let principal = match require_console_page(&state, &headers, path, raw_q.as_deref(), need).await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let tid = &principal.acting_tenant;
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Computers", "/computers"),
            Breadcrumb::current(title),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let groups = state.groups.list_groups(tid);
    let names = group_names(&state, tid);
    let computers = state.groups.list_computers(tid);
    let policy_names: BTreeMap<String, String> = state
        .policies
        .list_policies(tid, false)
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let nodes: Vec<GroupTreeNode> = group_tree(&groups)
        .into_iter()
        .map(|(depth, g)| GroupTreeNode {
            id: g.id.clone(),
            name: g.name.clone(),
            mode: mode_name(g.mode).replace('_', " "),
            depth,
            member_count: computers
                .iter()
                .filter(|c| c.primary_group_id == g.id)
                .count() as u64,
            assigned_policy: if g.assigned_policy_ids.is_empty() {
                "None".to_owned()
            } else {
                g.assigned_policy_ids
                    .iter()
                    .map(|id| policy_names.get(id).cloned().unwrap_or_else(|| id.clone()))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        })
        .collect();
    let rules: Vec<AssignmentRuleRow> = if principal.permissions.contains("assignment_rule.view") {
        let rules = state.groups.list_assignment_rules(tid);
        let moves = state
            .groups
            .preview_assignment_rules(tid, &rules, state.now_secs())
            .unwrap_or_default();
        rules
            .into_iter()
            .map(|r| AssignmentRuleRow {
                priority: (!r.is_catchall).then(|| u32::try_from(r.priority).unwrap_or(0)),
                condition: if r.is_catchall {
                    "all other computers".to_owned()
                } else {
                    r.condition_expr
                },
                target_group: names
                    .get(&r.target_group_id)
                    .cloned()
                    .unwrap_or(r.target_group_id),
                preview_move_count: moves.iter().filter(|m| m.matched_rule == r.name).count()
                    as u64,
                name: r.name,
            })
            .collect()
    } else {
        Vec::new()
    };
    html_response(
        StatusCode::OK,
        render_groups_and_assignment_page(&ctx, &nodes, &rules),
    )
}

// ============================================================================
// Policies
// ============================================================================

const RULE_TABS: &[&str] = &["hash", "publisher", "path", "process", "script", "driver"];

fn rule_in_tab(rule: &PolicyRule, tab: &str) -> bool {
    if tab == "deny" {
        return rule.action.eq_ignore_ascii_case("deny");
    }
    let kind = rule.rule_type.to_ascii_lowercase();
    if tab == "driver" {
        return matches!(kind.as_str(), "driver" | "dll");
    }
    kind == tab
}

pub(super) async fn console_policy_detail(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = format!("/policies/{}", url_encode(&id));
    let principal = match require_console_page(
        &state,
        &headers,
        &path,
        raw_q.as_deref(),
        "policy.view",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let tid = &principal.acting_tenant;
    let Some(policy) = state.policies.get_policy(tid, &id) else {
        return not_found(&state, &headers, "policy");
    };
    let active = state.policies.active_revision(tid, &id);
    let draft = state.policies.active_draft(tid, &id);
    let document = draft
        .as_ref()
        .map(|d| d.document.clone())
        .or_else(|| active.as_ref().map(|r| r.document.clone()))
        .unwrap_or_default();
    let requested = q.get("tab").cloned();
    let active_tab = requested.unwrap_or_else(|| {
        RULE_TABS
            .iter()
            .find(|tab| document.rules.iter().any(|r| rule_in_tab(r, tab)))
            .map_or_else(|| "publisher".to_owned(), |t| (*t).to_owned())
    });
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        &path,
        vec![
            Breadcrumb::link("Policies", "/policies"),
            Breadcrumb::current(policy.name.clone()),
        ],
        q,
    );
    let hits = reports::rule_hit_counts(&state, &principal);
    let rules = document
        .rules
        .iter()
        .filter(|r| rule_in_tab(r, &active_tab))
        .map(|r| PolicyRuleRow {
            id: r.id.clone(),
            enabled: r.enabled,
            action: r.action.clone(),
            criteria_summary: r.name.clone(),
            conditions: format!("{} = {}", r.rule_type, r.match_value),
            owner: r.owner.clone(),
            review_by: r.review_by.clone(),
            hit_count: hits
                .get(&format!("{}:{}", policy.id, r.id))
                .or_else(|| hits.get(&r.id))
                .or_else(|| hits.get(&r.name))
                .copied()
                .unwrap_or(0),
            last_match: "7 days".to_owned(),
            inherited_from: None,
            shadowed_marker: None,
        })
        .collect();

    let revision_no = active.as_ref().map_or(0, |r| r.revision_no);
    let (canonical, fleet) = crate::policy_lint::convert_managed_policy(
        &policy.id,
        &policy.name,
        revision_no,
        &document,
    );
    let mut lint_ctx = LintContext::at(PolicyTimestamp(state.now_secs()));
    lint_ctx.fleet = Some(fleet);
    let report = lint_policy(&canonical, &LintConfig::default(), &lint_ctx);
    let problems = super::policy_problems(&report);
    let rule_counts = RULE_TABS
        .iter()
        .chain(&["deny"])
        .map(|tab| {
            let n = document
                .rules
                .iter()
                .filter(|r| rule_in_tab(r, tab))
                .count();
            ((*tab).to_owned(), n)
        })
        .collect();

    let mut revisions = state.policies.list_revisions(tid, &id);
    revisions.sort_by_key(|r| std::cmp::Reverse(r.revision_no));
    let user_name = |uid: &str| {
        state
            .auth
            .get_user(uid)
            .map_or_else(|| uid.to_owned(), |u| u.username)
    };
    let diff_items = match (&active, &draft) {
        (Some(rev), Some(d)) => crate::mgmt::policy_lifecycle::render_diff_markdown(
            &crate::mgmt::policy_lifecycle::diff_policies(&rev.document, &d.document),
        )
        .lines()
        .map(|l| l.trim_start_matches(['-', '*', ' ', '#']).trim())
        .filter(|l| !l.is_empty())
        .map(|l| PolicyDiffItem {
            kind: "changed".to_owned(),
            target: "draft".to_owned(),
            detail: l.to_owned(),
        })
        .collect(),
        _ => Vec::new(),
    };
    let view = PolicyEditorView {
        requires_review: policy.require_review,
        policy: policy_row(&state, policy),
        active_tab,
        rules,
        problems,
        rule_counts,
        tester_result: None,
        revisions: if principal.permissions.contains("policy.view_history") {
            revisions
                .into_iter()
                .map(|r| PolicyRevisionEntry {
                    revision: u32::try_from(r.revision_no).unwrap_or(0),
                    author: user_name(&r.author_id),
                    approvers: r.approvers.iter().map(|a| user_name(a)).collect(),
                    reason: r.reason,
                    ticket: r.ticket_ref,
                    source: r.source,
                })
                .collect()
        } else {
            Vec::new()
        },
        diff_items,
    };
    html_response(StatusCode::OK, render_policy_editor_page(&ctx, &view))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddRuleRequest {
    name: String,
    rule_type: String,
    action: String,
    match_value: String,
    owner: String,
    justification: String,
}

/// `POST /policies/{id}/rules`: appends one rule to the policy's draft
/// (starting it from the active revision) and saves through the draft API, so
/// authorisation, CSRF and check-out locks are the API's.
pub(super) async fn console_policy_add_rule(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let scoped = super::with_selected_tenant(&headers);
    let principal = match authorize_object_request(
        &state,
        &scoped,
        &Method::POST,
        perm("policy.edit_draft"),
        |tenant_id| ResourceRef {
            tenant_id: tenant_id.to_owned(),
            policy_id: Some(id.clone()),
            ..ResourceRef::default()
        },
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: AddRuleRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let invalid = |detail: &str| {
        problem_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation",
            "Validation failed",
            detail.to_owned(),
        )
    };
    let value = req.match_value.trim();
    if [&req.name, &req.owner, &req.justification]
        .iter()
        .any(|s| s.trim().is_empty())
        || value.is_empty()
    {
        return invalid("name, value, owner and justification are required");
    }
    if !matches!(
        req.rule_type.as_str(),
        "hash" | "publisher" | "path" | "process" | "script" | "dll" | "driver"
    ) || !matches!(req.action.as_str(), "allow" | "deny")
    {
        return invalid("unknown rule type or action");
    }
    if req.rule_type == "hash"
        && (value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return invalid("a hash rule needs a 64-character SHA-256 in hexadecimal");
    }
    if matches!(req.rule_type.as_str(), "path" | "process") && value.chars().all(|c| c == '*') {
        return invalid("a rule that matches every path is not accepted here");
    }
    let folder_warning = if req.action == "allow"
        && matches!(
            req.rule_type.as_str(),
            "path" | "process" | "script" | "dll" | "driver"
        ) {
        match classify_folder_allow_risk(value, &[]) {
            Some(risk @ FolderAllowRisk::UserWritable(_)) => Some(risk),
            Some(risk @ FolderAllowRisk::CustomNonProtectedRoot(_)) => {
                let norm = value.replace('/', "\\");
                (norm.ends_with('\\') || norm.ends_with("\\*") || norm.ends_with("\\**"))
                    .then_some(risk)
            }
            None => None,
        }
    } else {
        None
    };
    let tid = principal.acting_tenant.clone();
    let rule_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let mut document = state
        .policies
        .active_draft(&tid, &id)
        .map(|d| d.document)
        .or_else(|| {
            state
                .policies
                .active_revision(&tid, &id)
                .map(|r| r.document)
        })
        .unwrap_or_default();
    document.rules.push(PolicyRule {
        id: rule_id.clone(),
        name: req.name.trim().to_owned(),
        rule_type: req.rule_type,
        action: req.action,
        match_value: value.to_owned(),
        enabled: true,
        owner: req.owner.trim().to_owned(),
        justification: req.justification.trim().to_owned(),
        ticket_ref: None,
        review_by: None,
        tags: Vec::new(),
    });
    let payload = json!({ "document": document }).to_string();
    let policy_id = id.clone();
    let mut res = policies_save_draft(State(state), scoped, Path(id), Bytes::from(payload)).await;
    if res.status().is_success()
        && let Some(risk) = folder_warning
    {
        let (kind, reason) = match &risk {
            FolderAllowRisk::UserWritable(r) => ("user_writable", r.as_str()),
            FolderAllowRisk::CustomNonProtectedRoot(r) => ("custom_non_protected_root", r.as_str()),
        };
        tracing::warn!(
            tenant_id = %tid,
            policy_id = %policy_id,
            rule_id = %rule_id,
            match_value = %value,
            risk = kind,
            reason,
            "console draft added risky folder allow rule (PAL2001)"
        );
        if let Ok(val) = HeaderValue::from_str(&format!("PAL2001 ({kind}): {reason}")) {
            res.headers_mut()
                .insert(HeaderName::from_static("x-palisade-policy-warning"), val);
        }
    }
    res
}

fn rule_group_row(g: RuleGroup, used_by: Vec<String>) -> RuleGroupRow {
    RuleGroupRow {
        name: g.name,
        rule_count: g.entries.len() as u64,
        used_by,
        builtin: g.built_in,
    }
}

fn deployment_row(d: &PolicyDeployment, names: &BTreeMap<String, String>) -> DeploymentRow {
    let done = d
        .rings
        .iter()
        .filter(|r| r.state == RingState::Completed)
        .count();
    let progress = if d.state == DeploymentState::Completed {
        100
    } else {
        done * 100 / d.rings.len().max(1)
    };
    let state = serde_json::to_value(d.state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    DeploymentRow {
        id: d.id.clone(),
        policy_revision: d
            .items
            .iter()
            .map(|i| {
                format!(
                    "{} r{}",
                    names.get(&i.policy_id).unwrap_or(&i.policy_id),
                    i.revision_no
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
        ring: d
            .rings
            .get(d.current_ring)
            .map_or_else(|| "All targets".to_owned(), |r| r.name.clone()),
        gate_state: state.replace('_', " "),
        progress_pct: u8::try_from(progress.min(100)).unwrap_or(100),
        applied: d
            .rings
            .get(d.current_ring)
            .filter(|r| r.metrics.online_targets > 0)
            .map(|r| {
                format!(
                    " · {} of {} computers",
                    r.metrics.applied_targets, r.metrics.online_targets
                )
            })
            .unwrap_or_default(),
        state,
    }
}

pub(super) async fn console_policy_feeds(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let (section, path, title, need) = match uri.path() {
        "/policies/rule-groups" => (
            FeedSection::RuleGroups,
            "/policies/rule-groups",
            "Rule Groups",
            "rule_group.view",
        ),
        "/policies/blocklists" => (
            FeedSection::Blocklists,
            "/policies/blocklists",
            "Blocklists",
            "blocklist.view",
        ),
        _ => (
            FeedSection::Deployments,
            "/policies/deployments",
            "Deployments",
            "deploy.view",
        ),
    };
    let principal = match require_console_page(&state, &headers, path, raw_q.as_deref(), need).await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let tid = &principal.acting_tenant;
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Policies", "/policies"),
            Breadcrumb::current(title),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let policies = state.policies.list_policies(tid, false);
    let names: BTreeMap<String, String> = policies
        .iter()
        .map(|p| (p.id.clone(), p.name.clone()))
        .collect();
    let documents: Vec<(String, Vec<String>)> = policies
        .iter()
        .filter_map(|p| {
            state
                .policies
                .active_revision(tid, &p.id)
                .map(|r| (p.name.clone(), r.document.rule_group_ids))
        })
        .collect();
    let rule_groups: Vec<RuleGroupRow> = state
        .policies
        .list_rule_groups(tid)
        .into_iter()
        .map(|g| {
            let used = documents
                .iter()
                .filter(|(_, ids)| ids.contains(&g.id))
                .map(|(name, _)| name.clone())
                .collect();
            rule_group_row(g, used)
        })
        .collect();
    let pending: Vec<PendingDeployRow> = state
        .deploy
        .list_pending(tid)
        .into_iter()
        .map(|p| PendingDeployRow {
            policy: names
                .get(&p.policy_id)
                .cloned()
                .unwrap_or_else(|| p.policy_id.clone()),
            active_revision: policies
                .iter()
                .find(|x| x.id == p.policy_id)
                .and_then(|x| x.active_revision_no),
            policy_id: p.policy_id,
            revision_no: p.revision_no,
            published_at: unix_rfc3339(p.published_at_secs),
        })
        .collect();
    let mut all = state.deploy.list_deployments(tid);
    all.sort_by_key(|d| std::cmp::Reverse(d.started_at_secs));
    let deployments: Vec<DeploymentRow> = all
        .iter()
        .take(MAX_LIST_ROWS)
        .map(|d| deployment_row(d, &names))
        .collect();
    html_response(
        StatusCode::OK,
        render_deployments_and_feeds_page(&ctx, section, &rule_groups, &[], &pending, &deployments),
    )
}

pub(super) async fn console_policy_messages() -> Response {
    Redirect::to("/messages").into_response()
}

// ============================================================================
// Files, publishers & applications
// ============================================================================

const fn trust_label(t: TrustState) -> &'static str {
    match t {
        TrustState::Trusted => "allowed",
        TrustState::Blocked => "blocked",
        TrustState::Untrusted => "untrusted",
        TrustState::Neutral => "unknown",
    }
}

/// `query`, if it is a whole SHA-256.
pub(super) fn exact_hash(query: &str) -> Option<&str> {
    let q = query.trim();
    (q.len() == 64 && q.bytes().all(|b| b.is_ascii_hexdigit())).then_some(q)
}

/// Files the server knows: those on enrolled computers, newest first and at
/// most [`MAX_FILES`](crate::mgmt::fleet::files::MAX_FILES), then files seen
/// only in imports and approval requests, with explicit hash list decisions
/// applied to all. With `hash`, only that file.
pub(super) async fn collect_files(
    state: &MgmtState,
    tid: &str,
    hash: Option<&str>,
) -> Vec<FileRow> {
    let mut seen: BTreeMap<String, FileRow> = BTreeMap::new();
    let found = state.fleet_files(tid, hash).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "the files on enrolled computers could not be read");
        Vec::new()
    });
    for f in found {
        let name = f
            .path
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .map(str::to_owned)
            .or(f.facts.file_name)
            .unwrap_or_else(|| "Unknown".to_owned());
        seen.insert(
            f.sha256.clone(),
            FileRow {
                sha256: f.sha256,
                name,
                signed: f.facts.signature == crate::apps::evidence::SignaturePresence::Signed,
                publisher: f.facts.publisher.unwrap_or_else(|| {
                    if f.facts.signature == crate::apps::evidence::SignaturePresence::Signed {
                        "Signed, not trusted".to_owned()
                    } else {
                        "Unsigned".to_owned()
                    }
                }),
                product: f.facts.product_name.unwrap_or_default(),
                version: f.facts.file_version.unwrap_or_default(),
                first_seen: f.first_seen,
                prevalence: f.computers,
                global_state: trust_label(TrustState::Neutral).to_owned(),
                reputation: "Not checked".to_owned(),
            },
        );
    }
    let (inventory, _) = state.api_catalogue.search_inventory(
        tid,
        None,
        None,
        None,
        None,
        None,
        None,
        0,
        usize::MAX,
    );
    for rec in inventory {
        let entry = seen.entry(rec.sha256.clone()).or_insert_with(|| FileRow {
            sha256: rec.sha256,
            name: rec.file_name,
            signed: rec.publisher.is_some(),
            publisher: rec.publisher.unwrap_or_else(|| "Unsigned".to_owned()),
            product: String::new(),
            version: String::new(),
            first_seen: rec.first_seen,
            prevalence: 0,
            global_state: trust_label(rec.trust_state).to_owned(),
            reputation: "Not checked".to_owned(),
        });
        entry.prevalence = entry.prevalence.max(rec.computer_count);
        if rec.trust_state != TrustState::Neutral {
            entry.global_state = trust_label(rec.trust_state).to_owned();
        }
    }
    let listed: BTreeMap<String, TrustState> = state
        .api_catalogue
        .list_hashes(tid)
        .into_iter()
        .map(|h| {
            let trust = if h.list == crate::api_catalogue::HashListKind::Block {
                TrustState::Blocked
            } else {
                TrustState::Trusted
            };
            (h.sha256, trust)
        })
        .collect();
    let mut hosts: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for req in state.approvals.list_requests(tid, None) {
        let Some(f) = req.file_identity else { continue };
        let sha = f.sha256.to_ascii_lowercase();
        hosts
            .entry(sha.clone())
            .or_default()
            .insert(req.device.hostname.to_ascii_lowercase());
        let entry = seen.entry(sha.clone()).or_insert_with(|| FileRow {
            sha256: sha.clone(),
            name: f.file_name.clone(),
            publisher: "Unsigned".to_owned(),
            product: String::new(),
            version: String::new(),
            signed: f.is_signed,
            first_seen: unix_rfc3339(req.created_at_unix_secs),
            prevalence: 0,
            global_state: listed
                .get(&sha)
                .copied()
                .map_or("unknown", trust_label)
                .to_owned(),
            reputation: "Not checked".to_owned(),
        });
        if let Some(cn) = f.signer_cn {
            entry.publisher = cn;
            entry.signed = f.is_signed;
        }
        if entry.product.is_empty() {
            entry.product = f.product_name.unwrap_or_default();
        }
        if entry.version.is_empty() {
            entry.version = f.file_version.unwrap_or_default();
        }
    }
    for (sha, set) in hosts {
        if let Some(row) = seen.get_mut(&sha) {
            row.prevalence = row.prevalence.max(set.len() as u64);
        }
    }
    // An explicit decision about a file wins, wherever the file was seen.
    for (sha, trust) in listed {
        if let Some(row) = seen.get_mut(&sha.to_ascii_lowercase()) {
            row.global_state = trust_label(trust).to_owned();
        }
    }
    let mut rows: Vec<FileRow> = seen.into_values().collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.sha256.cmp(&b.sha256)));
    rows
}

/// A file as a PQL record in the `file` domain.
pub(super) fn file_record(f: &FileRow) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("sha256".to_owned(), json!(f.sha256));
    m.insert("name".to_owned(), json!(f.name));
    m.insert("publisher".to_owned(), json!(f.publisher));
    m.insert("product".to_owned(), json!(f.product));
    m.insert("version".to_owned(), json!(f.version));
    m.insert("signed".to_owned(), json!(f.signed));
    m.insert("prevalence".to_owned(), json!(f.prevalence));
    m.insert("state".to_owned(), json!(f.global_state));
    m
}

pub(super) async fn console_file_detail(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(sha): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = format!("/files/{}", url_encode(&sha));
    let principal =
        match require_console_page(&state, &headers, &path, raw_q.as_deref(), "file.view").await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let tid = &principal.acting_tenant;
    let sha = sha.to_ascii_lowercase();
    let Some(file) = collect_files(&state, tid, Some(&sha))
        .await
        .into_iter()
        .find(|f| f.sha256 == sha)
    else {
        return not_found(&state, &headers, "file");
    };
    let mut authenticode = None;
    let mut instances = BTreeSet::new();
    let can_instances = principal.permissions.contains("file.view_instances");
    for req in state.approvals.list_requests(tid, None) {
        if let Some(f) = req.file_identity.filter(|f| f.sha256 == sha) {
            authenticode = authenticode.or(f.authenticode_sha256);
            if can_instances {
                instances.insert((req.device.hostname, f.path));
            }
        }
    }
    let mut matching_rules = Vec::new();
    for p in state.policies.list_policies(tid, false) {
        let Some(rev) = state.policies.active_revision(tid, &p.id) else {
            continue;
        };
        for r in rev.document.rules.iter().filter(|r| r.enabled) {
            let hit = match r.rule_type.as_str() {
                "hash" => r.match_value.eq_ignore_ascii_case(&sha),
                "publisher" => file.signed && r.match_value.eq_ignore_ascii_case(&file.publisher),
                _ => false,
            };
            if hit {
                matching_rules.push(format!("{} ({}) in {}", r.name, r.action, p.name));
            }
        }
    }
    let signer_chain = state
        .api_catalogue
        .list_certificates(tid, None, None)
        .into_iter()
        .filter(|c| file.signed && c.subject.contains(&file.publisher))
        .map(|c| SignerChainCert {
            subject: c.subject,
            issuer: c.issuer,
            tbs_sha256: c.thumbprint,
            validity: format!("{} to {}", c.not_before, c.not_after),
        })
        .collect();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        &path,
        vec![
            Breadcrumb::link("Files", "/files"),
            Breadcrumb::current(file.name.clone()),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let not_recorded = || "Not recorded".to_owned();
    let view = FileDetailView {
        file,
        sha1: not_recorded(),
        md5: not_recorded(),
        authenticode_hash: authenticode.unwrap_or_else(not_recorded),
        page_hashes: Vec::new(),
        signer_chain,
        instances: instances.into_iter().collect(),
        matching_rules,
        recent_events: Vec::new(),
    };
    html_response(StatusCode::OK, render_file_detail_page(&ctx, &view))
}

pub(super) async fn console_publishers(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let (path, title, need) = if uri.path().ends_with("/applications") {
        ("/files/applications", "Applications", "application.view")
    } else {
        ("/files/publishers", "Publishers", "certificate.view")
    };
    let principal = match require_console_page(&state, &headers, path, raw_q.as_deref(), need).await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let tid = &principal.acting_tenant;
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Files", "/files"),
            Breadcrumb::current(title),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let files = collect_files(&state, tid, None).await;
    let mut rule_counts: BTreeMap<String, u64> = BTreeMap::new();
    for p in state.policies.list_policies(tid, false) {
        for r in state
            .policies
            .active_revision(tid, &p.id)
            .map(|r| r.document.rules)
            .unwrap_or_default()
        {
            if r.rule_type == "publisher" {
                *rule_counts
                    .entry(r.match_value.to_ascii_lowercase())
                    .or_default() += 1;
            }
        }
    }
    let mut publishers: BTreeMap<String, PublisherRow> = state
        .api_catalogue
        .list_publishers(tid, None, None)
        .into_iter()
        .map(|p| {
            (
                p.name.to_ascii_lowercase(),
                PublisherRow {
                    subject: p.name,
                    thumbprint: p.thumbprint,
                    status: trust_label(p.trust_state).to_owned(),
                    signed_file_count: 0,
                    rule_count: 0,
                },
            )
        })
        .collect();
    let mut apps: BTreeMap<(String, String), ApplicationRow> = BTreeMap::new();
    for f in &files {
        if f.signed {
            let row = publishers
                .entry(f.publisher.to_ascii_lowercase())
                .or_insert_with(|| PublisherRow {
                    subject: f.publisher.clone(),
                    thumbprint: "Not recorded".to_owned(),
                    status: "unknown".to_owned(),
                    signed_file_count: 0,
                    rule_count: 0,
                });
            row.signed_file_count += 1;
        }
        if !f.product.is_empty() {
            let row = apps
                .entry((f.product.clone(), f.publisher.clone()))
                .or_insert_with(|| ApplicationRow {
                    name: f.product.clone(),
                    vendor: f.publisher.clone(),
                    versions: Vec::new(),
                    file_count: 0,
                    rule_set: "None".to_owned(),
                });
            row.file_count += 1;
            if !f.version.is_empty() && !row.versions.contains(&f.version) {
                row.versions.push(f.version.clone());
            }
        }
    }
    for (key, row) in &mut publishers {
        row.rule_count = rule_counts.get(key).copied().unwrap_or(0);
    }
    let publishers: Vec<PublisherRow> = publishers.into_values().collect();
    let apps: Vec<ApplicationRow> = apps.into_values().collect();
    html_response(
        StatusCode::OK,
        render_publishers_and_apps_page(&ctx, &publishers, &apps),
    )
}

// ============================================================================
// Events
// ============================================================================

pub(super) async fn console_event_detail(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = format!("/events/{}", url_encode(&id));
    let principal =
        match require_console_page(&state, &headers, &path, raw_q.as_deref(), "event.view").await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let tid = &principal.acting_tenant;
    let item = match state.event_by_id(tid, &id, &principal.permissions).await {
        Ok(Some(item)) => item,
        Ok(None) => return not_found(&state, &headers, "event"),
        Err(e) => {
            tracing::error!(error = %e, "an event could not be read");
            return super::console_error(
                &state,
                &headers,
                StatusCode::SERVICE_UNAVAILABLE,
                "Event unavailable",
                "The event could not be read right now. Try again.",
            );
        }
    };
    let rules = reports::known_rules(&state, tid);
    let event = event_row(&Value::Object(item), &rules);
    let host = event.computer.to_ascii_lowercase();
    let at = pql::parse_timestamp_secs(&event.timestamp);
    let context_window_events = reports::events_for_host(&state, &principal, &host)
        .iter()
        .map(|i| event_row(i, &rules))
        .filter(|e| {
            e.id != event.id
                && at
                    .zip(pql::parse_timestamp_secs(&e.timestamp))
                    .is_some_and(|(a, b)| (a - b).abs() <= 600)
        })
        .take(MAX_LIST_ROWS)
        .map(|e| (e.timestamp, e.file, e.decision))
        .collect();
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        &path,
        vec![
            Breadcrumb::link("Events", "/events"),
            Breadcrumb::current("Event"),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let view = EventDetailView {
        event,
        decision_trace: Vec::new(),
        context_window_events,
        process_tree: Vec::new(),
        file_history: Vec::new(),
    };
    html_response(StatusCode::OK, render_event_detail_page(&ctx, &view))
}

/// Quotes a CSV field and defuses values a spreadsheet would run as a formula.
fn csv_field(value: &str) -> String {
    let guard = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", value.replace('"', "\"\""))
}

pub(super) async fn console_events_export(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match require_console_page(
        &state,
        &headers,
        "/events/export",
        raw_q.as_deref(),
        "event.export",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let q = parse_query_map(raw_q.as_deref());
    let query = compose_event_query(
        split_pipes(&filter_text(&q)).0,
        super::event_range(&q),
        "none",
        &principal.permissions,
    );
    let (rows, truncated) = match state
        .search_events_up_to(
            &principal.acting_tenant,
            &query,
            &principal.permissions,
            MAX_EXPORT_ROWS,
        )
        .await
    {
        Ok(r) => (r.items, r.truncated),
        Err(e) => {
            return super::console_error(
                &state,
                &headers,
                StatusCode::BAD_REQUEST,
                "Export failed",
                &format!("The query is not valid: {e}"),
            );
        }
    };
    let csv = q.get("format").is_none_or(|f| f != "ndjson");
    let mut out = String::new();
    if csv {
        out.push_str(
            "time,computer,user,decision,mode,file,sha256,publisher,parent,rule,policy_revision,command_line\r\n",
        );
        let rules = reports::known_rules(&state, &principal.acting_tenant);
        for item in &rows {
            let r = event_row(item, &rules);
            let line: Vec<String> = [
                r.timestamp.as_str(),
                &r.computer,
                &r.user,
                &r.decision,
                &r.mode,
                &r.file,
                &r.sha256,
                &r.publisher,
                &r.parent,
                &r.rule,
                &r.policy_revision,
                r.command_line.as_deref().unwrap_or(""),
            ]
            .into_iter()
            .map(csv_field)
            .collect();
            out.push_str(&line.join(","));
            out.push_str("\r\n");
        }
    } else {
        for item in &rows {
            out.push_str(&item.to_string());
            out.push('\n');
        }
    }
    audit_action(
        &state,
        &principal,
        &headers,
        "admin.events.exported",
        AuditCategory::Audit,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "events",
        &principal.acting_tenant,
        "event_export",
        None,
        Some(json!({ "query": query, "rows": rows.len(), "truncated": truncated })),
        None,
        None,
    )
    .await;
    let (kind, name) = if csv {
        ("text/csv; charset=utf-8", "palisade-events.csv")
    } else {
        ("application/x-ndjson", "palisade-events.ndjson")
    };
    (
        [
            (header::CONTENT_TYPE, kind.to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        out,
    )
        .into_response()
}

fn saved_rows(state: &MgmtState, principal: &Principal) -> Vec<(String, SavedSearchRow)> {
    state
        .events
        .list_saved_searches(&principal.acting_tenant, &principal.id)
        .into_iter()
        .filter(|s| s.domain == PqlDomain::Event)
        .map(|s| {
            (
                s.id,
                SavedSearchRow {
                    name: s.name,
                    pql: s.query_text,
                    scope: if s.shared { "shared" } else { "private" }.to_owned(),
                    pinned_to_dashboard: s.pinned,
                },
            )
        })
        .collect()
}

pub(super) async fn console_saved_searches(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = "/events/saved-searches";
    let principal =
        match require_console_page(&state, &headers, path, raw_q.as_deref(), "event.view").await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Events", "/events"),
            Breadcrumb::current("Saved Searches"),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    html_response(
        StatusCode::OK,
        render_saved_searches_page(&ctx, &saved_rows(&state, &principal)),
    )
}

pub(super) async fn console_admin_audit(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = "/events/audit";
    let principal =
        match require_console_page(&state, &headers, path, raw_q.as_deref(), "audit.view").await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let q = parse_query_map(raw_q.as_deref());
    let query = filter_text(&q);
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Events", "/events"),
            Breadcrumb::current("Admin Audit"),
        ],
        q,
    );
    let tid = &principal.acting_tenant;
    let verification = chain_status(&state, tid).await;
    let mut entries = match recent_audit(&state, tid, verification.latest_seq).await {
        Ok(entries) => entries,
        Err(e) => {
            return super::console_error(
                &state,
                &headers,
                StatusCode::INTERNAL_SERVER_ERROR,
                "Audit log unavailable",
                &e,
            );
        }
    };
    let searched = entries.len();
    entries.sort_by_key(|e| std::cmp::Reverse(e.seq));
    let (mut entries, query_error) = filter_items(
        PqlDomain::Audit,
        &query,
        &principal.permissions,
        state.now_secs(),
        entries,
        |e| {
            let mut m = match serde_json::to_value(e) {
                Ok(Value::Object(m)) => m,
                _ => Map::new(),
            };
            // People filter by the name the table shows, or by the ID.
            m.insert("actor".to_owned(), json!([e.actor_display, e.actor_id]));
            m
        },
    );
    let matched = entries.len();
    entries.truncate(MAX_LIST_ROWS);
    let rows: Vec<AdminAuditRow> = entries
        .into_iter()
        .map(|e| AdminAuditRow {
            id: e.id,
            timestamp: e.occurred_at,
            actor: e.actor_display,
            source_ip: e.source_ip,
            action: e.action,
            target: if e.target_display.is_empty() {
                e.target_id
            } else {
                e.target_display
            },
            reason: [e.reason, e.ticket_ref]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" / "),
            chain_hash: e.entry_hash.chars().take(12).collect(),
            before_json: e.before.map(|v| v.to_string()),
            after_json: e.after.map(|v| v.to_string()),
        })
        .collect();
    let summary = format!(
        "{}Showing {} of {matched} matching, from the latest {searched} entries. Chain checked within the last minute.",
        verification
            .error
            .as_ref()
            .map_or_else(String::new, |e| format!("{e}. ")),
        rows.len()
    );
    let saved: Vec<SavedSearchRow> = saved_rows(&state, &principal)
        .into_iter()
        .map(|(_, s)| s)
        .collect();
    html_response(
        StatusCode::OK,
        render_admin_audit_page(
            &ctx,
            &query,
            query_error.as_deref(),
            verification.valid,
            &summary,
            &rows,
            &saved,
        ),
    )
}

// ============================================================================
// Approvals
// ============================================================================

pub(super) async fn console_exceptions(
    state: State<MgmtState>,
    headers: HeaderMap,
    raw: RawQuery,
) -> Response {
    approvals_page(
        state.0,
        headers,
        raw.0,
        "/approvals/exceptions",
        ApprovalsSection::Exceptions,
        None,
    )
    .await
}

pub(super) async fn console_challenge_response(
    state: State<MgmtState>,
    headers: HeaderMap,
    raw: RawQuery,
) -> Response {
    approvals_page(
        state.0,
        headers,
        raw.0,
        "/approvals/challenge-response",
        ApprovalsSection::ChallengeResponse,
        None,
    )
    .await
}

pub(super) async fn console_approval_detail(
    state: State<MgmtState>,
    headers: HeaderMap,
    Path(number): Path<String>,
    raw: RawQuery,
) -> Response {
    let path = format!("/approvals/{}", url_encode(&number));
    approvals_page(
        state.0,
        headers,
        raw.0,
        &path,
        ApprovalsSection::Queue,
        Some(number),
    )
    .await
}

pub(super) async fn console_catalogue(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let path = "/approvals/catalogue";
    let principal = match require_console_page(
        &state,
        &headers,
        path,
        raw_q.as_deref(),
        "catalogue.view",
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };
    let ctx = build_console_context(
        &state,
        &principal,
        &headers,
        path,
        vec![
            Breadcrumb::link("Approvals", "/approvals"),
            Breadcrumb::current("Self-Service Catalogue"),
        ],
        parse_query_map(raw_q.as_deref()),
    );
    let rows: Vec<[String; 5]> = state
        .self_service
        .list(&principal.acting_tenant)
        .into_iter()
        .map(|v| {
            [
                v.item.name,
                v.item.publisher_display,
                v.item.version,
                v.item.category,
                if v.retired { "retired" } else { "published" }.to_owned(),
            ]
        })
        .collect();
    html_response(StatusCode::OK, render_catalogue_page(&ctx, &rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_query_applies_range_and_grouping_unless_typed() {
        let p = PermSet::all();
        assert_eq!(
            compose_event_query("", "24h", "none", &p),
            r#"time >= -24h AND NOT event_type = "process.exited""#
        );
        assert_eq!(
            compose_event_query(r#"decision = "block" OR mode = "audit""#, "1h", "file", &p),
            r#"time >= -1h AND (decision = "block" OR mode = "audit") | stats count by file.name"#
        );
        assert_eq!(
            compose_event_query("time >= -30d", "1h", "none", &p),
            "time >= -30d"
        );
        assert_eq!(
            compose_event_query(r#"rule.id = "a|b" | limit 5"#, "7d", "rule", &p),
            r#"time >= -7d AND (rule.id = "a|b") | limit 5"#
        );
    }

    #[test]
    fn a_bad_filter_returns_an_error_and_no_rows() {
        let rec = |s: &&str| {
            let mut m = Map::new();
            m.insert("name".to_owned(), json!(s));
            m
        };
        let run = |q: &str| {
            filter_items(
                PqlDomain::File,
                q,
                &PermSet::all(),
                0,
                vec!["setup.exe", "tool.dll"],
                rec,
            )
        };
        assert_eq!(run("").0.len(), 2);
        assert_eq!(run("SETUP"), (vec!["setup.exe"], None));
        assert_eq!(run(r#"name = "tool.dll""#), (vec!["tool.dll"], None));
        let (rows, err) = run(r#"nope = "x""#);
        assert!(rows.is_empty() && err.is_some());
    }

    #[test]
    fn csv_fields_are_quoted_and_formulas_defused() {
        assert_eq!(csv_field(r#"a "b",c"#), r#""a ""b"",c""#);
        assert_eq!(csv_field("=HYPERLINK(1)"), "\"'=HYPERLINK(1)\"");
    }
}
