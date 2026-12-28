//! Governance tests (#211): workflow on a fake clock, permissions,
//! notification schedule and export goldens.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::{TenantId, Timestamp};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::campaign::{self, BuildContext, DecisionRequest, Inventory, InventoryRule};
use super::*;
use crate::mgmt::MgmtState;
use crate::mgmt::policy_lifecycle::PolicyRule;
use crate::token::{CreateTokenRequest, MemoryTokenStore};

/// 2026-01-01T00:00:00Z.
const T0: i64 = 1_767_225_600;

#[derive(Debug)]
struct FakeClock(AtomicI64);

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst) * 1_000_000).unwrap()
    }
}

struct Harness {
    state: MgmtState,
    clock: Arc<FakeClock>,
    app: Router,
}

impl Harness {
    fn new() -> Self {
        let clock = Arc::new(FakeClock(AtomicI64::new(T0)));
        let state = MgmtState::new(
            crate::mgmt::auth::Argon2Params::for_tests(),
            Arc::new(MemoryTokenStore::default()),
            None,
            None,
            clock.clone(),
        );
        let settings = crate::config::ListenerSettings {
            kind: crate::config::ListenerKind::Admin,
            bind: crate::config::BindTarget::Ip([127, 0, 0, 1].into()),
            port: 8443,
            public_url: None,
            body_limit: 16 * 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(30),
            max_connections: 16,
            client_ca_file: None,
        };
        let health = Arc::new(crate::health::Health::new([
            crate::config::ListenerKind::Admin,
        ]));
        let base = crate::http::routes(crate::http::AppState {
            health,
            detailed_health: false,
        });
        let app = crate::http::apply_stack(
            base.merge(crate::mgmt::routes::router(state.clone())),
            &settings,
        );
        Self { state, clock, app }
    }

    fn advance_days(&self, days: i64) {
        self.clock.0.fetch_add(days * DAY_SECS, Ordering::SeqCst);
    }

    fn now(&self) -> i64 {
        self.clock.0.load(Ordering::SeqCst)
    }

    fn tenant(&self) -> String {
        self.state.root_tenant_id.to_string()
    }

    fn token(&self, scopes: &[&str]) -> String {
        let issued = self
            .state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(self.state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "governance test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                self.state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, token);
        let body = match body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, v)
    }

    async fn raw(&self, uri: &str, token: &str) -> (StatusCode, String, Vec<u8>) {
        let req = Request::get(uri)
            .header(header::AUTHORIZATION, token)
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let bytes = axum::body::to_bytes(res.into_body(), 8 * 1024 * 1024)
            .await
            .unwrap();
        (status, ct, bytes.to_vec())
    }

    /// Publishes a policy with `n` rules through the normal lifecycle.
    async fn publish_policy(&self, admin: &str, rules: Vec<PolicyRule>) -> String {
        let (st, p) = self
            .call(
                "POST",
                "/api/v1/policies",
                admin,
                Some(json!({ "name": "Workstations" })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{p}");
        let id = p["id"].as_str().unwrap().to_owned();
        let (st, d) = self
            .call(
                "PUT",
                &format!("/api/v1/policies/{id}/draft"),
                admin,
                Some(json!({ "document": { "rules": rules } })),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{d}");
        let (st, r) = self
            .call(
                "POST",
                &format!("/api/v1/policies/{id}/publish"),
                admin,
                Some(json!({ "reason": "initial" })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
        id
    }
}

fn rule(id: &str, rule_type: &str, value: &str) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        name: format!("Rule {id}"),
        rule_type: rule_type.to_owned(),
        action: "allow".to_owned(),
        match_value: value.to_owned(),
        enabled: true,
        owner: "group:app-owners".to_owned(),
        justification: "Business application".to_owned(),
        ticket_ref: Some("CHG-1".to_owned()),
        review_by: None,
        tags: Vec::new(),
    }
}

fn hash(i: usize) -> String {
    format!("{i:064x}")
}

// ============================================================================
// Pure logic
// ============================================================================

#[test]
fn settings_cap_review_horizon_for_e8_tenants() {
    let mut s = GovernanceSettings::default();
    assert!(s.validate().is_ok());
    s.max_review_days = 366;
    assert!(s.validate().is_err());
    s.e8_tenant = false;
    assert!(s.validate().is_ok());
    s.max_review_days = 180;
    s.default_review_days = 200;
    assert!(s.validate().is_err());
    s.default_review_days = 90;
    s.campaign_duration_days = 400;
    assert!(s.validate().is_err());
}

#[test]
fn publish_gate_flags_missing_owner_justification_and_far_review_dates() {
    let s = GovernanceSettings::default();
    let mut a = rule("a", "hash", &hash(1));
    a.owner = " ".to_owned();
    let mut b = rule("b", "hash", &hash(2));
    b.justification = String::new();
    let mut c = rule("c", "hash", &hash(3));
    c.review_by = Some("2028-01-01".to_owned());
    let mut d = rule("d", "hash", &hash(4));
    d.review_by = Some("not a date".to_owned());
    let mut e = rule("e", "hash", &hash(5));
    e.review_by = Some("2026-06-30".to_owned());
    let mut disabled = rule("f", "hash", &hash(6));
    disabled.owner = String::new();
    disabled.enabled = false;
    let v = publish_gate_violations(&[a, b, c, d, e, disabled], &s, T0);
    let got: Vec<(&str, &GateProblem)> =
        v.iter().map(|x| (x.rule_id.as_str(), &x.problem)).collect();
    assert_eq!(
        got,
        vec![
            ("a", &GateProblem::MissingOwner),
            ("b", &GateProblem::MissingJustification),
            ("c", &GateProblem::ReviewByTooFar),
            ("d", &GateProblem::InvalidReviewBy),
        ]
    );
}

#[test]
fn review_by_parses_dates_and_timestamps() {
    assert_eq!(parse_review_by("2026-01-01"), Some(T0));
    assert_eq!(parse_review_by("2026-01-01T00:00:10Z"), Some(T0 + 10));
    assert_eq!(parse_review_by("tomorrow"), None);
}

#[test]
fn wildcard_breadth_and_user_writable_paths() {
    assert_eq!(wildcard_breadth("C:\\Program Files\\App\\app.exe"), 0);
    assert_eq!(wildcard_breadth("C:\\Program Files\\App\\*"), 1);
    assert!(wildcard_breadth("*") > 3);
    assert!(wildcard_breadth("C:\\*\\*.exe") > 3);
    assert!(is_user_writable_path("C:\\Users\\alex\\AppData\\tool.exe"));
    assert!(is_user_writable_path("%TEMP%\\setup.exe"));
    assert!(is_user_writable_path(
        "C:\\Program Files\\..\\Users\\alex\\tool.exe"
    ));
    assert!(is_user_writable_path(
        "C:\\Windows\\System32\\Tasks\\job.exe"
    ));
    assert!(!is_user_writable_path("C:\\Program Files\\App\\app.exe"));
}

#[test]
fn publisher_rules_need_a_product_ism_1471() {
    let bare = rule("p", "publisher", "CN=Example Software");
    let with_value = rule("q", "publisher", "CN=Example Software|Example Editor");
    let mut with_tag = rule("r", "publisher", "CN=Example Software");
    with_tag.tags = vec!["product:Example Editor".to_owned()];
    assert!(!publisher_rule_has_product(&bare));
    assert!(publisher_rule_has_product(&with_value));
    assert!(publisher_rule_has_product(&with_tag));
}

#[test]
fn signals_mark_revoked_publishers_and_vulnerable_hashes_high_risk() {
    let s = GovernanceSettings::default();
    let mut sig = GovernanceSignals::default();
    sig.revoked_publishers
        .insert("cn=example software".to_owned());
    sig.vulnerable_hashes.insert(hash(7));
    let p = rule("p", "publisher", "CN=Example Software|Editor");
    let h = rule("h", "hash", &hash(7).to_uppercase());
    let ok = rule("ok", "hash", &hash(8));
    assert!(sig.for_rule(&p).publisher_revoked);
    assert!(sig.for_rule(&p).is_high_risk(&s));
    assert!(sig.for_rule(&h).known_vulnerable);
    assert!(!sig.for_rule(&ok).is_high_risk(&s));
    let writable = rule("w", "path", "C:\\Users\\*\\Downloads\\*");
    assert!(sig.for_rule(&writable).is_high_risk(&s));
}

/// AC: a rule with zero hits in 120 days appears in the stale report.
#[test]
fn rule_with_no_hits_in_120_days_is_stale() {
    let s = GovernanceSettings::default();
    let now = T0 + 400 * DAY_SECS;
    let quiet = rule("quiet", "hash", &hash(1));
    let busy = rule("busy", "hash", &hash(2));
    let young = rule("young", "hash", &hash(3));
    let mut sig = GovernanceSignals::default();
    sig.rule_hits.insert(
        "quiet".to_owned(),
        RuleHitRecord {
            last_hit_secs: Some(now - 120 * DAY_SECS),
            hits_90d: 0,
            observed_since_secs: T0,
        },
    );
    sig.rule_hits.insert(
        "busy".to_owned(),
        RuleHitRecord {
            last_hit_secs: Some(now - DAY_SECS),
            hits_90d: 40,
            observed_since_secs: T0,
        },
    );
    // Observed for only 30 days: not enough evidence.
    sig.rule_hits.insert(
        "young".to_owned(),
        RuleHitRecord {
            last_hit_secs: None,
            hits_90d: 0,
            observed_since_secs: now - 30 * DAY_SECS,
        },
    );
    let rules = [&quiet, &busy, &young].map(|r| RuleInPolicy {
        policy_id: "pol",
        rule: r,
    });
    let found = stale_report(&rules, &[], &sig, &s, &|_| true, now);
    let no_hits: Vec<&str> = found
        .iter()
        .filter(|f| matches!(f.reason, StaleReason::NoHits { .. }))
        .map(|f| f.object_ref.as_str())
        .collect();
    assert_eq!(no_hits, vec!["rule:pol/quiet"]);
}

#[test]
fn stale_report_covers_every_reason() {
    let s = GovernanceSettings::default();
    let now = T0 + 200 * DAY_SECS;
    let broad = rule("broad", "path", "C:\\*\\*\\*.exe");
    let bare_pub = rule("pub", "publisher", "CN=Example Software");
    let absent = rule("absent", "hash", &hash(9));
    let mut orphan = rule("orphan", "hash", &hash(10));
    orphan.owner = "departed@example.com".to_owned();
    let mut ownerless = rule("ownerless", "hash", &hash(11));
    ownerless.owner = String::new();
    let mut sig = GovernanceSignals::default();
    sig.hash_last_seen.insert(hash(9), now - 100 * DAY_SECS);
    sig.hash_last_seen.insert(hash(10), now);
    sig.hash_last_seen.insert(hash(11), now);
    let rules = [&broad, &bare_pub, &absent, &orphan, &ownerless].map(|r| RuleInPolicy {
        policy_id: "pol",
        rule: r,
    });
    let exceptions = [
        ExceptionView {
            id: "ex1",
            display: "C:\\Tools\\*",
            expires_at_secs: Some(now - 1),
            revoked: false,
        },
        ExceptionView {
            id: "ex2",
            display: "revoked",
            expires_at_secs: Some(now - 1),
            revoked: true,
        },
    ];
    let exists = |o: &str| o.starts_with("group:");
    let found = stale_report(&rules, &exceptions, &sig, &s, &exists, now);
    let has = |r: &str, pred: &dyn Fn(&StaleReason) -> bool| {
        found.iter().any(|f| f.object_ref == r && pred(&f.reason))
    };
    assert!(has("rule:pol/broad", &|r| matches!(
        r,
        StaleReason::BroadWildcard { .. }
    )));
    assert!(has("rule:pol/pub", &|r| *r
        == StaleReason::PublisherWithoutProduct));
    assert!(has("rule:pol/absent", &|r| matches!(
        r,
        StaleReason::AbsentHash { .. }
    )));
    assert!(has("rule:pol/orphan", &|r| matches!(
        r,
        StaleReason::OrphanedOwner { .. }
    )));
    assert!(has("rule:pol/ownerless", &|r| *r == StaleReason::MissingOwner));
    assert!(has("exception:ex1", &|r| matches!(
        r,
        StaleReason::ExpiredException { .. }
    )));
    assert!(!found.iter().any(|f| f.object_ref == "exception:ex2"));
}

fn open_campaign(due_days: i64) -> ReviewCampaign {
    ReviewCampaign {
        id: "c1".to_owned(),
        tenant_id: "t".to_owned(),
        name: "Annual".to_owned(),
        scope: CampaignScope::default(),
        include: ItemKind::ALL.into_iter().collect(),
        created_at_secs: T0,
        due_at_secs: T0 + due_days * DAY_SECS,
        fallback_group: Some("group:security".to_owned()),
        status: CampaignStatus::Open,
        origin: CampaignOrigin::OnDemand,
        created_by: "admin".to_owned(),
        policy_versions_before: BTreeMap::new(),
        completed_at_secs: None,
        attestation_id: None,
    }
}

fn item(id: &str, reviewer: &str, decided: bool) -> ReviewItem {
    ReviewItem {
        id: id.to_owned(),
        campaign_id: "c1".to_owned(),
        kind: ItemKind::Rules,
        object_ref: format!("rule:p/{id}"),
        policy_id: Some("p".to_owned()),
        display: id.to_owned(),
        owner: reviewer.to_owned(),
        reviewer: reviewer.to_owned(),
        signals: RiskSignals::default(),
        high_risk: false,
        decision: decided.then(|| ItemDecision {
            decision: Decision::Attest,
            reviewer_id: reviewer.to_owned(),
            decided_at_secs: T0,
            comment: None,
            new_review_by_secs: None,
            change_ref: None,
        }),
    }
}

#[test]
fn notification_schedule_has_start_weekly_reminders_escalation_and_overdue() {
    let mut s = GovernanceSettings::default();
    s.managers
        .insert("alice".to_owned(), "mgr-alice".to_owned());
    let c = open_campaign(30);
    let items = [
        item("1", "alice", false),
        item("2", "bob", false),
        item("3", "carol", true),
    ];
    let sched = notification_schedule(&c, &items, &s);
    let summary: Vec<(NotificationKind, i64)> = sched
        .iter()
        .map(|n| (n.kind, (n.at_secs - T0) / DAY_SECS))
        .collect();
    assert_eq!(
        summary,
        vec![
            (NotificationKind::CampaignStart, 0),
            (NotificationKind::WeeklyReminder, 7),
            (NotificationKind::WeeklyReminder, 14),
            (NotificationKind::WeeklyReminder, 21),
            (NotificationKind::Escalation, 23),
            (NotificationKind::WeeklyReminder, 28),
            (NotificationKind::Overdue, 30),
        ]
    );
    assert_eq!(sched[0].recipients, vec!["alice", "bob", "carol"]);
    // Reminders go only to reviewers with pending items.
    assert_eq!(sched[1].recipients, vec!["alice", "bob"]);
    // Escalation: alice's manager, and the fallback group for bob.
    let esc = sched
        .iter()
        .find(|n| n.kind == NotificationKind::Escalation)
        .unwrap();
    assert_eq!(esc.recipients, vec!["group:security", "mgr-alice"]);
    // Completed campaigns schedule nothing; fully decided ones only the start.
    let mut done = c.clone();
    done.status = CampaignStatus::Completed;
    assert!(notification_schedule(&done, &items, &s).is_empty());
    let decided = [item("1", "alice", true)];
    assert_eq!(notification_schedule(&c, &decided, &s).len(), 1);
}

#[test]
fn control_status_tracks_overdue_and_completion() {
    let s = GovernanceSettings::default();
    let mut c = open_campaign(30);
    let st = |cs: &[ReviewCampaign], now| control_status("ISM-1582", ItemKind::Rules, cs, &s, now);
    assert_eq!(st(&[], T0).state, ControlState::NotAssessed);
    assert_eq!(
        st(std::slice::from_ref(&c), T0 + DAY_SECS).state,
        ControlState::NotAssessed
    );
    let overdue = st(std::slice::from_ref(&c), T0 + 31 * DAY_SECS);
    assert_eq!(overdue.state, ControlState::Ineffective);
    assert_eq!(overdue.overdue_campaigns, vec!["c1"]);
    c.status = CampaignStatus::Completed;
    c.completed_at_secs = Some(T0 + 32 * DAY_SECS);
    assert_eq!(
        st(std::slice::from_ref(&c), T0 + 33 * DAY_SECS).state,
        ControlState::Effective
    );
    // A year after completion without a new campaign the validation lapses.
    assert_eq!(
        st(
            std::slice::from_ref(&c),
            T0 + 32 * DAY_SECS + 366 * DAY_SECS
        )
        .state,
        ControlState::Ineffective
    );
    // A campaign that excludes rules does not validate ISM-1582.
    let mut other = c.clone();
    other.include = [ItemKind::PrivilegedAccounts].into_iter().collect();
    assert_eq!(
        st(&[other], T0 + 33 * DAY_SECS).state,
        ControlState::NotAssessed
    );
}

#[test]
fn decisions_require_comments_on_high_risk_and_bounded_renewals() {
    let s = GovernanceSettings::default();
    let c = open_campaign(30);
    let mut it = item("1", "alice", false);
    it.high_risk = true;
    let req = |d, comment: Option<&str>, rb| DecisionRequest {
        item_id: "1".to_owned(),
        decision: d,
        comment: comment.map(str::to_owned),
        new_review_by_secs: rb,
    };
    assert_eq!(
        campaign::decide(&c, &it, &req(Decision::Attest, None, None), "alice", &s, T0),
        Err(campaign::WorkflowError::CommentRequired)
    );
    assert_eq!(
        campaign::decide(
            &c,
            &it,
            &req(Decision::Renew, Some("  "), None),
            "alice",
            &s,
            T0
        ),
        Err(campaign::WorkflowError::CommentRequired)
    );
    // Retire and modify need no comment.
    assert!(campaign::decide(&c, &it, &req(Decision::Retire, None, None), "alice", &s, T0).is_ok());
    let renew = campaign::decide(
        &c,
        &it,
        &req(Decision::Renew, Some("still needed"), None),
        "alice",
        &s,
        T0,
    )
    .unwrap();
    assert_eq!(renew.new_review_by_secs, Some(T0 + 365 * DAY_SECS));
    assert!(matches!(
        campaign::decide(
            &c,
            &it,
            &req(Decision::Renew, Some("x"), Some(T0 + 366 * DAY_SECS)),
            "alice",
            &s,
            T0
        ),
        Err(campaign::WorkflowError::Invalid(_))
    ));
    assert!(matches!(
        campaign::decide(
            &c,
            &it,
            &req(Decision::Attest, Some("x"), Some(T0 + DAY_SECS)),
            "alice",
            &s,
            T0
        ),
        Err(campaign::WorkflowError::Invalid(_))
    ));
    let decided = item("2", "alice", true);
    assert_eq!(
        campaign::decide(
            &c,
            &decided,
            &req(Decision::Attest, None, None),
            "alice",
            &s,
            T0
        ),
        Err(campaign::WorkflowError::AlreadyDecided)
    );
}

#[test]
fn build_items_respects_scope_queue_and_fallback_reviewer() {
    let s = GovernanceSettings::default();
    let sig = GovernanceSignals::default();
    let mut orphan = rule("r2", "path", "C:\\Users\\*\\tool.exe");
    orphan.owner = "departed".to_owned();
    let mut publisher = rule("r3", "publisher", "CN=Example|Editor");
    publisher.owner = "alice".to_owned();
    let inv = Inventory {
        rules: vec![
            InventoryRule {
                policy_id: "p1".to_owned(),
                rule: rule("r1", "hash", &hash(1)),
            },
            InventoryRule {
                policy_id: "p1".to_owned(),
                rule: orphan,
            },
            InventoryRule {
                policy_id: "p2".to_owned(),
                rule: publisher,
            },
        ],
        ..Inventory::default()
    };
    let queued: BTreeSet<String> = ["rule:p2/r3".to_owned()].into_iter().collect();
    let meta = BTreeMap::new();
    let exists = |o: &str| o == "alice" || o.starts_with("group:");
    let ctx = BuildContext {
        settings: &s,
        signals: &sig,
        rule_meta: &meta,
        queued: &queued,
        owner_exists: &exists,
        fallback_group: Some("group:security"),
        now: T0,
    };
    let scope = CampaignScope {
        policy_ids: vec!["p1".to_owned()],
        ..CampaignScope::default()
    };
    let include: BTreeSet<ItemKind> = [ItemKind::Rules].into_iter().collect();
    let mut n = 0;
    let mut next = || {
        n += 1;
        format!("i{n}")
    };
    let items = campaign::build_items("c", &include, &scope, &inv, &ctx, &mut next);
    let refs: Vec<(&str, &str, bool, ItemKind)> = items
        .iter()
        .map(|i| {
            (
                i.object_ref.as_str(),
                i.reviewer.as_str(),
                i.high_risk,
                i.kind,
            )
        })
        .collect();
    assert_eq!(
        refs,
        vec![
            ("rule:p1/r1", "group:app-owners", false, ItemKind::Rules),
            ("rule:p1/r2", "group:security", true, ItemKind::Rules),
            // Out of scope and kind, but queued from the stale report.
            ("rule:p2/r3", "alice", false, ItemKind::TrustedPublishers),
        ]
    );
}

#[test]
fn scheduling_follows_the_anniversary_of_the_last_completion() {
    let s = GovernanceSettings::default();
    let meta = vec![RuleGovernance {
        object_ref: "rule:p/r".to_owned(),
        policy_id: "p".to_owned(),
        rule_id: "r".to_owned(),
        owner: "a".to_owned(),
        justification: "j".to_owned(),
        created_by: "a".to_owned(),
        approved_by: vec![],
        ticket_ref: None,
        created_at_secs: T0,
        review_by_secs: T0 + 365 * DAY_SECS,
        last_reviewed_at_secs: None,
        last_reviewed_by: None,
    }];
    assert!(!campaign::should_schedule(
        &[],
        &[],
        &s,
        T0 + 999 * DAY_SECS
    ));
    assert!(!campaign::should_schedule(
        &[],
        &meta,
        &s,
        T0 + 364 * DAY_SECS
    ));
    assert!(campaign::should_schedule(
        &[],
        &meta,
        &s,
        T0 + 365 * DAY_SECS
    ));
    let mut done = open_campaign(30);
    done.status = CampaignStatus::Completed;
    done.completed_at_secs = Some(T0 + 400 * DAY_SECS);
    assert!(!campaign::should_schedule(
        std::slice::from_ref(&done),
        &meta,
        &s,
        T0 + 700 * DAY_SECS
    ));
    assert!(campaign::should_schedule(
        std::slice::from_ref(&done),
        &meta,
        &s,
        T0 + 765 * DAY_SECS
    ));
    let open = open_campaign(30);
    assert!(!campaign::should_schedule(
        &[open],
        &meta,
        &s,
        T0 + 999 * DAY_SECS
    ));
    let mut off = s.clone();
    off.auto_campaigns = false;
    assert!(!campaign::should_schedule(
        &[],
        &meta,
        &off,
        T0 + 999 * DAY_SECS
    ));
}

#[test]
fn attestation_signature_verifies_and_detects_tampering() {
    let signer = AttestationSigner::generate().unwrap();
    let mut c = open_campaign(30);
    let items = [item("1", "alice", true), item("2", "bob", true)];
    let body = campaign::complete(
        &mut c,
        &items,
        "att-1".to_owned(),
        BTreeMap::new(),
        T0 + DAY_SECS,
    )
    .unwrap();
    assert_eq!(c.status, CampaignStatus::Completed);
    let att = signer.sign(body).unwrap();
    let key = signer.public_key().unwrap();
    assert!(verify_attestation(&att, &key));
    let mut tampered = att.clone();
    tampered.body.items[0].decision = Decision::Retire;
    assert!(!verify_attestation(&tampered, &key));
    let mut resigned_digest = tampered.clone();
    resigned_digest.digest = attestation_digest(&resigned_digest.body);
    assert!(!verify_attestation(&resigned_digest, &key));
    // Another key does not verify it.
    let other = AttestationSigner::generate().unwrap().public_key().unwrap();
    assert!(!verify_attestation(&att, &other));
    // Incomplete campaigns cannot complete.
    let mut c2 = open_campaign(30);
    assert_eq!(
        campaign::complete(
            &mut c2,
            &[item("1", "a", false)],
            "x".to_owned(),
            BTreeMap::new(),
            T0
        ),
        Err(campaign::WorkflowError::Incomplete(1))
    );
}

fn golden_attestation() -> Attestation {
    let body = AttestationBody {
        schema: ATTESTATION_SCHEMA.to_owned(),
        id: "att-1".to_owned(),
        tenant_id: "t".to_owned(),
        campaign_id: "c1".to_owned(),
        campaign_name: "Annual, 2026".to_owned(),
        campaign_created_at_secs: T0,
        campaign_due_at_secs: T0 + 30 * DAY_SECS,
        completed_at_secs: T0 + 10 * DAY_SECS,
        items: vec![AttestedItem {
            item_id: "i1".to_owned(),
            kind: ItemKind::Rules,
            object_ref: "rule:p/r1".to_owned(),
            display: "=cmd".to_owned(),
            owner: "alice".to_owned(),
            high_risk: true,
            decision: Decision::Renew,
            reviewer_id: "alice".to_owned(),
            decided_at_secs: T0 + DAY_SECS,
            comment: Some("still \"needed\"".to_owned()),
            new_review_by_secs: Some(T0 + 300 * DAY_SECS),
            change_ref: None,
        }],
        reviewers: ["alice".to_owned()].into_iter().collect(),
        policy_versions_before: [("p".to_owned(), 1)].into_iter().collect(),
        policy_versions_after: [("p".to_owned(), 2)].into_iter().collect(),
    };
    Attestation {
        digest: attestation_digest(&body),
        body,
        kid: "kid".to_owned(),
        algorithm: "ecdsa-p384-sha384".to_owned(),
        signature: "c2ln".to_owned(),
        audit_seq: Some(7),
        audit_entry_hash: Some("h".to_owned()),
    }
}

#[test]
fn attestation_csv_golden() {
    let att = golden_attestation();
    let csv = export::attestation_csv(&att);
    let expected = format!(
        "field,value\r\n\
schema,palisade.governance-attestation.v1\r\n\
attestation_id,att-1\r\n\
campaign_id,c1\r\n\
campaign_name,\"Annual, 2026\"\r\n\
created_at,{T0}\r\n\
due_at,{}\r\n\
completed_at,{}\r\n\
reviewers,alice\r\n\
policy_versions_before,p=r1\r\n\
policy_versions_after,p=r2\r\n\
digest_sha256,{}\r\n\
kid,kid\r\n\
algorithm,ecdsa-p384-sha384\r\n\
signature,c2ln\r\n\
audit_seq,7\r\n\
\r\n\
item_id,kind,object_ref,display,owner,high_risk,decision,reviewer,decided_at,comment,new_review_by,change_ref\r\n\
i1,rules,rule:p/r1,'=cmd,alice,true,renew,alice,{},\"still \"\"needed\"\"\",{},\r\n",
        T0 + 30 * DAY_SECS,
        T0 + 10 * DAY_SECS,
        att.digest,
        T0 + DAY_SECS,
        T0 + 300 * DAY_SECS,
    );
    assert_eq!(csv, expected);
}

#[test]
fn attestation_and_register_pdfs_render() {
    let pdf = export::attestation_pdf(&golden_attestation()).unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
    let pdf = export::register_pdf(&[]).unwrap();
    assert!(pdf.starts_with(b"%PDF-"));
}

#[test]
fn register_csv_golden() {
    let rows = vec![export::RegisterRow {
        id: "ex1".to_owned(),
        kind: "path_exclusion".to_owned(),
        object_ref: "C:\\Tools\\*".to_owned(),
        scope: "{\"users\":[\"S-1-5-21-1\"]}".to_owned(),
        justification: "Build agents".to_owned(),
        compensating_controls: vec!["EDR monitoring (lifetime 90d, review 1)".to_owned()],
        risk_rating_before: "high".to_owned(),
        risk_rating_after: "medium".to_owned(),
        caveats: String::new(),
        owner: "alice".to_owned(),
        accepted_by: "ciso".to_owned(),
        accepted_at_secs: Some(T0),
        expires_at_secs: Some(T0 + 100),
        next_review_secs: T0 + 50,
        ticket_ref: "CHG-9".to_owned(),
        status: "active".to_owned(),
    }];
    let expected = format!(
        "id,kind,object_ref,scope,justification,compensating_controls,risk_rating_before,risk_rating_after,caveats,owner,accepted_by,accepted_at,expires_at,next_review,ticket_ref,status\r\n\
ex1,path_exclusion,C:\\Tools\\*,\"{{\"\"users\"\":[\"\"S-1-5-21-1\"\"]}}\",Build agents,\"EDR monitoring (lifetime 90d, review 1)\",high,medium,,alice,ciso,{T0},{},{},CHG-9,active\r\n",
        T0 + 100,
        T0 + 50
    );
    assert_eq!(export::register_csv(&rows), expected);
}

// ============================================================================
// HTTP workflow on a fake clock
// ============================================================================

fn exception_body(now: i64, expires_days: i64, risk_after: &str) -> Value {
    json!({
        "kind": "path_exclusion",
        "object_ref": "C:\\BuildTools\\*",
        "scope": { "endpoints": ["build-01"] },
        "justification": "Build agents compile signed tools",
        "compensating_controls": ["EDR monitoring"],
        "compensating_control_details": [{
            "description": "EDR monitoring",
            "lifetime_days": 90,
            "review_date_secs": now + 80 * DAY_SECS,
        }],
        "risk_before": "high",
        "risk_after": risk_after,
        "caveats": "Build hosts only",
        "ticket_ref": "CHG-42",
        "expires_at_unix_secs": now + expires_days * DAY_SECS,
        "next_review_at_unix_secs": now + 90 * DAY_SECS,
    })
}

/// AC: creating an exception with `expires_at` 13 months out is rejected.
#[tokio::test]
async fn exception_expiring_thirteen_months_out_is_rejected() {
    let h = Harness::new();
    let admin = h.token(&["exception.manage", "exception.view"]);
    let now = h.now();
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/exceptions",
            &admin,
            Some(exception_body(now, 396, "medium")),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["detail"].as_str().unwrap().contains("expires_at"));
    let mut bad_control = exception_body(now, 30, "medium");
    bad_control["compensating_control_details"][0]["review_date_secs"] =
        json!(now + 400 * DAY_SECS);
    let (st, _) = h
        .call("POST", "/api/v1/exceptions", &admin, Some(bad_control))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/exceptions",
            &admin,
            Some(exception_body(now, 364, "medium")),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["status"], "active");
}

/// Permission tests: only `risk.accept` holders may accept residual risk.
#[tokio::test]
async fn only_risk_accept_holders_accept_high_residual_risk() {
    let h = Harness::new();
    let manager = h.token(&["exception.manage", "exception.view"]);
    let acceptor = h.token(&["risk.accept", "exception.view"]);
    let now = h.now();
    let (st, ex) = h
        .call(
            "POST",
            "/api/v1/exceptions",
            &manager,
            Some(exception_body(now, 30, "high")),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(ex["status"], "pending_approval");
    assert!(ex["accepted_by"].is_null());
    let id = ex["id"].as_str().unwrap();
    let uri = format!("/api/v1/exceptions/{id}/accept-risk");
    let (st, body) = h.call("POST", &uri, &manager, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["missing_permission"], "risk.accept");
    let (st, body) = h.call("POST", &uri, &acceptor, None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "active");
    assert!(body["accepted_at_unix_secs"].as_i64().is_some());
    // Accepting twice conflicts.
    let (st, _) = h.call("POST", &uri, &acceptor, None).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // A creator holding risk.accept accepts at creation.
    let both = h.token(&["exception.manage", "risk.accept"]);
    let (_, ex2) = h
        .call(
            "POST",
            "/api/v1/exceptions",
            &both,
            Some(exception_body(now, 30, "critical")),
        )
        .await;
    assert_eq!(ex2["status"], "active");
    assert!(ex2["accepted_by"].is_string());
    // risk.accept is never grantable through the built-in Policy Manager.
    let pm = h.state.rbac.get_role("Policy Manager").unwrap().perm_set();
    assert!(!pm.contains("risk.accept"));
    assert!(pm.contains("governance.review"));
}

#[tokio::test]
async fn expired_exceptions_are_disabled_and_logged_by_the_sweep() {
    let h = Harness::new();
    let admin = h.token(&["exception.manage", "exception.view", "audit.view"]);
    let now = h.now();
    let (_, ex) = h
        .call(
            "POST",
            "/api/v1/exceptions",
            &admin,
            Some(exception_body(now, 10, "medium")),
        )
        .await;
    let id = ex["id"].as_str().unwrap().to_owned();
    h.advance_days(11);
    // Effective status is expired before the sweep runs.
    let (_, reg) = h
        .call("GET", "/api/v1/governance/register", &admin, None)
        .await;
    assert_eq!(reg["items"][0]["status"], "expired");
    let out = routes::sweep_tenant(&h.state, &h.tenant()).await;
    assert_eq!(out.expired_exceptions, vec![id.clone()]);
    let (_, got) = h
        .call("GET", &format!("/api/v1/exceptions/{id}"), &admin, None)
        .await;
    assert_eq!(got["status"], "expired");
    assert!(
        h.state
            .audit
            .all_for_tenant(&h.tenant())
            .iter()
            .any(|e| e.action == "exception.expired" && e.target_id == id)
    );
    // A second sweep changes nothing.
    assert!(
        routes::sweep_tenant(&h.state, &h.tenant())
            .await
            .expired_exceptions
            .is_empty()
    );
}

/// AC: a campaign with 50 rules; reviewers attest, retire and renew; the
/// attestation is produced and exported. AC: overdue makes ISM-1582
/// ineffective, completion makes it effective.
#[tokio::test]
async fn fifty_rule_campaign_end_to_end() {
    let h = Harness::new();
    let admin = h.token(&[
        "policy.view",
        "policy.create",
        "policy.edit_draft",
        "policy.publish",
        "governance.view",
        "governance.manage",
        "exception.view",
    ]);
    let reviewer = h.token(&["governance.view", "governance.review"]);
    let reviewer_editor = h.token(&["governance.view", "governance.review", "policy.edit_draft"]);
    let viewer = h.token(&["governance.view"]);
    let rules: Vec<PolicyRule> = (0..50)
        .map(|i| rule(&format!("r{i:02}"), "hash", &hash(i)))
        .collect();
    let policy = h.publish_policy(&admin, rules).await;

    // Ownership metadata recorded on publish with the default horizon.
    let (_, meta) = h
        .call("GET", "/api/v1/governance/rules", &admin, None)
        .await;
    assert_eq!(meta["total"], 50);
    assert_eq!(meta["items"][0]["review_by_secs"], T0 + 365 * DAY_SECS);
    assert_eq!(meta["items"][0]["owner"], "group:app-owners");

    // Viewers cannot start campaigns.
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &viewer,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["missing_permission"], "governance.manage");

    let (st, created) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &admin,
            Some(json!({ "name": "Annual ruleset review", "include": ["rules"] })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let cid = created["campaign"]["id"].as_str().unwrap().to_owned();
    let items = created["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 50);
    assert_eq!(created["campaign"]["policy_versions_before"][&policy], 1);
    // A second open campaign is refused.
    let (st, _) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &admin,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Start notification is sent immediately.
    let (_, notes) = h
        .call(
            "GET",
            &format!("/api/v1/governance/campaigns/{cid}/notifications"),
            &admin,
            None,
        )
        .await;
    assert_eq!(notes["sent"].as_array().unwrap().len(), 1);
    assert_eq!(notes["sent"][0]["kind"], "campaign_start");

    // Before due: ISM-1582 not yet assessed. After due: ineffective, banner shown.
    let ism = |v: &Value| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["control"] == "ISM-1582")
            .unwrap()["state"]
            .clone()
    };
    let (_, ctl) = h
        .call("GET", "/api/v1/governance/controls", &viewer, None)
        .await;
    assert_eq!(ism(&ctl), "not_assessed");
    h.advance_days(31);
    let sweep = routes::sweep_tenant(&h.state, &h.tenant()).await;
    assert!(sweep.notifications >= 4, "{sweep:?}");
    let (_, ctl) = h
        .call("GET", "/api/v1/governance/controls", &viewer, None)
        .await;
    assert_eq!(ism(&ctl), "ineffective");
    let (_, prompts) = h
        .call("GET", "/api/v1/governance/prompts", &viewer, None)
        .await;
    assert!(
        prompts["banner"]
            .as_str()
            .unwrap()
            .contains("Annual ruleset review")
    );
    assert!(routes::console_banner(&h.state, &h.tenant()).is_some());

    // Completing early is refused.
    let (st, body) = h
        .call(
            "POST",
            &format!("/api/v1/governance/campaigns/{cid}/complete"),
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(body["detail"].as_str().unwrap().contains("50"));

    let decisions_uri = format!("/api/v1/governance/campaigns/{cid}/decisions");
    // A reviewer without `policy.edit_draft` cannot open a policy draft via `retire`.
    let (st, body) = h
        .call(
            "POST",
            &decisions_uri,
            &reviewer,
            Some(json!({ "item_id": items[45]["id"], "decision": "retire", "comment": "unused" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.edit_draft");
    assert!(
        h.state
            .policies
            .active_draft(&h.tenant(), &policy)
            .is_none()
    );

    // Decisions: 40 attest, 5 renew (reviewer only), 5 retire (reviewer with policy.edit_draft).
    for (n, it) in items.iter().enumerate() {
        let (tok, decision) = match n {
            0..40 => (
                &reviewer,
                json!({ "item_id": it["id"], "decision": "attest" }),
            ),
            40..45 => (
                &reviewer,
                json!({
                    "item_id": it["id"],
                    "decision": "renew",
                    "comment": "still required",
                    "new_review_by_secs": h.now() + 200 * DAY_SECS,
                }),
            ),
            _ => (
                &reviewer_editor,
                json!({ "item_id": it["id"], "decision": "retire", "comment": "unused" }),
            ),
        };
        let (st, body) = h.call("POST", &decisions_uri, tok, Some(decision)).await;
        assert_eq!(st, StatusCode::OK, "{n}: {body}");
    }
    // Deciding twice conflicts.
    let (st, _) = h
        .call(
            "POST",
            &decisions_uri,
            &reviewer,
            Some(json!({ "item_id": items[0]["id"], "decision": "attest" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Retirements opened a draft through the normal change workflow.
    let draft = h.state.policies.active_draft(&h.tenant(), &policy).unwrap();
    let disabled = draft.document.rules.iter().filter(|r| !r.enabled).count();
    assert_eq!(disabled, 5);
    // Renewals updated rule metadata.
    let (_, meta) = h
        .call("GET", "/api/v1/governance/rules", &admin, None)
        .await;
    let renewed = meta["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["review_by_secs"] == h.now() + 200 * DAY_SECS)
        .count();
    assert_eq!(renewed, 5);

    let (st, att) = h
        .call(
            "POST",
            &format!("/api/v1/governance/campaigns/{cid}/complete"),
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{att}");
    assert_eq!(att["body"]["items"].as_array().unwrap().len(), 50);
    assert_eq!(att["body"]["policy_versions_before"][&policy], 1);
    assert_eq!(att["body"]["policy_versions_after"][&policy], 1);
    assert!(att["audit_seq"].as_i64().is_some());
    let att_id = att["body"]["id"].as_str().unwrap().to_owned();

    // ISM-1582 is effective after completion, and the banner clears.
    let (_, ctl) = h
        .call("GET", "/api/v1/governance/controls", &viewer, None)
        .await;
    assert_eq!(ism(&ctl), "effective");
    assert!(routes::console_banner(&h.state, &h.tenant()).is_none());

    // Signed, and hash-chained into the admin audit.
    let (_, ver) = h
        .call(
            "GET",
            &format!("/api/v1/governance/attestations/{att_id}/verify"),
            &viewer,
            None,
        )
        .await;
    assert_eq!(ver["signature_valid"], true);
    assert_eq!(ver["audit_chained"], true);
    assert_eq!(ver["audit_chain"]["valid"], true);

    // Exports.
    let (st, ct, csv) = h
        .raw(
            &format!("/api/v1/governance/attestations/{att_id}?format=csv"),
            &viewer,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("text/csv"));
    let csv = String::from_utf8(csv).unwrap();
    assert_eq!(csv.matches(",attest,").count(), 40);
    assert_eq!(csv.matches(",renew,").count(), 5);
    assert_eq!(csv.matches(",retire,").count(), 5);
    let (st, ct, pdf) = h
        .raw(
            &format!("/api/v1/governance/attestations/{att_id}?format=pdf"),
            &viewer,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ct, "application/pdf");
    assert!(pdf.starts_with(b"%PDF-"));

    // The next scheduled campaign starts a year after completion.
    h.advance_days(364);
    assert!(
        routes::sweep_tenant(&h.state, &h.tenant())
            .await
            .campaign_created
            .is_none()
    );
    h.advance_days(2);
    let out = routes::sweep_tenant(&h.state, &h.tenant()).await;
    let next = out.campaign_created.expect("scheduled campaign");
    let (_, list) = h
        .call("GET", "/api/v1/governance/campaigns", &viewer, None)
        .await;
    let scheduled = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == next)
        .unwrap();
    assert_eq!(scheduled["origin"], "scheduled");
}

#[tokio::test]
async fn publish_gate_and_change_testing_gate() {
    let h = Harness::new();
    let admin = h.token(&[
        "policy.view",
        "policy.create",
        "policy.edit_draft",
        "policy.publish",
        "governance.manage",
        "governance.view",
    ]);
    let (st, _) = h
        .call(
            "PUT",
            "/api/v1/governance/settings",
            &admin,
            Some(json!({ "publish_gate": true, "require_change_testing": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = h
        .call(
            "PUT",
            "/api/v1/governance/settings",
            &admin,
            Some(json!({ "max_review_days": 400 })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (_, p) = h
        .call(
            "POST",
            "/api/v1/policies",
            &admin,
            Some(json!({ "name": "Gated" })),
        )
        .await;
    let id = p["id"].as_str().unwrap().to_owned();
    let mut bad = rule("r1", "hash", &hash(1));
    bad.owner = String::new();
    let (st, _) = h
        .call(
            "PUT",
            &format!("/api/v1/policies/{id}/draft"),
            &admin,
            Some(json!({ "document": { "rules": [bad] } })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let publish = format!("/api/v1/policies/{id}/publish");
    let (st, body) = h.call("POST", &publish, &admin, Some(json!({}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["violations"][0]["problem"], "missing_owner");

    let good = rule("r1", "hash", &hash(1));
    h.call(
        "PUT",
        &format!("/api/v1/policies/{id}/draft"),
        &admin,
        Some(json!({ "document": { "rules": [good] } })),
    )
    .await;
    // Adding an application needs a linked passing test.
    let (st, body) = h.call("POST", &publish, &admin, Some(json!({}))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        body["type"]
            .as_str()
            .unwrap()
            .ends_with("change-testing-required")
    );
    let failing = json!({ "test_evidence": { "kind": "harness_run", "reference": "run-1", "passed": false } });
    let (st, _) = h.call("POST", &publish, &admin, Some(failing)).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let passing =
        json!({ "test_evidence": { "kind": "simulation", "reference": "sim-7", "passed": true } });
    let (st, _) = h
        .call(
            "POST",
            &format!("/api/v1/governance/publish-check/{id}"),
            &admin,
            Some(passing.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = h.call("POST", &publish, &admin, Some(passing)).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let evidence = h.state.governance.test_evidence(&h.tenant());
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].link.reference, "sim-7");
    assert_eq!(evidence[0].revision_no, 1);
}

#[tokio::test]
async fn stale_report_queue_and_retirement_proposal() {
    let h = Harness::new();
    let admin = h.token(&[
        "policy.view",
        "policy.create",
        "policy.edit_draft",
        "policy.publish",
        "governance.manage",
        "governance.view",
    ]);
    let policy = h
        .publish_policy(
            &admin,
            vec![rule("old", "hash", &hash(1)), rule("new", "hash", &hash(2))],
        )
        .await;
    h.advance_days(200);
    let now = h.now();
    let (st, _) = h
        .call(
            "POST",
            "/api/v1/governance/signals",
            &admin,
            Some(json!({ "rule_hits": {
                "old": { "last_hit_secs": now - 120 * DAY_SECS, "hits_90d": 0, "observed_since_secs": T0 },
                "new": { "last_hit_secs": now - DAY_SECS, "hits_90d": 12, "observed_since_secs": T0 },
            }})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, stale) = h
        .call("GET", "/api/v1/governance/stale", &admin, None)
        .await;
    let old_ref = format!("rule:{policy}/old");
    let items = stale["items"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|f| f["object_ref"] == old_ref && f["reason"] == "no_hits")
    );
    assert!(
        !items
            .iter()
            .any(|f| f["object_ref"] == format!("rule:{policy}/new"))
    );

    // One-click add to next campaign.
    let (st, _) = h
        .call(
            "POST",
            "/api/v1/governance/queue",
            &admin,
            Some(json!({ "object_refs": [old_ref] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, c) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &admin,
            Some(json!({ "include": ["exceptions"] })),
        )
        .await;
    let refs: Vec<&str> = c["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["object_ref"].as_str().unwrap())
        .collect();
    assert_eq!(refs, vec![old_ref.as_str()]);
    assert_eq!(c["items"][0]["signals"]["hits_90d"], 0);

    // One-click propose retirement opens a draft disabling the rule.
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/governance/queue",
            &admin,
            Some(json!({ "object_refs": [old_ref], "action": "propose_retirement" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let draft = h.state.policies.active_draft(&h.tenant(), &policy).unwrap();
    let old = draft.document.rules.iter().find(|r| r.id == "old").unwrap();
    assert!(!old.enabled);
}

#[tokio::test]
async fn register_exports_csv_and_pdf() {
    let h = Harness::new();
    let admin = h.token(&["exception.manage", "exception.view"]);
    let now = h.now();
    h.call(
        "POST",
        "/api/v1/exceptions",
        &admin,
        Some(exception_body(now, 30, "medium")),
    )
    .await;
    let (st, ct, csv) = h
        .raw("/api/v1/governance/register?format=csv", &admin)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("text/csv"));
    let csv = String::from_utf8(csv).unwrap();
    assert!(csv.starts_with("id,kind,object_ref,scope,justification,compensating_controls"));
    assert!(csv.contains("EDR monitoring (lifetime 90d"));
    assert!(csv.contains("CHG-42"));
    let (st, ct, pdf) = h
        .raw("/api/v1/governance/register?format=pdf", &admin)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ct, "application/pdf");
    assert!(pdf.starts_with(b"%PDF-"));
    let (st, _, _) = h
        .raw("/api/v1/governance/register?format=xml", &admin)
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn high_risk_attest_without_comment_is_refused_over_http() {
    let h = Harness::new();
    let admin = h.token(&[
        "policy.view",
        "policy.create",
        "policy.edit_draft",
        "policy.publish",
        "governance.manage",
        "governance.review",
    ]);
    h.publish_policy(
        &admin,
        vec![rule("wide", "path", "C:\\Users\\*\\AppData\\*")],
    )
    .await;
    let (_, c) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &admin,
            Some(json!({ "include": ["rules"] })),
        )
        .await;
    let cid = c["campaign"]["id"].as_str().unwrap();
    let it = &c["items"][0];
    assert_eq!(it["high_risk"], true);
    assert_eq!(it["signals"]["user_writable_path"], true);
    let uri = format!("/api/v1/governance/campaigns/{cid}/decisions");
    let (st, body) = h
        .call(
            "POST",
            &uri,
            &admin,
            Some(json!({ "item_id": it["id"], "decision": "attest" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body["type"].as_str().unwrap().ends_with("comment-required"));
    let (st, _) = h
        .call(
            "POST",
            &uri,
            &admin,
            Some(
                json!({ "item_id": it["id"], "decision": "attest", "comment": "owner confirmed" }),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn governance_is_tenant_scoped() {
    let h = Harness::new();
    let admin = h.token(&["governance.manage", "governance.view"]);
    let (_, c) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &admin,
            Some(json!({})),
        )
        .await;
    let cid = c["campaign"]["id"].as_str().unwrap();
    assert!(h.state.governance.campaign("other-tenant", cid).is_none());
    assert!(h.state.governance.campaigns("other-tenant").is_empty());
}

#[tokio::test]
async fn governance_draft_mutations_enforce_policy_edit_draft_and_object_scope() {
    use crate::mgmt::auth::{CSRF_COOKIE_NAME, CSRF_HEADER_NAME, SESSION_COOKIE_NAME};
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let h = Harness::new();
    let full_admin = h.token(&[
        "policy.view",
        "policy.create",
        "policy.edit_draft",
        "policy.publish",
        "governance.manage",
        "governance.review",
        "governance.view",
    ]);
    let gov_only = h.token(&["governance.manage", "governance.view", "governance.review"]);

    let policy_a = h
        .publish_policy(&full_admin, vec![rule("ra", "hash", &hash(1))])
        .await;
    let policy_b = h
        .publish_policy(&full_admin, vec![rule("rb", "hash", &hash(2))])
        .await;
    let ref_a = format!("rule:{policy_a}/ra");
    let ref_b = format!("rule:{policy_b}/rb");

    // 1. Token without `policy.edit_draft` can queue for next campaign, but cannot `propose_retirement`.
    let (st, _) = h
        .call(
            "POST",
            "/api/v1/governance/queue",
            &gov_only,
            Some(json!({ "object_refs": [&ref_a] })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, body) = h
        .call(
            "POST",
            "/api/v1/governance/queue",
            &gov_only,
            Some(json!({ "object_refs": [&ref_a], "action": "propose_retirement" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.edit_draft");
    assert!(
        h.state
            .policies
            .active_draft(&h.tenant(), &policy_a)
            .is_none()
    );

    // 2. Session principal with tenant-wide governance perms + `policy.edit_draft` scoped ONLY to `policy_a`.
    let tenant = h.tenant();
    let password = "ValidPassword123456!";
    let user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            tenant.clone(),
            "scoped-rev".to_owned(),
            "scoped-rev@example.com".to_owned(),
            "Scoped Reviewer".to_owned(),
            password,
            false,
            false,
        )
        .unwrap();
    let gov_role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            tenant.clone(),
            "Governance Reviewer".to_owned(),
            "Tenant-wide governance access".to_owned(),
            vec![
                "governance.manage".to_owned(),
                "governance.review".to_owned(),
                "governance.view".to_owned(),
            ],
            false,
            false,
            None,
        )
        .unwrap();
    let draft_role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            tenant.clone(),
            "Policy Draft Editor".to_owned(),
            "Scoped draft editor".to_owned(),
            vec!["policy.edit_draft".to_owned()],
            false,
            false,
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: h.state.next_id().to_string(),
                principal_id: user.id.clone(),
                role_id: gov_role.id,
                scope: RoleScope {
                    tenant_id: tenant.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: Vec::new(),
                    policy_ids: Vec::new(),
                    rule_group_ids: Vec::new(),
                },
                valid_from_secs: h.now() - 60,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: Some("system".to_owned()),
            },
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: h.state.next_id().to_string(),
                principal_id: user.id.clone(),
                role_id: draft_role.id,
                scope: RoleScope {
                    tenant_id: tenant.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: Vec::new(),
                    policy_ids: vec![policy_a.clone()],
                    rule_group_ids: Vec::new(),
                },
                valid_from_secs: h.now() - 60,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: Some("system".to_owned()),
            },
            None,
        )
        .unwrap();
    let (_, issued) = h
        .state
        .auth
        .login(
            &tenant,
            "scoped-rev",
            password,
            None,
            "127.0.0.1",
            "test",
            false,
            3600,
            86_400,
            h.state.next_id(),
            h.now(),
        )
        .unwrap();
    let send_session = |uri: String, payload: Value| {
        let app = h.app.clone();
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={}; {CSRF_COOKIE_NAME}={}",
            issued.raw_session_token, issued.raw_csrf_token
        );
        let csrf = issued.raw_csrf_token.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(&uri)
                .header(header::COOKIE, cookie)
                .header(CSRF_HEADER_NAME, csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let st = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, body)
        }
    };

    // Mixed [policy_a, policy_b] queue retirement fails all-or-nothing with 403 and opens ZERO drafts.
    let (st, body) = send_session(
        "/api/v1/governance/queue".to_owned(),
        json!({ "object_refs": [&ref_a, &ref_b], "action": "propose_retirement" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.edit_draft");
    assert!(h.state.policies.active_draft(&tenant, &policy_a).is_none());
    assert!(h.state.policies.active_draft(&tenant, &policy_b).is_none());

    // Campaign decisions: retiring policy_b is 403, retiring policy_a succeeds.
    let (st, created) = h
        .call(
            "POST",
            "/api/v1/governance/campaigns",
            &full_admin,
            Some(json!({ "include": ["rules"] })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let cid = created["campaign"]["id"].as_str().unwrap();
    let items = created["items"].as_array().unwrap();
    let item_a = items.iter().find(|i| i["object_ref"] == ref_a).unwrap()["id"]
        .as_str()
        .unwrap();
    let item_b = items.iter().find(|i| i["object_ref"] == ref_b).unwrap()["id"]
        .as_str()
        .unwrap();
    let decisions_uri = format!("/api/v1/governance/campaigns/{cid}/decisions");

    let (st, body) = send_session(
        decisions_uri.clone(),
        json!({ "item_id": item_b, "decision": "retire", "comment": "out of scope" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.edit_draft");
    assert!(h.state.policies.active_draft(&tenant, &policy_b).is_none());

    let (st, body) = send_session(
        decisions_uri,
        json!({ "item_id": item_a, "decision": "retire", "comment": "in scope" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(h.state.policies.active_draft(&tenant, &policy_a).is_some());
}
