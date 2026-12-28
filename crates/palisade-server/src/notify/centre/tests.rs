use std::sync::Arc;

use ring::signature::Ed25519KeyPair;
use serde_json::Value;

use super::*;
use crate::notify::SecretRef;
use crate::notify::approval::MemoryNonces;
use crate::notify::channels::HttpResponse;
use crate::notify::channels::webhook::WebhookFormat;
use crate::notify::channels::webhook::tests::MockTransport;
use crate::notify::egress::EgressPolicy;
use crate::notify::egress::tests::StaticResolver;
use crate::notify::event::Severity;
use crate::notify::outbox::MemoryOutbox;
use crate::notify::router::tests::{MapDirectory, rule, user};
use crate::notify::router::{HOUR_SECS, Recipient, Trigger};
use crate::notify::template::CardDialect;
use crate::notify::test_support::MapSecrets;

const NOW: i64 = 1_767_225_600;

struct Harness {
    centre: NotificationCentre,
    http: Arc<MockTransport>,
    outbox: Arc<MemoryOutbox>,
    console: Arc<ConsoleInbox>,
    pkcs8: Vec<u8>,
}

fn harness(rules: Vec<crate::notify::router::NotificationRule>) -> Harness {
    let http = Arc::new(MockTransport::default());
    let outbox = Arc::new(MemoryOutbox::default());
    let console = Arc::new(ConsoleInbox::default());
    let mut channels = BTreeMap::new();
    channels.insert(
        "chat".to_owned(),
        ChannelConfig::Webhook(WebhookConfig {
            name: "ops".into(),
            url: SecretRef::new("chat.url"),
            format: WebhookFormat::Card(CardDialect::CardV1),
            signing_secret: None,
        }),
    );
    channels.insert("bell".to_owned(), ChannelConfig::Console);
    let mut tenants = BTreeMap::new();
    tenants.insert(
        "t1".to_owned(),
        TenantSettings {
            branding: Branding {
                tenant_name: "Example Org".into(),
                ..Branding::default()
            },
            console_url: "https://console.example.com/".into(),
        },
    );
    let directory = MapDirectory {
        approvers: vec![user("alice", "en")],
        requestor: Some(user("sam", "en")),
        ..MapDirectory::default()
    };
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .unwrap()
        .as_ref()
        .to_vec();
    let centre = NotificationCentre::new(
        Router::new(rules),
        channels,
        builtin_templates().unwrap(),
        tenants,
        Arc::new(directory),
        outbox.clone(),
        Senders {
            email: None,
            webhook: Some(WebhookSender {
                transport: http.clone(),
                resolver: Arc::new(StaticResolver::with(&[(
                    "hooks.example.com",
                    "93.184.216.34",
                )])),
                egress: EgressPolicy::default(),
                secrets: Arc::new(MapSecrets::with(&[(
                    "chat.url",
                    "https://hooks.example.com/services/x",
                )])),
            }),
            console: console.clone(),
        },
        Some(ApprovalLinks::from_pkcs8(&pkcs8).unwrap()),
    )
    .unwrap();
    Harness {
        centre,
        http,
        outbox,
        console,
        pkcs8,
    }
}

fn approval_rule() -> crate::notify::router::NotificationRule {
    let mut r = rule(
        "approvals",
        Trigger::EventTypes(vec![EventType::ApprovalRequested]),
    );
    r.channels = vec!["chat".into(), "bell".into()];
    r.recipients = vec![Recipient::Approvers];
    r.template_id = "approval_requested".into();
    r
}

fn approval_event() -> NotificationEvent {
    NotificationEvent::new("ev-1", EventType::ApprovalRequested, "t1", NOW)
        .field("file.name", "setup.exe")
        .field("host.name", "pc-01")
        .field("requester.name", "Sam")
        .for_request("req-7")
}

#[tokio::test]
async fn an_approval_card_posts_to_the_webhook_and_the_link_approves_after_sso() {
    let h = harness(vec![approval_rule()]);
    assert_eq!(h.centre.publish(&approval_event(), NOW).unwrap(), 2);
    // Publishing the same event again creates nothing.
    assert_eq!(h.centre.publish(&approval_event(), NOW).unwrap(), 0);

    let report = h.centre.deliver_due(NOW).await;
    assert_eq!(report.sent, 2);

    // The chat card went to the mock webhook.
    let reqs = h.http.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let card: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let content = &card["attachments"][0]["content"];
    assert_eq!(
        content["body"][0]["text"],
        "Approval needed: setup.exe on pc-01"
    );
    // A webhook is not bound to one approver, so it links to the console.
    let actions = content["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0]["url"], "https://console.example.com/");

    // The approver's bell got a message with a signed approve link.
    let bell = h.console.list("alice");
    assert_eq!(bell.len(), 1);
    let approve = bell[0]
        .body
        .lines()
        .find_map(|l| l.strip_prefix("Review: "))
        .unwrap()
        .to_owned();
    let token = approve
        .strip_prefix("https://console.example.com/approvals/link/")
        .unwrap();

    // Opening it after SSO as alice approves the request, once.
    let links = ApprovalLinks::from_pkcs8(&h.pkcs8).unwrap();
    let nonces = MemoryNonces::default();
    assert!(
        links
            .redeem(token, "mallory", "t1", &nonces, NOW + 30)
            .is_err()
    );
    let decision = links
        .redeem(token, "alice", "t1", &nonces, NOW + 30)
        .unwrap();
    assert_eq!(decision.request_id, "req-7");
    assert_eq!(decision.decision, LinkDecision::Approve);
    assert_eq!(decision.channel, "chat");
    assert!(
        links
            .redeem(token, "alice", "t1", &nonces, NOW + 31)
            .is_err()
    );
}

#[tokio::test]
async fn rate_limited_messages_roll_into_an_hourly_digest() {
    let mut r = rule("alerts", Trigger::MinSeverity(Severity::Low));
    r.channels = vec!["chat".into()];
    r.recipient_limit_per_hour = 2;
    let h = harness(vec![r]);
    let start = NOW - NOW.rem_euclid(HOUR_SECS);
    for i in 0..5 {
        let e = NotificationEvent::new(format!("a{i}"), EventType::Alert, "t1", start + i)
            .with_severity(Severity::High)
            .field("alert.title", format!("Alert {i}"));
        h.centre.publish(&e, start + i).unwrap();
    }
    assert_eq!(h.centre.deliver_due(start + 10).await.sent, 2);
    // Nothing rolls up before the hour ends.
    assert_eq!(h.centre.flush_digests(start + HOUR_SECS - 1), 0);
    assert_eq!(h.centre.flush_digests(start + HOUR_SECS), 1);
    assert_eq!(h.centre.deliver_due(start + HOUR_SECS).await.sent, 1);

    let reqs = h.http.requests.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    let digest: Value = serde_json::from_slice(&reqs[2].body).unwrap();
    let content = &digest["attachments"][0]["content"];
    assert_eq!(
        content["body"][0]["text"],
        "3 notifications for Example Org"
    );
    let summary = content["body"][1]["text"].as_str().unwrap();
    for i in 2..5 {
        assert!(summary.contains(&format!("Alert {i}")), "{summary}");
    }
    let suppressed = h.outbox.list("t1", Some(Status::Suppressed));
    assert_eq!(suppressed.len(), 3);
    assert!(suppressed.iter().all(|e| e.folded_into.is_some()));
}

#[tokio::test]
async fn failed_sends_retry_with_backoff_then_fail() {
    let mut r = rule("alerts", Trigger::MinSeverity(Severity::Low));
    r.channels = vec!["chat".into()];
    let mut h = harness(vec![r]);
    h.centre.retry = RetryPolicy {
        max_attempts: 3,
        base_secs: 10,
        max_delay_secs: 60,
    };
    let fail = || {
        Ok(HttpResponse {
            status: 503,
            retry_after_secs: None,
            body: vec![],
        })
    };
    h.http
        .responses
        .lock()
        .unwrap()
        .extend([fail(), fail(), fail()]);
    let e = NotificationEvent::new("a", EventType::Alert, "t1", NOW).with_severity(Severity::High);
    h.centre.publish(&e, NOW).unwrap();

    assert_eq!(h.centre.deliver_due(NOW).await.retried, 1);
    // Not due again until the backoff passes.
    assert_eq!(
        h.centre.deliver_due(NOW + 9).await,
        DeliveryReport::default()
    );
    assert_eq!(h.centre.deliver_due(NOW + 10).await.retried, 1);
    assert_eq!(h.centre.deliver_due(NOW + 30).await.failed, 1);
    let failed = h.outbox.list("t1", Some(Status::Failed));
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].attempts, 3);
    assert!(failed[0].last_error.as_deref().unwrap().contains("503"));
}

#[tokio::test]
async fn a_retry_that_succeeds_is_marked_sent() {
    let mut r = rule("alerts", Trigger::MinSeverity(Severity::Low));
    r.channels = vec!["chat".into()];
    let h = harness(vec![r]);
    h.http
        .responses
        .lock()
        .unwrap()
        .push(Err(NotifyError::retryable("connection reset")));
    let e = NotificationEvent::new("a", EventType::Alert, "t1", NOW).with_severity(Severity::High);
    h.centre.publish(&e, NOW).unwrap();
    h.centre.deliver_due(NOW).await;
    assert_eq!(h.centre.deliver_due(NOW + 3600).await.sent, 1);
    assert_eq!(h.outbox.list("t1", Some(Status::Sent)).len(), 1);
}

#[tokio::test]
async fn the_test_button_sends_immediately() {
    let h = harness(vec![]);
    h.centre.test_send("t1", "chat", None, NOW).await.unwrap();
    let reqs = h.http.requests.lock().unwrap();
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(
        body["attachments"][0]["content"]["body"][0]["text"],
        "Palisade test notification"
    );
    assert!(h.outbox.list("t1", None).is_empty());
}

#[test]
fn preview_renders_sample_events_with_placeholder_links() {
    let h = harness(vec![]);
    let m = h
        .centre
        .preview("approval_requested", &approval_event(), "en")
        .unwrap();
    assert!(m.text.contains("approvals/link/preview"), "{}", m.text);
    assert!(h.centre.preview("nope", &approval_event(), "en").is_err());
}

#[test]
fn configuration_errors_are_caught_up_front() {
    let mut bad = approval_rule();
    bad.template_id = "missing".into();
    let build = |rules| {
        NotificationCentre::new(
            Router::new(rules),
            BTreeMap::new(),
            builtin_templates().unwrap(),
            BTreeMap::new(),
            Arc::new(MapDirectory::default()),
            Arc::new(MemoryOutbox::default()),
            Senders {
                email: None,
                webhook: None,
                console: Arc::new(ConsoleInbox::default()),
            },
            None,
        )
    };
    assert!(build(vec![bad]).is_err());
    assert!(build(vec![approval_rule()]).is_err(), "unknown channel");
}

#[test]
fn the_cmdline_reaches_messages_only_when_the_rule_opts_in() {
    let mut r = rule("alerts", Trigger::MinSeverity(Severity::Low));
    r.channels = vec!["bell".into()];
    let e = NotificationEvent::new("a", EventType::Alert, "t1", NOW)
        .with_severity(Severity::High)
        .field("process.cmdline", "tool.exe --flag");
    let h = harness(vec![r.clone()]);
    h.centre.publish(&e, NOW).unwrap();
    let text = &h.outbox.list("t1", None)[0].message.text;
    assert!(text.contains("(not included)"), "{text}");
    r.include_cmdline = true;
    let h = harness(vec![r]);
    h.centre.publish(&e, NOW).unwrap();
    assert!(
        h.outbox.list("t1", None)[0]
            .message
            .text
            .contains("tool.exe --flag")
    );
}

#[tokio::test]
async fn flush_digests_isolates_tenants_and_distinct_windows() {
    let mut r1 = rule("alerts-t1", Trigger::MinSeverity(Severity::Low));
    r1.channels = vec!["chat".into()];
    r1.recipient_limit_per_hour = 1;
    let mut r2 = rule("alerts-t2", Trigger::MinSeverity(Severity::Low));
    r2.scope.tenant_id = "t2".into();
    r2.channels = vec!["chat".into()];
    r2.recipient_limit_per_hour = 1;
    let h = harness(vec![r1, r2]);
    let start = NOW - NOW.rem_euclid(HOUR_SECS);
    let close = start + HOUR_SECS;

    // Two tenants share the same channel name ("chat"), recipient ("channel:chat"),
    // and closing digest window (start, HOUR_SECS).
    for tenant in ["t1", "t2"] {
        for i in 0..3 {
            let e = NotificationEvent::new(format!("ev-{i}"), EventType::Alert, tenant, start + i)
                .with_severity(Severity::High)
                .field("alert.title", format!("{tenant} Alert {i}"));
            h.centre.publish(&e, start + i).unwrap();
        }
    }
    // Also insert an overlapping daily-window held entry for t1 closing at the same timestamp.
    let daily_start = close - 24 * HOUR_SECS;
    let mut daily_entry = h.outbox.list("t1", Some(Status::Queued))[0].clone();
    daily_entry.id = 0;
    daily_entry.event_id = "ev-daily-0".into();
    daily_entry.digest_window = Some((daily_start, 24 * HOUR_SECS));
    assert!(h.outbox.insert(daily_entry).is_some());

    // Deliver immediate rows (1 per tenant).
    assert_eq!(h.centre.deliver_due(start + 10).await.sent, 2);

    // Flush at window close: must emit 3 digests (t1 hourly, t1 daily, t2 hourly)
    // with zero collisions and leave nothing stuck in digest_ready.
    assert_eq!(h.centre.flush_digests(close), 3);
    assert!(h.outbox.digest_ready(close).is_empty());

    assert_eq!(h.centre.deliver_due(close).await.sent, 3);
    // Both t1 and t2 have their held rows folded into digests.
    let t1_suppressed = h.outbox.list("t1", Some(Status::Suppressed));
    let t2_suppressed = h.outbox.list("t2", Some(Status::Suppressed));
    assert_eq!(t1_suppressed.len(), 3);
    assert_eq!(t2_suppressed.len(), 2);
    assert!(t1_suppressed.iter().all(|e| e.folded_into.is_some()));
    assert!(t2_suppressed.iter().all(|e| e.folded_into.is_some()));
    // t1 hourly and t1 daily folded into two distinct digest rows.
    let mut t1_digest_ids: Vec<u64> = t1_suppressed.iter().filter_map(|e| e.folded_into).collect();
    t1_digest_ids.sort_unstable();
    t1_digest_ids.dedup();
    assert_eq!(t1_digest_ids.len(), 2);
}
