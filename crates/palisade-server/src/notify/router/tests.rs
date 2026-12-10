use std::collections::BTreeMap;

use super::*;

/// A directory backed by maps.
#[derive(Default)]
pub struct MapDirectory {
    pub roles: BTreeMap<String, Vec<Contact>>,
    pub approvers: Vec<Contact>,
    pub requestor: Option<Contact>,
    pub parents: BTreeMap<String, String>,
    pub prefs: BTreeMap<String, Preferences>,
}

pub fn user(id: &str, locale: &str) -> Contact {
    Contact {
        key: id.to_owned(),
        user_id: Some(id.to_owned()),
        display_name: id.to_uppercase(),
        email: Some(format!("{id}@example.com")),
        locale: locale.to_owned(),
    }
}

impl Directory for MapDirectory {
    fn expand(&self, _event: &NotificationEvent, r: &Recipient) -> Vec<Contact> {
        match r {
            Recipient::User(u) => vec![user(u, "en")],
            Recipient::Role(role) | Recipient::Group(role) => {
                self.roles.get(role).cloned().unwrap_or_default()
            }
            Recipient::Approvers => self.approvers.clone(),
            Recipient::Requestor => self.requestor.clone().into_iter().collect(),
            Recipient::Address(_) => Vec::new(),
        }
    }

    fn group_ancestors(&self, _tenant: &str, group: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = group.to_owned();
        while let Some(p) = self.parents.get(&cur) {
            out.push(p.clone());
            cur = p.clone();
        }
        out
    }

    fn preferences(&self, user_id: &str) -> Preferences {
        self.prefs.get(user_id).cloned().unwrap_or(Preferences {
            muted: Default::default(),
            email: true,
            console: true,
        })
    }
}

pub fn channels() -> BTreeMap<String, ChannelKind> {
    [
        ("mail".to_owned(), ChannelKind::Email),
        ("chat".to_owned(), ChannelKind::Webhook),
        ("bell".to_owned(), ChannelKind::Console),
    ]
    .into_iter()
    .collect()
}

pub fn rule(id: &str, trigger: Trigger) -> NotificationRule {
    NotificationRule {
        id: id.to_owned(),
        trigger,
        scope: Scope {
            tenant_id: "t1".into(),
            host_groups: Vec::new(),
            hosts: Vec::new(),
            include_children: false,
        },
        channels: vec!["mail".into()],
        recipients: vec![Recipient::User("alice".into())],
        template_id: "alert".into(),
        digest: DigestMode::None,
        quiet_hours: None,
        enabled: true,
        include_cmdline: false,
        recipient_limit_per_hour: DEFAULT_RECIPIENT_LIMIT_PER_HOUR,
    }
}

fn alert(sev: Severity) -> NotificationEvent {
    NotificationEvent::new("e1", EventType::Alert, "t1", 0).with_severity(sev)
}

#[test]
fn rules_match_by_event_type_or_minimum_severity() {
    let d = MapDirectory::default();
    let by_type = rule("r", Trigger::EventTypes(vec![EventType::AgentOffline]));
    assert!(by_type.matches(
        &NotificationEvent::new("e", EventType::AgentOffline, "t1", 0),
        &d
    ));
    assert!(!by_type.matches(&alert(Severity::Critical), &d));
    let by_sev = rule("r", Trigger::MinSeverity(Severity::High));
    assert!(by_sev.matches(&alert(Severity::High), &d));
    assert!(by_sev.matches(&alert(Severity::Critical), &d));
    assert!(!by_sev.matches(&alert(Severity::Medium), &d));
    assert!(!by_sev.matches(&NotificationEvent::new("e", EventType::Alert, "t1", 0), &d));
}

#[test]
fn rules_never_match_another_tenant_or_when_disabled() {
    let d = MapDirectory::default();
    let r = rule("r", Trigger::MinSeverity(Severity::Info));
    let mut e = alert(Severity::Critical);
    e.tenant_id = "t2".into();
    assert!(!r.matches(&e, &d));
    let mut off = r;
    off.enabled = false;
    assert!(!off.matches(&alert(Severity::Critical), &d));
}

#[test]
fn scope_by_group_honours_include_children() {
    let d = MapDirectory {
        parents: [
            ("child".to_owned(), "parent".to_owned()),
            ("parent".into(), "root".into()),
        ]
        .into_iter()
        .collect(),
        ..MapDirectory::default()
    };
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.scope.host_groups = vec!["root".into()];
    let e = alert(Severity::High).on_host(Some("child"), Some("h1"));
    assert!(!r.matches(&e, &d));
    r.scope.include_children = true;
    assert!(r.matches(&e, &d));
    let none = alert(Severity::High);
    assert!(!r.matches(&none, &d));
}

#[test]
fn scope_by_host_matches_only_listed_hosts() {
    let d = MapDirectory::default();
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.scope.hosts = vec!["h1".into()];
    assert!(r.matches(&alert(Severity::High).on_host(None, Some("h1")), &d));
    assert!(!r.matches(&alert(Severity::High).on_host(None, Some("h2")), &d));
}

#[test]
fn routing_fans_out_per_channel_kind_and_deduplicates_contacts() {
    let d = MapDirectory {
        roles: [(
            "admins".to_owned(),
            vec![user("alice", "en"), user("bob", "fr")],
        )]
        .into_iter()
        .collect(),
        ..MapDirectory::default()
    };
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.channels = vec!["mail".into(), "chat".into(), "bell".into(), "gone".into()];
    r.recipients = vec![
        Recipient::User("alice".into()),
        Recipient::Role("admins".into()),
        Recipient::Address("Ops@Example.com".into()),
    ];
    let mut router = Router::new(vec![r]);
    let out = router.route(&alert(Severity::High), &channels(), &d, 0);
    let count = |k: ChannelKind| out.iter().filter(|d| d.kind == k).count();
    assert_eq!(count(ChannelKind::Email), 3);
    assert_eq!(count(ChannelKind::Webhook), 1);
    assert_eq!(count(ChannelKind::Console), 2);
    assert!(out.iter().all(|d| d.disposition == Disposition::Send));
    assert!(
        out.iter()
            .any(|d| d.recipient_key() == "addr:ops@example.com")
    );
}

#[test]
fn per_recipient_rate_limit_overflows_into_an_hourly_digest() {
    let d = MapDirectory::default();
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.recipient_limit_per_hour = 3;
    let mut router = Router::new(vec![r]);
    let start = 10 * HOUR_SECS + 5;
    let mut dispositions = Vec::new();
    for i in 0..5 {
        let out = router.route(&alert(Severity::Low), &channels(), &d, start + i);
        dispositions.push(out[0].disposition.clone());
    }
    assert_eq!(
        dispositions[..3],
        [Disposition::Send, Disposition::Send, Disposition::Send]
    );
    assert_eq!(
        dispositions[3],
        Disposition::Digest {
            window_start: 10 * HOUR_SECS,
            window_secs: HOUR_SECS
        }
    );
    // A new hour resets the limit.
    let out = router.route(&alert(Severity::Low), &channels(), &d, 11 * HOUR_SECS);
    assert_eq!(out[0].disposition, Disposition::Send);
}

#[test]
fn default_recipient_limit_is_thirty_per_hour() {
    let d = MapDirectory::default();
    let mut router = Router::new(vec![rule("r", Trigger::MinSeverity(Severity::Info))]);
    let sent = (0..40)
        .filter(|i| {
            let mut e = alert(Severity::Low);
            e.id = format!("e{i}");
            router.route(&e, &channels(), &d, 100)[0].disposition == Disposition::Send
        })
        .count();
    assert_eq!(sent, 30);
}

#[test]
fn alert_rule_limit_rolls_overflow_into_the_digest() {
    let d = MapDirectory::default();
    let mut router = Router::new(vec![rule("r", Trigger::MinSeverity(Severity::Info))]);
    router.alert_rule_limit_per_hour = 2;
    let mut e = alert(Severity::Low);
    e.alert_rule_id = Some("ar1".into());
    let sends: Vec<bool> = (0..3)
        .map(|_| router.route(&e, &channels(), &d, 0)[0].disposition == Disposition::Send)
        .collect();
    assert_eq!(sends, [true, true, false]);
}

#[test]
fn digest_rules_hold_every_message_for_their_window() {
    let d = MapDirectory::default();
    let mut r = rule("r", Trigger::EventTypes(vec![EventType::AgentOffline]));
    r.digest = DigestMode::Daily;
    let mut router = Router::new(vec![r]);
    let e = NotificationEvent::new("e", EventType::AgentOffline, "t1", 0);
    let out = router.route(&e, &channels(), &d, DAY_SECS * 3 + 100);
    assert_eq!(
        out[0].disposition,
        Disposition::Digest {
            window_start: DAY_SECS * 3,
            window_secs: DAY_SECS
        }
    );
}

#[test]
fn quiet_hours_wrap_midnight_in_the_rule_zone_and_critical_bypasses() {
    let q = QuietHours {
        start_hour: 22,
        end_hour: 7,
        time_zone: "Australia/Sydney".into(),
        critical_bypasses: true,
    };
    // 2026-01-01T12:00Z is 23:00 in Sydney (AEDT, +11).
    let at = 1_767_268_800;
    assert!(q.contains(at));
    // 2026-01-01T01:00Z is 12:00 in Sydney.
    assert!(!q.contains(1_767_229_200));

    let d = MapDirectory::default();
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.quiet_hours = Some(q);
    let mut router = Router::new(vec![r]);
    let out = router.route(&alert(Severity::High), &channels(), &d, at);
    assert!(matches!(out[0].disposition, Disposition::Digest { .. }));
    let out = router.route(&alert(Severity::Critical), &channels(), &d, at);
    assert_eq!(out[0].disposition, Disposition::Send);
}

#[test]
fn equal_quiet_hours_bounds_mean_never_quiet() {
    let q = QuietHours {
        start_hour: 5,
        end_hour: 5,
        time_zone: "UTC".into(),
        critical_bypasses: false,
    };
    assert!(!(0..24).any(|h| q.contains(h * HOUR_SECS)));
}

#[test]
fn user_preferences_suppress_muted_types_and_channels() {
    let mut d = MapDirectory::default();
    d.prefs.insert(
        "alice".into(),
        Preferences {
            muted: [EventType::Alert].into_iter().collect(),
            email: true,
            console: true,
        },
    );
    d.prefs.insert(
        "bob".into(),
        Preferences {
            muted: Default::default(),
            email: false,
            console: true,
        },
    );
    let mut r = rule("r", Trigger::MinSeverity(Severity::Info));
    r.recipients = vec![
        Recipient::User("alice".into()),
        Recipient::User("bob".into()),
    ];
    let mut router = Router::new(vec![r]);
    let out = router.route(&alert(Severity::High), &channels(), &d, 0);
    assert_eq!(out.len(), 2);
    assert!(
        out.iter()
            .all(|d| matches!(d.disposition, Disposition::Suppressed { .. }))
    );
}

#[test]
fn builtin_rules_cover_the_issue_defaults() {
    let rules = builtin_rules("t1", "mail", "bell");
    let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    for want in [
        "builtin.approval_requested",
        "builtin.approval_decided",
        "builtin.critical_alert",
        "builtin.agent_offline",
        "builtin.integration_failure",
        "builtin.report_delivered",
    ] {
        assert!(ids.contains(&want), "{want}");
    }
    let offline = rules
        .iter()
        .find(|r| r.id == "builtin.agent_offline")
        .unwrap();
    assert_eq!(offline.digest, DigestMode::Daily);
    assert!(rules.iter().all(|r| !r.include_cmdline));
    let templates = crate::notify::template::builtin_sources();
    assert!(
        rules
            .iter()
            .all(|r| templates.contains_key(r.template_id.as_str()))
    );
}

#[test]
fn escalation_is_due_only_after_the_sla_for_undecided_requests() {
    assert!(!escalation_due(100, 60, false, 159));
    assert!(escalation_due(100, 60, false, 160));
    assert!(!escalation_due(100, 60, true, 1000));
    assert!(!escalation_due(100, 0, false, 1000));
}

#[test]
fn rules_round_trip_through_json() {
    let mut r = rule("r", Trigger::MinSeverity(Severity::High));
    r.recipients.push(Recipient::Approvers);
    r.quiet_hours = Some(QuietHours {
        start_hour: 1,
        end_hour: 2,
        time_zone: "UTC".into(),
        critical_bypasses: true,
    });
    let json = serde_json::to_string(&r).unwrap();
    assert_eq!(serde_json::from_str::<NotificationRule>(&json).unwrap(), r);
}
