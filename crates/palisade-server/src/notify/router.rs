//! Notification routing (#205): which rules match an event, who receives
//! it on which channel, and whether it goes now, into a digest, or nowhere.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::event::{EventType, NotificationEvent, Severity};

/// The default per-rule, per-recipient send limit, per hour.
pub const DEFAULT_RECIPIENT_LIMIT_PER_HOUR: u32 = 30;
/// The default send limit per alert rule, per hour.
pub const DEFAULT_ALERT_RULE_LIMIT_PER_HOUR: u32 = 10;
/// Seconds in a digest hour.
pub const HOUR_SECS: i64 = 3600;
/// Seconds in a digest day.
pub const DAY_SECS: i64 = 86_400;

/// What makes a rule fire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Any of these event types.
    EventTypes(Vec<EventType>),
    /// An alert at or above this severity.
    MinSeverity(Severity),
}

/// Which part of a tenant a rule covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    /// The tenant. Rules never match another tenant's events.
    pub tenant_id: String,
    /// Host groups; empty means every group.
    #[serde(default)]
    pub host_groups: Vec<String>,
    /// Hosts; empty means every host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Whether child groups of `host_groups` match too.
    #[serde(default)]
    pub include_children: bool,
}

/// A rule recipient before expansion.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "id")]
pub enum Recipient {
    /// A console user.
    User(String),
    /// Every user holding an RBAC role.
    Role(String),
    /// Every member of a user group.
    Group(String),
    /// A static email address.
    Address(String),
    /// The approvers of the event's request (E11).
    Approvers,
    /// The user who raised the event's request.
    Requestor,
}

/// How a rule batches its messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestMode {
    /// Send each message as it happens.
    #[default]
    None,
    /// One summary per hour.
    Hourly,
    /// One summary per day.
    Daily,
}

impl DigestMode {
    /// The digest window length in seconds, if any.
    #[must_use]
    pub const fn window_secs(self) -> Option<i64> {
        match self {
            Self::None => None,
            Self::Hourly => Some(HOUR_SECS),
            Self::Daily => Some(DAY_SECS),
        }
    }
}

/// Hours when messages are held and delivered as a digest afterwards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    /// Start hour (0-23), inclusive.
    pub start_hour: u8,
    /// End hour (0-23), exclusive. May be less than `start_hour` to wrap
    /// midnight.
    pub end_hour: u8,
    /// IANA time zone, for example `Australia/Sydney`.
    pub time_zone: String,
    /// Whether critical alerts still go out during quiet hours.
    #[serde(default = "yes")]
    pub critical_bypasses: bool,
}

const fn yes() -> bool {
    true
}

impl QuietHours {
    /// Whether `at_secs` falls inside the quiet window. An unknown zone is
    /// treated as UTC.
    #[must_use]
    pub fn contains(&self, at_secs: i64) -> bool {
        let Ok(ts) = jiff::Timestamp::from_second(at_secs) else {
            return false;
        };
        let tz = jiff::tz::TimeZone::get(&self.time_zone).unwrap_or(jiff::tz::TimeZone::UTC);
        let hour = ts.to_zoned_datetime(tz).hour();
        let (s, e, h) = (
            i16::from(self.start_hour),
            i16::from(self.end_hour),
            i16::from(hour),
        );
        if s == e {
            false
        } else if s < e {
            (s..e).contains(&h)
        } else {
            h >= s || h < e
        }
    }
}

/// A notification rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRule {
    /// Rule id.
    pub id: String,
    /// What makes it fire.
    pub trigger: Trigger,
    /// Where it applies.
    pub scope: Scope,
    /// Channel ids to deliver on.
    pub channels: Vec<String>,
    /// Who receives it.
    pub recipients: Vec<Recipient>,
    /// The template to render.
    pub template_id: String,
    /// Digest mode.
    #[serde(default)]
    pub digest: DigestMode,
    /// Quiet hours.
    #[serde(default)]
    pub quiet_hours: Option<QuietHours>,
    /// Whether the rule is active.
    pub enabled: bool,
    /// Whether templates may render the command line. Off by default.
    #[serde(default)]
    pub include_cmdline: bool,
    /// The per-recipient send limit per hour.
    #[serde(default = "default_recipient_limit")]
    pub recipient_limit_per_hour: u32,
}

const fn default_recipient_limit() -> u32 {
    DEFAULT_RECIPIENT_LIMIT_PER_HOUR
}

impl NotificationRule {
    /// Whether this rule fires for `event`, ignoring recipients.
    #[must_use]
    pub fn matches(&self, event: &NotificationEvent, directory: &dyn Directory) -> bool {
        if !self.enabled || event.tenant_id != self.scope.tenant_id {
            return false;
        }
        let triggered = match &self.trigger {
            Trigger::EventTypes(types) => types.contains(&event.event_type),
            Trigger::MinSeverity(min) => {
                event.event_type == EventType::Alert && event.severity.is_some_and(|s| s >= *min)
            }
        };
        triggered && self.in_scope(event, directory)
    }

    fn in_scope(&self, event: &NotificationEvent, directory: &dyn Directory) -> bool {
        let s = &self.scope;
        if !s.hosts.is_empty() && !event.host_id.as_ref().is_some_and(|h| s.hosts.contains(h)) {
            return false;
        }
        if s.host_groups.is_empty() {
            return true;
        }
        let Some(group) = &event.host_group_id else {
            return false;
        };
        if s.host_groups.contains(group) {
            return true;
        }
        s.include_children
            && directory
                .group_ancestors(&event.tenant_id, group)
                .iter()
                .any(|a| s.host_groups.contains(a))
    }
}

/// Per-user notification preferences.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    /// Event types the user muted.
    #[serde(default)]
    pub muted: BTreeSet<EventType>,
    /// Whether the user accepts email.
    #[serde(default = "yes")]
    pub email: bool,
    /// Whether the user accepts in-console notifications.
    #[serde(default = "yes")]
    pub console: bool,
}

/// One resolved recipient.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Contact {
    /// A stable key: the user id, or `addr:<email>` for a static address.
    pub key: String,
    /// The console user id, if the contact is a user.
    pub user_id: Option<String>,
    /// The display name.
    pub display_name: String,
    /// The email address, if known.
    pub email: Option<String>,
    /// The locale, for example `en-AU`.
    pub locale: String,
}

/// Looks up users, roles, groups and host-group parents.
pub trait Directory: Send + Sync {
    /// The contacts behind `recipient` for `event`.
    fn expand(&self, event: &NotificationEvent, recipient: &Recipient) -> Vec<Contact>;
    /// The ancestors of host group `group`, nearest first.
    fn group_ancestors(&self, tenant_id: &str, group: &str) -> Vec<String>;
    /// The preferences of user `user_id`.
    fn preferences(&self, user_id: &str) -> Preferences;
}

/// The kinds of channel, for routing decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Email; one message per recipient.
    Email,
    /// A team-chat or HTTP webhook; one message per rule, not per recipient.
    Webhook,
    /// In-console bell; one entry per user recipient.
    Console,
}

/// What happens to one routed message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum Disposition {
    /// Send now.
    Send,
    /// Hold for the digest window starting at `window_start`.
    Digest {
        /// Window start, epoch seconds.
        window_start: i64,
        /// Window length, seconds.
        window_secs: i64,
    },
    /// Drop it, recording why.
    Suppressed {
        /// The reason, for the admin outbox view.
        reason: String,
    },
}

/// One routed message: a rule, a channel and (for per-recipient channels) a
/// contact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// The rule that matched.
    pub rule_id: String,
    /// The channel id.
    pub channel_id: String,
    /// The channel kind.
    pub kind: ChannelKind,
    /// The recipient. `None` for webhook channels.
    pub contact: Option<Contact>,
    /// What to do with it.
    pub disposition: Disposition,
}

impl Delivery {
    /// The key that identifies this recipient for rate limits and digests.
    #[must_use]
    pub fn recipient_key(&self) -> String {
        match &self.contact {
            Some(c) => c.key.clone(),
            None => format!("channel:{}", self.channel_id),
        }
    }
}

/// Hourly send counters for rate limits. Windows are fixed clock hours.
#[derive(Clone, Debug, Default)]
pub struct RateLimiter {
    window: i64,
    counts: BTreeMap<String, u32>,
}

impl RateLimiter {
    /// Counts one send against `key` and returns whether it fits under
    /// `limit` for the hour containing `now_secs`.
    pub fn try_acquire(&mut self, key: &str, limit: u32, now_secs: i64) -> bool {
        let window = now_secs.div_euclid(HOUR_SECS);
        if window != self.window {
            self.window = window;
            self.counts.clear();
        }
        let n = self.counts.entry(key.to_owned()).or_insert(0);
        if *n >= limit {
            return false;
        }
        *n += 1;
        true
    }
}

/// The routing engine.
#[derive(Clone, Debug)]
pub struct Router {
    rules: Vec<NotificationRule>,
    /// Per-alert-rule send limit per hour.
    pub alert_rule_limit_per_hour: u32,
    limiter: RateLimiter,
}

impl Router {
    /// A router over `rules`.
    #[must_use]
    pub fn new(rules: Vec<NotificationRule>) -> Self {
        Self {
            rules,
            alert_rule_limit_per_hour: DEFAULT_ALERT_RULE_LIMIT_PER_HOUR,
            limiter: RateLimiter::default(),
        }
    }

    /// The rules.
    #[must_use]
    pub fn rules(&self) -> &[NotificationRule] {
        &self.rules
    }

    /// The rule with `id`.
    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&NotificationRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Routes `event` at `now_secs`. `channels` maps channel ids to kinds;
    /// unknown channel ids are skipped.
    pub fn route(
        &mut self,
        event: &NotificationEvent,
        channels: &BTreeMap<String, ChannelKind>,
        directory: &dyn Directory,
        now_secs: i64,
    ) -> Vec<Delivery> {
        let mut out = Vec::new();
        let matching: Vec<NotificationRule> = self
            .rules
            .iter()
            .filter(|r| r.matches(event, directory))
            .cloned()
            .collect();
        // One alert-rule limit check per event, shared across all rules.
        let alert_over_limit = match &event.alert_rule_id {
            Some(id) if event.event_type == EventType::Alert && !matching.is_empty() => {
                !self.limiter.try_acquire(
                    &format!("alert-rule:{}:{id}", event.tenant_id),
                    self.alert_rule_limit_per_hour,
                    now_secs,
                )
            }
            _ => false,
        };
        for rule in &matching {
            let contacts = expand_recipients(rule, event, directory);
            for channel_id in &rule.channels {
                let Some(kind) = channels.get(channel_id).copied() else {
                    continue;
                };
                let targets: Vec<Option<Contact>> = match kind {
                    ChannelKind::Webhook => vec![None],
                    ChannelKind::Email => contacts
                        .iter()
                        .filter(|c| c.email.is_some())
                        .cloned()
                        .map(Some)
                        .collect(),
                    ChannelKind::Console => contacts
                        .iter()
                        .filter(|c| c.user_id.is_some())
                        .cloned()
                        .map(Some)
                        .collect(),
                };
                for contact in targets {
                    let mut d = Delivery {
                        rule_id: rule.id.clone(),
                        channel_id: channel_id.clone(),
                        kind,
                        contact,
                        disposition: Disposition::Send,
                    };
                    d.disposition =
                        self.dispose(rule, event, &d, directory, alert_over_limit, now_secs);
                    out.push(d);
                }
            }
        }
        out
    }

    fn dispose(
        &mut self,
        rule: &NotificationRule,
        event: &NotificationEvent,
        d: &Delivery,
        directory: &dyn Directory,
        alert_over_limit: bool,
        now_secs: i64,
    ) -> Disposition {
        if let Some(user) = d.contact.as_ref().and_then(|c| c.user_id.as_deref()) {
            let prefs = directory.preferences(user);
            if prefs.muted.contains(&event.event_type) {
                return Disposition::Suppressed {
                    reason: "muted by the recipient".into(),
                };
            }
            let channel_off = match d.kind {
                ChannelKind::Email => !prefs.email,
                ChannelKind::Console => !prefs.console,
                ChannelKind::Webhook => false,
            };
            if channel_off {
                return Disposition::Suppressed {
                    reason: "channel turned off by the recipient".into(),
                };
            }
        }
        let hourly = |now: i64| Disposition::Digest {
            window_start: now.div_euclid(HOUR_SECS) * HOUR_SECS,
            window_secs: HOUR_SECS,
        };
        if let Some(w) = rule.digest.window_secs() {
            return Disposition::Digest {
                window_start: now_secs.div_euclid(w) * w,
                window_secs: w,
            };
        }
        let critical = event.severity == Some(Severity::Critical);
        if let Some(q) = &rule.quiet_hours
            && q.contains(now_secs)
            && !(critical && q.critical_bypasses)
        {
            return hourly(now_secs);
        }
        if alert_over_limit {
            return hourly(now_secs);
        }
        let key = format!("rule:{}:{}:{}", rule.id, d.channel_id, d.recipient_key());
        if !self
            .limiter
            .try_acquire(&key, rule.recipient_limit_per_hour, now_secs)
        {
            return hourly(now_secs);
        }
        Disposition::Send
    }
}

fn expand_recipients(
    rule: &NotificationRule,
    event: &NotificationEvent,
    directory: &dyn Directory,
) -> Vec<Contact> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in &rule.recipients {
        let contacts = match r {
            Recipient::Address(addr) => vec![Contact {
                key: format!("addr:{}", addr.to_ascii_lowercase()),
                user_id: None,
                display_name: addr.clone(),
                email: Some(addr.clone()),
                locale: super::template::FALLBACK_LOCALE.to_owned(),
            }],
            other => directory.expand(event, other),
        };
        for c in contacts {
            if seen.insert(c.key.clone()) {
                out.push(c);
            }
        }
    }
    out
}

/// The built-in default rules for a tenant, wired to `email_channel` and
/// `console_channel`.
#[must_use]
pub fn builtin_rules(
    tenant_id: &str,
    email_channel: &str,
    console_channel: &str,
) -> Vec<NotificationRule> {
    let scope = Scope {
        tenant_id: tenant_id.to_owned(),
        host_groups: Vec::new(),
        hosts: Vec::new(),
        include_children: true,
    };
    let both = vec![email_channel.to_owned(), console_channel.to_owned()];
    let rule =
        |id: &str, trigger: Trigger, recipients: Vec<Recipient>, template: &str| NotificationRule {
            id: format!("builtin.{id}"),
            trigger,
            scope: scope.clone(),
            channels: both.clone(),
            recipients,
            template_id: template.to_owned(),
            digest: DigestMode::None,
            quiet_hours: None,
            enabled: true,
            include_cmdline: false,
            recipient_limit_per_hour: DEFAULT_RECIPIENT_LIMIT_PER_HOUR,
        };
    vec![
        rule(
            "approval_requested",
            Trigger::EventTypes(vec![EventType::ApprovalRequested]),
            vec![Recipient::Approvers],
            "approval_requested",
        ),
        rule(
            "approval_decided",
            Trigger::EventTypes(vec![EventType::ApprovalDecided]),
            vec![Recipient::Requestor],
            "approval_decided",
        ),
        rule(
            "approval_escalated",
            Trigger::EventTypes(vec![EventType::ApprovalEscalated]),
            vec![Recipient::Approvers],
            "approval_escalated",
        ),
        rule(
            "critical_alert",
            Trigger::MinSeverity(Severity::Critical),
            vec![Recipient::Role("tenant_admin".into())],
            "alert",
        ),
        NotificationRule {
            digest: DigestMode::Daily,
            ..rule(
                "agent_offline",
                Trigger::EventTypes(vec![EventType::AgentOffline]),
                vec![Recipient::Role("operator".into())],
                "agent_offline",
            )
        },
        rule(
            "integration_failure",
            Trigger::EventTypes(vec![EventType::IntegrationFailure]),
            vec![Recipient::Role("integration_owner".into())],
            "integration_failure",
        ),
        rule(
            "report_delivered",
            Trigger::EventTypes(vec![EventType::ReportDelivered]),
            vec![Recipient::Role("report_subscriber".into())],
            "report_delivered",
        ),
    ]
}

/// Whether an approval request created at `created_at_secs` with an SLA of
/// `sla_secs` has passed it, undecided, at `now_secs`. When it has, the
/// caller raises an [`EventType::ApprovalEscalated`] event for the next
/// approver group (shared with E11 escalation).
#[must_use]
pub const fn escalation_due(
    created_at_secs: i64,
    sla_secs: i64,
    decided: bool,
    now_secs: i64,
) -> bool {
    !decided && sla_secs > 0 && now_secs >= created_at_secs.saturating_add(sla_secs)
}

#[cfg(test)]
pub(crate) mod tests;
