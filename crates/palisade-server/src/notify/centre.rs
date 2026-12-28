//! The notification centre (#205): routes events, renders messages into the
//! outbox, delivers due messages, and rolls held messages into digests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::NotifyError;
use super::approval::{ApprovalLinks, LinkDecision};
use super::channels::console::ConsoleInbox;
use super::channels::email::{Email, EmailConfig, EmailSender};
use super::channels::webhook::{WebhookConfig, WebhookSender};
use super::event::{EventType, NotificationEvent};
use super::outbox::{OutboxEntry, OutboxStore, RetryPolicy, Status, record_attempt};
use super::router::{ChannelKind, Contact, Directory, Disposition, Router};
use super::template::{Branding, LocalisedTemplate, RenderContext, RenderedMessage};

/// The most entries delivered per [`NotificationCentre::deliver_due`] call.
pub const DELIVERY_BATCH: usize = 100;
/// The most held messages listed in one digest body.
pub const MAX_DIGEST_LINES: usize = 50;

/// A configured channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChannelConfig {
    /// SMTP email.
    Email(EmailConfig),
    /// Team-chat webhook or generic HTTP gateway.
    Webhook(WebhookConfig),
    /// In-console bell.
    Console,
}

impl ChannelConfig {
    /// The routing kind.
    #[must_use]
    pub const fn kind(&self) -> ChannelKind {
        match self {
            Self::Email(_) => ChannelKind::Email,
            Self::Webhook(_) => ChannelKind::Webhook,
            Self::Console => ChannelKind::Console,
        }
    }
}

/// Per-tenant settings for rendering.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSettings {
    /// Branding.
    pub branding: Branding,
    /// The console base URL, ending in `/`.
    pub console_url: String,
}

/// The delivery adapters.
#[derive(Debug)]
pub struct Senders {
    /// Email.
    pub email: Option<EmailSender>,
    /// Webhooks.
    pub webhook: Option<WebhookSender>,
    /// In-console.
    pub console: Arc<ConsoleInbox>,
}

/// The notification centre.
pub struct NotificationCentre {
    router: Mutex<Router>,
    channels: BTreeMap<String, ChannelConfig>,
    templates: BTreeMap<String, LocalisedTemplate>,
    tenants: BTreeMap<String, TenantSettings>,
    directory: Arc<dyn Directory>,
    outbox: Arc<dyn OutboxStore>,
    senders: Senders,
    links: Option<ApprovalLinks>,
    /// Retry policy.
    pub retry: RetryPolicy,
}

impl std::fmt::Debug for NotificationCentre {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationCentre")
            .field("channels", &self.channels.keys().collect::<Vec<_>>())
            .field("templates", &self.templates.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// The result of one delivery run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeliveryReport {
    /// Sent.
    pub sent: usize,
    /// Rescheduled for retry.
    pub retried: usize,
    /// Failed for good.
    pub failed: usize,
}

impl NotificationCentre {
    /// A centre over the given parts.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Config`] when a rule names an unknown template or
    /// channel, or targets more webhooks than allowed.
    #[expect(
        clippy::too_many_arguments,
        reason = "the centre's parts are independent seams"
    )]
    pub fn new(
        router: Router,
        channels: BTreeMap<String, ChannelConfig>,
        templates: BTreeMap<String, LocalisedTemplate>,
        tenants: BTreeMap<String, TenantSettings>,
        directory: Arc<dyn Directory>,
        outbox: Arc<dyn OutboxStore>,
        senders: Senders,
        links: Option<ApprovalLinks>,
    ) -> Result<Self, NotifyError> {
        for rule in router.rules() {
            if !templates.contains_key(&rule.template_id) {
                return Err(NotifyError::Config(format!(
                    "rule `{}` names unknown template `{}`",
                    rule.id, rule.template_id
                )));
            }
            let mut webhooks = 0;
            for c in &rule.channels {
                match channels.get(c) {
                    None => {
                        return Err(NotifyError::Config(format!(
                            "rule `{}` names unknown channel `{c}`",
                            rule.id
                        )));
                    }
                    Some(ChannelConfig::Webhook(_)) => webhooks += 1,
                    Some(_) => {}
                }
            }
            if webhooks > super::channels::webhook::MAX_WEBHOOKS_PER_RULE {
                return Err(NotifyError::Config(format!(
                    "rule `{}` targets more than {} webhooks",
                    rule.id,
                    super::channels::webhook::MAX_WEBHOOKS_PER_RULE
                )));
            }
        }
        for c in channels.values() {
            if let ChannelConfig::Email(e) = c {
                e.validate()?;
            }
        }
        if !templates.contains_key("digest") {
            return Err(NotifyError::Config(
                "a `digest` template is required".into(),
            ));
        }
        Ok(Self {
            router: Mutex::new(router),
            channels,
            templates,
            tenants,
            directory,
            outbox,
            senders,
            links,
            retry: RetryPolicy::default(),
        })
    }

    /// The outbox, for the admin view.
    #[must_use]
    pub fn outbox(&self) -> &Arc<dyn OutboxStore> {
        &self.outbox
    }

    fn tenant(&self, tenant_id: &str) -> TenantSettings {
        self.tenants.get(tenant_id).cloned().unwrap_or_default()
    }

    /// Routes `event`, renders a message per delivery and queues it.
    /// Returns the number of outbox rows created.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Approval`] when approval links cannot be issued.
    pub fn publish(&self, event: &NotificationEvent, now_secs: i64) -> Result<usize, NotifyError> {
        let kinds: BTreeMap<String, ChannelKind> = self
            .channels
            .iter()
            .map(|(k, v)| (k.clone(), v.kind()))
            .collect();
        let (deliveries, rules) = {
            let mut router = self
                .router
                .lock()
                .map_err(|_| NotifyError::Config("router lock poisoned".into()))?;
            let d = router.route(event, &kinds, self.directory.as_ref(), now_secs);
            let rules: BTreeMap<String, (String, bool)> = router
                .rules()
                .iter()
                .map(|r| (r.id.clone(), (r.template_id.clone(), r.include_cmdline)))
                .collect();
            (d, rules)
        };
        let tenant = self.tenant(&event.tenant_id);
        let mut created = 0;
        for d in deliveries {
            let Some((template_id, include_cmdline)) = rules.get(&d.rule_id) else {
                continue;
            };
            let Some(template) = self.templates.get(template_id) else {
                continue;
            };
            let (approve_url, deny_url) =
                self.approval_urls(event, d.contact.as_ref(), &tenant, now_secs)?;
            let ctx = RenderContext {
                branding: &tenant.branding,
                console_url: &tenant.console_url,
                locale: d
                    .contact
                    .as_ref()
                    .map_or(super::template::FALLBACK_LOCALE, |c| c.locale.as_str()),
                include_cmdline: *include_cmdline,
                approve_url,
                deny_url,
                recipient_name: d.contact.as_ref().map(|c| c.display_name.clone()),
            };
            let message = template.render(event, &ctx);
            let (status, digest_window, last_error) = match &d.disposition {
                Disposition::Send => (Status::Queued, None, None),
                Disposition::Digest {
                    window_start,
                    window_secs,
                } => (Status::Queued, Some((*window_start, *window_secs)), None),
                Disposition::Suppressed { reason } => {
                    (Status::Suppressed, None, Some(reason.clone()))
                }
            };
            let entry = OutboxEntry {
                id: 0,
                tenant_id: event.tenant_id.clone(),
                event_id: event.id.clone(),
                event_type: event.event_type.as_str().to_owned(),
                rule_id: d.rule_id.clone(),
                channel_id: d.channel_id.clone(),
                kind: d.kind,
                recipient: d.recipient_key(),
                address: d.contact.as_ref().and_then(|c| c.email.clone()),
                message,
                status,
                attempts: 0,
                next_attempt_at: now_secs,
                last_error,
                digest_window,
                created_at: now_secs,
                sent_at: None,
                folded_into: None,
            };
            if self.outbox.insert(entry).is_some() {
                created += 1;
            }
        }
        Ok(created)
    }

    /// Signed approve and deny links for an approval request sent to a user.
    /// Webhook messages (no contact) get links bound to no approver, which
    /// can never be redeemed, so they carry the console link only.
    fn approval_urls(
        &self,
        event: &NotificationEvent,
        contact: Option<&Contact>,
        tenant: &TenantSettings,
        now_secs: i64,
    ) -> Result<(Option<String>, Option<String>), NotifyError> {
        let (Some(links), Some(request), Some(user)) = (
            &self.links,
            &event.request_id,
            contact.and_then(|c| c.user_id.as_deref()),
        ) else {
            return Ok((None, None));
        };
        if !matches!(
            event.event_type,
            EventType::ApprovalRequested | EventType::ApprovalEscalated
        ) {
            return Ok((None, None));
        }
        let base = tenant.console_url.trim_end_matches('/');
        let url = |d| {
            links
                .issue(&event.tenant_id, request, user, d, now_secs)
                .map(|t| format!("{base}/approvals/link/{t}"))
        };
        Ok((
            Some(url(LinkDecision::Approve)?),
            Some(url(LinkDecision::Deny)?),
        ))
    }

    /// Delivers queued messages that are due.
    pub async fn deliver_due(&self, now_secs: i64) -> DeliveryReport {
        let mut report = DeliveryReport::default();
        for mut entry in self.outbox.due(now_secs, DELIVERY_BATCH) {
            let result = self.deliver_one(&entry, now_secs).await;
            record_attempt(&mut entry, result, &self.retry, now_secs);
            match entry.status {
                Status::Sent => report.sent += 1,
                Status::Failed => report.failed += 1,
                _ => report.retried += 1,
            }
            if entry.status == Status::Failed {
                tracing::warn!(
                    outbox_id = entry.id,
                    channel = %entry.channel_id,
                    error = entry.last_error.as_deref().unwrap_or_default(),
                    "notification delivery failed"
                );
            }
            self.outbox.update(&entry);
        }
        report
    }

    async fn deliver_one(&self, entry: &OutboxEntry, now_secs: i64) -> Result<(), NotifyError> {
        let channel = self
            .channels
            .get(&entry.channel_id)
            .ok_or_else(|| NotifyError::permanent("channel no longer configured"))?;
        let message_id = format!("{}-{}", entry.tenant_id, entry.id);
        match channel {
            ChannelConfig::Email(cfg) => {
                let sender = self
                    .senders
                    .email
                    .as_ref()
                    .ok_or_else(|| NotifyError::permanent("email is not enabled"))?;
                let to = entry
                    .address
                    .as_deref()
                    .ok_or_else(|| NotifyError::permanent("recipient has no email address"))?;
                sender
                    .send(
                        cfg,
                        &Email {
                            to,
                            message: &entry.message,
                            message_id: &message_id,
                            now_secs,
                        },
                    )
                    .await
            }
            ChannelConfig::Webhook(cfg) => {
                let sender = self
                    .senders
                    .webhook
                    .as_ref()
                    .ok_or_else(|| NotifyError::permanent("webhooks are not enabled"))?;
                sender
                    .send(cfg, &entry.message, &message_id, now_secs)
                    .await
            }
            ChannelConfig::Console => {
                let user = entry
                    .recipient
                    .strip_prefix("addr:")
                    .map_or(entry.recipient.as_str(), |_| "");
                if user.is_empty() {
                    return Err(NotifyError::permanent("console notifications need a user"));
                }
                self.senders
                    .console
                    .push(
                        user,
                        &entry.tenant_id,
                        &entry.message.subject,
                        &entry.message.text,
                        &entry.event_type,
                        now_secs,
                    )
                    .map(|_| ())
                    .ok_or_else(|| NotifyError::retryable("console inbox unavailable"))
            }
        }
    }

    /// Rolls held messages whose digest window has closed into one digest
    /// message per `(tenant, channel, recipient, digest_window)`, queued for
    /// delivery. The held rows become `suppressed` with a pointer to the
    /// digest. Returns the number of digests queued.
    pub fn flush_digests(&self, now_secs: i64) -> usize {
        type DigestGroupKey = (String, String, String, (i64, i64));
        let mut groups: BTreeMap<DigestGroupKey, Vec<OutboxEntry>> = BTreeMap::new();
        for e in self.outbox.digest_ready(now_secs) {
            let window = e.digest_window.unwrap_or((now_secs, 0));
            groups
                .entry((
                    e.tenant_id.clone(),
                    e.channel_id.clone(),
                    e.recipient.clone(),
                    window,
                ))
                .or_default()
                .push(e);
        }
        let mut queued = 0;
        for ((tenant_id, channel_id, recipient, window), mut held) in groups {
            held.sort_by_key(|e| e.id);
            let Some(first) = held.first() else {
                continue;
            };
            let message = self.render_digest(&tenant_id, &held, first, now_secs);
            let digest = OutboxEntry {
                id: 0,
                tenant_id: tenant_id.clone(),
                event_id: format!("digest:{}:{}", window.0, window.1),
                event_type: EventType::Digest.as_str().to_owned(),
                rule_id: "digest".into(),
                channel_id,
                kind: first.kind,
                recipient,
                address: first.address.clone(),
                message,
                status: Status::Queued,
                attempts: 0,
                next_attempt_at: now_secs,
                last_error: None,
                digest_window: None,
                created_at: now_secs,
                sent_at: None,
                folded_into: None,
            };
            let Some(digest_id) = self.outbox.insert(digest) else {
                continue;
            };
            queued += 1;
            for mut e in held {
                e.status = Status::Suppressed;
                e.folded_into = Some(digest_id);
                e.last_error = Some("rolled into a digest".into());
                self.outbox.update(&e);
            }
        }
        queued
    }

    fn render_digest(
        &self,
        tenant_id: &str,
        held: &[OutboxEntry],
        first: &OutboxEntry,
        now_secs: i64,
    ) -> RenderedMessage {
        let tenant = self.tenant(tenant_id);
        let mut summary: Vec<String> = held
            .iter()
            .take(MAX_DIGEST_LINES)
            .map(|e| format!("- {}", e.message.subject))
            .collect();
        if held.len() > MAX_DIGEST_LINES {
            summary.push(format!("- and {} more", held.len() - MAX_DIGEST_LINES));
        }
        let event = NotificationEvent::new(
            format!("digest:{}", first.id),
            EventType::Digest,
            tenant_id,
            now_secs,
        )
        .field("digest.count", held.len().to_string())
        .field("digest.summary", summary.join("\n"));
        let ctx = RenderContext {
            branding: &tenant.branding,
            console_url: &tenant.console_url,
            locale: super::template::FALLBACK_LOCALE,
            include_cmdline: false,
            approve_url: None,
            deny_url: None,
            recipient_name: None,
        };
        self.templates
            .get("digest")
            .map(|t| t.render(&event, &ctx))
            .unwrap_or_else(|| first.message.clone())
    }

    /// Sends a test message on `channel_id` straight away (the console's
    /// test-send button), bypassing rules, limits and the outbox.
    ///
    /// # Errors
    ///
    /// Any delivery error, so the console can show it.
    pub async fn test_send(
        &self,
        tenant_id: &str,
        channel_id: &str,
        to: Option<&Contact>,
        now_secs: i64,
    ) -> Result<(), NotifyError> {
        let tenant = self.tenant(tenant_id);
        let template = self
            .templates
            .get("test")
            .ok_or_else(|| NotifyError::Config("no `test` template".into()))?;
        let event = NotificationEvent::new("test", EventType::Test, tenant_id, now_secs);
        let ctx = RenderContext {
            branding: &tenant.branding,
            console_url: &tenant.console_url,
            locale: to.map_or(super::template::FALLBACK_LOCALE, |c| c.locale.as_str()),
            include_cmdline: false,
            approve_url: None,
            deny_url: None,
            recipient_name: to.map(|c| c.display_name.clone()),
        };
        let entry = OutboxEntry {
            id: 0,
            tenant_id: tenant_id.to_owned(),
            event_id: "test".into(),
            event_type: EventType::Test.as_str().to_owned(),
            rule_id: "test".into(),
            channel_id: channel_id.to_owned(),
            kind: self
                .channels
                .get(channel_id)
                .map_or(ChannelKind::Webhook, ChannelConfig::kind),
            recipient: to.map_or_else(|| format!("channel:{channel_id}"), |c| c.key.clone()),
            address: to.and_then(|c| c.email.clone()),
            message: template.render(&event, &ctx),
            status: Status::Queued,
            attempts: 0,
            next_attempt_at: now_secs,
            last_error: None,
            digest_window: None,
            created_at: now_secs,
            sent_at: None,
            folded_into: None,
        };
        self.deliver_one(&entry, now_secs).await
    }

    /// Renders `template_id` for a sample `event` (the console preview).
    ///
    /// # Errors
    ///
    /// [`NotifyError::Config`] for an unknown template.
    pub fn preview(
        &self,
        template_id: &str,
        event: &NotificationEvent,
        locale: &str,
    ) -> Result<RenderedMessage, NotifyError> {
        let tenant = self.tenant(&event.tenant_id);
        let template = self
            .templates
            .get(template_id)
            .ok_or_else(|| NotifyError::Config(format!("unknown template `{template_id}`")))?;
        Ok(template.render(
            event,
            &RenderContext {
                branding: &tenant.branding,
                console_url: &tenant.console_url,
                locale,
                include_cmdline: false,
                approve_url: Some(format!("{}approvals/link/preview", tenant.console_url)),
                deny_url: Some(format!("{}approvals/link/preview", tenant.console_url)),
                recipient_name: Some("Preview User".into()),
            },
        ))
    }
}

/// Compiles the built-in templates (`en` only).
///
/// # Errors
///
/// [`NotifyError::Template`] if a built-in fails to compile (a bug).
pub fn builtin_templates() -> Result<BTreeMap<String, LocalisedTemplate>, NotifyError> {
    super::template::builtin_sources()
        .into_iter()
        .map(|(id, src)| {
            let mut m = BTreeMap::new();
            m.insert(super::template::FALLBACK_LOCALE.to_owned(), src);
            Ok((id.to_owned(), LocalisedTemplate::compile(id, &m)?))
        })
        .collect()
}

#[cfg(test)]
mod tests;
