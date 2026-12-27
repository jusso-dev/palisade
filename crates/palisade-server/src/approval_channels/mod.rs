//! Multi-channel approvals (#144): decide approval requests without the full
//! console, through signed email links, the mobile web app, interactive
//! team-chat cards and a generic inbound approval webhook.
//!
//! Every channel ends in one function, [`gateway::decide_via_channel`]. It
//! re-checks, at decision time:
//!
//! - the tenant has the channel enabled;
//! - the request still exists, is decidable and has the expected revision;
//! - the approver is an active Palisade user who holds the permission for
//!   the request's group scope and the quick-decision method;
//! - separation of duties (a requester never approves their own request);
//! - dual control (no quick approve while a dual-control trigger applies,
//!   except as the distinct second approval);
//! - the quick-decision guardrail (only the tenant's default method and
//!   scope; anything wider needs the full console).
//!
//! It then applies the transition with `decided_via` set to the channel and
//! writes the approver identity and channel metadata (message id, ticket
//! id, chat user id, idempotency key) to the admin audit log.
//!
//! The modules:
//!
//! - [`gateway`]: the unified decision gateway and the quick-decision offer.
//! - [`email_links`]: Ed25519-signed, single-use, short-lived email links
//!   that still need a console session as the bound approver.
//! - [`chat_cards`]: neutral card payloads (`card-v1`, `blocks-v1`,
//!   `generic-json`), HMAC-SHA256 callback verification with a replay
//!   window, and chat account linking.
//! - [`pwa_push`]: web-push subscriptions, PII-minimised coalesced push
//!   payloads, and the mobile queue and quick-decision models.
//! - [`inbound_webhook`]: the HMAC-verified inbound approval endpoint with
//!   idempotency keys and per-integration rate limiting.
//! - [`routes`]: the REST API under `/api/v1/approvals/channels`.

#![forbid(unsafe_code)]

pub mod chat_cards;
pub mod email_links;
pub mod gateway;
pub mod inbound_webhook;
pub mod pwa_push;
pub mod routes;

#[cfg(test)]
mod tests;

use crate::mgmt::tracked::{Part, Tracked, lock_tracked, part, part_value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use palisade_proto::approvals::{ApprovalMethod, ApprovalScope, DecidedVia, DualControlPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use self::chat_cards::{CardFormat, ChatRegistry};
use self::email_links::EmailLinkRegistry;
use self::gateway::{ChannelDecisionRecord, DualControlLedger};
use self::inbound_webhook::{InboundMapping, InboundRegistry};
use self::pwa_push::PushRegistry;

/// Longest quick-decision grant, in days.
pub const MAX_QUICK_EXPIRY_DAYS: u16 = 30;
/// Longest reject template, in bytes.
pub const MAX_REJECT_TEMPLATE_LEN: usize = 512;
/// Most integrations one tenant may configure.
pub const MAX_INTEGRATIONS_PER_TENANT: usize = 32;
/// Longest integration name, in bytes.
pub const MAX_INTEGRATION_NAME_LEN: usize = 128;
/// Most decision records kept in the in-memory ledger.
const MAX_LEDGER: usize = 10_000;

/// A decision channel that a tenant can enable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Signed one-time approve or reject links in email.
    EmailLink,
    /// The mobile web app.
    MobilePwa,
    /// Interactive team-chat cards.
    TeamChat,
    /// The generic inbound approval webhook.
    InboundWebhook,
}

impl ChannelKind {
    /// The `decided_via` value recorded on the request.
    #[must_use]
    pub const fn decided_via(self) -> DecidedVia {
        match self {
            Self::EmailLink => DecidedVia::EmailLink,
            Self::MobilePwa => DecidedVia::MobilePwa,
            Self::TeamChat => DecidedVia::TeamChat,
            Self::InboundWebhook => DecidedVia::InboundWebhook,
        }
    }

    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmailLink => "email_link",
            Self::MobilePwa => "mobile_pwa",
            Self::TeamChat => "team_chat",
            Self::InboundWebhook => "inbound_webhook",
        }
    }
}

/// The only decision a channel may make: the tenant's default method and
/// scope for an approve, and the default template for a reject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QuickDecisionPolicy {
    /// Rule method for a quick approve (`hash` or `publisher`).
    pub method: ApprovalMethod,
    /// Rule scope for a quick approve (`computer` or `computer_group`).
    pub scope: ApprovalScope,
    /// Lifetime of a quick-approve grant, in days.
    pub expiry_days: u16,
    /// Resolution note recorded on a quick reject.
    pub reject_template: String,
}

impl Default for QuickDecisionPolicy {
    fn default() -> Self {
        Self {
            method: ApprovalMethod::Hash,
            scope: ApprovalScope::Computer,
            expiry_days: 7,
            reject_template: "Rejected by quick decision. Contact the service desk for details."
                .to_owned(),
        }
    }
}

/// Email link settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EmailLinkSettings {
    /// Link lifetime in seconds (15 minutes to 7 days).
    pub ttl_secs: i64,
    /// When set, the approver's last sign-in or step-up must be at most this
    /// many minutes old when the link is redeemed.
    pub require_mfa_recent_mins: Option<u32>,
}

impl Default for EmailLinkSettings {
    fn default() -> Self {
        Self {
            ttl_secs: email_links::DEFAULT_LINK_TTL_SECS,
            require_mfa_recent_mins: None,
        }
    }
}

/// Mobile web app settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MobileSettings {
    /// Require fresh user verification (step-up) before each decision.
    pub require_uv: bool,
    /// How old that verification may be, in seconds.
    pub uv_max_age_secs: i64,
}

impl Default for MobileSettings {
    fn default() -> Self {
        Self {
            require_uv: true,
            uv_max_age_secs: 300,
        }
    }
}

/// Web push settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PushSettings {
    /// Include file and device names in push payloads (default off).
    pub include_details: bool,
}

/// Team-chat settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChatSettings {
    /// Trust the email claim in a chat callback to identify the approver
    /// without an explicit account link. Off by default: a chat platform's
    /// email claim is only as strong as that platform's verification.
    pub trust_email_claim: bool,
}

/// One tenant's approval-channel configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChannelConfig {
    /// Enabled channels. Every channel is off until enabled.
    pub enabled: BTreeSet<ChannelKind>,
    /// The quick decision channels may make.
    pub quick_decision: QuickDecisionPolicy,
    /// Email link settings.
    pub email: EmailLinkSettings,
    /// Mobile web app settings.
    pub mobile: MobileSettings,
    /// Web push settings.
    pub push: PushSettings,
    /// Team-chat settings.
    pub chat: ChatSettings,
    /// Two-person dual-control policy evaluated before a quick approve.
    pub dual_control: DualControlPolicy,
    /// Computer groups treated as sensitive for dual control.
    pub sensitive_group_ids: BTreeSet<String>,
    /// Console base URL used in links (`https://...`). Empty means links are
    /// relative to the console origin.
    pub console_base_url: String,
}

impl ChannelConfig {
    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// A message naming the first invalid field.
    pub fn validate(&self) -> Result<(), String> {
        let qd = &self.quick_decision;
        if !matches!(qd.method, ApprovalMethod::Hash | ApprovalMethod::Publisher) {
            return Err(
                "quick_decision.method must be `hash` or `publisher`; wider methods need the full console"
                    .to_owned(),
            );
        }
        if !matches!(
            qd.scope,
            ApprovalScope::Computer | ApprovalScope::ComputerGroup
        ) {
            return Err(
                "quick_decision.scope must be `computer` or `computer_group`; wider scopes need the full console"
                    .to_owned(),
            );
        }
        if !(1..=MAX_QUICK_EXPIRY_DAYS).contains(&qd.expiry_days) {
            return Err(format!(
                "quick_decision.expiry_days must be 1..={MAX_QUICK_EXPIRY_DAYS}"
            ));
        }
        if qd.reject_template.trim().is_empty()
            || qd.reject_template.len() > MAX_REJECT_TEMPLATE_LEN
        {
            return Err(format!(
                "quick_decision.reject_template must be 1..={MAX_REJECT_TEMPLATE_LEN} bytes"
            ));
        }
        if !(email_links::MIN_LINK_TTL_SECS..=email_links::MAX_LINK_TTL_SECS)
            .contains(&self.email.ttl_secs)
        {
            return Err("email.ttl_secs must be between 15 minutes and 7 days".to_owned());
        }
        if self
            .email
            .require_mfa_recent_mins
            .is_some_and(|m| !(1..=1440).contains(&m))
        {
            return Err("email.require_mfa_recent_mins must be 1..=1440".to_owned());
        }
        if !(30..=3600).contains(&self.mobile.uv_max_age_secs) {
            return Err("mobile.uv_max_age_secs must be 30..=3600".to_owned());
        }
        if !self.console_base_url.is_empty() {
            let u = &self.console_base_url;
            let rest = u.strip_prefix("https://").unwrap_or_default();
            if rest.is_empty()
                || rest.contains(['@', '?', '#', ' '])
                || u.len() > 512
                || u.ends_with('/')
            {
                return Err(
                    "console_base_url must be an https:// origin without credentials, query, fragment or trailing slash"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    /// The console URL of a request.
    #[must_use]
    pub fn console_url(&self, request_id: &str) -> String {
        format!("{}/approvals/{request_id}", self.console_base_url)
    }
}

/// What an integration connects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntegrationSpec {
    /// A team-chat destination with interactive cards.
    TeamChat {
        /// Card payload format.
        card_format: CardFormat,
        /// Buttons only link to the console; no callback decisions.
        #[serde(default)]
        notification_only: bool,
    },
    /// A generic inbound approval webhook.
    InboundWebhook {
        /// The Palisade user whose permissions cap what this integration can
        /// decide. Decisions are recorded as this user.
        service_approver_id: String,
        /// Where the request id and outcome are in the posted JSON.
        mapping: InboundMapping,
    },
}

impl IntegrationSpec {
    /// The channel this integration feeds.
    #[must_use]
    pub const fn channel(&self) -> ChannelKind {
        match self {
            Self::TeamChat { .. } => ChannelKind::TeamChat,
            Self::InboundWebhook { .. } => ChannelKind::InboundWebhook,
        }
    }
}

/// Input for creating an integration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationInput {
    /// Display name.
    pub name: String,
    /// What it connects.
    pub spec: IntegrationSpec,
}

/// A configured chat or inbound-webhook integration.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct ChannelIntegration {
    /// Integration id.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// Display name.
    pub name: String,
    /// What it connects.
    pub spec: IntegrationSpec,
    /// HMAC-SHA256 signing secret shared with the remote system.
    secret: String,
    /// Creation time, epoch seconds.
    pub created_at: i64,
}

impl std::fmt::Debug for ChannelIntegration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelIntegration")
            .field("id", &self.id)
            .field("tenant_id", &self.tenant_id)
            .field("name", &self.name)
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}

impl ChannelIntegration {
    /// The signing secret bytes.
    #[must_use]
    pub fn secret(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    /// A redacted view safe to return from the API.
    #[must_use]
    pub fn view(&self) -> IntegrationView {
        IntegrationView {
            id: self.id.clone(),
            name: self.name.clone(),
            spec: self.spec.clone(),
            secret: crate::secret::REDACTED.to_owned(),
            created_at: self.created_at,
        }
    }
}

/// API view of an integration, with the secret redacted.
#[derive(Clone, Debug, Serialize)]
pub struct IntegrationView {
    /// Integration id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// What it connects.
    pub spec: IntegrationSpec,
    /// Always redacted.
    pub secret: String,
    /// Creation time, epoch seconds.
    pub created_at: i64,
}

/// Errors from the channel service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    /// Invalid input.
    Invalid(String),
    /// Not found in this tenant.
    NotFound,
    /// The tenant reached an integration limit.
    LimitReached,
    /// Random source or key failure.
    Internal(String),
}

impl std::fmt::Display for ChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::NotFound => f.write_str("not found"),
            Self::LimitReached => f.write_str("integration limit reached"),
            Self::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for ChannelError {}

/// Per-tenant approval-channel state: configuration, integrations, email
/// link nonces, chat account links, push subscriptions, inbound idempotency
/// keys, and the channel decision ledger.
#[derive(Debug, Default)]
pub struct ApprovalChannelService {
    configs: Tracked<BTreeMap<String, ChannelConfig>>,
    integrations: Tracked<BTreeMap<String, ChannelIntegration>>,
    ledger: Tracked<Vec<ChannelDecisionRecord>>,
    /// Signed email links.
    pub email: EmailLinkRegistry,
    /// Chat account links and callback replay cache.
    pub chat: ChatRegistry,
    /// Web push subscriptions and coalescing queue.
    pub push: PushRegistry,
    /// Inbound webhook idempotency keys.
    pub inbound: InboundRegistry,
    /// Two-person approvals recorded per request.
    pub dual_control: DualControlLedger,
    /// Per-user and per-integration channel rate limits.
    pub limiter: crate::mgmt::api::RateLimiter,
}

impl ApprovalChannelService {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        let mut parts = vec![
            part!(self.configs, "approval_channel", self, |k, _| Some(
                k.clone()
            )),
            part!(
                self.integrations,
                "approval_integration",
                self,
                |_, v| Some(v.tenant_id.clone())
            ),
            part_value!(self.ledger, "approval_channel_log", self),
            self.email.part(),
            self.dual_control.part(),
        ];
        parts.extend(self.inbound.parts());
        parts.extend(self.chat.parts());
        parts.extend(self.push.parts());
        parts
    }

    /// The tenant's configuration (defaults when none is stored).
    #[must_use]
    pub fn config(&self, tenant_id: &str) -> ChannelConfig {
        lock_tracked(&self.configs)
            .get(tenant_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces the tenant's configuration after validating it.
    ///
    /// # Errors
    ///
    /// [`ChannelError::Invalid`] when validation fails.
    pub fn set_config(&self, tenant_id: &str, cfg: ChannelConfig) -> Result<(), ChannelError> {
        cfg.validate().map_err(ChannelError::Invalid)?;
        lock_tracked(&self.configs).insert(tenant_id.to_owned(), cfg);
        Ok(())
    }

    /// Creates an integration and returns it with its secret (shown once).
    ///
    /// # Errors
    ///
    /// [`ChannelError::Invalid`] for a bad name or mapping,
    /// [`ChannelError::LimitReached`] past the per-tenant cap, and
    /// [`ChannelError::Internal`] when the random source fails.
    pub fn create_integration(
        &self,
        tenant_id: &str,
        id: String,
        input: IntegrationInput,
        now_secs: i64,
    ) -> Result<(ChannelIntegration, String), ChannelError> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > MAX_INTEGRATION_NAME_LEN {
            return Err(ChannelError::Invalid(format!(
                "name must be 1..={MAX_INTEGRATION_NAME_LEN} bytes"
            )));
        }
        if let IntegrationSpec::InboundWebhook {
            service_approver_id,
            mapping,
        } = &input.spec
        {
            if service_approver_id.trim().is_empty() {
                return Err(ChannelError::Invalid(
                    "service_approver_id is required".to_owned(),
                ));
            }
            mapping
                .validate()
                .map_err(|e| ChannelError::Invalid(e.to_string()))?;
        }
        let mut raw = [0_u8; 32];
        crate::tls::fill_random(&mut raw).map_err(ChannelError::Internal)?;
        let secret = format!("palch_{}", hex(&raw));
        let mut guard = lock_tracked(&self.integrations);
        if guard.values().filter(|i| i.tenant_id == tenant_id).count()
            >= MAX_INTEGRATIONS_PER_TENANT
        {
            return Err(ChannelError::LimitReached);
        }
        let integration = ChannelIntegration {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            name: name.to_owned(),
            spec: input.spec,
            secret: secret.clone(),
            created_at: now_secs,
        };
        guard.insert(id, integration.clone());
        Ok((integration, secret))
    }

    /// Lists the tenant's integrations.
    #[must_use]
    pub fn list_integrations(&self, tenant_id: &str) -> Vec<ChannelIntegration> {
        lock_tracked(&self.integrations)
            .values()
            .filter(|i| i.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Looks up an integration by id across tenants (used by signed
    /// callbacks, which carry no session).
    #[must_use]
    pub fn integration(&self, id: &str) -> Option<ChannelIntegration> {
        lock_tracked(&self.integrations).get(id).cloned()
    }

    /// Looks up an integration by id inside a tenant.
    #[must_use]
    pub fn tenant_integration(&self, tenant_id: &str, id: &str) -> Option<ChannelIntegration> {
        self.integration(id).filter(|i| i.tenant_id == tenant_id)
    }

    /// Deletes a tenant's integration and its chat account links.
    ///
    /// # Errors
    ///
    /// [`ChannelError::NotFound`] when it does not exist in this tenant.
    pub fn delete_integration(&self, tenant_id: &str, id: &str) -> Result<(), ChannelError> {
        let mut guard = lock_tracked(&self.integrations);
        if guard.get(id).is_none_or(|i| i.tenant_id != tenant_id) {
            return Err(ChannelError::NotFound);
        }
        guard.remove(id);
        drop(guard);
        self.chat.remove_integration(id);
        Ok(())
    }

    /// Appends a decision to the ledger.
    pub fn record_decision(&self, rec: ChannelDecisionRecord) {
        let mut guard = lock_tracked(&self.ledger);
        if guard.len() >= MAX_LEDGER {
            guard.remove(0);
        }
        guard.push(rec);
    }

    /// The tenant's channel decisions, oldest first.
    #[must_use]
    pub fn decisions(&self, tenant_id: &str) -> Vec<ChannelDecisionRecord> {
        lock_tracked(&self.ledger)
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }
}

/// Lowercase hex.
#[must_use]
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Lowercase hex SHA-256.
#[must_use]
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Lowercase hex HMAC-SHA256 of `"<timestamp>.<body>"` under `secret`.
#[must_use]
pub(crate) fn hmac_hex(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut ctx = ring::hmac::Context::with_key(&key);
    ctx.update(timestamp.to_string().as_bytes());
    ctx.update(b".");
    ctx.update(body);
    hex(ctx.sign().as_ref())
}

/// Verifies a lowercase-hex HMAC-SHA256 tag in constant time (via
/// `ring::hmac::verify`).
#[must_use]
pub(crate) fn hmac_verify_hex(secret: &[u8], timestamp: i64, body: &[u8], tag_hex: &str) -> bool {
    let Some(tag) = decode_hex(tag_hex) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let mut msg = Vec::with_capacity(body.len() + 24);
    msg.extend_from_slice(timestamp.to_string().as_bytes());
    msg.push(b'.');
    msg.extend_from_slice(body);
    ring::hmac::verify(&key, &msg, &tag).is_ok()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || s.len() > 128 {
        return None;
    }
    let (pairs, _) = s.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|[hi, lo]| {
            let hi = char::from(*hi).to_digit(16)?;
            let lo = char::from(*lo).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}
