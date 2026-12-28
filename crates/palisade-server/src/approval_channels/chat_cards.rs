//! Interactive team-chat cards (#144).
//!
//! **Outbound.** [`build_card`] renders a vendor-neutral payload for a
//! team-chat incoming webhook, in one of three shapes:
//!
//! - `card-v1`: an adaptive-card style document (`type: "card"`, `body`,
//!   `actions`);
//! - `blocks-v1`: a block-kit style list of `section`, `context` and
//!   `actions` blocks;
//! - `generic-json`: a flat JSON object for custom receivers.
//!
//! Approve and reject buttons appear only when the quick-decision offer
//! allows them; dual-control requests show only "Open in console" for the
//! first approver. In notification-only mode every button is a console link.
//!
//! **Inbound.** Button presses come back to
//! `POST /api/v1/approvals/channels/chat/{integration_id}/callback`. The
//! body is signed with the integration secret as
//! `HMAC-SHA256(secret, "<timestamp>.<body>")` and the timestamp must be
//! within five minutes ([`verify_callback`]). Each signature is remembered
//! for the replay window, so a captured callback cannot be posted twice.
//!
//! **Identity.** A chat user id means nothing to Palisade until it is linked
//! to a Palisade user. The user requests a link code from the chat
//! platform, then confirms it from an authenticated console session
//! ([`ChatRegistry::confirm_link`]). Unlinked users get "Please link your
//! account" and no action is taken. Trusting the chat platform's email
//! claim instead is opt-in (`chat.trust_email_claim`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_proto::approvals::ApprovalRequest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::gateway::{ChannelDecisionRecord, ChannelOutcome, QuickOffer};
use super::{hmac_hex, hmac_verify_hex, sha256_hex};
use crate::mgmt::tracked::{Part, TouchMap, Tracked, lock_tracked, part};

/// Accepted clock skew and replay window for callbacks: 5 minutes.
pub const CALLBACK_WINDOW_SECS: i64 = 300;
/// Lifetime of an account-link code: 10 minutes.
pub const LINK_CODE_TTL_SECS: i64 = 600;
/// Most remembered callback signatures before old ones are purged.
const REPLAY_PURGE_THRESHOLD: usize = 4096;
/// Longest accepted chat user id.
pub const MAX_CHAT_USER_ID_LEN: usize = 256;
/// Largest accepted chat callback body, in bytes (64 KiB).
pub const MAX_CALLBACK_BODY_LEN: usize = 64 * 1024;
/// Most pending account-link codes kept per integration.
pub const MAX_PENDING_LINKS_PER_INTEGRATION: usize = 256;
/// Most pending account-link codes kept across all integrations.
pub const MAX_PENDING_LINKS: usize = 4096;

/// Chat card payload format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CardFormat {
    /// Adaptive-card style document.
    #[serde(rename = "card-v1")]
    CardV1,
    /// Block-kit style blocks.
    #[serde(rename = "blocks-v1")]
    BlocksV1,
    /// Flat JSON.
    #[serde(rename = "generic-json")]
    GenericJson,
}

/// Facts shown on a card. File details are included; the destination is a
/// tenant-configured, access-controlled team channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CardSummary {
    /// Request id.
    pub request_id: String,
    /// Request number.
    pub number: String,
    /// Request revision the buttons are bound to.
    pub revision: u64,
    /// File name.
    pub file_name: String,
    /// Publisher, if signed.
    pub publisher: Option<String>,
    /// Signed or not.
    pub signed: bool,
    /// Requesting user display name or SID.
    pub user: String,
    /// Device hostname.
    pub device: String,
    /// Requester's reason.
    pub reason: String,
    /// Priority.
    pub priority: String,
}

impl CardSummary {
    /// Builds a summary from a request.
    #[must_use]
    pub fn from_request(req: &ApprovalRequest) -> Self {
        let file = req.file_identity.as_ref();
        Self {
            request_id: req.id.clone(),
            number: req.number.clone(),
            revision: req.revision,
            file_name: file.map(|f| f.file_name.clone()).unwrap_or_default(),
            publisher: file.and_then(|f| f.signer_cn.clone()),
            signed: file.is_some_and(|f| f.is_signed),
            user: req
                .requester
                .user_display_name
                .clone()
                .unwrap_or_else(|| req.requester.user_sid.clone()),
            device: req.device.hostname.clone(),
            reason: truncate(&req.reason, 280),
            priority: serde_json::to_value(req.priority)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// One card button.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Button {
    id: &'static str,
    label: &'static str,
    style: &'static str,
    /// Callback value (interactive) or URL (link button).
    value: Option<Value>,
    url: Option<String>,
}

fn buttons(summary: &CardSummary, offer: &QuickOffer, notification_only: bool) -> Vec<Button> {
    let mut out = Vec::new();
    for (ok, outcome, id, label, style) in [
        (
            offer.approve,
            ChannelOutcome::Approve,
            "approve",
            "Approve",
            "positive",
        ),
        (
            offer.reject,
            ChannelOutcome::Reject,
            "reject",
            "Reject",
            "destructive",
        ),
    ] {
        if !ok {
            continue;
        }
        if notification_only {
            out.push(Button {
                id,
                label,
                style,
                value: None,
                url: Some(offer.open_url.clone()),
            });
        } else {
            out.push(Button {
                id,
                label,
                style,
                value: Some(json!({
                    "request_id": summary.request_id,
                    "revision": summary.revision,
                    "outcome": outcome,
                })),
                url: None,
            });
        }
    }
    out.push(Button {
        id: "open",
        label: "Open in console",
        style: "default",
        value: None,
        url: Some(offer.open_url.clone()),
    });
    out
}

fn facts(summary: &CardSummary, offer: &QuickOffer) -> Vec<(&'static str, String)> {
    let mut f = vec![
        ("File", summary.file_name.clone()),
        (
            "Publisher",
            summary
                .publisher
                .clone()
                .filter(|_| summary.signed)
                .unwrap_or_else(|| "unsigned".to_owned()),
        ),
        ("User", summary.user.clone()),
        ("Device", summary.device.clone()),
        ("Priority", summary.priority.clone()),
        ("Reason", summary.reason.clone()),
    ];
    if offer.approve {
        f.push((
            "Quick approve",
            format!(
                "{:?} rule at {:?} scope for {} days",
                offer.method, offer.scope, offer.expiry_days
            ),
        ));
    }
    if !offer.dual_control_triggers.is_empty() && !offer.second_approval {
        f.push((
            "Two-person approval",
            "required; decide in the console".to_owned(),
        ));
    }
    f
}

/// Builds the outbound card payload.
#[must_use]
pub fn build_card(
    format: CardFormat,
    summary: &CardSummary,
    offer: &QuickOffer,
    notification_only: bool,
) -> Value {
    let title = format!("Approval request {}", summary.number);
    let btns = buttons(summary, offer, notification_only);
    let facts = facts(summary, offer);
    match format {
        CardFormat::CardV1 => json!({
            "format": "card-v1",
            "type": "card",
            "version": "1.0",
            "body": [
                { "type": "text", "weight": "bolder", "size": "medium", "text": title },
                { "type": "facts", "facts": facts.iter().map(|(k, v)| json!({ "title": k, "value": v })).collect::<Vec<_>>() },
            ],
            "actions": btns.iter().map(|b| match &b.url {
                Some(url) => json!({ "type": "open_url", "id": b.id, "title": b.label, "url": url }),
                None => json!({ "type": "submit", "id": b.id, "title": b.label, "style": b.style, "data": b.value }),
            }).collect::<Vec<_>>(),
        }),
        CardFormat::BlocksV1 => json!({
            "format": "blocks-v1",
            "text": title,
            "blocks": [
                { "type": "header", "text": title },
                { "type": "section", "fields": facts.iter().map(|(k, v)| format!("*{k}:* {v}")).collect::<Vec<_>>() },
                { "type": "actions", "block_id": summary.request_id, "elements": btns.iter().map(|b| match &b.url {
                    Some(url) => json!({ "type": "button", "action_id": b.id, "text": b.label, "url": url }),
                    None => json!({ "type": "button", "action_id": b.id, "text": b.label, "style": b.style, "value": b.value.as_ref().map(Value::to_string) }),
                }).collect::<Vec<_>>() },
            ],
        }),
        CardFormat::GenericJson => json!({
            "format": "generic-json",
            "title": title,
            "request": summary,
            "quick_decision": {
                "approve": offer.approve,
                "reject": offer.reject,
                "method": offer.method,
                "scope": offer.scope,
                "expiry_days": offer.expiry_days,
            },
            "open_url": offer.open_url,
            "actions": btns.iter().map(|b| json!({ "id": b.id, "label": b.label, "value": b.value, "url": b.url })).collect::<Vec<_>>(),
        }),
    }
}

/// The card shown after a decision (updated in place where the platform
/// supports response URLs).
#[must_use]
pub fn build_outcome_card(format: CardFormat, rec: &ChannelDecisionRecord) -> Value {
    let verb = match rec.outcome {
        ChannelOutcome::Approve => "Approved",
        ChannelOutcome::Reject => "Rejected",
    };
    let text = format!("{} {verb} by {}", rec.number, rec.approver_display);
    match format {
        CardFormat::CardV1 => json!({
            "format": "card-v1", "type": "card", "version": "1.0",
            "body": [{ "type": "text", "weight": "bolder", "text": text }],
            "actions": [],
        }),
        CardFormat::BlocksV1 => json!({
            "format": "blocks-v1", "text": text, "replace_original": true,
            "blocks": [{ "type": "section", "text": text }],
        }),
        CardFormat::GenericJson => json!({
            "format": "generic-json", "title": text,
            "request_id": rec.request_id, "outcome": rec.outcome,
            "approver": rec.approver_display, "status": rec.status,
        }),
    }
}

/// The message shown to an unlinked chat user.
#[must_use]
pub fn link_account_message(format: CardFormat) -> Value {
    let text = "Please link your account: use the link command in chat, then confirm it in the Palisade console. No action was taken.";
    match format {
        CardFormat::CardV1 => {
            json!({ "format": "card-v1", "type": "card", "version": "1.0", "body": [{ "type": "text", "text": text }], "actions": [] })
        }
        CardFormat::BlocksV1 => {
            json!({ "format": "blocks-v1", "text": text, "response_type": "ephemeral" })
        }
        CardFormat::GenericJson => json!({ "format": "generic-json", "title": text }),
    }
}

/// Why a callback was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallbackError {
    /// Timestamp outside the window.
    Stale,
    /// Signature does not match.
    BadSignature,
    /// The same signed callback was already processed.
    Replay,
}

impl std::fmt::Display for CallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Stale => "callback timestamp outside the replay window",
            Self::BadSignature => "callback signature mismatch",
            Self::Replay => "callback was already processed",
        })
    }
}

impl std::error::Error for CallbackError {}

/// The signature header value for a callback: `v1=<hex>`.
#[must_use]
pub fn sign_callback(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    format!("v1={}", hmac_hex(secret, timestamp, body))
}

/// Canonicalizes a callback signature tag (`v1=<hex>`, `sha256=<hex>`, or bare
/// hex) to stripped lowercase hex so altered prefix/casing variants map to the
/// same replay-cache key.
fn canonical_signature_hex(signature: &str) -> String {
    let sig = signature.trim();
    let tag = sig
        .strip_prefix("v1=")
        .or_else(|| sig.strip_prefix("sha256="))
        .unwrap_or(sig)
        .trim();
    tag.to_ascii_lowercase()
}

/// Verifies a callback signature (`v1=<hex>`, `sha256=<hex>` or bare hex)
/// and timestamp, returning the canonical lowercase-hex HMAC digest on success.
/// Does not record it; see [`ChatRegistry::accept_once`].
///
/// # Errors
///
/// [`CallbackError::Stale`] or [`CallbackError::BadSignature`].
pub fn verify_callback(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
    signature: &str,
    now_secs: i64,
) -> Result<String, CallbackError> {
    if now_secs.abs_diff(timestamp) > CALLBACK_WINDOW_SECS.unsigned_abs() {
        return Err(CallbackError::Stale);
    }
    let canonical = canonical_signature_hex(signature);
    if hmac_verify_hex(secret, timestamp, body, &canonical) {
        Ok(canonical)
    } else {
        Err(CallbackError::BadSignature)
    }
}

/// A button press from the chat platform.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCallback {
    /// Chat platform user id of the person who pressed the button.
    pub chat_user_id: String,
    /// Email claim from the chat platform (used only when
    /// `chat.trust_email_claim` is on).
    #[serde(default)]
    pub chat_user_email: Option<String>,
    /// Chat message id of the card.
    #[serde(default)]
    pub message_id: Option<String>,
    /// Request id from the button value.
    pub request_id: String,
    /// Revision from the button value.
    pub revision: u64,
    /// Outcome from the button value.
    pub outcome: ChannelOutcome,
}

/// A confirmed chat-account link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAccountLink {
    /// Integration id.
    pub integration_id: String,
    /// Chat user id.
    pub chat_user_id: String,
    /// Palisade user id.
    pub user_id: String,
    /// Confirmation time, epoch seconds.
    pub linked_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingLink {
    integration_id: String,
    chat_user_id: String,
    exp: i64,
}

/// Chat account links, pending link codes and the callback replay cache.
#[derive(Debug, Default)]
pub struct ChatRegistry {
    /// `(integration_id, chat_user_id) -> link`.
    links: Tracked<BTreeMap<(String, String), ChatAccountLink>>,
    /// SHA-256(code) -> pending link.
    pending: Tracked<TouchMap<String, PendingLink>>,
    /// SHA-256(integration id + signature) -> expiry.
    seen: Tracked<TouchMap<String, i64>>,
}

impl ChatRegistry {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.links, "chat_link", self, |_, _| None),
            Part::touched("chat_link_code", &self.pending, |s| s, |s| s, |_, _| None),
            Part::touched("chat_callback", &self.seen, |s| s, |s| s, |_, _| None),
        ]
    }

    /// Starts linking `chat_user_id` and returns a one-time code (shown once,
    /// stored as SHA-256).
    ///
    /// # Errors
    ///
    /// A message when the id is invalid or the random source fails.
    pub fn start_link(
        &self,
        integration_id: &str,
        chat_user_id: &str,
        now_secs: i64,
    ) -> Result<String, String> {
        if chat_user_id.trim().is_empty() || chat_user_id.len() > MAX_CHAT_USER_ID_LEN {
            return Err("invalid chat user id".to_owned());
        }
        let mut raw = [0_u8; 16];
        crate::tls::fill_random(&mut raw)?;
        let code = super::hex(&raw);
        let mut pending = lock_tracked(&self.pending);
        pending.retain(|_, p| {
            p.exp > now_secs
                && !(p.integration_id == integration_id && p.chat_user_id == chat_user_id)
        });
        let for_integration = pending
            .values()
            .filter(|p| p.integration_id == integration_id)
            .count();
        if for_integration >= MAX_PENDING_LINKS_PER_INTEGRATION
            || pending.len() >= MAX_PENDING_LINKS
        {
            return Err("too many pending link codes; try again later".to_owned());
        }
        pending.insert(
            sha256_hex(code.as_bytes()),
            PendingLink {
                integration_id: integration_id.to_owned(),
                chat_user_id: chat_user_id.to_owned(),
                exp: now_secs + LINK_CODE_TTL_SECS,
            },
        );
        Ok(code)
    }

    /// Confirms a link code from an authenticated console session as
    /// `user_id`. The code is single use.
    ///
    /// # Errors
    ///
    /// A message when the code is unknown, expired or for another
    /// integration.
    pub fn confirm_link(
        &self,
        integration_id: &str,
        code: &str,
        user_id: &str,
        now_secs: i64,
    ) -> Result<ChatAccountLink, String> {
        let Some(p) = lock_tracked(&self.pending).remove(&sha256_hex(code.trim().as_bytes()))
        else {
            return Err("unknown or used link code".to_owned());
        };
        if p.exp <= now_secs || p.integration_id != integration_id {
            return Err("link code expired or belongs to another integration".to_owned());
        }
        let link = ChatAccountLink {
            integration_id: p.integration_id.clone(),
            chat_user_id: p.chat_user_id.clone(),
            user_id: user_id.to_owned(),
            linked_at: now_secs,
        };
        lock_tracked(&self.links).insert((p.integration_id, p.chat_user_id), link.clone());
        Ok(link)
    }

    /// The Palisade user linked to a chat user.
    #[must_use]
    pub fn linked_user(&self, integration_id: &str, chat_user_id: &str) -> Option<String> {
        lock_tracked(&self.links)
            .get(&(integration_id.to_owned(), chat_user_id.to_owned()))
            .map(|l| l.user_id.clone())
    }

    /// Links for one integration.
    #[must_use]
    pub fn links_for(&self, integration_id: &str) -> Vec<ChatAccountLink> {
        lock_tracked(&self.links)
            .values()
            .filter(|l| l.integration_id == integration_id)
            .cloned()
            .collect()
    }

    /// Removes a link. Returns whether one existed.
    pub fn unlink(&self, integration_id: &str, chat_user_id: &str) -> bool {
        lock_tracked(&self.links)
            .remove(&(integration_id.to_owned(), chat_user_id.to_owned()))
            .is_some()
    }

    /// Drops every link and pending code of a deleted integration.
    pub fn remove_integration(&self, integration_id: &str) {
        lock_tracked(&self.links).retain(|(i, _), _| i != integration_id);
        lock_tracked(&self.pending).retain(|_, p| p.integration_id != integration_id);
    }

    /// Records a verified callback signature; refuses a second use inside
    /// the replay window regardless of prefix (`v1=`/`sha256=`) or hex case.
    ///
    /// # Errors
    ///
    /// [`CallbackError::Replay`] when seen before.
    pub fn accept_once(
        &self,
        integration_id: &str,
        signature: &str,
        now_secs: i64,
    ) -> Result<(), CallbackError> {
        let canonical = canonical_signature_hex(signature);
        let key = sha256_hex(format!("{integration_id}\n{canonical}").as_bytes());
        let mut seen = lock_tracked(&self.seen);
        if seen.len() >= REPLAY_PURGE_THRESHOLD {
            seen.retain(|_, exp| *exp > now_secs);
        }
        if seen.get(&key).is_some_and(|exp| *exp > now_secs) {
            return Err(CallbackError::Replay);
        }
        seen.insert(key, now_secs + 2 * CALLBACK_WINDOW_SECS);
        Ok(())
    }
}
