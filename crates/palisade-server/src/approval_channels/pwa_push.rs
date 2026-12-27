//! Mobile web app and web push (#144).
//!
//! - **Subscriptions.** A signed-in approver registers a browser push
//!   subscription (`endpoint`, `p256dh`, `auth`). Endpoints must be
//!   `https://`; keys are checked for the right length. Each user may hold
//!   a few subscriptions (one per device).
//! - **Payloads.** [`PushPayload`] is compact and PII-minimised: by default
//!   it carries only the request number, a kind (`new`, `escalated`,
//!   `sla_warning`), a count and an in-app URL. File, device and user names
//!   are added only when the tenant sets `push.include_details`.
//! - **Coalescing.** Notifications for one user are coalesced over a
//!   five-minute window: [`PushRegistry::enqueue`] merges into an open
//!   batch, and [`PushRegistry::drain_due`] releases batches whose window
//!   has closed. Delivery (VAPID signing and payload encryption) belongs to
//!   the notification transport; this module produces what it sends.
//! - **Mobile views.** [`MobileQueueItem`] is the compact list row for the
//!   Pending, Escalated, Mine and History views, with the quick-decision
//!   offer for that approver.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use palisade_proto::approvals::{ApprovalRequest, RequestStatus};
use serde::{Deserialize, Serialize};

use super::gateway::{ChannelOutcome, QuickOffer};
use super::sha256_hex;
use crate::mgmt::tracked::{Part, Tracked, lock_tracked, part};

/// Coalescing window: 5 minutes.
pub const COALESCE_WINDOW_SECS: i64 = 300;
/// Most push subscriptions per user.
pub const MAX_SUBSCRIPTIONS_PER_USER: usize = 5;
/// Longest accepted endpoint URL.
pub const MAX_ENDPOINT_LEN: usize = 1024;
/// Most request numbers listed in one coalesced payload.
const MAX_NUMBERS_PER_PUSH: usize = 5;

/// A browser push subscription.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSubscriptionInput {
    /// Push service endpoint (`https://`).
    pub endpoint: String,
    /// Client P-256 public key, base64url (65 bytes uncompressed).
    pub p256dh: String,
    /// Client auth secret, base64url (16 bytes).
    pub auth: String,
    /// Optional device label.
    #[serde(default)]
    pub label: Option<String>,
}

impl PushSubscriptionInput {
    /// Validates endpoint and key shapes.
    ///
    /// # Errors
    ///
    /// A message naming the invalid field.
    pub fn validate(&self) -> Result<(), String> {
        let ep = self.endpoint.trim();
        let Some(rest) = ep.strip_prefix("https://") else {
            return Err("endpoint must be an https:// URL".to_owned());
        };
        if rest.is_empty()
            || ep.len() > MAX_ENDPOINT_LEN
            || ep
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ' || b >= 0x80)
            || ep.contains('\\')
        {
            return Err("endpoint is not a valid URL".to_owned());
        }
        let parsed = crate::webhooks::ssrf::SsrfPolicy::default()
            .validate_url(ep, false)
            .map_err(|e| format!("endpoint rejected by SSRF policy: {}", e.message))?;
        if parsed.host == "metadata"
            || parsed.host == "metadata.goog"
            || parsed.host.ends_with(".metadata.goog")
        {
            return Err("endpoint host is blocked by SSRF policy".to_owned());
        }
        let p = URL_SAFE_NO_PAD
            .decode(self.p256dh.trim_end_matches('='))
            .map_err(|_| "p256dh must be base64url".to_owned())?;
        if p.len() != 65 || p[0] != 0x04 {
            return Err("p256dh must be an uncompressed P-256 point".to_owned());
        }
        let a = URL_SAFE_NO_PAD
            .decode(self.auth.trim_end_matches('='))
            .map_err(|_| "auth must be base64url".to_owned())?;
        if a.len() != 16 {
            return Err("auth must be 16 bytes".to_owned());
        }
        if self.label.as_deref().is_some_and(|l| l.len() > 64) {
            return Err("label must be at most 64 bytes".to_owned());
        }
        Ok(())
    }
}

/// A stored push subscription.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSubscription {
    /// Subscription id (SHA-256 prefix of the endpoint).
    pub id: String,
    /// Tenant id.
    pub tenant_id: String,
    /// Palisade user id.
    pub user_id: String,
    /// The subscription.
    pub input: PushSubscriptionInput,
    /// Registration time, epoch seconds.
    pub created_at: i64,
}

/// API view of a subscription; the endpoint path and keys are not echoed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PushSubscriptionView {
    /// Subscription id.
    pub id: String,
    /// Push service origin only.
    pub endpoint_origin: String,
    /// Device label.
    pub label: Option<String>,
    /// Registration time, epoch seconds.
    pub created_at: i64,
}

impl PushSubscription {
    /// The redacted view.
    #[must_use]
    pub fn view(&self) -> PushSubscriptionView {
        let ep = self.input.endpoint.trim();
        let host = ep
            .strip_prefix("https://")
            .and_then(|r| r.split(['/', '?', '#']).next())
            .unwrap_or_default();
        PushSubscriptionView {
            id: self.id.clone(),
            endpoint_origin: format!("https://{host}"),
            label: self.input.label.clone(),
            created_at: self.created_at,
        }
    }
}

/// Why a push is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushKind {
    /// New request in the approver's scope.
    New,
    /// Escalated request.
    Escalated,
    /// SLA about to breach.
    SlaWarning,
}

/// Optional details, only with `push.include_details`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDetails {
    /// File name.
    pub file_name: String,
    /// Device hostname.
    pub device: String,
}

/// The compact push payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushPayload {
    /// Payload version.
    pub v: u8,
    /// Most urgent kind in the batch.
    pub kind: PushKind,
    /// How many requests the batch covers.
    pub count: usize,
    /// Up to five request numbers.
    pub numbers: Vec<String>,
    /// In-app URL to open.
    pub url: String,
    /// Optional details for a single request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<PushDetails>,
}

impl PushPayload {
    /// Builds the payload for one request.
    #[must_use]
    pub fn for_request(req: &ApprovalRequest, kind: PushKind, include_details: bool) -> Self {
        Self {
            v: 1,
            kind,
            count: 1,
            numbers: vec![req.number.clone()],
            url: format!("/m/approvals/{}", req.id),
            details: include_details.then(|| PushDetails {
                file_name: req
                    .file_identity
                    .as_ref()
                    .map(|f| f.file_name.clone())
                    .unwrap_or_default(),
                device: req.device.hostname.clone(),
            }),
        }
    }
}

/// A coalesced batch ready for delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DueBatch {
    /// Tenant id.
    pub tenant_id: String,
    /// User id.
    pub user_id: String,
    /// Subscription ids to deliver to.
    pub subscription_ids: Vec<String>,
    /// The payload.
    pub payload: PushPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OpenBatch {
    opened_at: i64,
    payload: PushPayload,
}

/// Push subscriptions and the coalescing queue.
#[derive(Debug, Default)]
pub struct PushRegistry {
    subs: Tracked<BTreeMap<String, PushSubscription>>,
    /// `(tenant, user) -> batch`.
    batches: Tracked<BTreeMap<(String, String), OpenBatch>>,
}

impl PushRegistry {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.subs, "push_subscription", self, |_, v| Some(
                v.tenant_id.clone()
            )),
            part!(self.batches, "push_batch", self, |k, _| Some(k.0.clone())),
        ]
    }

    /// Registers (or refreshes) a subscription for the signed-in user.
    ///
    /// # Errors
    ///
    /// A message when the input is invalid or the user holds too many.
    pub fn subscribe(
        &self,
        tenant_id: &str,
        user_id: &str,
        input: PushSubscriptionInput,
        now_secs: i64,
    ) -> Result<PushSubscription, String> {
        input.validate()?;
        let id =
            sha256_hex(format!("{tenant_id}\n{user_id}\n{}", input.endpoint.trim()).as_bytes())
                [..32]
                .to_owned();
        let mut subs = lock_tracked(&self.subs);
        if !subs.contains_key(&id)
            && subs
                .values()
                .filter(|s| s.user_id == user_id && s.tenant_id == tenant_id)
                .count()
                >= MAX_SUBSCRIPTIONS_PER_USER
        {
            return Err(format!(
                "at most {MAX_SUBSCRIPTIONS_PER_USER} push subscriptions per user"
            ));
        }
        let sub = PushSubscription {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            user_id: user_id.to_owned(),
            input,
            created_at: now_secs,
        };
        subs.insert(id, sub.clone());
        Ok(sub)
    }

    /// The user's subscriptions.
    #[must_use]
    pub fn list(&self, tenant_id: &str, user_id: &str) -> Vec<PushSubscription> {
        lock_tracked(&self.subs)
            .values()
            .filter(|s| s.tenant_id == tenant_id && s.user_id == user_id)
            .cloned()
            .collect()
    }

    /// Removes one of the user's subscriptions. Returns whether it existed.
    pub fn unsubscribe(&self, tenant_id: &str, user_id: &str, id: &str) -> bool {
        let mut subs = lock_tracked(&self.subs);
        if subs
            .get(id)
            .is_some_and(|s| s.tenant_id == tenant_id && s.user_id == user_id)
        {
            subs.remove(id);
            true
        } else {
            false
        }
    }

    /// Adds a notification for `user_id` to their open batch, opening one
    /// if needed. Users without subscriptions are skipped.
    pub fn enqueue(
        &self,
        tenant_id: &str,
        user_id: &str,
        payload: PushPayload,
        now_secs: i64,
    ) -> bool {
        if self.list(tenant_id, user_id).is_empty() {
            return false;
        }
        let mut batches = lock_tracked(&self.batches);
        let key = (tenant_id.to_owned(), user_id.to_owned());
        match batches.get_mut(&key) {
            Some(open) => {
                let p = &mut open.payload;
                p.kind = p.kind.max(payload.kind);
                p.count += payload.count;
                for n in payload.numbers {
                    if p.numbers.len() < MAX_NUMBERS_PER_PUSH && !p.numbers.contains(&n) {
                        p.numbers.push(n);
                    }
                }
                // A batch of several requests opens the queue, not one item,
                // and never carries per-request details.
                p.url = "/m/approvals?view=pending".to_owned();
                p.details = None;
            }
            None => {
                batches.insert(
                    key,
                    OpenBatch {
                        opened_at: now_secs,
                        payload,
                    },
                );
            }
        }
        true
    }

    /// Releases every batch whose coalescing window has closed.
    #[must_use]
    pub fn drain_due(&self, now_secs: i64) -> Vec<DueBatch> {
        let mut batches = lock_tracked(&self.batches);
        let due: Vec<(String, String)> = batches
            .iter()
            .filter(|(_, b)| now_secs - b.opened_at >= COALESCE_WINDOW_SECS)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(due.len());
        for key in due {
            if let Some(b) = batches.remove(&key) {
                let subscription_ids = self
                    .list(&key.0, &key.1)
                    .into_iter()
                    .map(|s| s.id)
                    .collect();
                out.push(DueBatch {
                    tenant_id: key.0,
                    user_id: key.1,
                    subscription_ids,
                    payload: b.payload,
                });
            }
        }
        out
    }
}

/// Mobile queue views.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileView {
    /// Open requests.
    Pending,
    /// Escalated requests.
    Escalated,
    /// Requests the user claimed or decided.
    Mine,
    /// Closed requests.
    History,
}

impl MobileView {
    /// Whether `req` belongs in this view for `user_id`.
    #[must_use]
    pub fn matches(self, req: &ApprovalRequest, user_id: &str) -> bool {
        match self {
            Self::Pending => matches!(req.status, RequestStatus::Pending | RequestStatus::InReview),
            Self::Escalated => req.status == RequestStatus::Escalated,
            Self::Mine => {
                req.claimed_by.as_deref() == Some(user_id)
                    || req.decided_by.as_deref() == Some(user_id)
            }
            Self::History => !matches!(
                req.status,
                RequestStatus::Pending | RequestStatus::InReview | RequestStatus::Escalated
            ),
        }
    }
}

/// A compact mobile list row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MobileQueueItem {
    /// Request id.
    pub id: String,
    /// Request number.
    pub number: String,
    /// Revision the quick decision binds to.
    pub revision: u64,
    /// Status.
    pub status: RequestStatus,
    /// File name.
    pub file_name: String,
    /// Device hostname.
    pub device: String,
    /// Created, epoch seconds.
    pub created_at: i64,
    /// What this approver may do from the phone.
    pub quick: QuickOffer,
}

impl MobileQueueItem {
    /// Builds a row.
    #[must_use]
    pub fn new(req: &ApprovalRequest, quick: QuickOffer) -> Self {
        Self {
            id: req.id.clone(),
            number: req.number.clone(),
            revision: req.revision,
            status: req.status,
            file_name: req
                .file_identity
                .as_ref()
                .map(|f| f.file_name.clone())
                .unwrap_or_default(),
            device: req.device.hostname.clone(),
            created_at: req.created_at_unix_secs,
            quick,
        }
    }
}

/// A quick decision from the mobile app.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileDecisionInput {
    /// Revision shown on the phone.
    pub revision: u64,
    /// The decision.
    pub outcome: ChannelOutcome,
    /// Optional comment.
    #[serde(default)]
    pub comment: Option<String>,
}
