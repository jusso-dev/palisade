//! Team-chat webhooks and generic HTTP gateways (#205).
//!
//! The URL is a secret ([`SecretRef`]), resolved at send time and checked by
//! the egress policy before every send. The body is the rendered card in
//! one of the shipped dialects, the plain message as JSON, or the
//! template's custom JSON. When a signing secret is configured, the request
//! carries `X-Palisade-Timestamp` and
//! `X-Palisade-Signature: v1=<hex HMAC-SHA256("<timestamp>.<body>")>`, so
//! the receiver can authenticate it and refuse replays.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{HttpRequest, HttpTransport};
use crate::notify::approval::callback_signature;
use crate::notify::egress::{EgressPolicy, Resolver};
use crate::notify::template::{CardDialect, RenderedMessage};
use crate::notify::{NotifyError, SecretRef, SecretResolver};

/// Header with the signing timestamp.
pub const TIMESTAMP_HEADER: &str = "X-Palisade-Timestamp";
/// Header with the body signature.
pub const SIGNATURE_HEADER: &str = "X-Palisade-Signature";
/// Header with the outbox message id, for receiver-side deduplication.
pub const MESSAGE_ID_HEADER: &str = "X-Palisade-Message-Id";
/// The most webhooks one rule may target.
pub const MAX_WEBHOOKS_PER_RULE: usize = 5;

/// The payload format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "format", content = "dialect")]
pub enum WebhookFormat {
    /// The generic card, rendered in a shipped dialect.
    Card(CardDialect),
    /// `{ subject, text, severity_colour }` JSON.
    PlainJson,
    /// The template's custom JSON body.
    Custom,
}

/// A webhook channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// A friendly name.
    pub name: String,
    /// The URL, as a secret.
    pub url: SecretRef,
    /// The payload format.
    pub format: WebhookFormat,
    /// An optional HMAC signing secret.
    #[serde(default)]
    pub signing_secret: Option<SecretRef>,
}

/// Builds the JSON body for `format`.
///
/// # Errors
///
/// [`NotifyError::Config`] for `Custom` without a custom template.
pub fn payload(format: WebhookFormat, msg: &RenderedMessage) -> Result<Vec<u8>, NotifyError> {
    let value = match format {
        WebhookFormat::Card(d) => msg.card.to_json(d),
        WebhookFormat::PlainJson => json!({
            "subject": msg.subject,
            "text": msg.text,
            "colour": msg.card.colour,
        }),
        WebhookFormat::Custom => {
            let raw = msg.custom_json.as_deref().ok_or_else(|| {
                NotifyError::Config("custom webhook without a custom JSON template".into())
            })?;
            serde_json::from_str(raw).map_err(|_| {
                NotifyError::Template("custom JSON did not render to valid JSON".into())
            })?
        }
    };
    serde_json::to_vec(&value).map_err(|_| NotifyError::Template("cannot encode payload".into()))
}

/// Sends webhook messages.
#[derive(Clone)]
pub struct WebhookSender {
    /// The HTTP transport.
    pub transport: Arc<dyn HttpTransport>,
    /// The resolver used for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// The egress policy.
    pub egress: EgressPolicy,
    /// The secret store.
    pub secrets: Arc<dyn SecretResolver>,
}

impl std::fmt::Debug for WebhookSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSender")
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

impl WebhookSender {
    /// Posts `msg` to `config` at `now_secs`. `message_id` is sent for
    /// receiver-side deduplication of retries.
    ///
    /// # Errors
    ///
    /// Secret, egress, template and delivery errors. None includes the URL.
    pub async fn send(
        &self,
        config: &WebhookConfig,
        msg: &RenderedMessage,
        message_id: &str,
        now_secs: i64,
    ) -> Result<(), NotifyError> {
        let body = payload(config.format, msg)?;
        let url = self.secrets.resolve(&config.url)?;
        let (url, target) = self
            .egress
            .check_url(url.expose().trim(), self.resolver.as_ref())
            .await?;
        let mut headers = vec![(MESSAGE_ID_HEADER.to_owned(), message_id.to_owned())];
        if let Some(sref) = &config.signing_secret {
            let secret = self.secrets.resolve(sref)?;
            let sig = callback_signature(secret.expose().as_bytes(), now_secs, &body);
            headers.push((TIMESTAMP_HEADER.to_owned(), now_secs.to_string()));
            headers.push((SIGNATURE_HEADER.to_owned(), format!("v1={sig}")));
        }
        self.transport
            .send(HttpRequest {
                method: hyper::Method::POST,
                url,
                target,
                headers,
                content_type: "application/json".into(),
                body,
            })
            .await?
            .into_result(&format!("webhook `{}`", config.name))
            .map(|_| ())
    }
}

#[cfg(test)]
pub(crate) mod tests;
