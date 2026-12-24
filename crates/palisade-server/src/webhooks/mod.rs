//! Outbound webhooks and event subscriptions (#188).
//!
//! Tenants subscribe HTTPS endpoints to Palisade lifecycle events
//! (approvals, exceptions, overrides, policy and deployment changes,
//! computer health, and more). The pieces:
//!
//! - [`model`]: the subscription resource and its validation (event type
//!   wildcards, tenant/group/computer scope, query-language filters,
//!   formats, headers, destination auth, timeouts, rate limits, the
//!   per-tenant cap) and the in-memory [`model::WebhookStore`].
//! - [`template`]: the logic-free body template engine (`{{field.path}}` and
//!   `%%Field%%` placeholders, `json`, `urlencode` and `truncate(n)`
//!   filters, context-aware escaping, 64 KiB cap) and the built-in
//!   templates.
//! - [`signer`]: HMAC-SHA256 signatures over `{id}.{timestamp}.{body}`,
//!   dual-secret rotation, and the receiver verification helper.
//! - [`ssrf`]: destination checks at save time and before every attempt,
//!   including redirect revalidation, with an administrator allowlist.
//! - [`delivery`]: envelopes (`palisade.v1`, `cloudevents.v1`), the
//!   pluggable delivery queue and log, retries with backoff, dead letters
//!   and replay, the rate limiter, the circuit breaker and the dispatcher.
//! - [`routes`]: the `/api/v1/webhooks` REST API.
//!
//! Boundary: high-volume execution event streaming belongs to the syslog
//! and security analytics outputs (#16); this module is the generic
//! transport.

#![forbid(unsafe_code)]

pub mod delivery;
pub mod model;
pub mod routes;
pub mod signer;
pub mod ssrf;
pub(crate) mod stored;
pub mod template;

pub use delivery::{WebhookEvent, WebhookService};

#[cfg(test)]
mod tests;
