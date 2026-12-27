//! The notification centre (#205): routes events to email, team-chat
//! webhooks, generic HTTP gateways and the in-console bell.
//!
//! The pieces, in the order an event flows through them:
//!
//! - [`router`]: [`NotificationRule`](router::NotificationRule)s match an
//!   [`NotificationEvent`] by type or alert severity and by scope (tenant,
//!   host groups or hosts, optionally with children), expand recipients, and
//!   apply quiet hours, per-recipient rate limits and digests.
//! - [`template`]: renders the subject, text, HTML and card bodies from
//!   per-locale templates (fallback `en`). Every substituted value is escaped
//!   for its output context, secret-looking values are redacted, and the
//!   command line is left out unless a rule opts in.
//! - [`outbox`]: every rendered message is queued with a status
//!   (`queued | sent | failed | suppressed`) and retried with bounded
//!   exponential backoff.
//! - [`channels`]: the delivery adapters. [`channels::webhook`] posts card or
//!   JSON payloads (HMAC-signed) to a team-chat webhook or a generic HTTP
//!   gateway, [`channels::email`] speaks SMTP with STARTTLS or implicit TLS
//!   and `LOGIN`, `PLAIN` or `XOAUTH2`, and [`channels::console`] keeps the
//!   in-console notifications.
//! - [`egress`]: every outbound URL and SMTP relay passes an SSRF check
//!   before a connection is made, and the connection goes to the address
//!   that was checked, so a second DNS answer cannot redirect it.
//! - [`approval`]: signed, single-use, short-lived approval links for chat
//!   buttons, and verification of signed inbound chat callbacks.
//! - [`centre`]: ties the pieces together.
//!
//! Secrets (webhook URLs, SMTP passwords, OAuth2 client secrets) are only
//! ever named by [`SecretRef`] in configuration, resolved at send time into
//! [`Secret`] buffers, and never logged or stored in
//! the outbox.

pub mod approval;
pub mod centre;
pub mod channels;
pub mod egress;
pub mod event;
pub mod outbox;
pub mod router;
pub mod template;

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

pub use event::{EventType, NotificationEvent, Severity};

use crate::secret::Secret;

/// A boxed, sendable future, so the transport traits stay object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A reference to a secret held by the secret store. Configuration carries
/// only the name; the value is looked up at send time.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    /// The logical secret name, for example `chat.ops.url`.
    pub name: String,
}

impl SecretRef {
    /// A reference to the secret called `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl std::fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretRef({})", self.name)
    }
}

/// Looks up the values behind [`SecretRef`]s.
pub trait SecretResolver: Send + Sync {
    /// The value of `secret`, or an error that names the secret but never
    /// any part of its value.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Secret`] when the secret is missing or unreadable.
    fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError>;

    /// Resolves `secret` bound to `tenant_id`.
    ///
    /// Resolvers backed by a host-wide secret store (such as process
    /// environment variables) must override this method to scope lookups to
    /// `tenant_id` and an integration-specific namespace, and fail closed in
    /// [`Self::resolve`], so one tenant cannot read another tenant's or the
    /// server's own secrets.
    ///
    /// # Errors
    ///
    /// [`NotifyError::Secret`] when `tenant_id` or `secret` is malformed, or
    /// when the secret is missing or unreadable.
    fn resolve_for_tenant(
        &self,
        _tenant_id: &str,
        secret: &SecretRef,
    ) -> Result<Secret<String>, NotifyError> {
        self.resolve(secret)
    }
}

/// Errors from the notification centre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyError {
    /// A channel, rule or template configuration is invalid.
    Config(String),
    /// A template failed to compile or render.
    Template(String),
    /// A secret could not be resolved. Holds the secret name only.
    Secret(String),
    /// The egress policy refused a destination.
    Egress(String),
    /// Delivery failed. `retryable` says whether the outbox should try again.
    Delivery {
        /// What went wrong, with secrets redacted.
        message: String,
        /// Whether a later attempt may succeed.
        retryable: bool,
        /// A server-requested delay before the next attempt, in seconds.
        retry_after_secs: Option<u64>,
    },
    /// An approval link or inbound callback failed verification.
    Approval(String),
}

impl NotifyError {
    /// A delivery error that a later attempt may fix.
    pub fn retryable(message: impl Into<String>) -> Self {
        Self::Delivery {
            message: message.into(),
            retryable: true,
            retry_after_secs: None,
        }
    }

    /// A delivery error that retrying will not fix.
    pub fn permanent(message: impl Into<String>) -> Self {
        Self::Delivery {
            message: message.into(),
            retryable: false,
            retry_after_secs: None,
        }
    }

    /// Whether the outbox should retry after this error.
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Delivery {
                retryable: true,
                ..
            }
        )
    }
}

impl std::fmt::Display for NotifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(m) => write!(f, "notification configuration: {m}"),
            Self::Template(m) => write!(f, "notification template: {m}"),
            Self::Secret(name) => write!(f, "notification secret `{name}` is unavailable"),
            Self::Egress(m) => write!(f, "notification egress refused: {m}"),
            Self::Delivery { message, .. } => write!(f, "notification delivery: {message}"),
            Self::Approval(m) => write!(f, "approval link: {m}"),
        }
    }
}

impl std::error::Error for NotifyError {}

#[cfg(test)]
pub(crate) mod test_support {
    //! Shared fixtures for the notification tests.

    use std::collections::BTreeMap;

    use super::{NotifyError, SecretRef, SecretResolver};
    use crate::secret::Secret;

    /// A secret resolver backed by a map.
    #[derive(Default)]
    pub struct MapSecrets(pub BTreeMap<String, String>);

    impl MapSecrets {
        pub fn with(pairs: &[(&str, &str)]) -> Self {
            Self(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            )
        }
    }

    impl SecretResolver for MapSecrets {
        fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
            self.0
                .get(&secret.name)
                .map(|v| Secret::new(v.clone()))
                .ok_or_else(|| NotifyError::Secret(secret.name.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_ref_debug_names_the_secret_only() {
        let r = SecretRef::new("chat.ops.url");
        assert_eq!(format!("{r:?}"), "SecretRef(chat.ops.url)");
    }

    #[test]
    fn only_retryable_delivery_errors_are_retryable() {
        assert!(NotifyError::retryable("503").is_retryable());
        assert!(!NotifyError::permanent("400").is_retryable());
        assert!(!NotifyError::Egress("x".into()).is_retryable());
    }

    #[test]
    fn secret_errors_never_print_a_value() {
        let e = NotifyError::Secret("smtp.password".into());
        assert_eq!(
            e.to_string(),
            "notification secret `smtp.password` is unavailable"
        );
    }
}
