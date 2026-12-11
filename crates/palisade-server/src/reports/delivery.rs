//! How scheduled reports reach people: channels, recipients, signed links
//! and the retry state machine.
//!
//! - **Recipients** are users, roles, groups or external email addresses.
//!   External addresses are accepted only in the tenant's allowlisted
//!   domains.
//! - **Links** are time limited and signed with the server's link key
//!   (HMAC-SHA-256). By default a link still requires the recipient to sign
//!   in. A pre-authenticated link is only allowed when the tenant enables
//!   it, and never lives longer than seven days.
//! - **Retries** back off exponentially. When the last attempt fails the
//!   job is marked failed and the schedule owner is notified.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use palisade_proto::events::Uuid7;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::{ReportError, invalid};

/// The longest a pre-authenticated link may live: seven days.
pub const MAX_PREAUTH_LINK_SECS: i64 = 7 * 86_400;

/// The longest a sign-in link may live: thirty days.
pub const MAX_LINK_SECS: i64 = 30 * 86_400;

/// The most recipients on one schedule.
pub const MAX_RECIPIENTS: usize = 256;

/// The largest attachment sent by email; larger reports go as a link.
pub const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;

/// An output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Paginated PDF.
    Pdf,
    /// One CSV file per section.
    Csv,
    /// Canonical JSON.
    Json,
    /// Print-ready HTML.
    Html,
}

/// Who receives a report.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "id")]
pub enum Recipient {
    /// A console user.
    User(Uuid7),
    /// Every user holding a role.
    Role(String),
    /// Every user in a directory group.
    Group(String),
    /// An email address outside the tenant, in an allowlisted domain.
    External(String),
}

/// How a link authenticates its holder.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    /// The holder must sign in and be allowed to see the report.
    #[default]
    RequireLogin,
    /// The link itself grants access until it expires.
    PreAuthenticated,
}

/// Where a report goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum Channel {
    /// Email to the recipients.
    Email {
        /// Attach the files rather than link to them.
        #[serde(default)]
        attach: bool,
        /// How links authenticate.
        #[serde(default)]
        link_mode: LinkMode,
        /// How long links last.
        link_ttl_secs: i64,
    },
    /// Put the files in a configured object storage target.
    ObjectStorage {
        /// The configured target's name.
        target: String,
        /// The key prefix.
        prefix: String,
    },
    /// Notify a configured webhook that the report is ready.
    Webhook {
        /// The configured webhook's name.
        target: String,
    },
}

/// The tenant's delivery settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantDeliverySettings {
    /// Domains external recipients may be in, lowercase.
    pub allowed_domains: Vec<String>,
    /// Whether pre-authenticated links are allowed.
    pub allow_preauthenticated_links: bool,
}

/// A schedule's delivery plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryPlan {
    /// The formats to produce.
    pub formats: Vec<Format>,
    /// The channels to deliver on.
    pub channels: Vec<Channel>,
    /// The recipients of email.
    #[serde(default)]
    pub recipients: Vec<Recipient>,
}

impl DeliveryPlan {
    /// Checks the plan against the tenant's settings.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self, tenant: &TenantDeliverySettings) -> Result<(), ReportError> {
        if self.formats.is_empty() {
            return Err(invalid("choose at least one format"));
        }
        if self.channels.is_empty() {
            return Err(invalid("choose at least one delivery channel"));
        }
        if self.recipients.len() > MAX_RECIPIENTS {
            return Err(invalid(format!("more than {MAX_RECIPIENTS} recipients")));
        }
        for recipient in &self.recipients {
            match recipient {
                Recipient::External(address) => check_external(address, tenant)?,
                Recipient::Role(name) | Recipient::Group(name) => {
                    super::check_text("recipient", name, 200)?;
                }
                Recipient::User(_) => {}
            }
        }
        for channel in &self.channels {
            match channel {
                Channel::Email {
                    link_mode,
                    link_ttl_secs,
                    ..
                } => {
                    if self.recipients.is_empty() {
                        return Err(invalid("email delivery needs recipients"));
                    }
                    check_link(*link_mode, *link_ttl_secs, tenant)?;
                }
                Channel::ObjectStorage { target, prefix } => {
                    super::check_text("object storage target", target, 200)?;
                    if prefix.split('/').any(|p| p == "..") || prefix.starts_with('/') {
                        return Err(invalid("object storage prefix must be relative"));
                    }
                }
                Channel::Webhook { target } => {
                    super::check_text("webhook target", target, 200)?;
                }
            }
        }
        Ok(())
    }
}

fn check_link(
    mode: LinkMode,
    ttl: i64,
    tenant: &TenantDeliverySettings,
) -> Result<(), ReportError> {
    if ttl <= 0 {
        return Err(invalid("link lifetime must be positive"));
    }
    match mode {
        LinkMode::RequireLogin if ttl > MAX_LINK_SECS => {
            Err(invalid("sign-in links last at most 30 days"))
        }
        LinkMode::PreAuthenticated if !tenant.allow_preauthenticated_links => Err(invalid(
            "this tenant does not allow pre-authenticated links",
        )),
        LinkMode::PreAuthenticated if ttl > MAX_PREAUTH_LINK_SECS => {
            Err(invalid("pre-authenticated links last at most 7 days"))
        }
        _ => Ok(()),
    }
}

/// Checks an external address is well formed and in an allowlisted
/// domain. Subdomains of an allowlisted domain are allowed.
fn check_external(address: &str, tenant: &TenantDeliverySettings) -> Result<(), ReportError> {
    let bad = || invalid(format!("`{address}` is not a valid email address"));
    if address.len() > 254 || address.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad());
    }
    let (local, domain) = address.rsplit_once('@').ok_or_else(bad)?;
    if local.is_empty() || local.contains('@') || domain.is_empty() || !domain.contains('.') {
        return Err(bad());
    }
    let domain = domain.to_ascii_lowercase();
    let allowed = tenant.allowed_domains.iter().any(|d| {
        let d = d.to_ascii_lowercase();
        domain == d
            || domain
                .strip_suffix(d.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
    });
    if allowed {
        Ok(())
    } else {
        Err(invalid(format!(
            "`{domain}` is not an allowlisted domain for external recipients"
        )))
    }
}

/// A time-limited link to one rendered artefact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedLink {
    /// The report run.
    pub report_id: Uuid7,
    /// The artefact.
    pub format: Format,
    /// When it stops working, seconds since 1970 UTC.
    pub expires_at: i64,
    /// How it authenticates.
    pub mode: LinkMode,
}

type HmacSha256 = Hmac<Sha256>;

impl SignedLink {
    fn message(&self) -> String {
        format!(
            "palisade.report-link.v1\n{}\n{:?}\n{}\n{:?}",
            self.report_id, self.format, self.expires_at, self.mode
        )
    }

    /// The link's token: the payload and its MAC, URL-safe.
    ///
    /// # Errors
    ///
    /// When the key is unusable.
    pub fn token(&self, key: &[u8]) -> Result<String, ReportError> {
        let mut mac =
            HmacSha256::new_from_slice(key).map_err(|_| invalid("link key is unusable"))?;
        let message = self.message();
        mac.update(message.as_bytes());
        let tag = mac.finalize().into_bytes();
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(message.as_bytes()),
            URL_SAFE_NO_PAD.encode(tag)
        ))
    }

    /// Checks a token and returns the link it names, if it is genuine and
    /// unexpired at `now`.
    ///
    /// # Errors
    ///
    /// When the token is malformed, forged or expired.
    pub fn verify(token: &str, key: &[u8], now: i64) -> Result<Self, ReportError> {
        let bad = || invalid("invalid report link");
        let (payload, tag) = token.split_once('.').ok_or_else(bad)?;
        let message = URL_SAFE_NO_PAD.decode(payload).map_err(|_| bad())?;
        let tag = URL_SAFE_NO_PAD.decode(tag).map_err(|_| bad())?;
        let mut mac = HmacSha256::new_from_slice(key).map_err(|_| bad())?;
        mac.update(&message);
        mac.verify_slice(&tag).map_err(|_| bad())?;
        let message = String::from_utf8(message).map_err(|_| bad())?;
        let mut lines = message.split('\n');
        if lines.next() != Some("palisade.report-link.v1") {
            return Err(bad());
        }
        let report_id = lines.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        let format = match lines.next() {
            Some("Pdf") => Format::Pdf,
            Some("Csv") => Format::Csv,
            Some("Json") => Format::Json,
            Some("Html") => Format::Html,
            _ => return Err(bad()),
        };
        let expires_at: i64 = lines.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        let mode = match lines.next() {
            Some("RequireLogin") => LinkMode::RequireLogin,
            Some("PreAuthenticated") => LinkMode::PreAuthenticated,
            _ => return Err(bad()),
        };
        if lines.next().is_some() {
            return Err(bad());
        }
        if now >= expires_at {
            return Err(invalid("report link has expired"));
        }
        Ok(Self {
            report_id,
            format,
            expires_at,
            mode,
        })
    }
}

/// Where one delivery stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum DeliveryState {
    /// Waiting to be attempted at `due`.
    Pending {
        /// When to try, seconds since 1970 UTC.
        due: i64,
    },
    /// Delivered.
    Delivered {
        /// When.
        at: i64,
    },
    /// Every attempt failed; the owner has been told.
    Failed {
        /// The last error.
        error: String,
    },
}

/// What the worker should do after an attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// Nothing more.
    Done,
    /// Try again at this time.
    RetryAt(i64),
    /// Give up and notify the schedule owner.
    NotifyOwner {
        /// The owner to notify.
        owner: Uuid7,
        /// The last error.
        error: String,
    },
}

/// One delivery on one channel for one report run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryJob {
    /// The report run.
    pub report_id: Uuid7,
    /// The channel's index in the plan.
    pub channel: usize,
    /// The schedule owner, told when delivery finally fails.
    pub owner: Uuid7,
    /// Attempts made so far.
    pub attempts: u32,
    /// The most attempts.
    pub max_attempts: u32,
    /// The first retry delay, doubled after each failure.
    pub base_delay_secs: i64,
    /// Where it stands.
    pub state: DeliveryState,
}

/// The longest wait between attempts.
pub const MAX_RETRY_DELAY_SECS: i64 = 6 * 3600;

impl DeliveryJob {
    /// A new job, due now.
    #[must_use]
    pub const fn new(report_id: Uuid7, channel: usize, owner: Uuid7, now: i64) -> Self {
        Self {
            report_id,
            channel,
            owner,
            attempts: 0,
            max_attempts: 5,
            base_delay_secs: 60,
            state: DeliveryState::Pending { due: now },
        }
    }

    /// Records an attempt's outcome at `now` and says what comes next.
    /// Outcomes for a job that is no longer pending are ignored.
    pub fn record(&mut self, now: i64, outcome: Result<(), String>) -> Next {
        if !matches!(self.state, DeliveryState::Pending { .. }) {
            return Next::Done;
        }
        self.attempts = self.attempts.saturating_add(1);
        match outcome {
            Ok(()) => {
                self.state = DeliveryState::Delivered { at: now };
                Next::Done
            }
            Err(error) if self.attempts >= self.max_attempts => {
                self.state = DeliveryState::Failed {
                    error: error.clone(),
                };
                Next::NotifyOwner {
                    owner: self.owner,
                    error,
                }
            }
            Err(_) => {
                let shift = self.attempts.saturating_sub(1).min(20);
                let delay = self
                    .base_delay_secs
                    .saturating_mul(1i64 << shift)
                    .min(MAX_RETRY_DELAY_SECS);
                let due = now.saturating_add(delay);
                self.state = DeliveryState::Pending { due };
                Next::RetryAt(due)
            }
        }
    }
}
