//! Ticket reference validation and the post-request URL (#203).
//!
//! **Ticket references.** When a tenant sets `require_ticket` for a kind of
//! change (maintenance windows, exceptions, policy publish, one-time
//! password issuance), the reference an administrator enters is read from
//! the ITSM and accepted only if the ticket exists and its state is in the
//! connector's allowed set ([`validate_reference`]). When the ITSM cannot
//! be reached, the tenant may accept the reference anyway: the result is
//! then flagged `ticket_unverified = true` so it can be reviewed later.
//!
//! **Post-request URL.** The tray's "Request" button can open a tenant's
//! ticket portal. [`PostRequestUrl`] is a URL template with the
//! substitutions `{hostname}`, `{filename}`, `{sha256}`, `{request_id}`,
//! `{requestor_email}`, `{username}` and `{action_type}`. Every value is
//! percent-encoded, so a file name can never change the URL's structure.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::connector::{CompiledConnector, TicketSnapshot};
use super::engine::ItsmError;
use crate::notify::egress::parse_url;

/// The longest ticket reference, in characters.
pub const MAX_REFERENCE_CHARS: usize = 128;
/// The longest post-request URL template, in bytes.
pub const MAX_URL_TEMPLATE_BYTES: usize = 2_048;
/// The longest rendered post-request URL, in bytes.
pub const MAX_RENDERED_URL_BYTES: usize = 8_192;

/// The kinds of change that can require a ticket reference.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceTarget {
    /// Setting a maintenance window.
    MaintenanceWindow,
    /// Creating or renewing an exception.
    Exception,
    /// Publishing a policy.
    PolicyPublish,
    /// Issuing a one-time password.
    OtpIssuance,
}

/// Per-tenant ticket settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ItsmSettings {
    /// Changes that need a ticket reference.
    pub require_ticket: BTreeSet<ReferenceTarget>,
    /// The connector references are checked against. Without one, a
    /// required reference is accepted unverified.
    pub reference_connector: Option<String>,
    /// Whether an unreachable ITSM leads to acceptance flagged
    /// `ticket_unverified` (on) or to rejection (off).
    pub offline_fallback: bool,
    /// The tray's post-request URL template.
    pub post_request_url: Option<String>,
}

impl ItsmSettings {
    /// Checks the settings.
    ///
    /// # Errors
    ///
    /// A message naming the bad field.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(c) = &self.reference_connector
            && (c.is_empty() || c.len() > 64)
        {
            return Err("reference_connector: 1 to 64 characters".to_owned());
        }
        if let Some(t) = &self.post_request_url {
            PostRequestUrl::compile(t).map_err(|e| format!("post_request_url: {e}"))?;
        }
        Ok(())
    }
}

/// The result of checking a reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReferenceCheck {
    /// Whether the change may go ahead.
    pub accepted: bool,
    /// Whether the ITSM confirmed the ticket.
    pub verified: bool,
    /// Set when accepted without confirmation (ITSM unreachable or no
    /// connector configured). The change should be flagged for review.
    pub ticket_unverified: bool,
    /// Whether a reference was required.
    pub required: bool,
    /// Why it was rejected or left unverified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What the ITSM said about the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TicketSnapshot>,
}

impl ReferenceCheck {
    fn rejected(required: bool, reason: impl Into<String>, ticket: Option<TicketSnapshot>) -> Self {
        Self {
            accepted: false,
            verified: false,
            ticket_unverified: false,
            required,
            reason: Some(reason.into()),
            ticket,
        }
    }

    fn unverified(required: bool, reason: impl Into<String>) -> Self {
        Self {
            accepted: true,
            verified: false,
            ticket_unverified: true,
            required,
            reason: Some(reason.into()),
            ticket: None,
        }
    }
}

/// Normalises a reference: trimmed, 1 to [`MAX_REFERENCE_CHARS`]
/// characters, no control characters.
///
/// # Errors
///
/// A message describing the problem.
pub fn normalise_reference(raw: &str) -> Result<String, String> {
    let r = raw.trim();
    if r.is_empty() {
        return Err("the ticket reference is empty".to_owned());
    }
    if r.chars().count() > MAX_REFERENCE_CHARS {
        return Err(format!(
            "a ticket reference is at most {MAX_REFERENCE_CHARS} characters"
        ));
    }
    if r.chars().any(char::is_control) {
        return Err("the ticket reference has control characters".to_owned());
    }
    Ok(r.to_owned())
}

/// Decides a reference check from what the ITSM lookup returned.
///
/// `lookup` is `None` when no connector is configured, `Some(Ok(None))`
/// when the ticket does not exist, `Some(Ok(Some(_)))` when it was read,
/// and `Some(Err(_))` when the ITSM could not be asked.
#[must_use]
pub fn validate_reference(
    settings: &ItsmSettings,
    target: ReferenceTarget,
    reference: Option<&str>,
    connector: Option<&CompiledConnector>,
    lookup: Option<Result<Option<TicketSnapshot>, ItsmError>>,
) -> ReferenceCheck {
    let required = settings.require_ticket.contains(&target);
    let reference = match reference.map(normalise_reference) {
        None => {
            return if required {
                ReferenceCheck::rejected(true, "a ticket reference is required", None)
            } else {
                ReferenceCheck {
                    accepted: true,
                    verified: false,
                    ticket_unverified: false,
                    required: false,
                    reason: None,
                    ticket: None,
                }
            };
        }
        Some(Err(e)) => return ReferenceCheck::rejected(required, e, None),
        Some(Ok(r)) => r,
    };
    let (Some(conn), Some(lookup)) = (connector, lookup) else {
        return ReferenceCheck::unverified(
            required,
            format!("no ITSM connector is configured to verify `{reference}`"),
        );
    };
    match lookup {
        Ok(None) => ReferenceCheck::rejected(
            required,
            format!("ticket `{reference}` does not exist"),
            None,
        ),
        Ok(Some(snap)) => {
            if conn.reference_state_allowed(snap.state.as_deref()) {
                ReferenceCheck {
                    accepted: true,
                    verified: true,
                    ticket_unverified: false,
                    required,
                    reason: None,
                    ticket: Some(snap),
                }
            } else {
                let state = snap.state.clone().unwrap_or_else(|| "unknown".to_owned());
                ReferenceCheck::rejected(
                    required,
                    format!("ticket `{reference}` is in state `{state}`, which is not allowed"),
                    Some(snap),
                )
            }
        }
        Err(e) if e.is_retryable() && settings.offline_fallback => {
            ReferenceCheck::unverified(required, format!("the ITSM could not be reached: {e}"))
        }
        Err(e) => ReferenceCheck::rejected(
            required,
            format!("ticket `{reference}` could not be verified: {e}"),
            None,
        ),
    }
}

// ---------------------------------------------------------------------------
// Post-request URL
// ---------------------------------------------------------------------------

/// The substitutions a post-request URL may use.
pub const URL_PLACEHOLDERS: &[&str] = &[
    "hostname",
    "filename",
    "sha256",
    "request_id",
    "requestor_email",
    "username",
    "action_type",
];

/// The values for a post-request URL.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PostRequestValues {
    /// The device host name.
    pub hostname: String,
    /// The file name.
    pub filename: String,
    /// The file's SHA-256, hex.
    pub sha256: String,
    /// The Palisade request id.
    pub request_id: String,
    /// The requester's email.
    pub requestor_email: String,
    /// The signed-in user name.
    pub username: String,
    /// The action (`execute`, `elevate`, `install`, ...).
    pub action_type: String,
}

impl PostRequestValues {
    fn get(&self, name: &str) -> &str {
        match name {
            "hostname" => &self.hostname,
            "filename" => &self.filename,
            "sha256" => &self.sha256,
            "request_id" => &self.request_id,
            "requestor_email" => &self.requestor_email,
            "username" => &self.username,
            "action_type" => &self.action_type,
            _ => "",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(String),
    Value(&'static str),
}

/// A compiled post-request URL template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostRequestUrl {
    parts: Vec<Part>,
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

impl PostRequestUrl {
    /// Compiles `template`. It must be an absolute `https` URL whose host
    /// is literal (placeholders may appear only after the host).
    ///
    /// # Errors
    ///
    /// A message for unknown placeholders, an unbalanced `{` or `}`, or a
    /// template that is not an HTTPS URL.
    pub fn compile(template: &str) -> Result<Self, String> {
        if template.len() > MAX_URL_TEMPLATE_BYTES {
            return Err(format!("at most {MAX_URL_TEMPLATE_BYTES} bytes"));
        }
        if template.chars().any(|c| c.is_control() || c == ' ') {
            return Err("the URL has spaces or control characters".to_owned());
        }
        let mut parts = Vec::new();
        let mut rest = template;
        while let Some(open) = rest.find(['{', '}']) {
            if rest.as_bytes()[open] == b'}' {
                return Err("unbalanced `}`".to_owned());
            }
            if open > 0 {
                parts.push(Part::Literal(rest[..open].to_owned()));
            }
            let after = &rest[open + 1..];
            let close = after.find('}').ok_or("unterminated `{`")?;
            let name = &after[..close];
            let known = URL_PLACEHOLDERS
                .iter()
                .find(|p| **p == name)
                .ok_or_else(|| {
                    format!(
                        "unknown substitution `{{{name}}}`; use one of {}",
                        URL_PLACEHOLDERS
                            .iter()
                            .map(|p| format!("{{{p}}}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })?;
            parts.push(Part::Value(known));
            rest = &after[close + 1..];
        }
        if !rest.is_empty() {
            parts.push(Part::Literal(rest.to_owned()));
        }
        // The scheme and host must be literal so no value can redirect the
        // user elsewhere.
        let prefix: String = parts
            .iter()
            .map_while(|p| match p {
                Part::Literal(s) => Some(s.as_str()),
                Part::Value(_) => None,
            })
            .collect();
        let Some(after_scheme) = prefix.strip_prefix("https://") else {
            return Err("the URL must start with `https://`".to_owned());
        };
        if !after_scheme.contains(['/', '?']) && parts.len() > 1 {
            return Err("substitutions may only appear after the host".to_owned());
        }
        let probe = Self {
            parts: parts.clone(),
        }
        .render(&PostRequestValues::default())?;
        parse_url(&probe, false).map_err(|e| format!("not a valid URL: {e}"))?;
        Ok(Self { parts })
    }

    /// Renders with every value percent-encoded.
    ///
    /// # Errors
    ///
    /// A message when the result exceeds [`MAX_RENDERED_URL_BYTES`].
    pub fn render(&self, values: &PostRequestValues) -> Result<String, String> {
        let mut out = String::new();
        for p in &self.parts {
            match p {
                Part::Literal(s) => out.push_str(s),
                Part::Value(name) => out.push_str(&percent_encode(values.get(name))),
            }
            if out.len() > MAX_RENDERED_URL_BYTES {
                return Err(format!(
                    "the URL is longer than {MAX_RENDERED_URL_BYTES} bytes"
                ));
            }
        }
        Ok(out)
    }
}
