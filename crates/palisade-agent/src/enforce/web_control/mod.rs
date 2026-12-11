//! Web control and browser governance on the device (#184).
//!
//! The decisions are pure and live in `palisade_policy::web_control`. This
//! module holds what the agent adds around them:
//!
//! - [`policy_keys`]: the browser policy keys (private windows, QUIC,
//!   encrypted DNS, extension allow and block lists, the native messaging
//!   allowlist), from the data file `browser-policy-keys.toml`.
//! - [`extension_gate`]: the `require_extension` fail-closed state machine.
//! - [`native_messaging`]: the framed JSON protocol with the Palisade
//!   browser extension, and its host manifest.
//! - [`governance`]: standard install folders and portable copies, the
//!   browser inventory, and the extension scan with profile sync and swap
//!   detection.
//! - [`WebControl`] here: one request through the compiled policy, to the
//!   verdict, the block page and the event, and the user's access request.
//!
//! Enforcement layers: the extension sees full addresses; the network layer
//! (#176) and the optional DNS stub see host names only, so path rules are
//! left to the extension there.

#![forbid(unsafe_code)]

pub mod extension_gate;
pub mod governance;
pub mod native_messaging;
pub mod policy_keys;

use palisade_policy::web_control::block_page::{BlockPageContext, render};
use palisade_policy::web_control::{
    CompiledWebPolicy, UrlCategoryProvider, WebDecision, WebPolicy, WebPolicyError, WebReason,
    WebRequest, WebVerdict,
};

/// Every event type web control and browser governance raise.
pub const EVENT_TYPES: &[&str] = &[
    "web.denied",
    "web.redirected",
    "web.allowed",
    "web.request.created",
    "browser.extension.blocked",
    "browser.extension.allowed",
    "browser.extension.audited",
    "browser.extension.tampered",
];

/// The longest justification kept from an access request, in characters.
pub const MAX_JUSTIFICATION_CHARS: usize = 1000;

/// Who and where, for the block page and events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Viewer<'a> {
    /// The user's display name.
    pub user: Option<&'a str>,
    /// The device's host name.
    pub host: Option<&'a str>,
}

/// The outcome of one request, ready to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebOutcome {
    /// The decision.
    pub decision: WebDecision,
    /// The block page, when the request is denied (or would be, in audit
    /// mode it is not shown, so `None`).
    pub block_page: Option<String>,
    /// The event type to raise, if any.
    pub event: Option<&'static str>,
}

/// An access request from the block page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessRequest {
    /// The blocked address.
    pub url: String,
    /// The rule that blocked it.
    pub rule: Option<String>,
    /// The user's reason, trimmed and bounded.
    pub justification: String,
    /// The event type, `web.request.created`.
    pub event: &'static str,
}

/// Why an access request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// The policy does not allow requests.
    NotAllowed,
    /// The justification is empty.
    NoJustification,
}

/// The running web control: the compiled policy and its block page settings.
#[derive(Debug)]
pub struct WebControl {
    policy: WebPolicy,
    compiled: CompiledWebPolicy,
    request_action: Option<String>,
    allowed_seq: u64,
}

impl WebControl {
    /// Compiles a policy. `request_action` is the agent's local endpoint the
    /// block page's request form posts to.
    ///
    /// # Errors
    ///
    /// Every problem in the policy.
    pub fn new(
        policy: WebPolicy,
        request_action: Option<String>,
    ) -> Result<Self, Vec<WebPolicyError>> {
        let compiled = CompiledWebPolicy::compile(&policy)?;
        Ok(Self {
            policy,
            compiled,
            request_action,
            allowed_seq: 0,
        })
    }

    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> &WebPolicy {
        &self.policy
    }

    /// Decides one request and prepares the block page and event.
    pub fn decide(
        &mut self,
        request: &WebRequest<'_>,
        categories: &dyn UrlCategoryProvider,
        viewer: &Viewer<'_>,
        request_token: Option<&str>,
    ) -> WebOutcome {
        let decision = self.compiled.evaluate(request, categories);
        let mut event = decision.event.map(|e| e.event_type());
        if decision.would_have_been == WebVerdict::Allow && decision.reason != WebReason::Off {
            let seq = self.allowed_seq;
            self.allowed_seq = self.allowed_seq.wrapping_add(1);
            if self.compiled.sample_allowed(seq) {
                event = Some("web.allowed");
            }
        }
        let block_page = (decision.verdict == WebVerdict::Deny
            || decision.verdict == WebVerdict::Redirect(None))
        .then(|| {
            let url = request.url.map(ToString::to_string).unwrap_or_default();
            let rule = decision.rule.as_ref().map_or_else(
                || match decision.reason {
                    WebReason::Unparseable => "Unreadable address".to_owned(),
                    _ => "Default policy".to_owned(),
                },
                |r| r.name.clone(),
            );
            let reason = match decision.reason {
                WebReason::Rule => "Blocked by a web control rule",
                WebReason::Default => "Not on the list of allowed sites",
                WebReason::Unparseable => "The address could not be read",
                WebReason::Off | WebReason::NotWeb => "Blocked",
            };
            render(
                &self.policy.block_page,
                &BlockPageContext {
                    url: &url,
                    rule: &rule,
                    category: decision.category.as_deref(),
                    user: viewer.user,
                    host: viewer.host,
                    reason: Some(reason),
                    request_action: self
                        .policy
                        .allow_request
                        .then_some(self.request_action.as_deref())
                        .flatten(),
                    request_token,
                },
            )
        });
        WebOutcome {
            decision,
            block_page,
            event,
        }
    }

    /// Records a user's access request from the block page.
    ///
    /// # Errors
    ///
    /// [`RequestError`] if requests are off or the reason is empty.
    pub fn request_access(
        &self,
        url: &str,
        rule: Option<&str>,
        justification: &str,
    ) -> Result<AccessRequest, RequestError> {
        if !self.policy.allow_request {
            return Err(RequestError::NotAllowed);
        }
        let justification: String = justification
            .trim()
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(MAX_JUSTIFICATION_CHARS)
            .collect();
        if justification.is_empty() {
            return Err(RequestError::NoJustification);
        }
        Ok(AccessRequest {
            url: url.to_owned(),
            rule: rule.map(str::to_owned),
            justification,
            event: "web.request.created",
        })
    }
}

#[cfg(test)]
mod tests {
    use palisade_policy::web_control::{NoCategories, ParsedUrl};

    use super::*;

    fn control() -> WebControl {
        let policy = WebPolicy::from_json(include_str!(
            "../../../../../docs/examples/web/web-policy.example.json"
        ))
        .unwrap();
        WebControl::new(policy, Some("http://127.0.0.1:47011/web/request".into())).unwrap()
    }

    fn decide(c: &mut WebControl, url: &str) -> WebOutcome {
        let parsed = ParsedUrl::parse(url).unwrap();
        c.decide(
            &WebRequest {
                url: Some(&parsed),
                ..WebRequest::default()
            },
            &NoCategories,
            &Viewer {
                user: Some("Ada"),
                host: Some("PC-01"),
            },
            Some("tok"),
        )
    }

    /// Acceptance (agent side): `/blocked/*` shows the branded block page
    /// with a request button, `/docs/` loads, and the request is recorded.
    #[test]
    fn blocked_page_docs_load_and_request() {
        let mut c = control();
        let blocked = decide(&mut c, "https://example.com/blocked/a");
        assert_eq!(blocked.decision.verdict, WebVerdict::Deny);
        assert_eq!(blocked.event, Some("web.denied"));
        let page = blocked.block_page.unwrap();
        assert!(page.contains("Example Organisation"));
        assert!(page.contains("Request access"));
        assert!(page.contains("https://example.com/blocked/a"));
        assert!(page.contains("Example site"));

        let docs = decide(&mut c, "https://example.com/docs/");
        assert_eq!(docs.decision.verdict, WebVerdict::Allow);
        assert_eq!(docs.block_page, None);
        assert_eq!(docs.event, None);

        let req = c
            .request_access(
                "https://example.com/blocked/a",
                Some("deny-example"),
                "  need it\u{7}  ",
            )
            .unwrap();
        assert_eq!(req.event, "web.request.created");
        assert_eq!(req.justification, "need it");
        assert_eq!(
            c.request_access("u", None, "   "),
            Err(RequestError::NoJustification)
        );
    }

    #[test]
    fn redirect_raises_redirected() {
        let mut c = control();
        let o = decide(&mut c, "https://a.video.example.org/watch");
        assert_eq!(
            o.decision.verdict,
            WebVerdict::Redirect(Some("https://intranet.example.org/video-policy".into()))
        );
        assert_eq!(o.event, Some("web.redirected"));
        assert_eq!(o.block_page, None);
    }

    #[test]
    fn requests_off_and_sampling() {
        let mut policy = control().policy().clone();
        policy.allow_request = false;
        policy.allowed_sample_rate = 2;
        let mut c = WebControl::new(policy, None).unwrap();
        assert_eq!(
            c.request_access("u", None, "x"),
            Err(RequestError::NotAllowed)
        );
        let page = decide(&mut c, "https://example.com/x").block_page.unwrap();
        assert!(!page.contains("Request access"));
        let events: Vec<_> = (0..4)
            .map(|_| decide(&mut c, "https://allowed.test/").event)
            .collect();
        assert_eq!(
            events,
            vec![Some("web.allowed"), None, Some("web.allowed"), None]
        );
    }

    #[test]
    fn event_types_are_complete() {
        assert_eq!(EVENT_TYPES.len(), 8);
        for t in EVENT_TYPES {
            assert!(
                t.parse::<palisade_proto::events::EventType>().is_ok(),
                "{t}"
            );
        }
    }
}
