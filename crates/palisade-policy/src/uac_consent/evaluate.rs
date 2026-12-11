//! Deciding one UAC elevation request (#155).
//!
//! The order is fixed:
//!
//! 1. If Palisade does not replace the prompt for this kind of user, the
//!    native prompt decides.
//! 2. An exclusion that matches the target hands it to the native prompt.
//! 3. The most specific matching rule decides; among equally specific
//!    rules the most restrictive action wins, then the first in document
//!    order. Named targets beat `any_signed_uac_prompt`, which beats
//!    `any_uac_prompt`, so a catch-all replaces every prompt and named
//!    rules carve out exceptions.
//! 4. Otherwise the unmatched behaviour decides.

use std::collections::BTreeMap;

use super::model::{
    MessageBinding, MessageTemplate, ReplacementScope, UacAction, UacPolicy, UacRule,
    UnmatchedBehaviour, UserKind,
};

/// What the UAC request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UacTargetKind {
    /// An executable image (a manifested `requireAdministrator` program, a
    /// shield button or "Run as administrator").
    Image,
    /// A Windows Installer package or patch.
    Msi,
    /// A COM class activated through the elevation moniker.
    ComClass,
}

/// The target of a UAC request, as the agent resolved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacTarget<'a> {
    /// What kind of target it is.
    pub kind: UacTargetKind,
    /// The full path of the image or package (for a COM class, its server).
    pub path: &'a str,
    /// The SHA-256 of the file, as hex, if computed.
    pub sha256: Option<&'a str>,
    /// The signing publisher, if the signature is valid.
    pub publisher: Option<&'a str>,
    /// Whether the target has a valid signature.
    pub signed: bool,
    /// The COM class ID, for [`UacTargetKind::ComClass`].
    pub clsid: Option<&'a str>,
    /// The program's display name, from its version resource.
    pub program: Option<&'a str>,
}

impl<'a> UacTarget<'a> {
    /// An unsigned image with only a path.
    #[must_use]
    pub const fn image(path: &'a str) -> Self {
        Self {
            kind: UacTargetKind::Image,
            path,
            sha256: None,
            publisher: None,
            signed: false,
            clsid: None,
            program: None,
        }
    }

    /// The last component of the path.
    #[must_use]
    pub fn file_name(&self) -> &'a str {
        self.path.rsplit(['\\', '/']).next().unwrap_or(self.path)
    }

    /// The name shown in messages: the display name, or the file name.
    #[must_use]
    pub fn program_name(&self) -> &'a str {
        self.program.unwrap_or_else(|| self.file_name())
    }
}

/// One elevation request that reached the consent path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UacRequest<'a> {
    /// Who asked.
    pub user: UserKind,
    /// What for.
    pub target: UacTarget<'a>,
}

/// What happens to the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UacOutcome {
    /// The native UAC prompt decides.
    Native,
    /// Elevate. With `reduced_profile`, the token is that profile instead
    /// of the full linked token (de-elevation for admins).
    Elevate {
        /// The reduced token profile, if any.
        reduced_profile: Option<String>,
    },
    /// Ask for justification or MFA first.
    Challenge,
    /// Ask for approval first.
    Request,
    /// Refuse, with the block message. The native prompt is not shown.
    Block,
}

/// Why the request got its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UacReason {
    /// Palisade does not replace the prompt for this kind of user.
    NotReplaced,
    /// The exclusion with this ID matched.
    Excluded(String),
    /// The rule with this ID matched.
    Rule(String),
    /// No rule matched; the unmatched behaviour decided.
    Unmatched,
}

impl UacReason {
    /// A stable code for events and messages.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotReplaced => "not_replaced",
            Self::Excluded(_) => "excluded",
            Self::Rule(_) => "rule",
            Self::Unmatched => "unmatched",
        }
    }
}

/// The decision for one UAC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacDecision {
    /// What happens.
    pub outcome: UacOutcome,
    /// Why.
    pub reason: UacReason,
    /// The message to show, if any. The native prompt shows its own.
    pub message: Option<MessageBinding>,
    /// After an elevation, show the native prompt too
    /// (`allow_native_after_palisade`).
    pub show_native_after: bool,
    /// Whether the native prompt, if shown, may take an administrator's
    /// typed credentials (`block_over_the_shoulder_native_credentials`).
    pub native_credentials_allowed: bool,
}

/// The rule that decides for `user` and `target`, if any: the most
/// specific, then the most restrictive, then the first.
pub(crate) fn best_rule<'r>(
    rules: &'r [UacRule],
    user: UserKind,
    target: &UacTarget<'_>,
) -> Option<&'r UacRule> {
    let mut best: Option<(&UacRule, (u8, u8))> = None;
    for rule in rules
        .iter()
        .filter(|r| r.applies_to(user) && r.matcher.matches(target))
    {
        let key = (rule.matcher.specificity(), rule.action.restrictiveness());
        if best.is_none_or(|(_, k)| key > k) {
            best = Some((rule, key));
        }
    }
    best.map(|(rule, _)| rule)
}

/// The outcome of a rule's action.
pub(crate) fn rule_outcome(rule: &UacRule) -> UacOutcome {
    match rule.action {
        UacAction::Elevate | UacAction::ElevateIfRequired => UacOutcome::Elevate {
            reduced_profile: None,
        },
        UacAction::ReducedProfile => UacOutcome::Elevate {
            reduced_profile: rule.reduced_profile.clone(),
        },
        UacAction::Challenge => UacOutcome::Challenge,
        UacAction::Request => UacOutcome::Request,
        UacAction::Block | UacAction::DropAdmin => UacOutcome::Block,
    }
}

/// The message parameters for `target`, `rule` and `reason`.
pub(crate) fn message_params(
    target: &UacTarget<'_>,
    rule: Option<&UacRule>,
    reason: &str,
) -> BTreeMap<&'static str, String> {
    let mut params = BTreeMap::new();
    params.insert("program", target.program_name().to_owned());
    params.insert("path", target.path.to_owned());
    if let Some(publisher) = target.publisher {
        params.insert("publisher", publisher.to_owned());
    }
    if let Some(hash) = target.sha256 {
        params.insert("hash", hash.to_owned());
    }
    if let Some(rule) = rule {
        params.insert("rule", rule.display_name().to_owned());
    }
    params.insert("reason", reason.to_owned());
    params
}

impl UacPolicy {
    /// Decides one UAC request.
    #[must_use]
    pub fn evaluate(&self, request: &UacRequest<'_>) -> UacDecision {
        let user = request.user;
        let target = &request.target;
        let native = |reason| UacDecision {
            outcome: UacOutcome::Native,
            reason,
            message: None,
            show_native_after: false,
            native_credentials_allowed: self.native_credentials_allowed(user),
        };
        if self.scope_for(user) == ReplacementScope::Native {
            return native(UacReason::NotReplaced);
        }
        if let Some(exclusion) = self.exclusions.iter().find(|e| e.matcher.matches(target)) {
            return native(UacReason::Excluded(exclusion.id.clone()));
        }
        let rule = best_rule(&self.rules, user, target);
        let (outcome, reason) = match rule {
            Some(rule) => (rule_outcome(rule), UacReason::Rule(rule.id.clone())),
            None => match self.unmatched_for(user) {
                UnmatchedBehaviour::Native => return native(UacReason::Unmatched),
                UnmatchedBehaviour::BlockWithMessage => (UacOutcome::Block, UacReason::Unmatched),
                UnmatchedBehaviour::Request => (UacOutcome::Request, UacReason::Unmatched),
                UnmatchedBehaviour::Challenge => (UacOutcome::Challenge, UacReason::Unmatched),
            },
        };
        let template = match outcome {
            UacOutcome::Elevate { .. } => MessageTemplate::UacReplacedAllow,
            UacOutcome::Challenge => MessageTemplate::UacReplacedChallenge,
            UacOutcome::Request => MessageTemplate::UacReplacedRequest,
            // `Native` returned above.
            UacOutcome::Block | UacOutcome::Native => MessageTemplate::UacReplacedBlock,
        };
        let show_native_after =
            self.allow_native_after_palisade && matches!(outcome, UacOutcome::Elevate { .. });
        UacDecision {
            message: Some(MessageBinding {
                template,
                params: message_params(target, rule, reason.code()),
            }),
            outcome,
            reason,
            show_native_after,
            native_credentials_allowed: show_native_after && self.native_credentials_allowed(user),
        }
    }
}
