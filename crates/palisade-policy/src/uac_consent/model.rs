//! The `uac` policy block (#155).
//!
//! A [`UacPolicy`] is read with strict serde: unknown fields are refused,
//! and enums are `snake_case` strings. [`UacPolicy::validate`] reports
//! every problem in one pass.

use std::collections::BTreeSet;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ops::fold_path;

/// The most rules (or exclusions) one `uac` or `on_demand` block may hold.
pub const MAX_RULES: usize = 10_000;

/// The kind of user who asked for elevation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserKind {
    /// A standard user: the native prompt asks for an administrator's
    /// credentials.
    Standard,
    /// An administrator in admin-approval mode: the native prompt asks for
    /// consent to use the linked full token.
    Admin,
}

/// What happens to a replaced UAC request that no rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnmatchedBehaviour {
    /// Hand the request to the native UAC prompt.
    Native,
    /// Refuse it and show the `uac_replaced_block` message.
    BlockWithMessage,
    /// Offer an approval request (#158).
    Request,
    /// Offer a challenge (justification or MFA, #159).
    Challenge,
}

/// Whether the Palisade prompt replaces the native one for a user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReplacementScope {
    /// Palisade decides.
    Palisade,
    /// The native UAC prompt decides.
    Native,
}

/// What a rule does to the requests it matches: the #151 decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UacAction {
    /// Elevate without a prompt.
    Elevate,
    /// Elevate when the program needs it. A UAC prompt means it does, so
    /// this elevates too.
    ElevateIfRequired,
    /// Ask for justification or MFA first (#159).
    Challenge,
    /// Ask for approval first (#158).
    Request,
    /// Refuse, with the block message.
    Block,
    /// Run without administrative rights: an elevation request is refused
    /// with the block message. For admins this is de-elevation.
    DropAdmin,
    /// Elevate with the reduced token profile named in `reduced_profile`
    /// instead of the full linked token.
    ReducedProfile,
}

impl UacAction {
    /// The rank used to break ties between equally specific rules: the
    /// most restrictive action wins.
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::Block | Self::DropAdmin => 4,
            Self::Request => 3,
            Self::Challenge => 2,
            Self::ReducedProfile => 1,
            Self::Elevate | Self::ElevateIfRequired => 0,
        }
    }

    /// Whether the action refuses elevation outright.
    #[must_use]
    pub const fn refuses(self) -> bool {
        matches!(self, Self::Block | Self::DropAdmin)
    }
}

/// What a rule or an exclusion matches, against the target of the request:
/// the image, the MSI package or the COM class.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetMatcher {
    /// Catch-all: every UAC request.
    AnyUacPrompt,
    /// Catch-all: every UAC request whose target has a valid signature.
    AnySignedUacPrompt,
    /// A case-insensitive substring of the target path.
    PathContains {
        /// The substring.
        value: String,
    },
    /// The target's file name, case-insensitive.
    FileName {
        /// The file name, such as `setup.exe`.
        value: String,
    },
    /// The target's SHA-256, as hex.
    Sha256 {
        /// The digest.
        value: String,
    },
    /// The target's signing publisher, case-insensitive.
    Publisher {
        /// The publisher name.
        value: String,
    },
    /// A COM class elevated through the elevation moniker. Braces and
    /// letter case are ignored.
    ComClsid {
        /// The class ID, such as `{3AD05575-8857-4850-9277-11B85BDB8E09}`.
        value: String,
    },
}

impl TargetMatcher {
    /// Whether the matcher is a catch-all group.
    #[must_use]
    pub const fn is_catch_all(&self) -> bool {
        matches!(self, Self::AnyUacPrompt | Self::AnySignedUacPrompt)
    }

    /// How specific the matcher is: named targets beat the signed
    /// catch-all, which beats the plain catch-all. So a catch-all can
    /// replace every prompt and rules carve out exceptions.
    #[must_use]
    pub const fn specificity(&self) -> u8 {
        match self {
            Self::AnyUacPrompt => 0,
            Self::AnySignedUacPrompt => 1,
            _ => 2,
        }
    }

    /// The matcher's value, or `None` for a catch-all.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::AnyUacPrompt | Self::AnySignedUacPrompt => None,
            Self::PathContains { value }
            | Self::FileName { value }
            | Self::Sha256 { value }
            | Self::Publisher { value }
            | Self::ComClsid { value } => Some(value),
        }
    }

    /// Whether the matcher matches `target`.
    #[must_use]
    pub fn matches(&self, target: &super::UacTarget<'_>) -> bool {
        match self {
            Self::AnyUacPrompt => true,
            Self::AnySignedUacPrompt => target.signed,
            Self::PathContains { value } => {
                fold_path(target.path, false).contains(&fold_path(value, false))
            }
            Self::FileName { value } => {
                fold_path(target.file_name(), false) == fold_path(value, false)
            }
            Self::Sha256 { value } => target
                .sha256
                .is_some_and(|h| h.eq_ignore_ascii_case(value.trim())),
            Self::Publisher { value } => target
                .publisher
                .is_some_and(|p| fold_path(p, false) == fold_path(value, false)),
            Self::ComClsid { value } => target
                .clsid
                .is_some_and(|c| clsid_key(c) == clsid_key(value)),
        }
    }
}

/// A class ID without braces, upper-cased.
fn clsid_key(clsid: &str) -> String {
    clsid
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_uppercase()
}

/// An app that always gets the native UAC prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UacExclusion {
    /// Stable identifier, unique in the policy.
    pub id: String,
    /// What it matches. Catch-alls are refused.
    pub matcher: TargetMatcher,
    /// Why the app keeps the native prompt, for the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One UAC elevation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UacRule {
    /// Stable identifier, unique in the policy.
    pub id: String,
    /// Display name, shown in messages as `{rule}`. Defaults to the ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What it matches.
    pub matcher: TargetMatcher,
    /// What it does.
    pub action: UacAction,
    /// Only for this kind of user. Unset means both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<UserKind>,
    /// For `reduced_profile`: the token profile to grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduced_profile: Option<String>,
}

impl UacRule {
    /// A rule for every user, with no display name or profile.
    #[must_use]
    pub fn new(id: &str, matcher: TargetMatcher, action: UacAction) -> Self {
        Self {
            id: id.to_owned(),
            name: None,
            matcher,
            action,
            users: None,
            reduced_profile: None,
        }
    }

    /// The name shown in messages.
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id)
    }

    /// Whether the rule applies to `user`.
    #[must_use]
    pub fn applies_to(&self, user: UserKind) -> bool {
        self.users.is_none_or(|u| u == user)
    }
}

/// A message template defined in E11, which UAC and on-demand decisions
/// bind to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MessageTemplate {
    /// A replaced UAC request was allowed.
    UacReplacedAllow,
    /// A replaced UAC request was refused.
    UacReplacedBlock,
    /// A replaced UAC request needs approval.
    UacReplacedRequest,
    /// A replaced UAC request needs a challenge.
    UacReplacedChallenge,
    /// An on-demand request needs the user's confirmation.
    OnDemandConfirm,
    /// An on-demand request was refused.
    OnDemandBlock,
}

impl MessageTemplate {
    /// Every template, in a fixed order.
    pub const ALL: [Self; 6] = [
        Self::UacReplacedAllow,
        Self::UacReplacedBlock,
        Self::UacReplacedRequest,
        Self::UacReplacedChallenge,
        Self::OnDemandConfirm,
        Self::OnDemandBlock,
    ];

    /// The template's identifier in the branding catalogue.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::UacReplacedAllow => "uac_replaced_allow",
            Self::UacReplacedBlock => "uac_replaced_block",
            Self::UacReplacedRequest => "uac_replaced_request",
            Self::UacReplacedChallenge => "uac_replaced_challenge",
            Self::OnDemandConfirm => "on_demand_confirm",
            Self::OnDemandBlock => "on_demand_block",
        }
    }
}

/// A message template and the values of its parameters: `program`,
/// `publisher`, `path`, `hash`, `rule` and `reason`. A parameter with no
/// value is left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageBinding {
    /// The template.
    pub template: MessageTemplate,
    /// Parameter name to value.
    pub params: std::collections::BTreeMap<&'static str, String>,
}

fn yes() -> bool {
    true
}

/// The `uac` policy block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UacPolicy {
    /// Replace the native prompt for standard users.
    #[serde(default = "yes")]
    pub replace_for_standard_users: bool,
    /// Replace the native prompt for administrators in admin-approval mode.
    #[serde(default)]
    pub replace_for_admin_users: bool,
    /// What a replaced request that no rule matches does. Unset means
    /// `block_with_message` for standard users and `native` for admins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmatched_behaviour: Option<UnmatchedBehaviour>,
    /// Still show the native prompt after the Palisade prompt approves.
    #[serde(default)]
    pub allow_native_after_palisade: bool,
    /// Standard users cannot elevate by typing an administrator's password
    /// into the native prompt; they use the audited designated-authoriser
    /// flow (#156) instead.
    #[serde(default = "yes")]
    pub block_over_the_shoulder_native_credentials: bool,
    /// Apps that always get the native prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusions: Vec<UacExclusion>,
    /// The elevation rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<UacRule>,
}

impl Default for UacPolicy {
    fn default() -> Self {
        Self {
            replace_for_standard_users: true,
            replace_for_admin_users: false,
            unmatched_behaviour: None,
            allow_native_after_palisade: false,
            block_over_the_shoulder_native_credentials: true,
            exclusions: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl UacPolicy {
    /// Whether Palisade replaces the native prompt for `user`.
    #[must_use]
    pub const fn scope_for(&self, user: UserKind) -> ReplacementScope {
        let replaced = match user {
            UserKind::Standard => self.replace_for_standard_users,
            UserKind::Admin => self.replace_for_admin_users,
        };
        if replaced {
            ReplacementScope::Palisade
        } else {
            ReplacementScope::Native
        }
    }

    /// The unmatched behaviour for `user`, with the per-user default.
    #[must_use]
    pub fn unmatched_for(&self, user: UserKind) -> UnmatchedBehaviour {
        self.unmatched_behaviour.unwrap_or(match user {
            UserKind::Standard => UnmatchedBehaviour::BlockWithMessage,
            UserKind::Admin => UnmatchedBehaviour::Native,
        })
    }

    /// Whether `user` may type an administrator's credentials into the
    /// native prompt.
    #[must_use]
    pub const fn native_credentials_allowed(&self, user: UserKind) -> bool {
        matches!(user, UserKind::Admin) || !self.block_over_the_shoulder_native_credentials
    }

    /// Checks the policy and reports every problem.
    ///
    /// # Errors
    ///
    /// Every problem found, in document order.
    pub fn validate(&self) -> Result<(), Vec<UacPolicyError>> {
        let mut errors = Vec::new();
        if self.rules.len() > MAX_RULES || self.exclusions.len() > MAX_RULES {
            errors.push(UacPolicyError::TooManyRules);
        }
        let mut ids = BTreeSet::new();
        for exclusion in &self.exclusions {
            check_id(&exclusion.id, &mut ids, &mut errors);
            check_matcher(&exclusion.id, &exclusion.matcher, &mut errors);
            if exclusion.matcher.is_catch_all() {
                errors.push(UacPolicyError::CatchAllExclusion(exclusion.id.clone()));
            }
        }
        for rule in &self.rules {
            check_id(&rule.id, &mut ids, &mut errors);
            check_matcher(&rule.id, &rule.matcher, &mut errors);
            check_profile(
                &rule.id,
                rule.action,
                rule.reduced_profile.as_deref(),
                &mut errors,
            );
        }
        finish(errors)
    }
}

/// Turns collected errors into a result.
pub(super) fn finish(errors: Vec<UacPolicyError>) -> Result<(), Vec<UacPolicyError>> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// An identifier must be non-empty and unique.
pub(super) fn check_id(id: &str, ids: &mut BTreeSet<String>, errors: &mut Vec<UacPolicyError>) {
    if id.trim().is_empty() {
        errors.push(UacPolicyError::EmptyId);
    } else if !ids.insert(id.to_owned()) {
        errors.push(UacPolicyError::DuplicateId(id.to_owned()));
    }
}

/// A named matcher must have a value.
pub(super) fn check_matcher(id: &str, matcher: &TargetMatcher, errors: &mut Vec<UacPolicyError>) {
    if matcher.value().is_some_and(|v| v.trim().is_empty()) {
        errors.push(UacPolicyError::EmptyValue(id.to_owned()));
    }
}

/// `reduced_profile` needs a profile, and nothing else takes one.
pub(super) fn check_profile(
    id: &str,
    action: UacAction,
    profile: Option<&str>,
    errors: &mut Vec<UacPolicyError>,
) {
    let has = profile.is_some_and(|p| !p.trim().is_empty());
    match (action == UacAction::ReducedProfile, has) {
        (true, false) => errors.push(UacPolicyError::MissingReducedProfile(id.to_owned())),
        (false, true) => errors.push(UacPolicyError::UnexpectedReducedProfile(id.to_owned())),
        _ => {}
    }
}

/// A problem in a `uac` or `on_demand` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UacPolicyError {
    /// More than [`MAX_RULES`] rules or exclusions.
    TooManyRules,
    /// A rule or exclusion has an empty ID.
    EmptyId,
    /// Two rules or exclusions share an ID.
    DuplicateId(String),
    /// A named matcher has an empty value.
    EmptyValue(String),
    /// An exclusion uses a catch-all group, which would turn replacement off.
    CatchAllExclusion(String),
    /// A `reduced_profile` rule names no profile.
    MissingReducedProfile(String),
    /// A rule other than `reduced_profile` names a profile.
    UnexpectedReducedProfile(String),
    /// A verb text is empty.
    VerbTextEmpty(String),
    /// A verb text is longer than 256 characters.
    VerbTextTooLong(String),
    /// A verb text contains a control character.
    VerbTextControl(String),
    /// The on-demand verb covers no file type.
    NoFileTypes,
}

impl fmt::Display for UacPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyRules => write!(f, "more than {MAX_RULES} rules or exclusions"),
            Self::EmptyId => f.write_str("a rule or exclusion has an empty id"),
            Self::DuplicateId(id) => write!(f, "duplicate id `{id}`"),
            Self::EmptyValue(id) => write!(f, "`{id}`: the matcher value is empty"),
            Self::CatchAllExclusion(id) => {
                write!(f, "exclusion `{id}`: a catch-all group cannot be excluded")
            }
            Self::MissingReducedProfile(id) => {
                write!(f, "rule `{id}`: `reduced_profile` needs a profile name")
            }
            Self::UnexpectedReducedProfile(id) => {
                write!(
                    f,
                    "rule `{id}`: only `reduced_profile` rules name a profile"
                )
            }
            Self::VerbTextEmpty(locale) => write!(f, "verb text for `{locale}` is empty"),
            Self::VerbTextTooLong(locale) => {
                write!(f, "verb text for `{locale}` is longer than 256 characters")
            }
            Self::VerbTextControl(locale) => {
                write!(f, "verb text for `{locale}` contains a control character")
            }
            Self::NoFileTypes => f.write_str("the on-demand verb covers no file type"),
        }
    }
}

impl std::error::Error for UacPolicyError {}
