//! On-demand (right-click) elevation (#155).
//!
//! An [`OnDemandPolicy`] configures the Palisade Explorer verb ("Run
//! elevated with Palisade") and the `pal elevate` command:
//!
//! - the verb text per locale (at most [`MAX_VERB_TEXT_CHARS`] characters)
//!   and an optional icon;
//! - when the verb shows ([`VerbVisibilityMode`]): only for items an
//!   `on_demand_elevate` rule allows, for everything except a list, or
//!   always;
//! - the file types it covers ([`FileType`]). A shortcut (`.lnk`) is
//!   resolved and its *target* is evaluated, never the link;
//! - the file-association guard: for script and package types the verb
//!   shows only while the extension still opens with the expected host
//!   (`.ps1` with `powershell.exe` or `pwsh.exe`, `.reg` with
//!   `regedit.exe` and so on). Re-associating the extension hides it;
//! - the native "Run as administrator" verb: hidden, or routed to the
//!   Palisade flow;
//! - the elevated "Properties" verb (off by default).
//!
//! The shell extension holds no policy logic: it asks the agent over IPC
//! and treats no answer within [`SHELL_IPC_TIMEOUT`] as "hidden". The agent
//! caches answers for [`VERB_CACHE_TTL`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::evaluate::{UacOutcome, UacTarget, best_rule, message_params, rule_outcome};
use super::model::{
    MAX_RULES, MessageBinding, MessageTemplate, UacExclusion, UacPolicyError, UacRule, UserKind,
    check_id, check_matcher, check_profile, finish,
};

/// The verb text when no locale matches.
pub const DEFAULT_VERB_TEXT: &str = "Run elevated with Palisade";
/// The longest verb text, in characters.
pub const MAX_VERB_TEXT_CHARS: usize = 256;
/// How long the shell extension waits for the agent before hiding the verb.
pub const SHELL_IPC_TIMEOUT: Duration = Duration::from_millis(200);
/// How long the agent keeps a verb visibility answer.
pub const VERB_CACHE_TTL: Duration = Duration::from_secs(30);

/// A file type the verb can cover.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FileType {
    /// `.exe`
    Exe,
    /// `.msi`
    Msi,
    /// `.msp`
    Msp,
    /// `.msu`
    Msu,
    /// `.msc`
    Msc,
    /// `.cpl`
    Cpl,
    /// `.bat`
    Bat,
    /// `.cmd`
    Cmd,
    /// `.ps1`
    Ps1,
    /// `.vbs`
    Vbs,
    /// `.js`
    Js,
    /// `.wsf`
    Wsf,
    /// `.reg`
    Reg,
    /// `.lnk`: the target is evaluated, never the link.
    Lnk,
}

impl FileType {
    /// Every covered type.
    pub const ALL: [Self; 14] = [
        Self::Exe,
        Self::Msi,
        Self::Msp,
        Self::Msu,
        Self::Msc,
        Self::Cpl,
        Self::Bat,
        Self::Cmd,
        Self::Ps1,
        Self::Vbs,
        Self::Js,
        Self::Wsf,
        Self::Reg,
        Self::Lnk,
    ];

    /// The extension, with its dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Exe => ".exe",
            Self::Msi => ".msi",
            Self::Msp => ".msp",
            Self::Msu => ".msu",
            Self::Msc => ".msc",
            Self::Cpl => ".cpl",
            Self::Bat => ".bat",
            Self::Cmd => ".cmd",
            Self::Ps1 => ".ps1",
            Self::Vbs => ".vbs",
            Self::Js => ".js",
            Self::Wsf => ".wsf",
            Self::Reg => ".reg",
            Self::Lnk => ".lnk",
        }
    }

    /// The type of `path`, by its extension (case-insensitive).
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let (_, ext) = name.rsplit_once('.')?;
        Self::ALL
            .into_iter()
            .find(|t| t.extension()[1..].eq_ignore_ascii_case(ext))
    }

    /// The hosts the extension must open with for the verb to show, or
    /// empty when the type runs by itself and has no guard.
    #[must_use]
    pub const fn expected_hosts(self) -> &'static [&'static str] {
        match self {
            Self::Exe | Self::Lnk => &[],
            Self::Msi | Self::Msp => &["msiexec.exe"],
            Self::Msu => &["wusa.exe"],
            Self::Msc => &["mmc.exe"],
            Self::Cpl => &["control.exe", "rundll32.exe"],
            Self::Bat | Self::Cmd => &["cmd.exe"],
            Self::Ps1 => &["powershell.exe", "pwsh.exe"],
            Self::Vbs | Self::Js | Self::Wsf => &["wscript.exe", "cscript.exe"],
            Self::Reg => &["regedit.exe"],
        }
    }

    /// Whether the extension's current association passes the guard.
    #[must_use]
    pub fn association_ok(self, association: Association<'_>) -> bool {
        let hosts = self.expected_hosts();
        if hosts.is_empty() {
            return true;
        }
        match association {
            // Batch files open with `"%1" %*`: the command interpreter runs them.
            Association::SelfExecuting => matches!(self, Self::Bat | Self::Cmd),
            Association::Handler(handler) => {
                let name = handler.rsplit(['\\', '/']).next().unwrap_or(handler);
                hosts.iter().any(|h| h.eq_ignore_ascii_case(name))
            }
            Association::Unknown => false,
        }
    }
}

/// What the extension's "open" verb runs, as the agent read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Association<'a> {
    /// The command is the file itself (`"%1" %*`).
    SelfExecuting,
    /// The handler executable's path or file name.
    Handler(&'a str),
    /// The association could not be read.
    Unknown,
}

/// When the verb shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerbVisibilityMode {
    /// Only for items an `on_demand_elevate` rule allows.
    #[default]
    OnlyListed,
    /// For every covered item except those in `except`.
    AllExceptListed,
    /// For every covered item; the request flow handles non-matches.
    Always,
}

/// What an on-demand request that no rule matches does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnDemandUnmatched {
    /// Refuse, with the `on_demand_block` message.
    #[default]
    BlockWithMessage,
    /// Offer an approval request (#158).
    Request,
    /// Offer a challenge (#159).
    Challenge,
}

/// What happens to the native "Run as administrator" verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeRunAsHandling {
    /// Left alone.
    Keep,
    /// Hidden through the supported shell restriction.
    Hide,
    /// Kept, but routed to the Palisade flow.
    Override,
}

/// One `on_demand_elevate` rule.
pub type OnDemandRule = UacRule;

/// The `on_demand` policy block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OnDemandPolicy {
    /// Verb text by locale (`en-AU`, `de`, ...). A locale with no entry
    /// falls back to its language, then to `en`, then to
    /// [`DEFAULT_VERB_TEXT`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub verb_text: BTreeMap<String, String>,
    /// An optional icon (`path,index`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// When the verb shows.
    #[serde(default)]
    pub visibility: VerbVisibilityMode,
    /// The types the verb covers. Unset means all of [`FileType::ALL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_types: Option<BTreeSet<FileType>>,
    /// For `all_except_listed`: the items the verb hides for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<UacExclusion>,
    /// The `on_demand_elevate` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<OnDemandRule>,
    /// What an unmatched request does.
    #[serde(default)]
    pub unmatched_behaviour: OnDemandUnmatched,
    /// Hide the native "Run as administrator" verb.
    #[serde(default)]
    pub hide_native_runas: bool,
    /// Route the native "Run as administrator" verb to the Palisade flow.
    #[serde(default)]
    pub override_native_runas: bool,
    /// Offer an elevated "Properties" verb for files and folders.
    #[serde(default)]
    pub elevated_properties: bool,
}

impl Default for OnDemandPolicy {
    fn default() -> Self {
        Self {
            verb_text: BTreeMap::new(),
            icon: None,
            visibility: VerbVisibilityMode::OnlyListed,
            file_types: None,
            except: Vec::new(),
            rules: Vec::new(),
            unmatched_behaviour: OnDemandUnmatched::BlockWithMessage,
            hide_native_runas: false,
            override_native_runas: false,
            elevated_properties: false,
        }
    }
}

/// Why the verb is hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerbHidden {
    /// The (target's) file type is not covered.
    NotCovered,
    /// A shortcut whose target could not be resolved.
    UnresolvedLink,
    /// A shortcut whose target is another shortcut.
    LinkChain,
    /// The extension opens with something other than the expected host.
    AssociationMismatch,
    /// `only_listed`: no rule allows the item.
    NotListed,
    /// `all_except_listed`: the item is in `except`.
    Excepted,
    /// The agent did not answer within [`SHELL_IPC_TIMEOUT`], or failed.
    AgentUnavailable,
}

/// Whether the verb shows for an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerbVisibility {
    /// Shown, with this text.
    Shown {
        /// The localised verb text.
        text: String,
    },
    /// Hidden.
    Hidden(VerbHidden),
}

impl VerbVisibility {
    /// The answer when the agent cannot be asked: hidden.
    #[must_use]
    pub const fn fail_closed() -> Self {
        Self::Hidden(VerbHidden::AgentUnavailable)
    }

    /// Whether the verb shows.
    #[must_use]
    pub const fn is_shown(&self) -> bool {
        matches!(self, Self::Shown { .. })
    }
}

/// A question from the shell extension: does the verb show for this item?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerbQuery<'a> {
    /// Who is looking.
    pub user: UserKind,
    /// The item right-clicked.
    pub item: UacTarget<'a>,
    /// For a shortcut, its resolved target.
    pub link_target: Option<UacTarget<'a>>,
    /// The association of the evaluated item's extension.
    pub association: Association<'a>,
    /// The user's UI locale, such as `en-AU`.
    pub locale: &'a str,
}

/// How an on-demand request was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaunchSource {
    /// The Palisade Explorer verb.
    ExplorerVerb,
    /// The native "Run as administrator" verb, overridden.
    NativeRunAsOverride,
    /// `pal elevate <path> [args]` (`launch_source=cli`).
    Cli,
}

impl LaunchSource {
    /// The `launch_source` value in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExplorerVerb => "explorer_verb",
            Self::NativeRunAsOverride => "native_runas_override",
            Self::Cli => "cli",
        }
    }
}

/// What happens to an on-demand request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OnDemandOutcome {
    /// Elevate, with a reduced profile if one is named.
    Elevate {
        /// The reduced token profile, if any.
        reduced_profile: Option<String>,
    },
    /// Ask for a challenge first.
    Challenge,
    /// Ask for approval first.
    Request,
    /// Refuse, with the block message.
    Block,
}

/// The decision for one on-demand request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnDemandDecision {
    /// What happens.
    pub outcome: OnDemandOutcome,
    /// The rule that matched, if any.
    pub rule: Option<String>,
    /// A stable reason code: `rule`, `unmatched`, `not_covered`,
    /// `unresolved_link` or `link_chain`.
    pub reason: &'static str,
    /// How the request was made.
    pub source: LaunchSource,
    /// The path that is launched: the shortcut's target, never the link.
    pub launch_path: Option<String>,
    /// The message to show, if any.
    pub message: Option<MessageBinding>,
}

/// Which rule set a child of an elevated launch is evaluated against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildRuleSet {
    /// The `on_demand_elevate` rules.
    OnDemand,
    /// The normal rules.
    Normal,
}

/// The rule sets for a child, in order: a child of an on-demand launch
/// tries the on-demand rules first, then the normal rules (#154).
#[must_use]
pub const fn child_rule_order(parent_on_demand: bool) -> &'static [ChildRuleSet] {
    if parent_on_demand {
        &[ChildRuleSet::OnDemand, ChildRuleSet::Normal]
    } else {
        &[ChildRuleSet::Normal]
    }
}

/// The item to evaluate (a shortcut's target, or the item itself), its
/// type, and the type of the item clicked.
fn evaluated<'a>(
    item: &UacTarget<'a>,
    link_target: Option<&UacTarget<'a>>,
) -> Result<(UacTarget<'a>, FileType, FileType), VerbHidden> {
    let item_type = FileType::from_path(item.path).ok_or(VerbHidden::NotCovered)?;
    if item_type != FileType::Lnk {
        return Ok((*item, item_type, item_type));
    }
    let target = link_target.ok_or(VerbHidden::UnresolvedLink)?;
    match FileType::from_path(target.path) {
        Some(FileType::Lnk) => Err(VerbHidden::LinkChain),
        Some(t) => Ok((*target, t, item_type)),
        None => Err(VerbHidden::NotCovered),
    }
}

impl OnDemandPolicy {
    /// Whether the verb covers `file_type`.
    #[must_use]
    pub fn covers(&self, file_type: FileType) -> bool {
        self.file_types
            .as_ref()
            .is_none_or(|types| types.contains(&file_type))
    }

    /// What happens to the native "Run as administrator" verb. Hiding wins
    /// over overriding.
    #[must_use]
    pub const fn native_runas(&self) -> NativeRunAsHandling {
        if self.hide_native_runas {
            NativeRunAsHandling::Hide
        } else if self.override_native_runas {
            NativeRunAsHandling::Override
        } else {
            NativeRunAsHandling::Keep
        }
    }

    /// The verb text for `locale`: exact, then its language, then `en`,
    /// then [`DEFAULT_VERB_TEXT`]. Locale names compare case-insensitively.
    #[must_use]
    pub fn verb_text_for(&self, locale: &str) -> &str {
        let find = |want: &str| {
            self.verb_text
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(want))
                .map(|(_, v)| v.as_str())
        };
        let language = locale.split(['-', '_']).next().unwrap_or(locale);
        find(locale)
            .or_else(|| find(language))
            .or_else(|| find("en"))
            .unwrap_or(DEFAULT_VERB_TEXT)
    }

    /// Whether the verb shows for `query`.
    #[must_use]
    pub fn verb_visibility(&self, query: &VerbQuery<'_>) -> VerbVisibility {
        match self.verb_hidden(query) {
            Some(why) => VerbVisibility::Hidden(why),
            None => VerbVisibility::Shown {
                text: self.verb_text_for(query.locale).to_owned(),
            },
        }
    }

    fn verb_hidden(&self, query: &VerbQuery<'_>) -> Option<VerbHidden> {
        let (target, file_type, item_type) =
            match evaluated(&query.item, query.link_target.as_ref()) {
                Ok(found) => found,
                Err(why) => return Some(why),
            };
        if !self.covers(file_type) || !self.covers(item_type) {
            return Some(VerbHidden::NotCovered);
        }
        if !file_type.association_ok(query.association) {
            return Some(VerbHidden::AssociationMismatch);
        }
        match self.visibility {
            VerbVisibilityMode::Always => None,
            VerbVisibilityMode::OnlyListed => {
                let allowed = best_rule(&self.rules, query.user, &target)
                    .is_some_and(|r| !r.action.refuses());
                (!allowed).then_some(VerbHidden::NotListed)
            }
            VerbVisibilityMode::AllExceptListed => self
                .except
                .iter()
                .any(|e| e.matcher.matches(&target))
                .then_some(VerbHidden::Excepted),
        }
    }

    /// Decides an on-demand request made through the verb, the overridden
    /// native verb or `pal elevate`.
    #[must_use]
    pub fn evaluate(
        &self,
        source: LaunchSource,
        user: UserKind,
        item: &UacTarget<'_>,
        link_target: Option<&UacTarget<'_>>,
    ) -> OnDemandDecision {
        let refuse = |reason: &'static str, target: &UacTarget<'_>, launch: Option<String>| {
            OnDemandDecision {
                outcome: OnDemandOutcome::Block,
                rule: None,
                reason,
                source,
                launch_path: launch,
                message: Some(MessageBinding {
                    template: MessageTemplate::OnDemandBlock,
                    params: message_params(target, None, reason),
                }),
            }
        };
        let (target, file_type, item_type) = match evaluated(item, link_target) {
            Ok(found) => found,
            Err(VerbHidden::UnresolvedLink) => return refuse("unresolved_link", item, None),
            Err(VerbHidden::LinkChain) => return refuse("link_chain", item, None),
            Err(_) => return refuse("not_covered", item, None),
        };
        if !self.covers(file_type) || !self.covers(item_type) {
            return refuse("not_covered", &target, Some(target.path.to_owned()));
        }
        let rule = best_rule(&self.rules, user, &target);
        let (outcome, reason) = match rule {
            Some(rule) => (
                match rule_outcome(rule) {
                    UacOutcome::Elevate { reduced_profile } => {
                        OnDemandOutcome::Elevate { reduced_profile }
                    }
                    UacOutcome::Challenge => OnDemandOutcome::Challenge,
                    UacOutcome::Request => OnDemandOutcome::Request,
                    UacOutcome::Block | UacOutcome::Native => OnDemandOutcome::Block,
                },
                "rule",
            ),
            None => (
                match self.unmatched_behaviour {
                    OnDemandUnmatched::BlockWithMessage => OnDemandOutcome::Block,
                    OnDemandUnmatched::Request => OnDemandOutcome::Request,
                    OnDemandUnmatched::Challenge => OnDemandOutcome::Challenge,
                },
                "unmatched",
            ),
        };
        let template = match outcome {
            OnDemandOutcome::Elevate { .. } => None,
            OnDemandOutcome::Challenge | OnDemandOutcome::Request => {
                Some(MessageTemplate::OnDemandConfirm)
            }
            OnDemandOutcome::Block => Some(MessageTemplate::OnDemandBlock),
        };
        OnDemandDecision {
            outcome,
            rule: rule.map(|r| r.id.clone()),
            reason,
            source,
            launch_path: Some(target.path.to_owned()),
            message: template.map(|template| MessageBinding {
                template,
                params: message_params(&target, rule, reason),
            }),
        }
    }

    /// Checks the block and reports every problem.
    ///
    /// # Errors
    ///
    /// Every problem found, in document order.
    pub fn validate(&self) -> Result<(), Vec<UacPolicyError>> {
        let mut errors = Vec::new();
        for (locale, text) in &self.verb_text {
            if text.trim().is_empty() {
                errors.push(UacPolicyError::VerbTextEmpty(locale.clone()));
            } else if text.chars().count() > MAX_VERB_TEXT_CHARS {
                errors.push(UacPolicyError::VerbTextTooLong(locale.clone()));
            } else if text.chars().any(char::is_control) {
                errors.push(UacPolicyError::VerbTextControl(locale.clone()));
            }
        }
        if self.file_types.as_ref().is_some_and(BTreeSet::is_empty) {
            errors.push(UacPolicyError::NoFileTypes);
        }
        if self.rules.len() > MAX_RULES || self.except.len() > MAX_RULES {
            errors.push(UacPolicyError::TooManyRules);
        }
        let mut ids = BTreeSet::new();
        for entry in &self.except {
            check_id(&entry.id, &mut ids, &mut errors);
            check_matcher(&entry.id, &entry.matcher, &mut errors);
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
