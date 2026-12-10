//! Evaluating launches and interactions against a compiled section (#175).
//!
//! # Order
//!
//! 1. The shipped library ([`super::library`]): the first enabled rule
//!    with a chain that matches, unless one of its shipped exceptions
//!    matches, or an enabled policy `allow` entry that lists the rule in
//!    `overrides_library` matches the launch.
//! 2. The policy's entries, by `priority` (lower first; ties keep the
//!    written order): the first that matches.
//! 3. The section default: nothing for `allow_all_except`, a deny for
//!    `deny_all_except`.
//!
//! The decision is the more restrictive of 1 and 2-or-3, so a policy
//! `allow` never lifts a library rule by accident, and a library rule in
//! audit never hides a policy deny.
//!
//! # Brokered launches
//!
//! A process started through WMI, the task scheduler, COM or the shell's
//! `ShellExecute` has the broker as its parent. When #173 attribution names
//! the process that asked for it, the launch is evaluated twice: against
//! the requester's lineage and against the broker's; the more restrictive
//! result wins, and the decision records which lineage gave it. Library
//! rules a policy entry overrode on either lineage are kept on the result.
//!
//! # Unread `cmd /c` commands
//!
//! Commands past the segment or nesting cap of
//! [`LaunchCommandLine::segments_truncated`] are not read. A through-shell
//! entry that tests image names only, with no command-line test, matches
//! such a launch as if an unread command were its image, with
//! [`UNREAD_SHELL_SEGMENT`] as the segment; `runs_none_of` never holds.

use super::library::{LIBRARY_VERSION, LibraryRule, library_rules};
use super::matcher::{CompileError, CompiledCmdline, CompiledImage, ImageFacts, user_matches};
use super::model::{
    AppInteractionSection, ChildProcessSection, ControlEntry, Depth, EntryAction, InteractionOp,
    ListMode, MAX_ENTRIES, RuleState, UserMatch,
};
use super::normalize::LaunchCommandLine;
use crate::context::{MAX_ANCESTOR_DEPTH, UserContext};

/// The [`Decision::shell_segment`] of a through-shell match on commands a
/// `cmd /c` line runs past the segment or nesting cap, which were not read.
pub const UNREAD_SHELL_SEGMENT: &str = "<unread cmd segments>";

/// Where a matching rule came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RuleSource {
    /// A policy entry.
    Policy,
    /// A shipped library rule.
    Library {
        /// The library rule ID.
        rule: String,
    },
    /// The section default.
    Default,
}

/// The service that started a process on another's behalf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BrokerKind {
    /// WMI (`Win32_Process.Create`, the WMI provider host).
    Wmi,
    /// The task scheduler.
    TaskScheduler,
    /// An out-of-process COM server.
    Com,
    /// The shell (`ShellExecute` through `explorer`).
    ShellExecute,
}

impl BrokerKind {
    /// The token used in events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wmi => "wmi",
            Self::TaskScheduler => "task_scheduler",
            Self::Com => "com",
            Self::ShellExecute => "shell_execute",
        }
    }
}

/// The process that asked a broker for a launch (#173 attribution).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredRequester {
    /// The broker.
    pub broker: BrokerKind,
    /// The requesting process.
    pub requester: ImageFacts,
    /// The requester's ancestors, nearest first.
    pub ancestors: Vec<ImageFacts>,
}

/// A process launch to decide.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaunchRequest {
    /// The image being started.
    pub child: ImageFacts,
    /// Its command line, if captured.
    pub command_line: Option<String>,
    /// The creating process (spoof-aware; not the declared parent).
    pub parent: ImageFacts,
    /// The creating process's command line, for events.
    pub parent_command_line: Option<String>,
    /// The parent's ancestors, nearest first.
    pub ancestors: Vec<ImageFacts>,
    /// Who asked a broker for this launch, when attribution is available.
    pub requester: Option<BrokeredRequester>,
    /// The user the child runs as.
    pub user: UserContext,
}

/// An interaction to decide (`app_interaction`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InteractionRequest {
    /// The operation.
    pub op: InteractionOp,
    /// The process acting.
    pub source: ImageFacts,
    /// Its ancestors, nearest first.
    pub source_ancestors: Vec<ImageFacts>,
    /// The process acted on.
    pub target: ImageFacts,
    /// The target's command line, if known.
    pub target_command_line: Option<String>,
    /// The user the source runs as.
    pub user: UserContext,
}

/// The result of one evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// What to do.
    pub action: EntryAction,
    /// The entry or library rule that decided; `None` when nothing matched
    /// under `allow_all_except`.
    pub rule_id: Option<String>,
    /// Where the rule came from.
    pub source: RuleSource,
    /// The rule's depth.
    pub depth: Depth,
    /// Which lineage matched: the requester's, for a brokered launch.
    pub attributed_to_requester: bool,
    /// The `cmd /c` segment that matched, if the match was inside one, or
    /// [`UNREAD_SHELL_SEGMENT`]. It is command-line text: treat it as the
    /// command line is treated (redacted or dropped) wherever it is shown.
    pub shell_segment: Option<String>,
    /// The message to show the user.
    pub message: Option<String>,
    /// Library rules a policy `allow` entry overrode for this launch.
    pub overridden_library_rules: Vec<String>,
}

impl Decision {
    fn allow_default() -> Self {
        Self {
            action: EntryAction::Allow,
            rule_id: None,
            source: RuleSource::Default,
            depth: Depth::Immediate,
            attributed_to_requester: false,
            shell_segment: None,
            message: None,
            overridden_library_rules: Vec::new(),
        }
    }

    /// Whether the launch (or access) fails when enforced.
    #[must_use]
    pub const fn blocks(&self) -> bool {
        matches!(
            self.action,
            EntryAction::Deny | EntryAction::DenyAndKillParent
        )
    }

    /// Whether the requesting process is to be terminated when enforced.
    #[must_use]
    pub const fn kills_parent(&self) -> bool {
        matches!(self.action, EntryAction::DenyAndKillParent)
    }

    /// What happens under `mode`: a disabled device allows and reports
    /// nothing, outside enforce mode nothing is blocked, and a would-block
    /// decision is reported as audited.
    #[must_use]
    pub const fn effect(&self, mode: palisade_core::Mode) -> Effect {
        match (self.action, mode) {
            (_, palisade_core::Mode::Disabled) | (EntryAction::Allow, _) => Effect::Allowed,
            (EntryAction::Audit, _) => Effect::Audited,
            (_, palisade_core::Mode::Enforce) => Effect::Blocked {
                kill_parent: self.kills_parent(),
            },
            _ => Effect::Audited,
        }
    }
}

/// The effect of a decision under a mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Permitted, nothing reported beyond the usual.
    Allowed,
    /// Permitted, and reported as would-block.
    Audited,
    /// Failed.
    Blocked {
        /// Also terminate the requesting process.
        kill_parent: bool,
    },
}

#[derive(Clone, Debug)]
struct CompiledEntry {
    id: String,
    action: EntryAction,
    child: CompiledImage,
    parent: Option<CompiledImage>,
    cmdline: Option<CompiledCmdline>,
    user: Option<UserMatch>,
    depth: Depth,
    operations: Vec<InteractionOp>,
    through_shell: bool,
    overrides_library: Vec<String>,
    message: Option<String>,
}

fn err(entry: &str, message: impl Into<String>) -> CompileError {
    CompileError {
        entry: entry.to_owned(),
        message: message.into(),
    }
}

impl CompiledEntry {
    fn compile(e: &ControlEntry, except_children: &[&str]) -> Result<Self, CompileError> {
        if e.id.trim().is_empty() {
            return Err(err(&e.id, "the entry has no ID"));
        }
        if !e.overrides_library.is_empty() && e.action != EntryAction::Allow {
            return Err(err(
                &e.id,
                "only an `allow` entry may override library rules",
            ));
        }
        Ok(Self {
            id: e.id.clone(),
            action: e.action,
            child: CompiledImage::compile(&e.child_match)
                .map_err(|m| err(&e.id, format!("child_match: {m}")))?
                .with_except(except_children),
            parent: e
                .parent_match
                .as_ref()
                .map(CompiledImage::compile)
                .transpose()
                .map_err(|m| err(&e.id, format!("parent_match: {m}")))?,
            cmdline: e
                .cmdline_match
                .as_ref()
                .map(CompiledCmdline::compile)
                .transpose()
                .map_err(|m| err(&e.id, format!("cmdline_match: {m}")))?,
            user: e.user_match.clone().filter(|u| !u.is_empty()),
            depth: e.depth,
            operations: e.operations.clone(),
            through_shell: e.through_shell && e.action != EntryAction::Allow,
            overrides_library: e.overrides_library.clone(),
            message: e.message.clone(),
        })
    }

    /// Whether a lineage (nearest first) satisfies the parent match.
    fn parent_matches(&self, lineage: &[&ImageFacts]) -> bool {
        let Some(parent) = &self.parent else {
            return true;
        };
        let take = match self.depth {
            Depth::Immediate => 1,
            Depth::AnyDescendant => MAX_ANCESTOR_DEPTH + 1,
        };
        lineage.iter().take(take).any(|p| parent.matches(p))
    }

    fn user_matches(&self, user: &UserContext) -> bool {
        self.user.as_ref().is_none_or(|u| user_matches(u, user))
    }

    /// The match on the child: `Some(None)` for the child itself,
    /// `Some(Some(segment))` for a `cmd /c` segment, `None` for no match.
    fn child_matches(
        &self,
        child: &ImageFacts,
        line: Option<&LaunchCommandLine>,
    ) -> Option<Option<String>> {
        let cmd_ok = |l: Option<&LaunchCommandLine>| match (&self.cmdline, l) {
            (None, _) => true,
            (Some(c), Some(l)) => c.matches(l),
            // An uncaptured command line never satisfies a command-line test.
            (Some(_), None) => false,
        };
        if self.child.matches(child) && cmd_ok(line) {
            return Some(None);
        }
        if self.through_shell && self.child.names_only() {
            let line = line?;
            if line.image() == "cmd" {
                for seg in line.launches().into_iter().skip(1) {
                    if self.child.matches_name(seg.image_name()) && cmd_ok(Some(seg)) {
                        return Some(Some(seg.raw().to_owned()));
                    }
                }
                // An unread command may be any image; its command line is
                // unknown, so only an entry without a command-line test
                // matches it.
                if line.segments_truncated() && cmd_ok(None) {
                    return Some(Some(UNREAD_SHELL_SEGMENT.to_owned()));
                }
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
struct CompiledLibraryRule {
    id: String,
    action: EntryAction,
    chains: Vec<CompiledEntry>,
    exceptions: Vec<CompiledEntry>,
}

/// A compiled `child_process` section.
#[derive(Clone, Debug)]
pub struct ChildProcessPolicy {
    default: ListMode,
    entries: Vec<CompiledEntry>,
    library: Vec<CompiledLibraryRule>,
}

fn state_action(state: RuleState, rule: &LibraryRule) -> Result<Option<EntryAction>, CompileError> {
    Ok(match state {
        RuleState::Off => None,
        RuleState::Audit => Some(EntryAction::Audit),
        RuleState::Enforce => Some(EntryAction::Deny),
        RuleState::EnforceAndKillParent if rule.kill_parent_eligible => {
            Some(EntryAction::DenyAndKillParent)
        }
        RuleState::EnforceAndKillParent => {
            return Err(err(
                rule.id,
                "this library rule is not eligible for `enforce_and_kill_parent`",
            ));
        }
    })
}

fn sorted_entries(entries: &[ControlEntry]) -> Result<Vec<CompiledEntry>, CompileError> {
    if entries.len() > MAX_ENTRIES {
        return Err(err("", format!("more than {MAX_ENTRIES} entries")));
    }
    let mut seen = std::collections::BTreeSet::new();
    for e in entries {
        if !seen.insert(e.id.as_str()) {
            return Err(err(&e.id, "duplicate entry ID"));
        }
    }
    let mut order: Vec<&ControlEntry> = entries.iter().filter(|e| e.enabled).collect();
    // A stable sort: ties keep the written order.
    order.sort_by_key(|e| e.priority);
    order
        .into_iter()
        .map(|e| CompiledEntry::compile(e, &[]))
        .collect()
}

impl ChildProcessPolicy {
    /// Compiles a section. Unknown library rule IDs and ineligible
    /// kill-parent states are errors; [`super::lint`] reports the rest.
    pub fn compile(section: &ChildProcessSection) -> Result<Self, CompileError> {
        let rules = library_rules();
        for id in section.library.rules.keys() {
            if !rules.iter().any(|r| r.id == id) {
                return Err(err(id, "unknown library rule"));
            }
        }
        for e in &section.entries {
            if !e.operations.is_empty() {
                return Err(err(
                    &e.id,
                    "`operations` is only valid in `app_interaction`",
                ));
            }
            if let Some(unknown) = e
                .overrides_library
                .iter()
                .find(|id| !rules.iter().any(|r| &r.id == id))
            {
                return Err(err(
                    &e.id,
                    format!("overrides unknown library rule `{unknown}`"),
                ));
            }
        }
        let mut library = Vec::new();
        if section.library.enabled {
            for rule in &rules {
                let state = section
                    .library
                    .rules
                    .get(rule.id)
                    .copied()
                    .or(section.library.default_state)
                    .unwrap_or(rule.default_state);
                let Some(action) = state_action(state, rule)? else {
                    continue;
                };
                let chains = rule
                    .chains
                    .iter()
                    .map(|c| CompiledEntry::compile(c, rule.except_children))
                    .collect::<Result<_, _>>()?;
                let exceptions = rule
                    .exceptions
                    .iter()
                    .map(|c| CompiledEntry::compile(c, &[]))
                    .collect::<Result<_, _>>()?;
                library.push(CompiledLibraryRule {
                    id: rule.id.to_owned(),
                    action,
                    chains,
                    exceptions,
                });
            }
        }
        Ok(Self {
            default: section.default,
            entries: sorted_entries(&section.entries)?,
            library,
        })
    }

    /// The library version this agent ships.
    #[must_use]
    pub const fn library_version() -> &'static str {
        LIBRARY_VERSION
    }

    /// Decides a launch.
    #[must_use]
    pub fn evaluate(&self, req: &LaunchRequest) -> Decision {
        let line = req.command_line.as_deref().map(|c| {
            LaunchCommandLine::parse(
                c,
                req.child.path.as_deref().or(req.child.file_name.as_deref()),
            )
        });
        let direct: Vec<&ImageFacts> = std::iter::once(&req.parent)
            .chain(req.ancestors.iter())
            .collect();
        let brokered: Option<Vec<&ImageFacts>> = req.requester.as_ref().map(|r| {
            std::iter::once(&r.requester)
                .chain(r.ancestors.iter())
                .collect()
        });

        let mut best: Option<Decision> = None;
        let mut overridden: Vec<String> = Vec::new();
        // The requester's lineage first, so a tie names the requester.
        for (lineage, attributed) in brokered
            .iter()
            .map(|l| (l.as_slice(), true))
            .chain(std::iter::once((direct.as_slice(), false)))
        {
            let mut d = self.evaluate_lineage(req, line.as_ref(), lineage, attributed);
            // Overrides apply to the launch, whichever lineage's verdict wins.
            for id in d.overridden_library_rules.drain(..) {
                if !overridden.contains(&id) {
                    overridden.push(id);
                }
            }
            best = Some(match best {
                Some(b) if b.action.severity() >= d.action.severity() => b,
                _ => d,
            });
        }
        let mut d = best.unwrap_or_else(Decision::allow_default);
        d.overridden_library_rules = overridden;
        d
    }

    fn evaluate_lineage(
        &self,
        req: &LaunchRequest,
        line: Option<&LaunchCommandLine>,
        lineage: &[&ImageFacts],
        attributed: bool,
    ) -> Decision {
        let entry_hit = |e: &CompiledEntry| -> Option<Option<String>> {
            if !e.parent_matches(lineage) || !e.user_matches(&req.user) {
                return None;
            }
            e.child_matches(&req.child, line)
        };

        let mut overridden = Vec::new();
        let mut library_decision = None;
        for rule in &self.library {
            let hit = rule
                .chains
                .iter()
                .find_map(|c| entry_hit(c).map(|seg| (c, seg)));
            let Some((chain, segment)) = hit else {
                continue;
            };
            if rule.exceptions.iter().any(|x| entry_hit(x).is_some()) {
                continue;
            }
            if self
                .entries
                .iter()
                .any(|e| e.overrides_library.contains(&rule.id) && entry_hit(e).is_some())
            {
                overridden.push(rule.id.clone());
                continue;
            }
            library_decision = Some(Decision {
                action: rule.action,
                rule_id: Some(chain.id.clone()),
                source: RuleSource::Library {
                    rule: rule.id.clone(),
                },
                depth: chain.depth,
                attributed_to_requester: attributed,
                shell_segment: segment,
                message: chain.message.clone(),
                overridden_library_rules: Vec::new(),
            });
            break;
        }

        let policy_decision = self
            .entries
            .iter()
            .find_map(|e| entry_hit(e).map(|seg| (e, seg)))
            .map_or_else(
                || match self.default {
                    ListMode::AllowAllExcept => Decision::allow_default(),
                    ListMode::DenyAllExcept => Decision {
                        action: EntryAction::Deny,
                        rule_id: Some("default".to_owned()),
                        ..Decision::allow_default()
                    },
                },
                |(e, seg)| Decision {
                    action: e.action,
                    rule_id: Some(e.id.clone()),
                    source: RuleSource::Policy,
                    depth: e.depth,
                    attributed_to_requester: false,
                    shell_segment: seg,
                    message: e.message.clone(),
                    overridden_library_rules: Vec::new(),
                },
            );

        let mut d = match library_decision {
            Some(l) if l.action.severity() >= policy_decision.action.severity() => l,
            _ => policy_decision,
        };
        d.attributed_to_requester = attributed && d.source != RuleSource::Default;
        d.overridden_library_rules = overridden;
        d
    }
}

/// A compiled `app_interaction` section.
#[derive(Clone, Debug)]
pub struct AppInteractionPolicy {
    default: ListMode,
    entries: Vec<CompiledEntry>,
}

/// An open-process request to decide (`app_interaction`).
#[derive(Clone, Copy, Debug)]
pub struct OpenProcessRequest<'a> {
    /// The access mask asked for.
    pub mask: u32,
    /// The process opening the handle.
    pub source: &'a ImageFacts,
    /// Its ancestors, nearest first.
    pub source_ancestors: &'a [ImageFacts],
    /// The process being opened.
    pub target: &'a ImageFacts,
    /// The target's command line, if the caller captured it.
    pub target_command_line: Option<&'a str>,
    /// The user the source runs as.
    pub user: &'a UserContext,
}

fn parse_target_line(line: Option<&str>, target: &ImageFacts) -> Option<LaunchCommandLine> {
    line.map(|c| LaunchCommandLine::parse(c, target.path.as_deref()))
}

/// The result of an open-process request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenProcessDecision {
    /// The access mask to grant, with denied rights removed.
    pub granted_mask: u32,
    /// The decision for each controlled right asked for.
    pub decisions: Vec<(InteractionOp, Decision)>,
}

impl AppInteractionPolicy {
    /// Compiles a section.
    pub fn compile(section: &AppInteractionSection) -> Result<Self, CompileError> {
        for e in &section.entries {
            if e.action == EntryAction::DenyAndKillParent {
                return Err(err(
                    &e.id,
                    "`deny_and_kill_parent` is not valid in `app_interaction`",
                ));
            }
            if !e.overrides_library.is_empty() {
                return Err(err(
                    &e.id,
                    "`overrides_library` is only valid in `child_process`",
                ));
            }
        }
        Ok(Self {
            default: section.default,
            entries: sorted_entries(&section.entries)?,
        })
    }

    /// Decides one interaction.
    #[must_use]
    pub fn evaluate(&self, req: &InteractionRequest) -> Decision {
        let line = parse_target_line(req.target_command_line.as_deref(), &req.target);
        let lineage: Vec<&ImageFacts> = std::iter::once(&req.source)
            .chain(req.source_ancestors.iter())
            .collect();
        self.decide(req.op, &lineage, &req.user, &req.target, line.as_ref())
    }

    fn decide(
        &self,
        op: InteractionOp,
        lineage: &[&ImageFacts],
        user: &UserContext,
        target: &ImageFacts,
        line: Option<&LaunchCommandLine>,
    ) -> Decision {
        let hit = self.entries.iter().find(|e| {
            (e.operations.is_empty() || e.operations.contains(&op))
                && e.parent_matches(lineage)
                && e.user_matches(user)
                && e.child_matches(target, line) == Some(None)
        });
        match hit {
            Some(e) => Decision {
                action: e.action,
                rule_id: Some(e.id.clone()),
                source: RuleSource::Policy,
                depth: e.depth,
                message: e.message.clone(),
                ..Decision::allow_default()
            },
            None => match self.default {
                ListMode::AllowAllExcept => Decision::allow_default(),
                ListMode::DenyAllExcept => Decision {
                    action: EntryAction::Deny,
                    rule_id: Some("default".to_owned()),
                    ..Decision::allow_default()
                },
            },
        }
    }

    /// Decides an open-process request: each controlled right in the mask
    /// is decided on its own, and denied rights are removed from the mask
    /// when `enforce`. The target's command line, when the caller captured
    /// it, is what `cmdline_match` tests; without it such a test never holds.
    #[must_use]
    pub fn evaluate_open_process(
        &self,
        req: &OpenProcessRequest<'_>,
        enforce: bool,
    ) -> OpenProcessDecision {
        let line = parse_target_line(req.target_command_line, req.target);
        let lineage: Vec<&ImageFacts> = std::iter::once(req.source)
            .chain(req.source_ancestors.iter())
            .collect();
        let mask = req.mask;
        let mut granted = mask;
        let mut decisions = Vec::new();
        for op in InteractionOp::from_access_mask(mask) {
            let d = self.decide(op, &lineage, req.user, req.target, line.as_ref());
            if enforce
                && d.blocks()
                && let Some(right) = op.access_right()
            {
                granted &= !right;
            }
            decisions.push((op, d));
        }
        OpenProcessDecision {
            granted_mask: granted,
            decisions,
        }
    }
}
