//! `containment.decision` events for child-process and app-interaction
//! decisions (#175).
//!
//! Every match emits one event with the labels `section` (`child_process`
//! or `app_interaction`), `rule`, `rule_source`, `depth` and `action`, plus
//! `broker` and `attributed_to` for a brokered launch, `shell_segment` when
//! the match was inside a `cmd /c` command, and `operation` for an
//! interaction. The process field set carries the child (or target) and,
//! as its parent, the process that acted, each with its command line; the
//! pipeline redacts command lines as the policy says (#228), and
//! `shell_segment` ([`SHELL_SEGMENT_LABEL`]) with them, since it is part of
//! the child's command line. `deny_and_kill_parent` raises the severity so
//! it stands out, and records the termination as requested
//! (`parent_termination=requested`): the executor that terminates the
//! process reports the result.
//!
//! A disabled device reports nothing, and a launch an entry or library
//! override let through is reported even when the section default decided.

use std::collections::BTreeMap;

use palisade_core::Mode;
use palisade_policy::child_process::{
    Decision, Effect, EntryAction, ImageFacts, InteractionOp, RuleSource,
};
use palisade_proto::events::{
    Event, EventMode, EventType, Hashes, LabelKey, Labels, LongText, Name, Outcome, ParentProcess,
    Process, Severity, Sha256Hex, Timestamp,
};

use crate::pipeline::core::new_event;

/// Severity of a decision that terminates the requesting process.
pub const KILL_PARENT_SEVERITY: u8 = 8;

/// The label holding the `cmd /c` segment that matched: command-line text,
/// redacted or dropped with `process.cmdline`.
pub const SHELL_SEGMENT_LABEL: &str = "shell_segment";

/// Which section decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    /// `child_process`.
    ChildProcess,
    /// `app_interaction`.
    AppInteraction,
}

impl Section {
    /// The label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChildProcess => "child_process",
            Self::AppInteraction => "app_interaction",
        }
    }
}

/// What the event is about.
#[derive(Clone, Copy, Debug)]
pub struct DecisionInput<'a> {
    /// The section.
    pub section: Section,
    /// The decision.
    pub decision: &'a Decision,
    /// The mode it was made under.
    pub mode: Mode,
    /// Whether the decision could be enforced (a connected driver).
    pub enforceable: bool,
    /// The child, or the interaction's target.
    pub subject: &'a ImageFacts,
    /// Its command line.
    pub subject_command_line: Option<&'a str>,
    /// The process that acted: the parent, or the interaction's source.
    pub actor: &'a ImageFacts,
    /// Its command line.
    pub actor_command_line: Option<&'a str>,
    /// For a brokered launch: the broker and the requester.
    pub broker: Option<(&'a str, &'a ImageFacts)>,
    /// For an interaction: the operation.
    pub operation: Option<InteractionOp>,
    /// When it happened.
    pub at: Timestamp,
}

fn text(s: Option<&str>) -> Option<LongText> {
    s.filter(|s| !s.is_empty())
        .and_then(|s| LongText::new(s).ok())
}

fn hashes(f: &ImageFacts) -> Hashes {
    Hashes {
        sha256: f
            .sha256
            .as_deref()
            .and_then(|h| h.parse::<Sha256Hex>().ok()),
        ..Hashes::default()
    }
}

fn label(map: &mut BTreeMap<LabelKey, Name>, key: &str, value: &str) {
    // A value longer than a label allows is cut, never dropped.
    let value: String = value.chars().take(256).collect();
    if let (Ok(k), Ok(v)) = (key.parse::<LabelKey>(), Name::new(value)) {
        map.insert(k, v);
    }
}

/// The outcome reported for a decision: blocked only when it was enforced.
#[must_use]
pub fn outcome(d: &Decision, mode: Mode, enforceable: bool) -> Outcome {
    match d.effect(mode) {
        Effect::Allowed => Outcome::Allowed,
        Effect::Audited => Outcome::Audited,
        Effect::Blocked { .. } if enforceable => Outcome::Blocked,
        Effect::Blocked { .. } => Outcome::Audited,
    }
}

/// The `containment.decision` event for a decision. `None` on a disabled
/// device, when nothing matched under `allow_all_except` and no library
/// rule was overridden (no event), or if a value could not be represented.
#[must_use]
pub fn containment_decision_event(input: &DecisionInput<'_>) -> Option<Event> {
    let d = input.decision;
    if input.mode == Mode::Disabled {
        return None;
    }
    if d.source == RuleSource::Default
        && d.action == EntryAction::Allow
        && d.overridden_library_rules.is_empty()
    {
        return None;
    }
    let outcome = outcome(d, input.mode, input.enforceable);
    let killed = outcome == Outcome::Blocked && d.kills_parent();
    let verb = match input.section {
        Section::ChildProcess => "spawn",
        Section::AppInteraction => "interact",
    };
    let description = match (input.section, outcome, killed) {
        (Section::ChildProcess, Outcome::Blocked, true) => {
            "A contained application's child process was blocked and termination of the requesting process was requested."
        }
        (Section::ChildProcess, Outcome::Blocked, false) => {
            "A contained application's child process was blocked."
        }
        (Section::ChildProcess, Outcome::Audited, _) => {
            "A contained application started a child process that would have been blocked."
        }
        (Section::ChildProcess, _, _) => {
            "A contained application started a child process an entry allows."
        }
        (Section::AppInteraction, Outcome::Blocked, _) => {
            "A contained application's access to another process was blocked."
        }
        (Section::AppInteraction, Outcome::Audited, _) => {
            "A contained application accessed another process in a way that would have been blocked."
        }
        (Section::AppInteraction, _, _) => {
            "A contained application accessed another process as an entry allows."
        }
    };
    let mut e = new_event(
        EventType::ContainmentDecision,
        outcome,
        verb,
        description,
        input.at,
    )?;
    e.mode = EventMode::from_policy_mode(input.mode);
    if killed {
        e.severity = Severity::new(KILL_PARENT_SEVERITY)?;
    }
    e.process = Some(Process {
        image_path: text(
            input
                .subject
                .path
                .as_deref()
                .or(input.subject.file_name.as_deref()),
        ),
        cmdline: text(input.subject_command_line),
        hashes: hashes(input.subject),
        parent: Some(Box::new(ParentProcess {
            image_path: text(
                input
                    .actor
                    .path
                    .as_deref()
                    .or(input.actor.file_name.as_deref()),
            ),
            cmdline: text(input.actor_command_line),
            hashes: hashes(input.actor),
            ..ParentProcess::default()
        })),
        ..Process::default()
    });

    let mut labels = BTreeMap::new();
    label(&mut labels, "section", input.section.as_str());
    label(&mut labels, "action", d.action.as_str());
    label(&mut labels, "depth", d.depth.as_str());
    if let Some(rule) = &d.rule_id {
        label(&mut labels, "rule", rule);
    }
    match &d.source {
        RuleSource::Policy => label(&mut labels, "rule_source", "policy"),
        RuleSource::Default => label(&mut labels, "rule_source", "default"),
        RuleSource::Library { rule } => {
            label(&mut labels, "rule_source", "library");
            label(&mut labels, "library_rule", rule);
        }
    }
    if let Some((broker, requester)) = input.broker {
        label(&mut labels, "broker", broker);
        if let Some(name) = requester.name() {
            label(&mut labels, "requester", &name);
        }
        label(
            &mut labels,
            "attributed_to",
            if d.attributed_to_requester {
                "requester"
            } else {
                "parent"
            },
        );
    }
    if let Some(seg) = &d.shell_segment {
        label(&mut labels, SHELL_SEGMENT_LABEL, seg);
    }
    if let Some(op) = input.operation {
        label(&mut labels, "operation", op.as_str());
    }
    if killed {
        label(&mut labels, "parent_termination", "requested");
    }
    if !d.overridden_library_rules.is_empty() {
        label(
            &mut labels,
            "overrides",
            &d.overridden_library_rules.join(","),
        );
    }
    e.labels = Labels::new(labels).ok()?;
    Some(e)
}
