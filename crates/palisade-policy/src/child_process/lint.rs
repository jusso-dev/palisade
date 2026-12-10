//! Warnings for `child_process` and `app_interaction` sections that compile
//! but are probably wrong (#175).

use super::library::{LIBRARY_VERSION, compare_versions, library_rules};
use super::model::{
    AppInteractionSection, ChildProcessSection, ControlEntry, Depth, EntryAction, ListMode,
    RuleState,
};

/// What a warning is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LintCode {
    /// `allow` of any image with `depth: any_descendant`: everything the
    /// application starts, and everything those start, is allowed.
    BroadAllowAnyDescendant,
    /// `allow` of any image from any parent.
    BroadAllowAnyParent,
    /// An `allow` that rests only on the command line, which the caller
    /// chooses.
    AllowByCommandLineOnly,
    /// `deny_all_except` with no `allow` or `audit` entry: every launch is
    /// denied.
    DenyAllWithoutAllows,
    /// `deny_and_kill_parent` on a broad entry.
    BroadKillParent,
    /// An entry turned off.
    DisabledEntry,
    /// A library rule turned off.
    LibraryRuleOff,
    /// The whole library turned off.
    LibraryOff,
    /// The policy names a library version newer than this agent's.
    LibraryVersionNewer,
    /// An entry whose action never applies: an earlier entry with the same
    /// or a lower priority matches everything it does. An `allow` entry's
    /// `overrides_library` still applies.
    Shadowed,
}

/// One warning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintWarning {
    /// The code.
    pub code: LintCode,
    /// The section: `child_process` or `app_interaction`.
    pub section: &'static str,
    /// The entry or library rule, if any.
    pub entry: Option<String>,
    /// An explanation.
    pub message: String,
}

fn warn(
    code: LintCode,
    section: &'static str,
    entry: Option<&str>,
    message: String,
) -> LintWarning {
    LintWarning {
        code,
        section,
        entry: entry.map(str::to_owned),
        message,
    }
}

fn entry_warnings(section: &'static str, entries: &[ControlEntry], out: &mut Vec<LintWarning>) {
    for e in entries {
        let id = Some(e.id.as_str());
        if !e.enabled {
            out.push(warn(
                LintCode::DisabledEntry,
                section,
                id,
                format!("entry `{}` is off", e.id),
            ));
            continue;
        }
        let any_child = e.child_match.is_wildcard_any();
        let any_parent = e
            .parent_match
            .as_ref()
            .is_none_or(super::model::ImageMatch::is_wildcard_any);
        if e.action == EntryAction::Allow {
            if any_child && e.depth == Depth::AnyDescendant {
                out.push(warn(
                    LintCode::BroadAllowAnyDescendant,
                    section,
                    id,
                    format!(
                        "entry `{}` allows any image with `depth: any_descendant`: every process in the tree may start anything",
                        e.id
                    ),
                ));
            } else if any_child && any_parent && e.cmdline_match.is_none() && e.user_match.is_none()
            {
                out.push(warn(
                    LintCode::BroadAllowAnyParent,
                    section,
                    id,
                    format!("entry `{}` allows any image from any parent", e.id),
                ));
            }
            if any_child && e.cmdline_match.is_some() {
                out.push(warn(
                    LintCode::AllowByCommandLineOnly,
                    section,
                    id,
                    format!(
                        "entry `{}` allows any image on its command line alone; the command line is chosen by the caller",
                        e.id
                    ),
                ));
            }
        }
        if e.action == EntryAction::DenyAndKillParent && (any_child || e.parent_match.is_none()) {
            out.push(warn(
                LintCode::BroadKillParent,
                section,
                id,
                format!(
                    "entry `{}` terminates the parent but matches broadly; keep `deny_and_kill_parent` for specific chains",
                    e.id
                ),
            ));
        }
    }
    // Shadowing: an earlier, unconditional, any-image entry hides the rest.
    let mut order: Vec<&ControlEntry> = entries.iter().filter(|e| e.enabled).collect();
    order.sort_by_key(|e| e.priority);
    if let Some(pos) = order.iter().position(|e| {
        e.child_match.is_wildcard_any()
            && e.parent_match.is_none()
            && e.cmdline_match.is_none()
            && e.user_match.is_none()
            && e.operations.is_empty()
    }) {
        for later in &order[pos + 1..] {
            let message = if later.action == EntryAction::Allow
                && !later.overrides_library.is_empty()
            {
                format!(
                    "entry `{}`'s action never applies: entry `{}` matches every request first; its library overrides ({}) still apply",
                    later.id,
                    order[pos].id,
                    later.overrides_library.join(", ")
                )
            } else {
                format!(
                    "entry `{}` never matches: entry `{}` matches every request first",
                    later.id, order[pos].id
                )
            };
            out.push(warn(LintCode::Shadowed, section, Some(&later.id), message));
        }
    }
}

/// Whether an enabled entry can permit a request: `allow`, or `audit`
/// (permitted, and reported).
fn any_permitting(entries: &[ControlEntry]) -> bool {
    entries
        .iter()
        .any(|e| e.enabled && matches!(e.action, EntryAction::Allow | EntryAction::Audit))
}

/// Warnings for a `child_process` section.
#[must_use]
pub fn lint_child_process(s: &ChildProcessSection) -> Vec<LintWarning> {
    const SECTION: &str = "child_process";
    let mut out = Vec::new();
    entry_warnings(SECTION, &s.entries, &mut out);
    if s.default == ListMode::DenyAllExcept && !any_permitting(&s.entries) {
        out.push(warn(
            LintCode::DenyAllWithoutAllows,
            SECTION,
            None,
            "`deny_all_except` with no `allow` or `audit` entry denies every launch".to_owned(),
        ));
    }
    if !s.library.enabled {
        out.push(warn(
            LintCode::LibraryOff,
            SECTION,
            None,
            "the attack-chain library is off: office-suite and PDF-reader child-process controls (ISM-1667, ISM-1670) need their own entries".to_owned(),
        ));
    } else {
        // The effective state, resolved as compilation does: the rule's own
        // setting, then the section default, then the shipped default.
        for rule in library_rules() {
            let explicit = s.library.rules.get(rule.id).copied();
            let state = explicit
                .or(s.library.default_state)
                .unwrap_or(rule.default_state);
            if state == RuleState::Off && !rule.ism.is_empty() {
                let why = if explicit.is_some() {
                    ""
                } else if s.library.default_state.is_some() {
                    " (by the library `default_state`)"
                } else {
                    " (by its shipped default)"
                };
                out.push(warn(
                    LintCode::LibraryRuleOff,
                    SECTION,
                    Some(rule.id),
                    format!("library rule `{}` is off{why}", rule.id),
                ));
            }
        }
    }
    if let Some(v) = &s.library.version
        && compare_versions(v, LIBRARY_VERSION) == Some(core::cmp::Ordering::Greater)
    {
        out.push(warn(
            LintCode::LibraryVersionNewer,
            SECTION,
            None,
            format!("the policy names library {v}, newer than this agent's {LIBRARY_VERSION}; newer rules are not enforced"),
        ));
    }
    out
}

/// Warnings for an `app_interaction` section.
#[must_use]
pub fn lint_app_interaction(s: &AppInteractionSection) -> Vec<LintWarning> {
    const SECTION: &str = "app_interaction";
    let mut out = Vec::new();
    entry_warnings(SECTION, &s.entries, &mut out);
    if s.default == ListMode::DenyAllExcept && !any_permitting(&s.entries) {
        out.push(warn(
            LintCode::DenyAllWithoutAllows,
            SECTION,
            None,
            "`deny_all_except` with no `allow` or `audit` entry denies every interaction"
                .to_owned(),
        ));
    }
    out
}
