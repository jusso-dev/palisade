//! "Add to profile": turn a `containment.decision` into a pre-filled
//! exception (#174).
//!
//! The console offers it on an event. The exception allows exactly what
//! was blocked: the exact path or key, the access that was denied, and the
//! value name for a registry value. [`Generalise::Parent`] widens it to the
//! folder (or key) that holds the resource. The caller inserts it into the
//! profile's section; because the most specific exception wins, an exact
//! allow beats the broader deny that caused the event.

use super::file::{ExceptionAction, FileAccess, FileException};
use super::process::{ProcessAccessRule, ProcessRight, RuleAction, TargetMatch};
use super::registry::{RegistryAccess, RegistryException, RegistryOperation};
use super::{AccessDecision, Section};

/// How far to widen the exception.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Generalise {
    /// The exact path or key.
    #[default]
    Exact,
    /// The parent folder (or key), with everything below it.
    Parent,
}

/// A pre-filled exception for one section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposedException {
    /// For [`super::FileSection::exceptions`].
    File(FileException),
    /// For [`super::RegistrySection::exceptions`].
    Registry(RegistryException),
    /// For [`super::ProcessAccessSection::rules`]; insert it first, since
    /// process rules are first match.
    ProcessAccess(ProcessAccessRule),
}

fn parent(path: &str) -> &str {
    path.rfind('\\').map_or(path, |i| {
        // Keep a drive root's separator (`C:\`).
        if i == 2 && path.as_bytes().get(1) == Some(&b':') {
            &path[..3]
        } else {
            &path[..i]
        }
    })
}

/// The file access to allow: every access the refused side of the
/// operation asked for, so one exception fixes it.
fn file_access(requested: &[String], destination: bool) -> FileAccess {
    let side: Vec<&str> = requested
        .iter()
        .filter_map(|r| match r.strip_prefix("destination_") {
            Some(k) if destination => Some(k),
            None if !destination => Some(r.as_str()),
            _ => None,
        })
        .collect();
    let has = |k: &str| side.contains(&k);
    match (has("read"), has("write"), has("delete"), has("execute")) {
        (_, _, _, true) => FileAccess::Any,
        (true, false, false, false) => FileAccess::Read,
        (false, false, true, false) => FileAccess::Delete,
        (false, true, _, false) => FileAccess::Write,
        _ => FileAccess::ReadWrite,
    }
}

fn registry_access(op: &str) -> RegistryAccess {
    let ops = [
        RegistryOperation::Read,
        RegistryOperation::CreateKey,
        RegistryOperation::DeleteKey,
        RegistryOperation::SetValue,
        RegistryOperation::DeleteValue,
        RegistryOperation::SetSecurity,
        RegistryOperation::Rename,
    ];
    match ops.into_iter().find(|o| o.as_str() == op) {
        Some(RegistryOperation::Read) => RegistryAccess::Read,
        Some(RegistryOperation::CreateKey) => RegistryAccess::CreateKey,
        Some(RegistryOperation::DeleteKey) => RegistryAccess::DeleteKey,
        Some(RegistryOperation::SetValue) => RegistryAccess::SetValue,
        Some(RegistryOperation::DeleteValue) => RegistryAccess::DeleteValue,
        Some(RegistryOperation::SetSecurity) => RegistryAccess::SetSecurity,
        Some(RegistryOperation::Rename) => RegistryAccess::Rename,
        None => RegistryAccess::Write,
    }
}

/// The exception that would have allowed `decision`. `None` when the
/// decision did not restrict anything.
#[must_use]
pub fn propose(decision: &AccessDecision, how: Generalise) -> Option<ProposedException> {
    if !decision.verdict.restricts() {
        return None;
    }
    Some(match decision.section {
        Section::File => {
            // A rename or link refused at its destination is fixed there.
            let at_destination = decision
                .denied
                .as_deref()
                .is_some_and(|d| d.starts_with("destination_"));
            let path = match (&decision.secondary, at_destination) {
                (Some(dest), true) => dest.as_str(),
                _ => decision.resource.as_str(),
            };
            let (pattern, subdirs) = match how {
                Generalise::Exact => (path.to_owned(), false),
                Generalise::Parent => (parent(path).to_owned(), true),
            };
            ProposedException::File(FileException {
                include_subdirs: subdirs,
                ..FileException::new(
                    ExceptionAction::Allow,
                    file_access(&decision.requested, at_destination),
                    &pattern,
                )
            })
        }
        Section::Registry => {
            let is_value_op = matches!(decision.operation.as_str(), "set_value" | "delete_value");
            let (key, value, subkeys) = match how {
                Generalise::Exact => (
                    decision.resource.clone(),
                    decision.secondary.clone().filter(|_| is_value_op),
                    false,
                ),
                Generalise::Parent if is_value_op => (decision.resource.clone(), None, false),
                Generalise::Parent => (parent(&decision.resource).to_owned(), None, true),
            };
            ProposedException::Registry(RegistryException {
                value_pattern: value,
                include_subkeys: subkeys,
                ..RegistryException::new(
                    ExceptionAction::Allow,
                    registry_access(&decision.operation),
                    &key,
                )
            })
        }
        Section::ProcessAccess => {
            let mask = decision.requested_access.unwrap_or(0);
            let granted = decision.granted_access.unwrap_or(mask);
            let thread = decision.operation == "open_thread";
            let removed = super::process::rights_in(mask & !granted, thread);
            let rights: Vec<ProcessRight> = if removed.is_empty() {
                super::process::rights_in(mask, thread)
            } else {
                removed
            };
            let target = match how {
                Generalise::Exact => decision.resource.clone(),
                Generalise::Parent => decision
                    .resource
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&decision.resource)
                    .to_owned(),
            };
            ProposedException::ProcessAccess(ProcessAccessRule {
                action: RuleAction::Allow,
                target_process_match: TargetMatch::Image(vec![target]),
                rights,
                include_threads: thread,
            })
        }
    })
}
