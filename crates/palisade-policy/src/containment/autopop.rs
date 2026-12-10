//! Proposing exceptions from audit history (#173).
//!
//! Given a profile and a time window, [`propose`] turns the audit-mode
//! hits recorded against it into allowing exceptions, one per distinct
//! section and resource, with their operations merged. It never proposes
//! a user-writable executable path (the E05 guardrails): an exception
//! there would let anyone who can write the folder run code uncontained.
//! Wildcard generalisation is only offered, flagged for an
//! administrator to confirm, never applied.

use std::collections::BTreeMap;

use serde::Serialize;

use super::model::{Effect, Exception, NetworkPattern, Operation, ResourcePattern, SectionKind};
use crate::analysis::guardrails::KNOWN_WRITABLE;
use crate::model::ContainmentProfileRef;

/// One audit-mode hit: a request the profile would have denied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditHit {
    /// The profile.
    pub profile: ContainmentProfileRef,
    /// The section.
    pub section: SectionKind,
    /// The operation.
    pub operation: Operation,
    /// The resource, as the section's exceptions name it.
    pub resource: ResourcePattern,
    /// When, in seconds since the Unix epoch.
    pub at: i64,
    /// For executable resources: whether a standard user can write the
    /// file or its folder, if the agent knew.
    pub user_writable: Option<bool>,
}

/// A proposed exception.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Proposal {
    /// The section it goes in.
    pub section: SectionKind,
    /// The exception, allowing.
    #[serde(skip)]
    pub exception: Exception,
    /// How many hits it covers.
    pub hits: u32,
    /// A wildcard generalisation, for an administrator to confirm.
    #[serde(skip)]
    pub generalised: Option<Exception>,
}

/// What [`propose`] left out, and why.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Excluded {
    /// Hits on user-writable executable paths.
    pub user_writable: u32,
    /// Hits outside the window or for another profile.
    pub out_of_scope: u32,
}

/// Whether `path` is an executable resource the guardrails refuse: known
/// to be user-writable, or under a folder users can write on a standard
/// install. Paths are compared without case or drive letter.
#[must_use]
pub fn is_user_writable_executable(path: &str, user_writable: Option<bool>) -> bool {
    if user_writable == Some(true) {
        return true;
    }
    let normalized = palisade_core::path::normalize(path);
    let text = normalized.as_str().to_ascii_lowercase();
    if text.starts_with(r"\\") {
        // A network share: anyone with write access to the share can
        // replace the file.
        return true;
    }
    let rest = match text.as_bytes() {
        [_, b':', ..] => &text[2..],
        _ => text.as_str(),
    };
    if rest.contains('%') {
        return true;
    }
    KNOWN_WRITABLE.iter().any(|dir| {
        rest == *dir
            || rest
                .strip_prefix(dir)
                .is_some_and(|tail| tail.starts_with('\\'))
    })
}

const fn is_executable(section: SectionKind, op: Operation) -> bool {
    matches!(section, SectionKind::ChildProcess)
        || matches!((section, op), (SectionKind::File, Operation::Execute))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Path(String),
    Device(String),
    Network(String),
}

fn key(resource: &ResourcePattern) -> Key {
    match resource {
        ResourcePattern::Path(p) => Key::Path(palisade_core::upcase::fold(p)),
        ResourcePattern::Device(d) => Key::Device(palisade_core::upcase::fold(d)),
        ResourcePattern::Network(n) => Key::Network(network_key(n)),
    }
}

fn network_key(n: &NetworkPattern) -> String {
    let ports: Vec<String> = n
        .ports
        .iter()
        .map(|r| format!("{}-{}", r.from, r.last()))
        .collect();
    format!("{:?}|{}", n.to, ports.join(","))
}

fn generalise(resource: &ResourcePattern) -> Option<ResourcePattern> {
    let ResourcePattern::Path(p) = resource else {
        return None;
    };
    let (dir, _) = p.rsplit_once(['\\', '/'])?;
    (!dir.is_empty()).then(|| ResourcePattern::Path(format!(r"{dir}\*")))
}

/// Proposes allowing exceptions for `profile` from the hits in
/// `[from, to)`. Sorted by section, then by hits (most first), then by
/// resource, so the output is deterministic.
#[must_use]
pub fn propose(
    profile: ContainmentProfileRef,
    hits: &[AuditHit],
    from: i64,
    to: i64,
) -> (Vec<Proposal>, Excluded) {
    struct Acc {
        resource: ResourcePattern,
        ops: u32,
        hits: u32,
        executable: bool,
    }
    let mut excluded = Excluded::default();
    let mut groups: BTreeMap<(SectionKind, Key), Acc> = BTreeMap::new();
    for hit in hits {
        if hit.profile != profile || hit.at < from || hit.at >= to {
            excluded.out_of_scope = excluded.out_of_scope.saturating_add(1);
            continue;
        }
        let executable = is_executable(hit.section, hit.operation);
        if executable
            && let ResourcePattern::Path(p) = &hit.resource
            && is_user_writable_executable(p, hit.user_writable)
        {
            excluded.user_writable = excluded.user_writable.saturating_add(1);
            continue;
        }
        let acc = groups
            .entry((hit.section, key(&hit.resource)))
            .or_insert_with(|| Acc {
                resource: hit.resource.clone(),
                ops: 0,
                hits: 0,
                executable,
            });
        acc.ops |= hit.operation.bit();
        acc.hits = acc.hits.saturating_add(1);
        acc.executable |= executable;
    }
    let mut out: Vec<Proposal> = groups
        .into_iter()
        .map(|((section, _), acc)| {
            let operations: Vec<Operation> = section
                .operations()
                .iter()
                .copied()
                .filter(|op| acc.ops & op.bit() != 0)
                .collect();
            let make = |resource: ResourcePattern| Exception {
                resource,
                operations: operations.clone(),
                effect: Some(Effect::Allow),
                break_inheritance: false,
                comment: Some("proposed from audit history".to_owned()),
            };
            // An executable folder wildcard could cover files nobody has
            // vetted, so it is only offered for other resources.
            let generalised = if acc.executable {
                None
            } else {
                generalise(&acc.resource).map(make)
            };
            Proposal {
                section,
                exception: make(acc.resource),
                hits: acc.hits,
                generalised,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.section
            .cmp(&b.section)
            .then(b.hits.cmp(&a.hits))
            .then_with(|| key(&a.exception.resource).cmp(&key(&b.exception.resource)))
    });
    (out, excluded)
}
