//! Read protection (#183): folders whose files only trusted readers may
//! read. Off by default.
//!
//! A read-protected file can never be allowed for execution: the agent
//! refuses to map it as an image whatever the execution rules say, and the
//! linter flags an execution allow rule whose path pattern reaches into a
//! read-protected folder.
//!
//! Moving a file out of a read-protected folder removes its protection, so
//! the linter warns when a read-protected path is not also write-protected
//! (a write-protected folder refuses the move).

use palisade_core::Mode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::write_protect::{ProtectedTarget, WriteProtection, lint_trusted};
use super::{
    Actor, AllowRuleRef, Finding, ProtectVerdict, Severity, TrustedProcess, first_trusting,
    is_absolute, is_ancestor, normalise_path, within,
};
use crate::containment_access::env::{Environment, expand};
use crate::containment_access::glob::{Glob, fold};

const fn yes() -> bool {
    true
}

/// One read-protected file or folder.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadProtectionEntry {
    /// The file or folder. Macros are expanded; no wildcards.
    pub path: String,
    /// Whether everything below a folder is protected, rather than only
    /// its direct children.
    #[serde(default = "yes")]
    pub recursive: bool,
}

impl ReadProtectionEntry {
    /// A recursive entry for `path`.
    #[must_use]
    pub fn new(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            recursive: true,
        }
    }
}

/// The `read_protection` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadProtection {
    /// Whether read protection is on. Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// The protected items.
    #[serde(default)]
    pub entries: Vec<ReadProtectionEntry>,
    /// The processes that may read them.
    #[serde(default)]
    pub trusted_readers: Vec<TrustedProcess>,
}

/// A file access to decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadOperation {
    /// Open for reading data (and list a folder).
    Read,
    /// Map as an executable image, or create a process from it.
    Execute,
}

/// The decision for one read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadDecision {
    /// The enforce-mode verdict.
    pub verdict: ProtectVerdict,
    /// The effective mode.
    pub mode: Mode,
    /// The file, normalised.
    pub resource: String,
    /// The entry that matched, if any.
    pub entry: Option<usize>,
    /// The trusted reader that let the read through, if any.
    pub trusted_reader: Option<usize>,
}

impl ReadDecision {
    /// The verdict that takes effect.
    #[must_use]
    pub fn effective(&self) -> ProtectVerdict {
        self.verdict.in_mode(self.mode)
    }
}

fn compile(path: &str, env: Option<&Environment>) -> Option<String> {
    let expanded = expand(path.trim(), env).ok()?;
    if expanded.contains(['*', '?']) || !is_absolute(&expanded) {
        return None;
    }
    Some(normalise_path(&expanded))
}

/// The literal folder a path pattern starts with: the components before
/// the first one with a wildcard.
fn literal_prefix(folded: &str) -> &str {
    let end = folded
        .find(['*', '?'])
        .map_or(folded.len(), |i| folded[..i].rfind('\\').unwrap_or(0));
    folded[..end].trim_end_matches('\\')
}

impl ReadProtection {
    /// Decides `operation` on `path` by `actor` for `env`.
    #[must_use]
    pub fn evaluate(
        &self,
        actor: &Actor,
        path: &str,
        operation: ReadOperation,
        env: &Environment,
        mode: Mode,
    ) -> ReadDecision {
        let resource = normalise_path(path);
        let entry = if self.enabled {
            self.entries.iter().position(|e| {
                compile(&e.path, Some(env))
                    .is_some_and(|base| within(&resource, &base, e.recursive))
            })
        } else {
            None
        };
        let (verdict, trusted_reader) = match (entry, operation) {
            (None, _) => (ProtectVerdict::Allow, None),
            // Never executable, even by a trusted reader.
            (Some(_), ReadOperation::Execute) => (ProtectVerdict::Block, None),
            (Some(_), ReadOperation::Read) => match first_trusting(&self.trusted_readers, actor) {
                Some(i) => (ProtectVerdict::Allow, Some(i)),
                None => (ProtectVerdict::Block, None),
            },
        };
        ReadDecision {
            verdict,
            mode,
            resource,
            entry,
            trusted_reader,
        }
    }

    /// The linter's findings: malformed entries, execution allow rules that
    /// reach into a read-protected folder (error), and read-protected paths
    /// that are not write-protected (warning).
    #[must_use]
    pub fn lint(&self, write: &WriteProtection, allow_rules: &[AllowRuleRef]) -> Vec<Finding> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let write_bases: Vec<(String, bool)> = write
            .entries
            .iter()
            .filter_map(|e| match &e.target {
                ProtectedTarget::Path(p) => compile(p, None).map(|b| (b, e.recursive)),
                _ => None,
            })
            .collect();
        for (i, e) in self.entries.iter().enumerate() {
            let location = format!("read_protection.entries[{i}]");
            let Some(base) = compile(&e.path, None) else {
                out.push(Finding::new(
                    Severity::Error,
                    "invalid_read_protected_path",
                    location,
                    "the path must be absolute, with no wildcards".to_owned(),
                ));
                continue;
            };
            for rule in allow_rules {
                let Ok(expanded) = expand(rule.path_pattern.trim(), None) else {
                    continue;
                };
                let pattern = fold(&expanded);
                let prefix = literal_prefix(&pattern);
                let conflicts = Glob::new(&pattern).matches(&base)
                    || within(prefix, &base, true)
                    || is_ancestor(prefix, &base);
                if conflicts {
                    out.push(Finding::new(
                        Severity::Error,
                        "execution_allowed_in_read_protected_path",
                        location.clone(),
                        format!(
                            "allow rule `{}` reaches into a read-protected folder; files there can never run",
                            rule.id
                        ),
                    ));
                }
            }
            let paired = write_bases
                .iter()
                .any(|(w, recursive)| within(&base, w, *recursive));
            if !paired {
                out.push(Finding::new(
                    Severity::Warning,
                    "read_protection_without_write_protection",
                    location,
                    "a file moved out of a read-protected folder loses its protection; write-protect the same path".to_owned(),
                ));
            }
        }
        lint_trusted(
            &self.trusted_readers,
            "read_protection.trusted_readers",
            &mut out,
        );
        out
    }
}
