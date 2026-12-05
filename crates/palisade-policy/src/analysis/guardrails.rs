//! Shared rule-level safety guardrails (`G001`–`G011`) (#75).
//!
//! Runs the same structural rule checks in both server-side recommendation
//! review (`palisade-server::recommend::guard`) and the offline CLI linter
//! (`pal policy lint`), ensuring every rule origin (recommended, learned,
//! manually authored, or imported) is held to one single source of truth.

use std::collections::BTreeSet;

use palisade_core::path::{PathKind, normalize};
use serde::{Deserialize, Serialize};

use super::identity::{Guaranteed, weakest_identity};
use crate::model::{
    Criterion, Field, Match, ObjectType, Operator, PolicyDocument, Rule, RuleId, RuleSetId,
};

/// Default shells, script interpreters and generic launchers that `G003`
/// refuses as parent or grandparent trust criteria (lower case).
pub const DEFAULT_BLOCKED_PARENTS: &[&str] = &[
    "explorer.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "wsmprovhost.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "python.exe",
    "python3.exe",
    "pythonw.exe",
    "node.exe",
    "ruby.exe",
    "perl.exe",
    "bash.exe",
    "sh.exe",
    "wsl.exe",
    "java.exe",
    "javaw.exe",
    "msiexec.exe",
    "wmic.exe",
    "schtasks.exe",
    "svchost.exe",
    "winrm.exe",
    "ssh.exe",
    "mstsc.exe",
    "hh.exe",
    "forfiles.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

/// Folders users can write on a standard Windows install, below the system
/// root or a profile (lower case, without the drive letter). `G001` refuses a
/// path rule at or under any of them.
pub const KNOWN_WRITABLE: &[&str] = &[
    r"\users",
    r"\programdata",
    r"\windows\temp",
    r"\windows\tasks",
    r"\windows\tracing",
    r"\windows\registration\crmlog",
    r"\windows\system32\tasks",
    r"\windows\system32\spool\drivers\color",
    r"\windows\system32\spool\printers",
    r"\windows\system32\spool\servers",
    r"\windows\system32\com\dmp",
    r"\windows\system32\fxstmp",
    r"\windows\syswow64\tasks",
    r"\windows\syswow64\com\dmp",
    r"\windows\syswow64\fxstmp",
    r"\$recycle.bin",
    r"\temp",
    r"\tmp",
];

/// Severity of a rule-level guardrail finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleGuardSeverity {
    /// Advisory warning; does not block.
    Warn,
    /// Held for explicit review / second approval.
    Hold,
    /// Blocked; rule must not be applied.
    Block,
}

/// Stable identifier of a static rule-level guardrail (#75).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleGuardId {
    /// `G001`: path rule at or under a user-writable directory.
    UserWritablePath,
    /// `G002`: broad path near drive/share root or on an untrusted share.
    BroadPath,
    /// `G003`: parent or grandparent trust naming a shell, interpreter, or generic launcher.
    ShellOrInterpreterParent,
    /// `G004`: rule whose only identity is a file name or unsigned version-resource text.
    NameOnly,
    /// `G005`: bare publisher rule without a product constraint.
    BarePublisher,
    /// `G005b`: bare publisher rule for a restricted platform/OS publisher.
    RestrictedPublisher,
    /// `G009`: hash rule using SHA-1 or MD5 only.
    WeakHash,
    /// `G010`: publisher listed on the configured revoked/expired signer list.
    RevokedOrExpiredSigner,
    /// `G011`: path rule applying to kernel drivers.
    KernelPath,
}

impl RuleGuardId {
    /// Short stable guardrail code (`G001`, `G005b`, ...).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::UserWritablePath => "G001",
            Self::BroadPath => "G002",
            Self::ShellOrInterpreterParent => "G003",
            Self::NameOnly => "G004",
            Self::BarePublisher => "G005",
            Self::RestrictedPublisher => "G005b",
            Self::WeakHash => "G009",
            Self::RevokedOrExpiredSigner => "G010",
            Self::KernelPath => "G011",
        }
    }

    /// Default severity of this guardrail.
    #[must_use]
    pub const fn default_severity(self) -> RuleGuardSeverity {
        match self {
            Self::UserWritablePath
            | Self::BroadPath
            | Self::ShellOrInterpreterParent
            | Self::NameOnly
            | Self::RestrictedPublisher
            | Self::WeakHash
            | Self::KernelPath => RuleGuardSeverity::Block,
            Self::BarePublisher | Self::RevokedOrExpiredSigner => RuleGuardSeverity::Hold,
        }
    }
}

/// Configuration for static rule-level guardrail linting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleGuardSettings {
    /// Publishers allowed in bare publisher rules without a `G005` hold.
    pub broad_trust_publishers: BTreeSet<String>,
    /// Publishers blocked in bare publisher rules (`G005b`).
    pub restricted_publishers: BTreeSet<String>,
    /// Publishers flagged as revoked or expired (`G010`).
    pub revoked_publishers: BTreeSet<String>,
    /// Additional user-writable directories flagged by the host scanner (`G001`).
    pub writable_dirs: Vec<String>,
    /// Share roots explicitly vouched for by an administrator (`G002`).
    pub trusted_shares: Vec<String>,
    /// Blocked shells, script interpreters, and generic launchers (`G003`).
    pub blocked_parents: BTreeSet<String>,
}

impl Default for RuleGuardSettings {
    fn default() -> Self {
        Self {
            broad_trust_publishers: BTreeSet::new(),
            restricted_publishers: BTreeSet::new(),
            revoked_publishers: BTreeSet::new(),
            writable_dirs: Vec::new(),
            trusted_shares: Vec::new(),
            blocked_parents: DEFAULT_BLOCKED_PARENTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

/// One static guardrail finding for a single policy rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleGuardFinding {
    /// Stable guardrail identifier.
    pub id: RuleGuardId,
    /// Short code (`G001`, `G003`, ...).
    pub code: &'static str,
    /// Severity (`block`, `hold`, `warn`).
    pub severity: RuleGuardSeverity,
    /// Containing rule set identifier, when linted as part of a document.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_set_id: Option<RuleSetId>,
    /// Rule identifier.
    pub rule_id: RuleId,
    /// Human-readable explanation.
    pub message: String,
}

/// Whether `path_or_name` names (or wildcard-matches) a blocked shell,
/// script interpreter or generic launcher (`G003`).
#[must_use]
pub fn is_blocked_parent(path_or_name: &str, blocked: &BTreeSet<String>) -> bool {
    let trimmed = path_or_name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let last = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let name = crate::ops::fold(last, false);
    if matches!(name.as_str(), "*" | "*.*" | "*.EXE" | "**") {
        return true;
    }
    let stripped = name.trim_matches(['*', '?']);
    if stripped.is_empty() {
        return true;
    }
    let candidate_stem = stripped.strip_suffix(".EXE").unwrap_or(stripped);
    let wildcard = if name.contains(['*', '?']) {
        let Ok(pattern) = crate::scope::text::Wildcard::new(&name, false) else {
            return true;
        };
        Some(pattern)
    } else {
        None
    };
    blocked.iter().any(|entry| {
        let entry_name = crate::ops::fold(entry.trim(), false);
        let entry_stem = entry_name.strip_suffix(".EXE").unwrap_or(&entry_name);
        stripped == entry_name
            || candidate_stem == entry_stem
            || wildcard
                .as_ref()
                .is_some_and(|w| w.matches(entry_stem) || w.matches(&format!("{entry_stem}.exe")))
    })
}

/// Evaluates all static rule-level guardrails (`G001`–`G011`) on every rule in `doc`.
#[must_use]
pub fn lint_document(doc: &PolicyDocument, settings: &RuleGuardSettings) -> Vec<RuleGuardFinding> {
    let mut out = Vec::new();
    for set in &doc.rule_sets {
        for rule in &set.rules {
            for mut finding in check_rule_static(rule, settings) {
                finding.rule_set_id = Some(set.id);
                out.push(finding);
            }
        }
    }
    out.sort_by(|a, b| {
        (a.rule_set_id, a.rule_id, a.id, &a.message).cmp(&(
            b.rule_set_id,
            b.rule_id,
            b.id,
            &b.message,
        ))
    });
    out.dedup();
    out
}

/// Evaluates all static rule-level guardrails (`G001`–`G011`) on a single [`Rule`].
#[must_use]
pub fn check_rule_static(rule: &Rule, settings: &RuleGuardSettings) -> Vec<RuleGuardFinding> {
    let mut out = Vec::new();
    if !rule.action.kind().needs_identity() {
        return out;
    }
    let make = |id: RuleGuardId, message: String| RuleGuardFinding {
        id,
        code: id.code(),
        severity: id.default_severity(),
        rule_set_id: None,
        rule_id: rule.id,
        message,
    };

    let tree = &rule.match_;
    let weakest = weakest_identity(tree);
    let cs = collect_criteria(tree);

    match weakest {
        Guaranteed::None | Guaranteed::Weak => out.push(make(
            RuleGuardId::NameOnly,
            "the rule identifies files only by name or version-resource text".to_owned(),
        )),
        Guaranteed::WeakHash => out.push(make(
            RuleGuardId::WeakHash,
            "the rule identifies files only by SHA-1 or MD5".to_owned(),
        )),
        _ => {}
    }

    let applies_to_drivers =
        rule.object_types.is_empty() || rule.object_types.contains(&ObjectType::Driver);
    if weakest == Guaranteed::Path && applies_to_drivers {
        out.push(make(
            RuleGuardId::KernelPath,
            "a path rule that applies to drivers".to_owned(),
        ));
    }
    if weakest == Guaranteed::Path {
        for c in cs
            .iter()
            .filter(|c| matches!(c.field, Field::PathFull | Field::PathDirectory))
        {
            for v in &c.values {
                check_path_value(c.field, c.operator, v, settings, rule.id, &mut out);
            }
        }
    }
    if weakest == Guaranteed::Publisher {
        let has_product = requires_product(tree, rule.object_types == [ObjectType::Installer]);
        let publishers: Vec<&String> = cs
            .iter()
            .filter(|c| c.field == Field::SignerPublisher)
            .flat_map(|c| c.values.iter())
            .collect();
        if !has_product && !publishers.is_empty() {
            let restricted = publishers.iter().any(|p| {
                settings
                    .restricted_publishers
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(p))
            });
            let broad_ok = publishers.iter().all(|p| {
                settings
                    .broad_trust_publishers
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(p))
            });
            if restricted {
                out.push(make(
                    RuleGuardId::RestrictedPublisher,
                    "a publisher rule without a product for a restricted publisher".to_owned(),
                ));
            } else if !broad_ok {
                out.push(make(
                    RuleGuardId::BarePublisher,
                    "a publisher rule without a product".to_owned(),
                ));
            }
        }
    }

    check_ancestor_criteria(rule, settings, &mut out);

    let revoked = cs
        .iter()
        .filter(|c| c.field == Field::SignerPublisher)
        .flat_map(|c| c.values.iter())
        .any(|p| {
            settings
                .revoked_publishers
                .iter()
                .any(|r| r.eq_ignore_ascii_case(p))
        });
    if revoked {
        out.push(make(
            RuleGuardId::RevokedOrExpiredSigner,
            "the rule names a publisher on the configured revoked/expired list".to_owned(),
        ));
    }

    out.sort_by(|a, b| (a.id, &a.message).cmp(&(b.id, &b.message)));
    out.dedup();
    out
}

fn collect_criteria(tree: &Match) -> Vec<&Criterion> {
    let mut out = Vec::new();
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        match node {
            Match::Criterion(c) => out.push(c),
            Match::All(children) | Match::Any(children) => stack.extend(children.iter()),
            Match::Not(child) => stack.push(child),
            Match::Ref(_) => {}
        }
    }
    out
}

fn positive_trust(tree: &Match) -> impl Iterator<Item = &Criterion> {
    let mut pending = vec![(tree, false)];
    std::iter::from_fn(move || {
        while let Some((node, negated)) = pending.pop() {
            match node {
                Match::Criterion(c) if c.operator.is_positive() != negated => return Some(c),
                Match::Not(child) => pending.push((child, !negated)),
                Match::All(nodes) | Match::Any(nodes) => {
                    pending.extend(nodes.iter().map(|child| (child, negated)));
                }
                _ => {}
            }
        }
        None
    })
}

fn check_ancestor_criteria(
    rule: &Rule,
    settings: &RuleGuardSettings,
    out: &mut Vec<RuleGuardFinding>,
) {
    let make = |message: String| RuleGuardFinding {
        id: RuleGuardId::ShellOrInterpreterParent,
        code: RuleGuardId::ShellOrInterpreterParent.code(),
        severity: RuleGuardId::ShellOrInterpreterParent.default_severity(),
        rule_set_id: None,
        rule_id: rule.id,
        message,
    };
    for c in positive_trust(&rule.match_)
        .filter(|c| c.field.is_parent_context() || c.field.is_grandparent_context())
    {
        if matches!(
            c.field,
            Field::ParentPath
                | Field::ParentFileName
                | Field::GrandparentPath
                | Field::GrandparentFileName
        ) {
            for v in &c.values {
                let who = if c.field.is_grandparent_context() {
                    "grandparent"
                } else {
                    "parent"
                };
                let path = matches!(c.field, Field::ParentPath | Field::GrandparentPath);
                let image = v.rsplit(['\\', '/']).next().unwrap_or(v);
                let bounded = match c.operator.positive() {
                    Operator::Equals => true,
                    Operator::Wildcard => !path || !image.contains(['*', '?']),
                    _ => false,
                };
                if !bounded {
                    out.push(make(format!(
                        "{who} trust `{v}` does not bound the executable name for the blocked-parent check"
                    )));
                } else if is_blocked_parent(v, &settings.blocked_parents) {
                    out.push(make(format!(
                        "{who} trust `{v}` names a shell, interpreter or generic launcher"
                    )));
                }
            }
        } else if matches!(
            c.field,
            Field::ParentHashSha256 | Field::GrandparentHashSha256
        ) && (c.operator.positive() != Operator::Equals
            || c.values
                .iter()
                .any(|v| v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit())))
        {
            out.push(make(
                "parent or grandparent hash trust requires an exact SHA-256".to_owned(),
            ));
        }
    }
}

fn requires_product(tree: &Match, installer_only: bool) -> bool {
    match tree {
        Match::Criterion(c) => {
            (matches!(c.field, Field::MetaProductName | Field::PackageFamilyName)
                || (installer_only && c.field == Field::MsiProductCode))
                && c.operator == Operator::Equals
                && !c.values.is_empty()
        }
        Match::All(children) => children.iter().any(|m| requires_product(m, installer_only)),
        Match::Any(children) => {
            !children.is_empty() && children.iter().all(|m| requires_product(m, installer_only))
        }
        Match::Not(_) | Match::Ref(_) => false,
    }
}

fn literal_prefix(value: &str, operator: Operator) -> Option<(PathKind, String, String, usize)> {
    let literal = match operator {
        Operator::Wildcard => value.split(['*', '?']).next().unwrap_or_default(),
        Operator::Regex => "",
        _ => value,
    };
    let n = normalize(literal);
    if !matches!(n.kind(), PathKind::Drive | PathKind::Unc) {
        return None;
    }
    let full = n.as_str().to_lowercase();
    let below = full
        .get(n.root().len()..)
        .unwrap_or_default()
        .trim_start_matches('\\');
    let depth = below.split('\\').filter(|c| !c.is_empty()).count();
    let rest = format!("\\{below}");
    Some((n.kind(), full, rest, depth))
}

fn under(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('\\');
    path == dir || path.starts_with(&format!(r"{dir}\"))
}

fn check_path_value(
    field: Field,
    operator: Operator,
    value: &str,
    settings: &RuleGuardSettings,
    rule_id: RuleId,
    out: &mut Vec<RuleGuardFinding>,
) {
    let make = |id: RuleGuardId, message: String| RuleGuardFinding {
        id,
        code: id.code(),
        severity: id.default_severity(),
        rule_set_id: None,
        rule_id,
        message,
    };
    let Some((kind, full, rest, depth)) = literal_prefix(value, operator) else {
        out.push(make(
            RuleGuardId::BroadPath,
            format!("the path {value} is not a full drive or share path"),
        ));
        return;
    };
    let exact_file = field == Field::PathFull && operator == Operator::Equals;
    if depth == 0 || (!exact_file && depth <= 2) {
        out.push(make(
            RuleGuardId::BroadPath,
            format!("the path {value} matches near the root"),
        ));
    }
    if kind == PathKind::Unc {
        let trusted = settings
            .trusted_shares
            .iter()
            .any(|s| under(&full, &s.to_lowercase()));
        if !trusted {
            out.push(make(
                RuleGuardId::BroadPath,
                format!("the path {value} is on a share no administrator vouched for"),
            ));
        }
    }
    let writable = KNOWN_WRITABLE.iter().any(|w| under(&rest, w))
        || settings.writable_dirs.iter().any(|d| {
            let d = normalize(d).as_str().to_lowercase();
            under(&full, &d) || (!exact_file && under(&d, &full))
        });
    if writable {
        out.push(make(
            RuleGuardId::UserWritablePath,
            format!("users can write at or under {value}"),
        ));
    }
}
