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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const POLICY: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
    const SET_A: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001";
    const SET_B: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0002";

    fn rid(n: u32) -> String {
        format!("01936b2e-{n:04x}-7b3d-9f21-0a1b2c3d4e61")
    }

    fn sha256(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn crit(field: &str, op: &str, values: &[&str]) -> Value {
        json!({"criterion": {"field": field, "operator": op, "values": values}})
    }

    fn rule_json(n: u32, tree: Value, action: &str, object_types: Option<&[&str]>) -> Value {
        let mut obj = json!({
            "id": rid(n),
            "name": format!("R{n}"),
            "match": tree,
            "action": {"type": action},
        });
        if let Some(types) = object_types {
            obj.as_object_mut()
                .unwrap()
                .insert("object_types".to_owned(), json!(types));
        }
        obj
    }

    fn doc_with_sets(sets: Vec<(&str, Vec<Value>)>) -> PolicyDocument {
        let ids: Vec<&str> = sets.iter().map(|(id, _)| *id).collect();
        let rule_sets: Vec<Value> = sets
            .into_iter()
            .map(|(id, rules)| {
                json!({
                    "id": id,
                    "name": format!("Set {id}"),
                    "kind": "allowlist",
                    "rules": rules,
                })
            })
            .collect();
        PolicyDocument::from_json(
            &json!({
                "schema_version": "1.0.0",
                "policy": {
                    "id": POLICY,
                    "name": "Guardrails Test",
                    "revision": 1,
                    "mode": "enforce",
                    "rule_sets": ids,
                },
                "rule_sets": rule_sets,
            })
            .to_string(),
        )
        .unwrap()
    }

    fn single_rule(tree: Value, action: &str, object_types: Option<&[&str]>) -> Rule {
        let doc = doc_with_sets(vec![(
            SET_A,
            vec![rule_json(1, tree, action, object_types)],
        )]);
        doc.rule_sets[0].rules[0].clone()
    }

    fn ids(findings: &[RuleGuardFinding]) -> Vec<RuleGuardId> {
        findings.iter().map(|f| f.id).collect()
    }

    #[test]
    fn guard_ids_have_expected_codes_and_default_severities() {
        let expected = [
            (
                RuleGuardId::UserWritablePath,
                "G001",
                RuleGuardSeverity::Block,
            ),
            (RuleGuardId::BroadPath, "G002", RuleGuardSeverity::Block),
            (
                RuleGuardId::ShellOrInterpreterParent,
                "G003",
                RuleGuardSeverity::Block,
            ),
            (RuleGuardId::NameOnly, "G004", RuleGuardSeverity::Block),
            (RuleGuardId::BarePublisher, "G005", RuleGuardSeverity::Hold),
            (
                RuleGuardId::RestrictedPublisher,
                "G005b",
                RuleGuardSeverity::Block,
            ),
            (RuleGuardId::WeakHash, "G009", RuleGuardSeverity::Block),
            (
                RuleGuardId::RevokedOrExpiredSigner,
                "G010",
                RuleGuardSeverity::Hold,
            ),
            (RuleGuardId::KernelPath, "G011", RuleGuardSeverity::Block),
        ];
        for (id, code, sev) in expected {
            assert_eq!(id.code(), code);
            assert_eq!(id.default_severity(), sev);
        }
    }

    #[test]
    fn blocked_parent_detection_handles_exact_stems_wildcards_and_benign() {
        let settings = RuleGuardSettings::default();
        let blocked = &settings.blocked_parents;
        assert!(is_blocked_parent("", blocked));
        assert!(is_blocked_parent("   ", blocked));
        assert!(is_blocked_parent("*", blocked));
        assert!(is_blocked_parent("*.exe", blocked));
        assert!(is_blocked_parent("???", blocked));
        assert!(is_blocked_parent("cmd.exe", blocked));
        assert!(is_blocked_parent(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE",
            blocked
        ));
        assert!(is_blocked_parent("/usr/bin/python3", blocked));
        assert!(is_blocked_parent("power*.exe", blocked));
        assert!(is_blocked_parent("pyth?n.exe", blocked));
        assert!(!is_blocked_parent(
            r"C:\Program Files\Acme\Updater\acme-update.exe",
            blocked
        ));
        assert!(!is_blocked_parent("acme-service.exe", blocked));
    }

    #[test]
    fn deny_rules_skip_identity_guardrails() {
        let rule = single_rule(crit("path.file_name", "equals", &["bad.exe"]), "deny", None);
        assert!(check_rule_static(&rule, &RuleGuardSettings::default()).is_empty());
    }

    #[test]
    fn weak_identity_and_weak_hash_guardrails_fire() {
        let settings = RuleGuardSettings::default();

        let name_only = single_rule(
            crit("path.file_name", "equals", &["app.exe"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&name_only, &settings)),
            vec![RuleGuardId::NameOnly]
        );

        let negated_only = single_rule(
            json!({"not": crit("hash.sha256", "equals", &[&sha256('a')])}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&negated_only, &settings)),
            vec![RuleGuardId::NameOnly]
        );

        let weak_hash = single_rule(
            crit("hash.sha1", "equals", &[&"a".repeat(40)]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&weak_hash, &settings)),
            vec![RuleGuardId::WeakHash]
        );
    }

    #[test]
    fn path_guardrails_cover_kernel_writable_broad_and_unc_shares() {
        let mut settings = RuleGuardSettings::default();
        settings
            .writable_dirs
            .push(r"C:\Opt\Shared\Drop".to_owned());
        settings
            .trusted_shares
            .push(r"\\fileserver\approved".to_owned());

        // Safe deep executable path produces no findings.
        let safe = single_rule(
            crit(
                "path.full",
                "equals",
                &[r"C:\Program Files\Acme\App\tool.exe"],
            ),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&safe, &settings).is_empty());

        // Path rule applying to drivers triggers G011.
        let kernel = single_rule(
            crit(
                "path.full",
                "equals",
                &[r"C:\Program Files\Acme\App\drv.sys"],
            ),
            "allow",
            None,
        );
        assert_eq!(
            ids(&check_rule_static(&kernel, &settings)),
            vec![RuleGuardId::KernelPath]
        );

        // Known writable directory triggers G001.
        let user_writable = single_rule(
            crit("path.full", "equals", &[r"C:\Users\alice\AppData\tool.exe"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&user_writable, &settings)),
            vec![RuleGuardId::UserWritablePath]
        );

        // Directory rule covering a configured writable subdir triggers G001 + G002 (shallow).
        let covers_writable = single_rule(
            crit("path.directory", "starts_with", &[r"C:\Opt\Shared"]),
            "allow",
            Some(&["executable"]),
        );
        let f = ids(&check_rule_static(&covers_writable, &settings));
        assert!(f.contains(&RuleGuardId::UserWritablePath));
        assert!(f.contains(&RuleGuardId::BroadPath));

        // Relative or regex paths fail literal_prefix and trigger G002.
        let relative = single_rule(
            crit("path.full", "equals", &[r"relative\tool.exe"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&relative, &settings)),
            vec![RuleGuardId::BroadPath]
        );

        let regex_path = single_rule(
            crit("path.full", "regex", &[r"^C:\\Program Files\\.*$"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&regex_path, &settings)),
            vec![RuleGuardId::BroadPath]
        );

        // Wildcard near root triggers G002.
        let shallow_wild = single_rule(
            crit("path.full", "wildcard", &[r"C:\Program Files\*"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&shallow_wild, &settings)),
            vec![RuleGuardId::BroadPath]
        );

        // Untrusted UNC share triggers G002; trusted UNC share at sufficient depth passes.
        let untrusted_unc = single_rule(
            crit(
                "path.full",
                "equals",
                &[r"\\untrusted\share\dept\app\tool.exe"],
            ),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&untrusted_unc, &settings)),
            vec![RuleGuardId::BroadPath]
        );

        let trusted_unc = single_rule(
            crit(
                "path.full",
                "equals",
                &[r"\\fileserver\approved\dept\app\tool.exe"],
            ),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&trusted_unc, &settings).is_empty());
    }

    #[test]
    fn publisher_guardrails_cover_bare_broad_restricted_product_and_revoked() {
        let mut settings = RuleGuardSettings::default();
        settings
            .broad_trust_publishers
            .insert("Trusted Corp".to_owned());
        settings
            .restricted_publishers
            .insert("Microsoft Corporation".to_owned());
        settings
            .revoked_publishers
            .insert("Compromised Ltd".to_owned());

        // Bare publisher -> G005 Hold.
        let bare = single_rule(
            crit("signer.publisher", "equals", &["Acme Corp"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&bare, &settings)),
            vec![RuleGuardId::BarePublisher]
        );

        // Broad-trust publisher -> clean.
        let broad = single_rule(
            crit("signer.publisher", "equals", &["trusted corp"]),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&broad, &settings).is_empty());

        // Restricted publisher without product -> G005b Block.
        let restricted = single_rule(
            crit("signer.publisher", "equals", &["Microsoft Corporation"]),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&restricted, &settings)),
            vec![RuleGuardId::RestrictedPublisher]
        );

        // Publisher + product in All -> clean.
        let with_product = single_rule(
            json!({"all": [
                crit("signer.publisher", "equals", &["Microsoft Corporation"]),
                crit("meta.product_name", "equals", &["Visual Studio"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&with_product, &settings).is_empty());

        // Publisher + Any where every branch constrains product -> clean.
        let any_product = single_rule(
            json!({"all": [
                crit("signer.publisher", "equals", &["Acme Corp"]),
                {"any": [
                    crit("meta.product_name", "equals", &["Widget"]),
                    crit("package.family_name", "equals", &["Acme.Widget_123"]),
                ]},
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&any_product, &settings).is_empty());

        // Installer-only rule with msi.product_code -> clean.
        let installer_product = single_rule(
            json!({"all": [
                crit("signer.publisher", "equals", &["Acme Corp"]),
                crit("msi.product_code", "equals", &["{11111111-2222-3333-4444-555555555555}"]),
            ]}),
            "allow",
            Some(&["installer"]),
        );
        assert!(check_rule_static(&installer_product, &settings).is_empty());

        // Negated product criterion does NOT satisfy requires_product.
        let negated_product = single_rule(
            json!({"all": [
                crit("signer.publisher", "equals", &["Acme Corp"]),
                {"not": crit("meta.product_name", "equals", &["Other"])},
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&negated_product, &settings)),
            vec![RuleGuardId::BarePublisher]
        );

        // Revoked publisher with product still triggers G010.
        let revoked = single_rule(
            json!({"all": [
                crit("signer.publisher", "equals", &["compromised ltd"]),
                crit("meta.product_name", "equals", &["Tool"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&revoked, &settings)),
            vec![RuleGuardId::RevokedOrExpiredSigner]
        );
    }

    #[test]
    fn ancestor_guardrails_cover_parent_grandparent_negation_wildcards_and_hashes() {
        let settings = RuleGuardSettings::default();
        let strong = crit("hash.sha256", "equals", &[&sha256('b')]);

        // Direct blocked parent file name -> G003.
        let blocked_parent = single_rule(
            json!({"all": [
                strong,
                crit("parent.file_name", "equals", &["powershell.exe"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        let findings = check_rule_static(&blocked_parent, &settings);
        assert_eq!(ids(&findings), vec![RuleGuardId::ShellOrInterpreterParent]);
        assert!(findings[0].message.contains("parent trust"));

        // Direct blocked grandparent path -> G003.
        let blocked_gp = single_rule(
            json!({"all": [
                strong,
                crit("grandparent.path", "equals", &[r"C:\Windows\System32\cmd.exe"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        let findings = check_rule_static(&blocked_gp, &settings);
        assert_eq!(ids(&findings), vec![RuleGuardId::ShellOrInterpreterParent]);
        assert!(findings[0].message.contains("grandparent trust"));

        // Double negation (`not(parent.file_name not_equals cmd.exe)`) is positive trust -> G003.
        let double_neg = single_rule(
            json!({"all": [
                strong,
                {"not": crit("parent.file_name", "not_equals", &["cmd.exe"])},
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&double_neg, &settings)),
            vec![RuleGuardId::ShellOrInterpreterParent]
        );

        // Wildcard in executable image of parent.path is unbounded -> G003.
        let unbounded_wild = single_rule(
            json!({"all": [
                strong,
                crit("parent.path", "wildcard", &[r"C:\Program Files\Acme\*.exe"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        let findings = check_rule_static(&unbounded_wild, &settings);
        assert_eq!(ids(&findings), vec![RuleGuardId::ShellOrInterpreterParent]);
        assert!(findings[0].message.contains("does not bound"));

        // starts_with on parent.path is also unbounded -> G003.
        let unbounded_sw = single_rule(
            json!({"all": [
                strong,
                crit("parent.path", "starts_with", &[r"C:\Program Files\Acme\"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&unbounded_sw, &settings)),
            vec![RuleGuardId::ShellOrInterpreterParent]
        );

        // Wildcard in directory only with bounded benign exe -> clean.
        let bounded_wild = single_rule(
            json!({"all": [
                strong,
                crit("parent.path", "wildcard", &[r"C:\Program Files\*\acme-launcher.exe"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&bounded_wild, &settings).is_empty());

        // Malformed parent SHA-256 -> G003.
        let bad_hash = single_rule(
            json!({"all": [
                strong,
                crit("parent.hash_sha256", "equals", &["not-a-sha256"]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert_eq!(
            ids(&check_rule_static(&bad_hash, &settings)),
            vec![RuleGuardId::ShellOrInterpreterParent]
        );

        // Valid exact grandparent SHA-256 -> clean.
        let good_gp_hash = single_rule(
            json!({"all": [
                strong,
                crit("grandparent.hash_sha256", "equals", &[&sha256('c')]),
            ]}),
            "allow",
            Some(&["executable"]),
        );
        assert!(check_rule_static(&good_gp_hash, &settings).is_empty());
    }

    #[test]
    fn lint_document_populates_rule_set_ids_and_sorts_deterministically() {
        let doc = doc_with_sets(vec![
            (
                SET_B,
                vec![rule_json(
                    2,
                    crit("hash.sha1", "equals", &[&"a".repeat(40)]),
                    "allow",
                    Some(&["executable"]),
                )],
            ),
            (
                SET_A,
                vec![rule_json(
                    1,
                    crit("path.file_name", "equals", &["x.exe"]),
                    "allow",
                    Some(&["executable"]),
                )],
            ),
        ]);
        let findings = lint_document(&doc, &RuleGuardSettings::default());
        assert_eq!(findings.len(), 2);
        assert_eq!(
            findings[0].rule_set_id.map(|id| id.to_string()),
            Some(SET_A.to_owned())
        );
        assert_eq!(findings[0].id, RuleGuardId::NameOnly);
        assert_eq!(
            findings[1].rule_set_id.map(|id| id.to_string()),
            Some(SET_B.to_owned())
        );
        assert_eq!(findings[1].id, RuleGuardId::WeakHash);
    }
}
