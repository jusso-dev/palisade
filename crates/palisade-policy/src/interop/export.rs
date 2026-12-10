//! Flattened CSV export of a policy document's rules (#194).
//!
//! One row per rule: policy, rule set, rule ID, name, kind, action,
//! enabled, object types, a one-line match summary and the governance
//! fields. Values are quoted per RFC 4180, and a value that a spreadsheet
//! would read as a formula is prefixed with `'`. The export is for review
//! and reporting; the lossless form of a document is its YAML
//! ([`crate::dsl::to_string`]).

use crate::model::{Match, PolicyDocument, Rule};

/// The CSV header.
pub const CSV_HEADER: &[&str] = &[
    "policy",
    "rule_set",
    "rule_set_kind",
    "rule_id",
    "name",
    "action",
    "enabled",
    "object_types",
    "match",
    "owner",
    "ticket",
    "review_by",
    "expires",
    "source",
    "tags",
];

/// Quotes one CSV value.
#[must_use]
pub fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// A one-line summary of a match tree.
#[must_use]
pub fn match_summary(m: &Match) -> String {
    match m {
        Match::All(c) if c.is_empty() => "everything".to_owned(),
        Match::All(c) => join(c, " AND "),
        Match::Any(c) => join(c, " OR "),
        Match::Not(c) => format!("NOT ({})", match_summary(c)),
        Match::Criterion(c) => {
            let field = serde_json::to_value(c.field)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            let op = serde_json::to_value(c.operator)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default();
            if c.values.is_empty() {
                format!("{field} {op}")
            } else {
                format!("{field} {op} {}", c.values.join("|"))
            }
        }
        Match::Ref(r) => format!("ref {}", r.id),
    }
}

fn join(children: &[Match], sep: &str) -> String {
    let parts: Vec<String> = children
        .iter()
        .map(|c| match c {
            Match::Criterion(_) | Match::Not(_) => match_summary(c),
            _ => format!("({})", match_summary(c)),
        })
        .collect();
    parts.join(sep)
}

fn kind_name<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn row(doc: &PolicyDocument, set_name: &str, set_kind: &str, r: &Rule) -> Vec<String> {
    let m = &r.metadata;
    vec![
        doc.policy.name.clone(),
        set_name.to_owned(),
        set_kind.to_owned(),
        r.id.to_string(),
        r.name.clone(),
        r.action.kind().as_str().to_owned(),
        r.enabled.to_string(),
        r.object_types
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("|"),
        match_summary(&r.match_),
        m.owner.clone().unwrap_or_default(),
        m.ticket_ref.clone().unwrap_or_default(),
        m.review_by.map(|d| d.to_string()).unwrap_or_default(),
        r.expires_at
            .and_then(|t| serde_json::to_value(t).ok())
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default(),
        m.source.map(|s| kind_name(&s)).unwrap_or_default(),
        m.tags.join("|"),
    ]
}

/// Writes every rule of `doc` as CSV, in the policy's rule set order and
/// then any rule set it does not reference.
#[must_use]
pub fn rules_csv(doc: &PolicyDocument) -> String {
    let mut out = CSV_HEADER.join(",");
    out.push_str("\r\n");
    let mut order: Vec<&crate::model::RuleSet> = doc
        .policy
        .rule_sets
        .iter()
        .filter_map(|id| doc.rule_sets.iter().find(|s| s.id == *id))
        .collect();
    for s in &doc.rule_sets {
        if !doc.policy.rule_sets.contains(&s.id) {
            order.push(s);
        }
    }
    for set in order {
        let kind = kind_name(&set.kind);
        for r in &set.rules {
            let cells: Vec<String> = row(doc, &set.name, &kind, r)
                .iter()
                .map(|c| csv_cell(c))
                .collect();
            out.push_str(&cells.join(","));
            out.push_str("\r\n");
        }
    }
    out
}
