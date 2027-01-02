//! Correctness lint pass (`PAL1001`–`PAL1011`) with hash, path-trie, and signer
//! indexing for sub-2-second analysis of 50,000-rule bundles (#191).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use palisade_core::ObjectType;
use regex_syntax::hir::{Hir, HirKind};

use crate::analysis::subsume::covers;
use crate::model::{
    Action, Criterion, FieldClass, Match, Mode, Operator, PolicyDocument, PrecedenceModel,
    PriorityDirection, Rule, RuleId, RuleSet, RuleSetId, TbsPosition,
};
use crate::ops::{Version, normalize_hex};
use crate::precedence::Verdict;
use crate::scope::DeviceRef;

use super::registry::LintSeverity;
use super::{LintCheck, LintEnv, RawDiagnostic};

/// Maximum peer candidates compared per index bucket so pathological duplicate
/// buckets cannot degrade to quadratic runtime on 50k-rule bundles.
const MAX_BUCKET_PEERS: usize = 64;

/// Compact bucket that avoids a heap `Vec` allocation for the overwhelmingly
/// common single-rule key case in 50k-rule indexes.
enum IndexBucket {
    One(usize),
    Many(Vec<usize>),
}

impl IndexBucket {
    fn insert(map: &mut HashMap<String, Self>, key: String, idx: usize, cap: Option<usize>) {
        match map.entry(key) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(Self::One(idx));
            }
            std::collections::hash_map::Entry::Occupied(mut o) => match o.get_mut() {
                Self::One(first) => {
                    let first = *first;
                    if cap.is_none_or(|limit| limit > 1) {
                        *o.get_mut() = Self::Many(vec![first, idx]);
                    }
                }
                Self::Many(list) => {
                    if cap.is_none_or(|limit| list.len() < limit) {
                        list.push(idx);
                    }
                }
            },
        }
    }

    fn extend_peers(&self, self_idx: usize, out: &mut Vec<usize>) {
        match self {
            Self::One(only) => {
                if *only != self_idx {
                    out.push(*only);
                }
            }
            Self::Many(list) => out.extend_from_slice(list),
        }
    }
}

/// Correctness pass implementing `PAL1001`–`PAL1011`.
pub struct CorrectnessPass;

impl LintCheck for CorrectnessPass {
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
        check_structure_and_refs(env, out);
        check_single_rule_defects(env, out);
        check_indexed_conflicts(env, out);
    }
}

/// A flattened active rule entry with document coordinates.
#[derive(Clone, Copy)]
struct RuleEntry<'a> {
    doc_pos: usize,
    set_idx: usize,
    rule_idx: usize,
    set: &'a RuleSet,
    rule: &'a Rule,
    verdict: Option<Verdict>,
}

fn lowered_trimmed_cow(s: &str) -> Cow<'_, str> {
    let trimmed = s.trim();
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn normalized_hash_cow(v: &str) -> Cow<'_, str> {
    let digits = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    if !digits.is_empty()
        && digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Cow::Borrowed(digits);
    }
    Cow::Owned(normalize_hex(v).unwrap_or_else(|| v.to_ascii_lowercase()))
}

/// Checks `PAL1005` (unresolved refs), `PAL1006` (empty groups), `PAL1010`
/// (duplicate IDs/names), and `PAL1011` (conflicting mode).
fn check_structure_and_refs(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let doc = env.doc;
    let defined_sets: HashMap<RuleSetId, (usize, &RuleSet)> = doc
        .rule_sets
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id, (i, s)))
        .collect();

    if doc.policy.rule_sets.is_empty() {
        out.push(
            RawDiagnostic::new("PAL1006", "policy assigns no rule sets")
                .at_pointer("/policy/rule_sets"),
        );
    }

    for (pos, set_id) in doc.policy.rule_sets.iter().enumerate() {
        match defined_sets.get(set_id) {
            None => {
                out.push(
                    RawDiagnostic::new(
                        "PAL1005",
                        format!("policy references missing rule set `{set_id}`"),
                    )
                    .at_pointer(format!("/policy/rule_sets/{pos}")),
                );
            }
            Some(&(set_idx, set)) if set.rules.is_empty() => {
                out.push(
                    RawDiagnostic::new(
                        "PAL1006",
                        format!("rule set `{}` ({}) contains no rules", set.name, set.id),
                    )
                    .on_rule_set(set.id, set_idx),
                );
            }
            Some(_) => {}
        }
    }

    // PAL1011: supplemental or overlay trying to override base-controlled mode.
    if let Some(fleet) = env.fleet()
        && fleet.is_supplemental
        && fleet.base_controls_mode
        && doc.policy.mode != Mode::Enforce
    {
        out.push(
            RawDiagnostic::new(
                "PAL1011",
                format!(
                    "supplemental policy sets mode `{:?}` where base policy controls enforcement mode",
                    doc.policy.mode
                ),
            )
            .at_pointer("/policy/mode"),
        );
    }

    let total_rules: usize = doc.rule_sets.iter().map(|s| s.rules.len()).sum();
    let mut seen_rule_ids: HashMap<RuleId, (RuleSetId, usize)> =
        HashMap::with_capacity(total_rules);
    for (set_idx, set) in doc.rule_sets.iter().enumerate() {
        if set.mode_override.is_some()
            && (set.mandatory
                || env
                    .fleet()
                    .is_some_and(|f| f.is_supplemental && f.base_controls_mode))
        {
            out.push(
                RawDiagnostic::new(
                    "PAL1011",
                    format!(
                        "rule set `{}` declares a mode override conflicting with base/mandatory control",
                        set.name
                    ),
                )
                .on_rule_set(set.id, set_idx),
            );
        }

        let mut seen_names: HashSet<Cow<'_, str>> = HashSet::with_capacity(set.rules.len());
        for (rule_idx, rule) in set.rules.iter().enumerate() {
            if let Some(&(first_set, _)) = seen_rule_ids.get(&rule.id) {
                out.push(
                    RawDiagnostic::new(
                        "PAL1010",
                        format!(
                            "duplicate rule ID `{}` (previously defined in rule set `{first_set}`)",
                            rule.id
                        ),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            } else {
                seen_rule_ids.insert(rule.id, (set.id, rule_idx));
            }

            let lowered_name = lowered_trimmed_cow(&rule.name);
            if !seen_names.insert(lowered_name) {
                out.push(
                    RawDiagnostic::new(
                        "PAL1010",
                        format!(
                            "duplicate rule name `{}` within rule set `{}`",
                            rule.name, set.name
                        ),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            }

            // PAL1005: unresolved library refs, action template/profile refs, and computer groups.
            check_rule_refs(env, set, set_idx, rule, rule_idx, out);
        }
    }

    // PAL1005 on policy-level scope computer groups.
    if let Some(scope) = &doc.policy.scope
        && let Some(fleet) = env.fleet()
        && !fleet.known_computer_groups.is_empty()
    {
        check_scope_device_groups(
            scope,
            &fleet.known_computer_groups,
            "/policy/scope",
            None,
            out,
        );
    }
}

fn check_rule_refs(
    env: &LintEnv<'_>,
    set: &RuleSet,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    if contains_library_ref(&rule.match_) {
        out.push(
            RawDiagnostic::new(
                "PAL1005",
                format!(
                    "rule `{}` contains an unresolved library match reference",
                    rule.name
                ),
            )
            .on_rule(set.id, rule.id, set_idx, rule_idx),
        );
    }

    if let Some(fleet) = env.fleet() {
        if !fleet.known_templates.is_empty() {
            let referenced_id = match &rule.action {
                Action::Deny(opts) => opts
                    .request_template
                    .map(|r| ("request template", r.to_string())),
                Action::AllowContained(d) => {
                    Some(("containment profile", d.profile_id.to_string()))
                }
                Action::AllowElevated(d) => Some(("token profile", d.token_profile.to_string())),
                _ => None,
            };
            if let Some((kind, ref_id)) = referenced_id
                && !fleet.known_templates.contains(&ref_id)
            {
                out.push(
                    RawDiagnostic::new(
                        "PAL1005",
                        format!("rule `{}` references unknown {kind} `{ref_id}`", rule.name),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            }
        }
        if !fleet.known_computer_groups.is_empty()
            && let Some(scope) = rule.scope.as_deref()
        {
            check_scope_device_groups(
                scope,
                &fleet.known_computer_groups,
                &format!("/rule_sets/{set_idx}/rules/{rule_idx}/scope"),
                Some((set.id, rule.id, set_idx, rule_idx)),
                out,
            );
        }
    }
}

fn check_scope_device_groups(
    scope: &crate::scope::Scope,
    known_groups: &std::collections::BTreeSet<String>,
    pointer: &str,
    rule_loc: Option<(RuleSetId, RuleId, usize, usize)>,
    out: &mut Vec<RawDiagnostic>,
) {
    let Some(devices) = &scope.devices else {
        return;
    };
    for dev in devices.include.iter().chain(devices.exclude.iter()) {
        if let DeviceRef::DirectoryComputerGroup(group) = dev
            && !known_groups.contains(group)
        {
            let diag = RawDiagnostic::new(
                "PAL1005",
                format!("scope references unknown computer group `{group}`"),
            );
            let diag = match rule_loc {
                Some((sid, rid, si, ri)) => diag.on_rule(sid, rid, si, ri),
                None => diag.at_pointer(pointer),
            };
            out.push(diag);
        }
    }
}

/// Checks `PAL1007` (version range), `PAL1008` (invalid/catastrophic regex),
/// `PAL1009` (expired rules), and `PAL1004` (unreachable after catch-all).
fn check_single_rule_defects(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let doc = env.doc;
    for (set_idx, set) in doc.rule_sets.iter().enumerate() {
        let mut catch_all_seen: Option<RuleId> = None;

        for (rule_idx, rule) in set.rules.iter().enumerate() {
            // PAL1009: expired rule still present.
            if let Some(exp) = rule.expires_at
                && exp <= env.ctx.now
            {
                out.push(
                    RawDiagnostic::new(
                        "PAL1009",
                        format!(
                            "rule `{}` expired at {exp} (current time {})",
                            rule.name, env.ctx.now
                        ),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            }

            // PAL1004: unreachable rule after a match-everything catch-all.
            if rule.enabled {
                if let Some(ca_id) = catch_all_seen {
                    out.push(
                        RawDiagnostic::new(
                            "PAL1004",
                            format!(
                                "rule `{}` appears after catch-all rule `{ca_id}` and is unreachable",
                                rule.name
                            ),
                        )
                        .on_rule(set.id, rule.id, set_idx, rule_idx)
                        .with_related(ca_id),
                    );
                } else if is_match_everything(rule) && rule.scope.is_none() {
                    catch_all_seen = Some(rule.id);
                }
            }

            // Walk criteria for PAL1007 and PAL1008.
            for_each_criterion(&rule.match_, &mut |crit| {
                if matches!(crit.field.class(), FieldClass::Version) {
                    check_version_criterion(crit, set.id, rule, set_idx, rule_idx, out);
                }
                if matches!(crit.operator, Operator::Regex | Operator::NotRegex) {
                    check_regex_criterion(crit, set.id, rule, set_idx, rule_idx, out);
                }
            });
        }
    }
}

fn check_version_criterion(
    crit: &Criterion,
    set_id: RuleSetId,
    rule: &Rule,
    set_idx: usize,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    let mut parsed = Vec::with_capacity(crit.values.len());
    for val in &crit.values {
        match Version::parse_strict(val) {
            Some(v) => parsed.push(v),
            None => {
                out.push(
                    RawDiagnostic::new(
                        "PAL1007",
                        format!("rule `{}` has malformed version string `{val}`", rule.name),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx),
                );
            }
        }
    }
    if crit.operator == Operator::VersionBetween && parsed.len() == 2 && parsed[0] > parsed[1] {
        out.push(
            RawDiagnostic::new(
                "PAL1007",
                format!(
                    "rule `{}` has inverted version range `{}` > `{}`",
                    rule.name, crit.values[0], crit.values[1]
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }
}

fn check_regex_criterion(
    crit: &Criterion,
    set_id: RuleSetId,
    rule: &Rule,
    set_idx: usize,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    for pattern in &crit.values {
        match regex_syntax::Parser::new().parse(pattern) {
            Err(err) => {
                out.push(
                    RawDiagnostic::new(
                        "PAL1008",
                        format!("rule `{}` has invalid regex `{pattern}`: {err}", rule.name),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx),
                );
            }
            Ok(hir) => {
                if has_nested_quantifier(&hir, false) {
                    out.push(
                        RawDiagnostic::new(
                            "PAL1008",
                            format!(
                                "rule `{}` regex `{pattern}` has nested quantifiers prone to catastrophic backtracking",
                                rule.name
                            ),
                        )
                        .on_rule(set_id, rule.id, set_idx, rule_idx),
                    );
                }
            }
        }
    }
}

/// Detects nested unbounded or repeated quantifiers in a parsed regex HIR.
fn has_nested_quantifier(hir: &Hir, inside_rep: bool) -> bool {
    match hir.kind() {
        HirKind::Repetition(rep) => {
            let variable = rep.max.is_none() || rep.max.is_some_and(|m| m > 1);
            if inside_rep && variable {
                return true;
            }
            has_nested_quantifier(&rep.sub, inside_rep || variable)
        }
        HirKind::Capture(cap) => has_nested_quantifier(&cap.sub, inside_rep),
        HirKind::Concat(subs) | HirKind::Alternation(subs) => subs
            .iter()
            .any(|sub| has_nested_quantifier(sub, inside_rep)),
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) | HirKind::Look(_) => false,
    }
}

/// Indexed conflict checks (`PAL1001` duplicates, `PAL1002` contradictions,
/// `PAL1003` shadowing) designed to stay near-linear on 50,000-rule bundles.
fn check_indexed_conflicts(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let doc = env.doc;
    let total_rules: usize = doc.rule_sets.iter().map(|s| s.rules.len()).sum();
    let mut entries: Vec<RuleEntry<'_>> = Vec::with_capacity(total_rules);

    for (set_idx, set) in doc.rule_sets.iter().enumerate() {
        for (rule_idx, rule) in set.rules.iter().enumerate() {
            if !rule.enabled || rule.expires_at.is_some_and(|exp| exp <= env.ctx.now) {
                continue;
            }
            let verdict = Verdict::of(&rule.action).filter(|_| !rule.attribute);
            entries.push(RuleEntry {
                doc_pos: entries.len(),
                set_idx,
                rule_idx,
                set,
                rule,
                verdict,
            });
        }
    }

    // 1. Exact canonical key index -> O(n) PAL1001 (duplicate) & PAL1002 (contradiction).
    let mut exact_buckets: HashMap<String, IndexBucket> = HashMap::with_capacity(entries.len());
    // 2. Hash, Path-Trie, and Signer indexes -> fast PAL1003 (subsumption shadowing).
    let mut hash_index: HashMap<String, IndexBucket> = HashMap::with_capacity(entries.len());
    let mut signer_index: HashMap<String, IndexBucket> = HashMap::new();
    let mut path_trie = PathTrie::default();

    for (idx, e) in entries.iter().enumerate() {
        let key = canonical_match_key(e.rule);
        IndexBucket::insert(&mut exact_buckets, key, idx, None);

        if e.verdict.is_some() && !e.rule.catch_all {
            index_rule_for_subsumption(
                idx,
                e.rule,
                &mut hash_index,
                &mut signer_index,
                &mut path_trie,
            );
        }
    }

    let mut reported_exact_pairs: HashSet<(usize, usize)> = HashSet::new();

    for bucket in exact_buckets.values() {
        let IndexBucket::Many(bucket) = bucket else {
            continue;
        };
        // Group indices within each match bucket by `(scope, object_types)` so
        // duplicates and contradictions among later rules are never hidden when
        // `bucket[0]` has a different scope or object-type filter.
        // The index keeps this linear when every rule has its own scope.
        let mut sub_buckets: Vec<Vec<usize>> = Vec::new();
        let mut group_of: HashMap<(Option<String>, &[ObjectType]), usize> = HashMap::new();
        for &idx in bucket {
            let rule = entries[idx].rule;
            let scope = rule
                .scope
                .as_ref()
                .map(|s| serde_json::to_string(s).unwrap_or_default());
            let group = *group_of
                .entry((scope, rule.object_types.as_slice()))
                .or_insert_with(|| {
                    sub_buckets.push(Vec::new());
                    sub_buckets.len() - 1
                });
            sub_buckets[group].push(idx);
        }
        for group in sub_buckets {
            if group.len() < 2 {
                continue;
            }
            let first_idx = group[0];
            let first = entries[first_idx];

            for &other_idx in group.iter().skip(1) {
                let other = entries[other_idx];
                reported_exact_pairs.insert((first_idx, other_idx));
                reported_exact_pairs.insert((other_idx, first_idx));

                if first.rule.action == other.rule.action {
                    out.push(
                        RawDiagnostic::new(
                            "PAL1001",
                            format!(
                                "rule `{}` duplicates rule `{}` ({}) with identical match and action",
                                other.rule.name, first.rule.name, first.rule.id
                            ),
                        )
                        .on_rule(other.set.id, other.rule.id, other.set_idx, other.rule_idx)
                        .with_related(first.rule.id),
                    );
                } else if is_opposite_verdict(first.verdict, other.verdict) {
                    let winner_note = match doc.policy.precedence_model {
                        PrecedenceModel::FirstMatch => {
                            let winner = if rule_rank(first, doc) <= rule_rank(other, doc) {
                                first.rule.id
                            } else {
                                other.rule.id
                            };
                            format!(" (under first_match, rule `{winner}` wins)")
                        }
                        model => format!(" (resolved by `{model:?}` precedence)"),
                    };
                    out.push(
                        RawDiagnostic::new(
                            "PAL1002",
                            format!(
                                "rule `{}` contradicts rule `{}` ({}) on identical match criteria{winner_note}",
                                other.rule.name, first.rule.name, first.rule.id
                            ),
                        )
                        .on_rule(other.set.id, other.rule.id, other.set_idx, other.rule_idx)
                        .with_related(first.rule.id),
                    );
                }
            }
        }
    }

    // 3. Subsumption shadowing (PAL1003) via indexed candidate retrieval.
    let mut candidates: Vec<usize> = Vec::new();
    for (idx, e) in entries.iter().enumerate() {
        if e.verdict.is_none() || e.rule.catch_all {
            continue;
        }
        candidates.clear();
        collect_candidates(
            idx,
            e.rule,
            &hash_index,
            &signer_index,
            &path_trie,
            &mut candidates,
        );
        if candidates.is_empty() {
            continue;
        }
        if candidates.len() > 1 {
            candidates.sort_unstable();
            candidates.dedup();
        }

        for &peer_idx in &candidates {
            if peer_idx == idx || reported_exact_pairs.contains(&(peer_idx, idx)) {
                continue;
            }
            let peer = entries[peer_idx];
            if !outranks(peer, *e, doc) {
                continue;
            }
            if !scope_and_types_cover(peer.rule, e.rule) {
                continue;
            }
            if rule_subsumes(peer.rule, e.rule) {
                out.push(
                    RawDiagnostic::new(
                        "PAL1003",
                        format!(
                            "rule `{}` is shadowed by covering rule `{}` ({})",
                            e.rule.name, peer.rule.name, peer.rule.id
                        ),
                    )
                    .on_rule(e.set.id, e.rule.id, e.set_idx, e.rule_idx)
                    .with_related(peer.rule.id),
                );
                break;
            }
            if possibly_overlaps_same_verdict(peer, *e) {
                out.push(
                    RawDiagnostic::new(
                        "PAL1003",
                        format!(
                            "rule `{}` is possibly shadowed by broader rule `{}` ({})",
                            e.rule.name, peer.rule.name, peer.rule.id
                        ),
                    )
                    .on_rule(e.set.id, e.rule.id, e.set_idx, e.rule_idx)
                    .with_related(peer.rule.id)
                    .with_severity_override(LintSeverity::Info),
                );
                break;
            }
        }
    }
}

/// Inserts a rule into hash, signer, and path-trie indexes.
fn index_rule_for_subsumption(
    idx: usize,
    rule: &Rule,
    hash_index: &mut HashMap<String, IndexBucket>,
    signer_index: &mut HashMap<String, IndexBucket>,
    path_trie: &mut PathTrie,
) {
    for_each_criterion(&rule.match_, &mut |crit| {
        if !crit.operator.is_positive() {
            return;
        }
        match crit.field.class() {
            FieldClass::Hash { .. } => {
                for v in &crit.values {
                    let norm = normalized_hash_cow(v).into_owned();
                    IndexBucket::insert(hash_index, norm, idx, Some(MAX_BUCKET_PEERS));
                }
            }
            FieldClass::Path => {
                for v in &crit.values {
                    path_trie.insert(v, idx);
                }
            }
            _ if crit.field.is_signer() => {
                for v in &crit.values {
                    let key = format!("s:{}", lowered_trimmed_cow(v));
                    IndexBucket::insert(signer_index, key, idx, Some(MAX_BUCKET_PEERS));
                }
            }
            _ => {}
        }
    });
}

/// Retrieves potential covering peer rules from the hash, signer, and path-trie indexes.
fn collect_candidates(
    self_idx: usize,
    rule: &Rule,
    hash_index: &HashMap<String, IndexBucket>,
    signer_index: &HashMap<String, IndexBucket>,
    path_trie: &PathTrie,
    out: &mut Vec<usize>,
) {
    for_each_criterion(&rule.match_, &mut |crit| {
        if !crit.operator.is_positive() {
            return;
        }
        match crit.field.class() {
            FieldClass::Hash { .. } => {
                for v in &crit.values {
                    let norm = normalized_hash_cow(v);
                    if let Some(bucket) = hash_index.get(norm.as_ref()) {
                        bucket.extend_peers(self_idx, out);
                    }
                }
            }
            FieldClass::Path => {
                for v in &crit.values {
                    path_trie.query_covering(v, out);
                }
            }
            _ if crit.field.is_signer() => {
                for v in &crit.values {
                    let key = format!("s:{}", lowered_trimmed_cow(v));
                    if let Some(bucket) = signer_index.get(&key) {
                        bucket.extend_peers(self_idx, out);
                    }
                }
            }
            _ => {}
        }
    });
}

/// Segment-based trie for fast O(depth) path prefix and wildcard lookup.
#[derive(Default)]
struct PathTrie {
    children: HashMap<String, PathTrie>,
    wildcard_rules: Vec<usize>,
    exact_rules: Vec<usize>,
}

impl PathTrie {
    fn insert(&mut self, pattern: &str, rule_idx: usize) {
        let norm = normalize_path_pattern(pattern);
        let mut node = self;
        for seg in norm.split('\\').filter(|s| !s.is_empty()) {
            if seg.contains('*') || seg.contains('?') {
                if node.wildcard_rules.len() < MAX_BUCKET_PEERS {
                    node.wildcard_rules.push(rule_idx);
                }
                return;
            }
            node = node.children.entry(seg.to_owned()).or_default();
        }
        if node.exact_rules.len() < MAX_BUCKET_PEERS {
            node.exact_rules.push(rule_idx);
        }
    }

    fn query_covering(&self, path: &str, out: &mut Vec<usize>) {
        let norm = normalize_path_pattern(path);
        let mut node = self;
        out.extend_from_slice(&node.wildcard_rules);
        for seg in norm.split('\\').filter(|s| !s.is_empty()) {
            out.extend_from_slice(&node.exact_rules);
            let Some(next) = node.children.get(seg) else {
                return;
            };
            node = next;
            out.extend_from_slice(&node.wildcard_rules);
        }
        out.extend_from_slice(&node.exact_rules);
    }
}

fn normalize_path_pattern(raw: &str) -> String {
    raw.trim().replace('/', "\\").to_ascii_lowercase()
}

/// Checks whether rule `a` provably subsumes rule `b` (matches everything `b` matches).
pub(crate) fn rule_subsumes(a: &Rule, b: &Rule) -> bool {
    if covers(&a.match_, &b.match_) {
        return true;
    }
    // Check path glob/prefix containment and signer-level containment across required criteria.
    let req_a = required_positive_criteria(&a.match_);
    let req_b = required_positive_criteria(&b.match_);
    if req_a.is_empty() || req_b.is_empty() {
        return false;
    }
    // Every required criterion of `a` must be implied by some required criterion of `b`.
    req_a.iter().all(|ca| {
        req_b.iter().any(|cb| {
            crate::analysis::subsume::criterion_covers(ca, cb)
                || path_criterion_subsumes(ca, cb)
                || signer_criterion_subsumes(ca, cb)
        })
    })
}

fn path_criterion_subsumes(a: &Criterion, b: &Criterion) -> bool {
    if !matches!(a.field.class(), FieldClass::Path) || !matches!(b.field.class(), FieldClass::Path)
    {
        return false;
    }
    if !matches!(
        a.operator,
        Operator::StartsWith | Operator::Wildcard | Operator::Equals
    ) || !matches!(
        b.operator,
        Operator::StartsWith | Operator::Wildcard | Operator::Equals
    ) {
        return false;
    }
    b.values.iter().all(|vb| {
        let nb = normalize_path_pattern(vb);
        a.values
            .iter()
            .any(|va| path_pattern_covers(&normalize_path_pattern(va), a.operator, &nb))
    })
}

fn path_pattern_covers(pat_a: &str, op_a: Operator, pat_b: &str) -> bool {
    if pat_a == pat_b {
        return true;
    }
    match op_a {
        Operator::StartsWith => {
            let prefix = pat_a.trim_end_matches('\\');
            pat_b == prefix || pat_b.starts_with(&format!("{prefix}\\"))
        }
        Operator::Wildcard => {
            if let Some(prefix) = pat_a.strip_suffix("\\**") {
                let clean = prefix.trim_end_matches('\\');
                pat_b.starts_with(&format!("{clean}\\"))
            } else if let Some(prefix) = pat_a.strip_suffix("\\*") {
                // Single `*` matches one path segment only (`ops.rs`), never subdirectories.
                let clean = prefix.trim_end_matches('\\');
                pat_b
                    .strip_prefix(&format!("{clean}\\"))
                    .is_some_and(|rest| !rest.is_empty() && !rest.contains('\\') && rest != "**")
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Signer hierarchy subsumption: root >= intermediate >= leaf >= leaf+product >= leaf+product+file.
fn signer_criterion_subsumes(a: &Criterion, b: &Criterion) -> bool {
    if a.field != b.field
        || !a.field.is_signer()
        || a.operator != Operator::Equals
        || b.operator != Operator::Equals
    {
        return false;
    }
    let a_pos = a.signer.as_deref().and_then(|s| s.position);
    let b_pos = b.signer.as_deref().and_then(|s| s.position);
    let pos_ok = matches!(a_pos, None | Some(TbsPosition::Any)) || a_pos == b_pos;
    pos_ok
        && b.values.iter().all(|vb| {
            let lb = vb.trim().to_ascii_lowercase();
            a.values
                .iter()
                .any(|va| va.trim().to_ascii_lowercase() == lb)
        })
}

/// Returns true when `a` uses a regex/wildcard on the same field as `b` with the same verdict
/// and shares a literal prefix so shadowing is plausible but unproven.
fn possibly_overlaps_same_verdict(a: RuleEntry<'_>, b: RuleEntry<'_>) -> bool {
    if a.verdict != b.verdict {
        return false;
    }
    let ca = collect_criteria(&a.rule.match_);
    let cb = collect_criteria(&b.rule.match_);
    ca.iter().any(|x| {
        matches!(x.operator, Operator::Regex)
            && cb.iter().any(|y| {
                y.field == x.field && matches!(y.operator, Operator::Equals | Operator::StartsWith)
            })
    })
}

fn scope_and_types_cover(a: &Rule, b: &Rule) -> bool {
    let scope_ok = a.scope.is_none() || a.scope == b.scope;
    let types_ok = a.object_types.is_empty()
        || (!b.object_types.is_empty()
            && b.object_types.iter().all(|t| a.object_types.contains(t)));
    scope_ok && types_ok
}

fn outranks(a: RuleEntry<'_>, b: RuleEntry<'_>, doc: &PolicyDocument) -> bool {
    // Mandatory blocklist always outranks non-mandatory rules.
    if a.set.mandatory && !b.set.mandatory {
        return true;
    }
    if b.set.mandatory && !a.set.mandatory {
        return false;
    }
    match doc.policy.precedence_model {
        PrecedenceModel::DenyWins => match (a.verdict, b.verdict) {
            (Some(Verdict::Deny), Some(Verdict::Allow)) => true,
            (Some(va), Some(vb)) if va == vb => a.doc_pos < b.doc_pos,
            _ => false,
        },
        PrecedenceModel::AllowWins => match (a.verdict, b.verdict) {
            (Some(Verdict::Allow), Some(Verdict::Deny)) => true,
            (Some(va), Some(vb)) if va == vb => a.doc_pos < b.doc_pos,
            _ => false,
        },
        PrecedenceModel::FirstMatch => rule_rank(a, doc) < rule_rank(b, doc),
        PrecedenceModel::Priority => {
            let pa = a.rule.priority.unwrap_or(0);
            let pb = b.rule.priority.unwrap_or(0);
            match doc.policy.precedence_options.priority_direction {
                PriorityDirection::HigherWins => pa > pb || (pa == pb && a.doc_pos < b.doc_pos),
                PriorityDirection::LowerWins => pa < pb || (pa == pb && a.doc_pos < b.doc_pos),
            }
        }
        PrecedenceModel::Specificity => a.verdict == b.verdict && a.doc_pos < b.doc_pos,
    }
}

fn rule_rank(e: RuleEntry<'_>, _doc: &PolicyDocument) -> (u8, u32, usize) {
    (e.set.band, e.rule.order.unwrap_or(u32::MAX), e.doc_pos)
}

fn is_opposite_verdict(a: Option<Verdict>, b: Option<Verdict>) -> bool {
    matches!(
        (a, b),
        (Some(Verdict::Allow), Some(Verdict::Deny)) | (Some(Verdict::Deny), Some(Verdict::Allow))
    )
}

fn is_match_everything(rule: &Rule) -> bool {
    rule.catch_all || matches!(&rule.match_, Match::All(children) if children.is_empty())
}

fn contains_library_ref(tree: &Match) -> bool {
    match tree {
        Match::Criterion(_) => false,
        Match::Ref(_) => true,
        Match::Not(inner) => contains_library_ref(inner),
        Match::All(children) | Match::Any(children) => {
            let mut stack: Vec<&Match> = children.iter().collect();
            while let Some(node) = stack.pop() {
                match node {
                    Match::Ref(_) => return true,
                    Match::All(c) | Match::Any(c) => stack.extend(c),
                    Match::Not(c) => stack.push(c),
                    Match::Criterion(_) => {}
                }
            }
            false
        }
    }
}

/// Visits every criterion leaf in a match tree without heap allocation on single-criterion rules.
pub(crate) fn for_each_criterion<'a>(tree: &'a Match, visit: &mut impl FnMut(&'a Criterion)) {
    match tree {
        Match::Criterion(crit) => visit(crit),
        Match::Ref(_) => {}
        Match::Not(inner) => for_each_criterion(inner, visit),
        Match::All(children) | Match::Any(children) => {
            let mut stack: Vec<&'a Match> = children.iter().rev().collect();
            while let Some(node) = stack.pop() {
                match node {
                    Match::All(c) | Match::Any(c) => stack.extend(c.iter().rev()),
                    Match::Not(c) => stack.push(c),
                    Match::Criterion(crit) => visit(crit),
                    Match::Ref(_) => {}
                }
            }
        }
    }
}

/// Collects every criterion leaf in a match tree.
pub(crate) fn collect_criteria(tree: &Match) -> Vec<&Criterion> {
    let mut out = Vec::new();
    for_each_criterion(tree, &mut |crit| out.push(crit));
    out
}

fn required_positive_criteria(tree: &Match) -> Vec<&Criterion> {
    let mut out = Vec::new();
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        match node {
            Match::Criterion(c) if c.operator.is_positive() => out.push(c),
            Match::All(children) => stack.extend(children),
            _ => {}
        }
    }
    out
}

/// Builds a canonical string key for fast O(1) duplicate and contradiction detection.
fn canonical_match_key(rule: &Rule) -> String {
    let mut buf = String::with_capacity(96);
    write_canonical_match(&rule.match_, &mut buf);
    buf
}

fn write_canonical_value(class: FieldClass, raw: &str, out: &mut String) {
    match class {
        FieldClass::Hash { .. } => {
            let norm = normalized_hash_cow(raw);
            out.push_str(norm.as_ref());
        }
        FieldClass::Path => {
            out.push_str(&normalize_path_pattern(raw));
        }
        _ => {
            let norm = lowered_trimmed_cow(raw);
            out.push_str(norm.as_ref());
        }
    }
}

fn write_canonical_match(tree: &Match, out: &mut String) {
    match tree {
        Match::All(children) => {
            out.push_str("all(");
            let mut parts: Vec<String> = children
                .iter()
                .map(|c| {
                    let mut s = String::with_capacity(64);
                    write_canonical_match(c, &mut s);
                    s
                })
                .collect();
            parts.sort();
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(part);
            }
            out.push(')');
        }
        Match::Any(children) => {
            out.push_str("any(");
            let mut parts: Vec<String> = children
                .iter()
                .map(|c| {
                    let mut s = String::with_capacity(64);
                    write_canonical_match(c, &mut s);
                    s
                })
                .collect();
            parts.sort();
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(part);
            }
            out.push(')');
        }
        Match::Not(inner) => {
            out.push_str("not(");
            write_canonical_match(inner, out);
            out.push(')');
        }
        Match::Ref(r) => {
            let _ = write!(out, "ref({})", r.id);
        }
        Match::Criterion(c) => {
            let _ = write!(out, "f={:?};o={:?};v=", c.field, c.operator);
            let class = c.field.class();
            if c.values.len() == 1 {
                write_canonical_value(class, &c.values[0], out);
            } else {
                let mut vals: Vec<String> = c
                    .values
                    .iter()
                    .map(|v| {
                        let mut s = String::new();
                        write_canonical_value(class, v, &mut s);
                        s
                    })
                    .collect();
                vals.sort();
                for (i, v) in vals.iter().enumerate() {
                    if i > 0 {
                        out.push('|');
                    }
                    out.push_str(v);
                }
            }
            out.push(';');
        }
    }
}
