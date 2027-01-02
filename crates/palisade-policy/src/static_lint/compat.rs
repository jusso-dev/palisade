//! Compatibility (`PAL5001`–`PAL5006`) and performance/style (`PAL6001`–`PAL6003`)
//! lint passes (#191).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::dsl;
use crate::model::{Action, Field, FieldClass, Level, ObjectType, Operator};
use crate::ops::normalize_hex;

use super::correctness::{collect_criteria, for_each_criterion};
use super::security::is_user_writable_path;
use super::{CompileTarget, LintAutofix, LintCheck, LintEnv, RawDiagnostic};

/// Binary payload warning threshold against the 350 KB MDM payload ceiling (`PAL5005`).
pub const MDM_WARN_SIZE_BYTES: usize = 300 * 1024;

/// MDM custom CSP binary payload ceiling (`PAL5005`).
pub const MDM_LIMIT_SIZE_BYTES: usize = 350 * 1024;

/// Maximum active OS-native policies on pre-24H2 Windows builds (`PAL5006`).
pub const MAX_ACTIVE_NATIVE_POLICIES: usize = 32;

/// Minimum hash allow rules sharing the same `(signer, product)` to trigger `PAL6001`.
pub const LARGE_HASH_CLUSTER_THRESHOLD: usize = 10;

/// Options reserved for OS-native base policies and rejected in supplementals (`PAL5004`).
const BASE_ONLY_SUPPLEMENTAL_OPTIONS: &[&str] = &[
    "umci",
    "enabled:umci",
    "audit_mode",
    "enabled:audit mode",
    "require_certified_drivers",
    "boot_menu_protection",
    "hypervisor_code_integrity",
    "enabled:hvci",
    "unsigned_system_integrity_policy",
];

/// Compatibility, performance, and style pass implementing `PAL5001`–`PAL5006`
/// and `PAL6001`–`PAL6003`.
pub struct CompatAndStylePass;

impl LintCheck for CompatAndStylePass {
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
        let ci_target = env
            .ctx
            .targets_include(CompileTarget::OsNativeCi, env.config.profile);
        let legacy_target = env
            .ctx
            .targets_include(CompileTarget::OsNativeLegacy, env.config.profile);

        if ci_target {
            check_os_native_ci_compat(env, out);
        }
        if legacy_target {
            check_os_native_legacy_compat(env, out);
        }
        if ci_target || legacy_target {
            check_native_limits(env, out);
        }

        check_large_hash_lists(env, out);
        check_regex_where_glob_suffices(env, out);
        check_canonical_formatting(env, out);
    }
}

/// `PAL5001`, `PAL5003`, `PAL5004`: OS-native code integrity compatibility checks.
fn check_os_native_ci_compat(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let policy = &env.doc.policy;
    let fleet_writable = env
        .fleet()
        .map(|f| f.writable_paths.as_slice())
        .unwrap_or(&[]);

    // Policy-level PAL5001: prompts / containment / user or schedule scopes.
    if policy.unknown.default == Level::Prompt
        || policy
            .unknown
            .by_location
            .values()
            .any(|&l| l == Level::Prompt)
    {
        out.push(
            RawDiagnostic::new(
                "PAL5001",
                "interactive `prompt` unknown handling cannot be expressed in OS-native code integrity policy",
            )
            .at_pointer("/policy/unknown"),
        );
    }
    if policy.unknown.default == Level::Restrict
        || policy
            .unknown
            .by_location
            .values()
            .any(|&l| l == Level::Restrict)
    {
        out.push(
            RawDiagnostic::new(
                "PAL5001",
                "application containment (`restrict`) cannot be expressed in OS-native code integrity policy",
            )
            .at_pointer("/policy/unknown"),
        );
    }
    if let Some(scope) = &policy.scope
        && (scope.principals.is_some() || scope.schedule.is_some() || scope.schedule_set.is_some())
    {
        out.push(
            RawDiagnostic::new(
                "PAL5001",
                "policy user/group or time-window scope cannot be expressed in OS-native code integrity policy",
            )
            .at_pointer("/policy/scope"),
        );
    }

    // PAL5004: invalid supplemental policy options.
    if let Some(fleet) = env.fleet()
        && fleet.is_supplemental
    {
        for opt in &fleet.supplemental_options {
            let norm = opt.trim().to_ascii_lowercase();
            if BASE_ONLY_SUPPLEMENTAL_OPTIONS.contains(&norm.as_str()) {
                out.push(
                    RawDiagnostic::new(
                        "PAL5004",
                        format!("option `{opt}` is not permitted in a supplemental OS-native code integrity policy"),
                    )
                    .at_pointer("/policy"),
                );
            }
        }
    }

    // Rule-level PAL5001 & PAL5003.
    for (set_idx, set) in env.doc.rule_sets.iter().enumerate() {
        for (rule_idx, rule) in set.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let mut unsupported_reasons = Vec::new();
            match &rule.action {
                Action::AllowContained(_) => unsupported_reasons.push("containment action"),
                Action::TrustSource(_) => {
                    unsupported_reasons.push("owner/installer trust directive")
                }
                Action::Deny(opts) if opts.allow_request => {
                    unsupported_reasons.push("interactive approval prompt");
                }
                _ => {}
            }
            if let Some(scope) = rule.scope.as_deref() {
                if scope.principals.is_some() {
                    unsupported_reasons.push("user/group scope");
                }
                if scope.schedule.is_some() || scope.schedule_set.is_some() {
                    unsupported_reasons.push("time window");
                }
            }
            let criteria = collect_criteria(&rule.match_);
            for crit in &criteria {
                if is_ci_unsupported_field(crit.field) {
                    unsupported_reasons.push(ci_unsupported_label(crit.field));
                }
            }
            unsupported_reasons.sort_unstable();
            unsupported_reasons.dedup();
            if !unsupported_reasons.is_empty() {
                out.push(
                    RawDiagnostic::new(
                        "PAL5001",
                        format!(
                            "rule `{}` uses features unsupported by OS-native code integrity: {}",
                            rule.name,
                            unsupported_reasons.join(", ")
                        ),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            }

            // PAL5003: runtime file-path protection ignores user-writable path rules.
            if matches!(rule.action, Action::Allow {} | Action::Ignore {}) {
                for crit in &criteria {
                    if crit.operator.is_positive()
                        && matches!(crit.field.class(), FieldClass::Path)
                        && crit
                            .values
                            .iter()
                            .any(|v| is_user_writable_path(v, fleet_writable).is_some())
                    {
                        out.push(
                            RawDiagnostic::new(
                                "PAL5003",
                                format!(
                                    "rule `{}` path allow under a user-writable folder is ignored at runtime by OS-native path protection",
                                    rule.name
                                ),
                            )
                            .on_rule(set.id, rule.id, set_idx, rule_idx),
                        );
                        break;
                    }
                }
            }
        }
    }
}

fn is_ci_unsupported_field(field: Field) -> bool {
    matches!(
        field,
        Field::UserSid
            | Field::UserName
            | Field::UserGroups
            | Field::UserPrimaryGroup
            | Field::UserIsAdmin
            | Field::UserIsElevated
            | Field::UserIsServiceAccount
            | Field::UserIsSystem
            | Field::UserIntegrityLevel
            | Field::UserOu
            | Field::TimeWeekday
            | Field::TimeLocalTime
            | Field::TimeDate
            | Field::ProcessCommandLine
            | Field::ProcessArgv
            | Field::ProcessParam
            | Field::ProcessDecodedCmdline
            | Field::ProcessArgCount
            | Field::PathUserCanChangeAcl
    ) || field.is_parent_context()
        || field.is_grandparent_context()
        || field.is_creator_context()
        || field.is_logical_parent_context()
        || field.is_any_ancestor_context()
}

const fn ci_unsupported_label(field: Field) -> &'static str {
    match field {
        Field::UserSid
        | Field::UserName
        | Field::UserGroups
        | Field::UserPrimaryGroup
        | Field::UserIsAdmin
        | Field::UserIsElevated
        | Field::UserIsServiceAccount
        | Field::UserIsSystem
        | Field::UserIntegrityLevel
        | Field::UserOu => "user/group condition",
        Field::TimeWeekday | Field::TimeLocalTime | Field::TimeDate => "time window",
        Field::ProcessCommandLine
        | Field::ProcessArgv
        | Field::ProcessParam
        | Field::ProcessDecodedCmdline
        | Field::ProcessArgCount => "command-line condition",
        Field::PathUserCanChangeAcl => "owner/ACL condition",
        _ => "parent-process condition",
    }
}

/// `PAL5002`: OS-native legacy rule-collection compatibility checks.
fn check_os_native_legacy_compat(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    for (set_idx, set) in env.doc.rule_sets.iter().enumerate() {
        for (rule_idx, rule) in set.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let mut reasons = Vec::new();
            if rule.object_types.contains(&ObjectType::Driver) {
                reasons.push("driver rule");
            }
            for crit in collect_criteria(&rule.match_) {
                match crit.field {
                    Field::HashPageSha256 | Field::HashPageSha1 => reasons.push("page hash"),
                    Field::SignerEku => reasons.push("signer EKU"),
                    _ => {}
                }
            }
            reasons.sort_unstable();
            reasons.dedup();
            if !reasons.is_empty() {
                out.push(
                    RawDiagnostic::new(
                        "PAL5002",
                        format!(
                            "rule `{}` uses features unsupported by OS-native legacy rule collections: {}",
                            rule.name,
                            reasons.join(", ")
                        ),
                    )
                    .on_rule(set.id, rule.id, set_idx, rule_idx),
                );
            }
        }
    }
}

/// `PAL5005` (MDM binary payload size > 300 KB vs 350 KB limit) and `PAL5006` (> 32 active policies).
fn check_native_limits(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let Some(fleet) = env.fleet() else {
        return;
    };
    if let Some(size) = fleet.compiled_binary_size_bytes
        && size > MDM_WARN_SIZE_BYTES
    {
        out.push(
            RawDiagnostic::new(
                "PAL5005",
                format!(
                    "compiled OS-native binary size ({size} bytes) exceeds {} KB warning threshold (MDM limit {} KB)",
                    MDM_WARN_SIZE_BYTES / 1024,
                    MDM_LIMIT_SIZE_BYTES / 1024
                ),
            )
            .at_pointer("/policy"),
        );
    }
    if fleet.active_native_policy_count > MAX_ACTIVE_NATIVE_POLICIES {
        out.push(
            RawDiagnostic::new(
                "PAL5006",
                format!(
                    "host has {} active OS-native policies, exceeding the {MAX_ACTIVE_NATIVE_POLICIES}-policy limit for older OS builds",
                    fleet.active_native_policy_count
                ),
            )
            .at_pointer("/policy"),
        );
    }
}

/// `PAL6001`: many hash allow rules sharing the same `(signer, product)` prefer a signer rule.
fn check_large_hash_lists(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let Some(fleet) = env.fleet() else {
        return;
    };
    if fleet.hash_signer_map.is_empty() {
        return;
    }

    let mut clusters: BTreeMap<(String, String), usize> = BTreeMap::new();
    for set in &env.doc.rule_sets {
        for rule in &set.rules {
            if !rule.enabled || !matches!(rule.action, Action::Allow {}) {
                continue;
            }
            for_each_criterion(&rule.match_, &mut |crit| {
                if crit.operator.is_positive()
                    && matches!(crit.field.class(), FieldClass::Hash { .. })
                {
                    for val in &crit.values {
                        let norm = normalize_hex(val).unwrap_or_else(|| val.to_ascii_lowercase());
                        if let Some((signer, product)) = fleet.hash_signer_map.get(&norm) {
                            *clusters
                                .entry((signer.clone(), product.clone()))
                                .or_insert(0) += 1;
                        }
                    }
                }
            });
        }
    }

    for ((signer, product), count) in clusters {
        if count >= LARGE_HASH_CLUSTER_THRESHOLD {
            out.push(
                RawDiagnostic::new(
                    "PAL6001",
                    format!(
                        "{count} hash allow rules belong to signer `{signer}` / product `{product}`; prefer a single publisher+product signer rule"
                    ),
                )
                .at_pointer("/rule_sets"),
            );
        }
    }
}

/// `PAL6002`: regex pattern that only uses simple glob-equivalent syntax.
fn check_regex_where_glob_suffices(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    for (set_idx, set) in env.doc.rule_sets.iter().enumerate() {
        for (rule_idx, rule) in set.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            for_each_criterion(&rule.match_, &mut |crit| {
                if !matches!(crit.operator, Operator::Regex | Operator::NotRegex) {
                    return;
                }
                for pat in &crit.values {
                    if regex_syntax::Parser::new().parse(pat).is_ok() && is_simple_glob_regex(pat) {
                        out.push(
                            RawDiagnostic::new(
                                "PAL6002",
                                format!(
                                    "rule `{}` regex `{pat}` can be expressed more simply with `wildcard`",
                                    rule.name
                                ),
                            )
                            .on_rule(set.id, rule.id, set_idx, rule_idx),
                        );
                    }
                }
            });
        }
    }
}

/// Returns true when a valid regex pattern uses only literal text, escaped dots/slashes,
/// anchors (`^`/`$`), and simple wildcard runs (`.*`, `.+`, `.`), with no regex-only
/// constructs like character classes, alternations, groups, or bounded quantifiers.
#[must_use]
pub fn is_simple_glob_regex(pattern: &str) -> bool {
    let trimmed = pattern.strip_prefix('^').unwrap_or(pattern);
    let trimmed = trimmed.strip_suffix('$').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                // Only simple literal escapes like `\.`, `\\`, `\-` are glob-equivalent.
                let Some(&next) = bytes.get(i + 1) else {
                    return false;
                };
                if next.is_ascii_alphabetic() {
                    return false;
                }
                i += 2;
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'*') {
                    i += 2;
                } else if bytes
                    .get(i + 1)
                    .is_some_and(|&b| matches!(b, b'+' | b'?' | b'{'))
                {
                    return false;
                } else {
                    i += 1;
                }
            }
            b'[' | b']' | b'(' | b')' | b'|' | b'{' | b'}' | b'+' | b'?' | b'*' | b'^' | b'$' => {
                return false;
            }
            _ => i += 1,
        }
    }
    true
}

/// `PAL6003`: canonical YAML formatting check with machine-applicable autofix.
fn check_canonical_formatting(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    if let Some(raw) = env.ctx.raw_source.as_deref()
        && let Ok(canonical) = dsl::to_string(env.doc)
        && raw != canonical
    {
        out.push(
            RawDiagnostic::new("PAL6003", "policy YAML is not canonically formatted")
                .at_pointer("")
                .with_autofix(LintAutofix {
                    description: "Replace with canonical Palisade YAML formatting".to_owned(),
                    replacement: canonical,
                }),
        );
    }
}
