//! Security lint pass (`PAL2001`–`PAL2014`) covering user-writable Windows
//! subfolders, fleet ACL snapshots, broad wildcards, weak identities, LOLBins,
//! unrestricted interpreters, chained trust, and audit/maintenance posture (#191).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::analysis::identity::{Guaranteed, weakest_identity};
use crate::model::{
    Action, ActionKind, Criterion, Field, FieldClass, Level, LogLevel, Match, Mode, Operator,
    PromptOption, Rule, RuleSetId, TbsPosition, TrustMode,
};
use crate::scope::{PrincipalRef, WellKnown};

use super::correctness::collect_criteria;
use super::registry::LintSeverity;
use super::{LintCheck, LintEnv, RawDiagnostic, SignerCertState, WritablePathEntry};

/// Known user-writable environment prefixes and standard Windows folders (`PAL2001`).
///
/// Covers `%UserProfile%`, `%Temp%`, `%AppData%`, `%LocalAppData%`, `%WinDir%\Temp`,
/// browser download folders, and every documented user-writable `%WinDir%` subfolder
/// (`System32\Tasks`, `spool\drivers\color`, RSA `MachineKeys`, `Tasks`, `Temp`,
/// `tracing`, `Registration\CRMLog`, `System32\Com\dmp`, `System32\FxsTmp`,
/// `spool\PRINTERS`, `spool\SERVERS`).
pub const KNOWN_USER_WRITABLE_SUBFOLDERS: &[&str] = &[
    "%userprofile%",
    "%temp%",
    "%tmp%",
    "%appdata%",
    "%localappdata%",
    "%public%",
    "%windir%\\temp",
    "%windir%\\tasks",
    "%windir%\\tracing",
    "%windir%\\registration\\crmlog",
    "%windir%\\system32\\tasks",
    "%windir%\\system32\\spool\\drivers\\color",
    "%windir%\\system32\\spool\\printers",
    "%windir%\\system32\\spool\\servers",
    "%windir%\\system32\\com\\dmp",
    "%windir%\\system32\\fxstmp",
    "%windir%\\syswow64\\tasks",
    "%windir%\\syswow64\\com\\dmp",
    "%windir%\\syswow64\\fxstmp",
    "\\users",
    "\\downloads",
    "\\programdata",
    "\\windows\\temp",
    "\\windows\\tasks",
    "\\windows\\tracing",
    "\\windows\\registration\\crmlog",
    "\\windows\\system32\\tasks",
    "\\windows\\system32\\spool\\drivers\\color",
    "\\windows\\system32\\spool\\printers",
    "\\windows\\system32\\spool\\servers",
    "\\windows\\system32\\com\\dmp",
    "\\windows\\system32\\fxstmp",
    "\\windows\\syswow64\\tasks",
    "\\windows\\syswow64\\com\\dmp",
    "\\windows\\syswow64\\fxstmp",
    "\\crypto\\rsa\\machinekeys",
    "\\$recycle.bin",
    "\\temp",
    "\\tmp",
];

/// Curated recommended-blocklist LOLBin names (`PAL2007`, ISM-1544).
pub const RECOMMENDED_LOLBINS: &[&str] = &[
    "bitsadmin.exe",
    "certutil.exe",
    "cmstp.exe",
    "cscript.exe",
    "forfiles.exe",
    "hh.exe",
    "installutil.exe",
    "msbuild.exe",
    "mshta.exe",
    "msiexec.exe",
    "pcalua.exe",
    "regasm.exe",
    "regsvcs.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "wmic.exe",
    "wscript.exe",
];

/// Script and command interpreters subject to `PAL2008` (ISM-1491).
pub const INTERPRETER_BINARIES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "wmic.exe",
];

/// Maximum recommended maintenance window or override duration (24 hours).
const MAX_MAINTENANCE_HOURS: u32 = 24;
const MAX_MAINTENANCE_SECS: i64 = 24 * 3600;
const MAX_OVERRIDE_MINUTES: u32 = 24 * 60;

/// Security pass implementing `PAL2001`–`PAL2014`.
pub struct SecurityPass;

impl LintCheck for SecurityPass {
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
        check_policy_security(env, out);

        let mut lolbins: BTreeSet<String> = RECOMMENDED_LOLBINS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        if let Some(fleet) = env.fleet() {
            for extra in &fleet.extra_lolbins {
                lolbins.insert(extra.trim().to_ascii_lowercase());
            }
        }

        for (set_idx, set) in env.doc.rule_sets.iter().enumerate() {
            for (rule_idx, rule) in set.rules.iter().enumerate() {
                if !rule.enabled {
                    continue;
                }
                check_rule_security(env, set.id, set_idx, rule, rule_idx, &lolbins, out);
            }
        }
    }
}

/// Checks policy-level security lints: `PAL2009`, `PAL2012`, `PAL2013`, `PAL2014`.
fn check_policy_security(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let policy = &env.doc.policy;

    // PAL2009: default allow policy.
    if policy.unknown.default == Level::Allow {
        out.push(
            RawDiagnostic::new(
                "PAL2009",
                "policy unknown-object default action is `allow` instead of `block`",
            )
            .at_pointer("/policy/unknown/default"),
        );
    }

    // PAL2012: self-approval enabled via prompt options or fleet setting.
    let prompt_allows_self = policy.unknown.default == Level::Prompt
        || policy
            .unknown
            .by_location
            .values()
            .any(|&l| l == Level::Prompt)
        || policy
            .unknown
            .by_origin
            .values()
            .any(|&l| l == Level::Prompt)
        || policy.unknown.by_type.values().any(|&l| l == Level::Prompt);
    let has_local_approve_option = policy
        .unknown
        .prompt
        .options
        .iter()
        .any(|o| matches!(o, PromptOption::AllowOnce | PromptOption::AllowAlwaysLocal));
    if (prompt_allows_self && has_local_approve_option)
        || env.fleet().is_some_and(|f| f.self_approval_enabled)
    {
        out.push(
            RawDiagnostic::new(
                "PAL2012",
                "end-user self-approval is enabled via prompt local-allow options or policy settings",
            )
            .at_pointer("/policy/unknown/prompt"),
        );
    }

    // PAL2013: audit/learning mode in production (`env: prod`).
    if is_production_policy(env) && matches!(policy.mode, Mode::Audit | Mode::Learning) {
        out.push(
            RawDiagnostic::new(
                "PAL2013",
                format!(
                    "production policy `{}` is running in `{:?}` mode instead of `enforce`",
                    policy.name, policy.mode
                ),
            )
            .at_pointer("/policy/mode"),
        );
    }

    // PAL2014: maintenance window / time-box / override > 24 hours.
    if let Some(tb) = &policy.mode_options.time_box
        && tb.duration_secs() > MAX_MAINTENANCE_SECS
    {
        out.push(
            RawDiagnostic::new(
                "PAL2014",
                format!(
                    "mode time-box lasts {} hours, exceeding the 24-hour maximum",
                    tb.duration_secs() / 3600
                ),
            )
            .at_pointer("/policy/mode_options/time_box"),
        );
    }
    if let Some(&mins) = policy
        .settings
        .override_durations
        .iter()
        .find(|&&m| m > MAX_OVERRIDE_MINUTES)
    {
        out.push(
            RawDiagnostic::new(
                "PAL2014",
                format!(
                    "override duration slot of {mins} minutes exceeds 24 hours ({MAX_OVERRIDE_MINUTES} minutes)"
                ),
            )
            .at_pointer("/policy/settings/override_durations"),
        );
    }
    if let Some(fleet) = env.fleet() {
        for &hours in &fleet.maintenance_window_hours {
            if hours > MAX_MAINTENANCE_HOURS {
                out.push(
                    RawDiagnostic::new(
                        "PAL2014",
                        format!(
                            "maintenance window template duration ({hours}h) exceeds the 24-hour limit"
                        ),
                    )
                    .at_pointer("/policy"),
                );
            }
        }
    }
}

fn check_rule_security(
    env: &LintEnv<'_>,
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    lolbins: &BTreeSet<String>,
    out: &mut Vec<RawDiagnostic>,
) {
    let kind = rule.action.kind();

    // PAL2011: logging disabled on deny.
    if kind == ActionKind::Deny
        && matches!(rule.effects.log, Some(LogLevel::Never | LogLevel::Summary))
    {
        out.push(
            RawDiagnostic::new(
                "PAL2011",
                format!("deny rule `{}` disables per-decision logging", rule.name),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }

    // PAL2010: chained trusted installer writing to user-writable locations.
    if let Action::TrustSource(directive) = &rule.action
        && directive.mode == TrustMode::Chained
    {
        let fleet_writable = env
            .fleet()
            .map(|f| f.writable_paths.as_slice())
            .unwrap_or(&[]);
        for scope_path in &directive.scope_paths {
            if is_user_writable_path(scope_path, fleet_writable).is_some()
                || is_broad_path_wildcard(scope_path)
            {
                out.push(
                    RawDiagnostic::new(
                        "PAL2010",
                        format!(
                            "chained trust_source rule `{}` permits writes in broad/user-writable scope path `{scope_path}`",
                            rule.name
                        ),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx),
                );
                break;
            }
        }
    }

    // PAL2009: catch-all allow rule.
    if rule.catch_all
        && matches!(
            kind,
            ActionKind::Allow | ActionKind::AllowContained | ActionKind::AllowElevated
        )
    {
        out.push(
            RawDiagnostic::new(
                "PAL2009",
                format!(
                    "catch-all rule `{}` allows unmatched objects by default",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
        return;
    }

    let is_allowing = matches!(
        kind,
        ActionKind::Allow
            | ActionKind::AllowContained
            | ActionKind::AllowElevated
            | ActionKind::TrustSource
            | ActionKind::Ignore
    );
    if !is_allowing {
        return;
    }

    let owned_criteria;
    let single_criterion;
    let criteria: &[&Criterion] = match &rule.match_ {
        Match::Criterion(c) => {
            single_criterion = [c];
            &single_criterion
        }
        _ => {
            owned_criteria = collect_criteria(&rule.match_);
            &owned_criteria
        }
    };
    let fleet_writable = env
        .fleet()
        .map(|f| f.writable_paths.as_slice())
        .unwrap_or(&[]);

    // PAL2001: user-writable path allow rule (built-in list + fleet ACL snapshot).
    check_user_writable_paths(
        criteria,
        fleet_writable,
        set_id,
        set_idx,
        rule,
        rule_idx,
        out,
    );

    // PAL2002: overly-broad wildcard or root-CA-only signer rule.
    check_overly_broad_wildcards(criteria, set_id, set_idx, rule, rule_idx, out);

    // PAL2003: filename/mutable-metadata-only rule.
    let weakest = weakest_identity(&rule.match_);
    if matches!(weakest, Guaranteed::Weak) {
        out.push(
            RawDiagnostic::new(
                "PAL2003",
                format!(
                    "allow rule `{}` relies solely on mutable file name or unsigned metadata",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }

    // PAL2006: weak hash only (SHA-1 or MD5).
    if matches!(weakest, Guaranteed::WeakHash) {
        out.push(
            RawDiagnostic::new(
                "PAL2006",
                format!(
                    "allow rule `{}` relies solely on a weak hash (SHA-1 or MD5)",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }

    // PAL2004: publisher-without-product.
    check_publisher_without_product(criteria, set_id, set_idx, rule, rule_idx, out);

    // PAL2005: signer expired or revoked (fleet catalogue).
    check_signer_catalogue(env, criteria, set_id, set_idx, rule, rule_idx, out);

    // PAL2007: allow LOLBin.
    check_allow_lolbin(
        env,
        criteria,
        lolbins,
        (set_id, set_idx, rule_idx),
        rule,
        out,
    );

    // PAL2008: unrestricted interpreter allow without args control.
    check_unrestricted_interpreter(criteria, set_id, set_idx, rule, rule_idx, out);
}

/// Known OS-protected Windows root folders where non-admin write access is
/// denied by default (outside the specific user-writable subfolders listed in
/// [`KNOWN_USER_WRITABLE_SUBFOLDERS`]).
pub const PROTECTED_WINDOWS_ROOTS: &[&str] = &[
    "%programfiles%",
    "%programfiles(x86)%",
    "%windir%",
    "%systemroot%",
    "%system32%",
    "\\program files",
    "\\program files (x86)",
    "\\windows",
];

/// Risk classification for a path-based allow rule (`PAL2001`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderAllowRisk {
    /// Path targets a known user-writable location or a fleet-reported
    /// non-admin-writable directory (error-level `PAL2001`).
    UserWritable(String),
    /// Folder rule targets a custom directory or network share outside
    /// OS-protected roots (`%ProgramFiles%`, `%WinDir%`) without fleet ACL
    /// verification that non-admin write access is removed (warning-level `PAL2001`).
    CustomNonProtectedRoot(String),
}

fn check_user_writable_paths(
    criteria: &[&Criterion],
    fleet_writable: &[WritablePathEntry],
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    for crit in criteria {
        if !crit.operator.is_positive() || !matches!(crit.field.class(), FieldClass::Path) {
            continue;
        }
        let mut custom_root_warning: Option<(String, String)> = None;
        for val in &crit.values {
            if let Some(reason) = is_user_writable_path(val, fleet_writable) {
                out.push(
                    RawDiagnostic::new(
                        "PAL2001",
                        format!(
                            "allow rule `{}` permits path `{val}` under user-writable location ({reason})",
                            rule.name
                        ),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx),
                );
                return;
            }
            if custom_root_warning.is_none()
                && is_folder_scope_criterion(crit, val)
                && let Some(FolderAllowRisk::CustomNonProtectedRoot(reason)) =
                    classify_folder_allow_risk(val, fleet_writable)
            {
                custom_root_warning = Some((val.clone(), reason));
            }
        }
        if let Some((val, reason)) = custom_root_warning {
            out.push(
                RawDiagnostic::new(
                    "PAL2001",
                    format!(
                        "folder allow rule `{}` targets custom non-protected path `{val}` ({reason})",
                        rule.name
                    ),
                )
                .on_rule(set_id, rule.id, set_idx, rule_idx)
                .with_severity_override(LintSeverity::Warning),
            );
            return;
        }
    }
}

fn is_folder_scope_criterion(crit: &Criterion, raw_val: &str) -> bool {
    if crit.field == Field::PathDirectory {
        return true;
    }
    if crit.field != Field::PathFull {
        return false;
    }
    let norm = raw_val.trim().replace('/', "\\");
    matches!(crit.operator, Operator::StartsWith)
        || norm.ends_with('\\')
        || norm.ends_with("\\*")
        || norm.ends_with("\\**")
}

/// Normalises a Windows path or rule pattern for security lint comparison:
/// trims whitespace, maps `/` to `\`, lowercases ASCII, collapses repeated
/// separators (preserving a leading `\\` UNC prefix), and resolves `.` and
/// `..` traversal segments without escaping the drive, UNC, or `%VAR%` root.
#[must_use]
pub fn normalize_windows_lint_path(raw: &str) -> String {
    let replaced = raw.trim().replace('/', "\\").to_ascii_lowercase();
    if replaced.is_empty() {
        return String::new();
    }
    let (prefix, rest) = if let Some(after_unc) = replaced.strip_prefix("\\\\") {
        ("\\\\".to_owned(), after_unc)
    } else if replaced.len() >= 2
        && replaced.as_bytes()[0].is_ascii_alphabetic()
        && replaced.as_bytes()[1] == b':'
    {
        let drive = &replaced[..2];
        let tail = &replaced[2..];
        if let Some(after_slash) = tail.strip_prefix('\\') {
            (format!("{drive}\\"), after_slash)
        } else {
            (drive.to_owned(), tail)
        }
    } else if let Some(after_slash) = replaced.strip_prefix('\\') {
        ("\\".to_owned(), after_slash)
    } else {
        (String::new(), replaced.as_str())
    };

    let mut segments: Vec<&str> = Vec::new();
    let mut env_root = false;
    for seg in rest.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let min_len = usize::from(env_root);
            if segments.len() > min_len {
                segments.pop();
            }
            continue;
        }
        if segments.is_empty()
            && prefix.is_empty()
            && seg.starts_with('%')
            && seg.ends_with('%')
            && seg.len() >= 3
        {
            env_root = true;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        prefix
    } else if prefix.is_empty() || prefix.ends_with('\\') || prefix.ends_with(':') {
        format!("{prefix}{}", segments.join("\\"))
    } else {
        format!("{prefix}\\{}", segments.join("\\"))
    }
}

/// Classifies whether a path or folder allow rule targets a known user-writable
/// location or an unverified custom directory outside OS-protected roots.
#[must_use]
pub fn classify_folder_allow_risk(
    raw_path: &str,
    fleet_writable: &[WritablePathEntry],
) -> Option<FolderAllowRisk> {
    if let Some(reason) = is_user_writable_path(raw_path, fleet_writable) {
        return Some(FolderAllowRisk::UserWritable(reason));
    }
    let norm = normalize_windows_lint_path(raw_path);
    if norm.is_empty() {
        return None;
    }
    let without_drive = strip_drive_prefix(&norm);

    // If a fleet ACL snapshot explicitly verified this path (or an ancestor)
    // as non-user-writable, suppress the custom-root advisory.
    for entry in fleet_writable {
        if entry.non_admin_writable {
            continue;
        }
        let target = normalize_windows_lint_path(&entry.path);
        let target_clean = target.trim_end_matches('\\');
        if target_clean.is_empty() {
            continue;
        }
        let target_no_drive = strip_drive_prefix(target_clean);
        if norm == target_clean
            || norm.starts_with(&format!("{target_clean}\\"))
            || without_drive == target_no_drive
            || without_drive.starts_with(&format!("{target_no_drive}\\"))
        {
            return None;
        }
    }

    if norm.starts_with("\\\\") {
        return Some(FolderAllowRisk::CustomNonProtectedRoot(
            "network share path is outside OS-protected local folders; prefer publisher or hash rules".to_owned(),
        ));
    }

    // Only classify rooted/drive/env paths; bare filenames are handled by PAL2003.
    let has_root = norm.starts_with('%')
        || norm.starts_with('\\')
        || (norm.len() >= 2
            && norm.as_bytes()[0].is_ascii_alphabetic()
            && norm.as_bytes()[1] == b':');
    if !has_root {
        return None;
    }

    let is_protected = PROTECTED_WINDOWS_ROOTS.iter().any(|&root| {
        if root.starts_with('%') {
            norm == root || norm.starts_with(&format!("{root}\\"))
        } else {
            without_drive == root || without_drive.starts_with(&format!("{root}\\"))
        }
    });
    if is_protected {
        return None;
    }

    Some(FolderAllowRisk::CustomNonProtectedRoot(
        "outside %ProgramFiles% and %WinDir%; verify non-admin write ACLs are removed or prefer publisher/hash rules".to_owned(),
    ))
}

/// Returns a descriptive reason if `raw_path` falls under any known user-writable
/// folder or any non-admin-writable fleet ACL entry.
#[must_use]
pub fn is_user_writable_path(
    raw_path: &str,
    fleet_writable: &[WritablePathEntry],
) -> Option<String> {
    let norm = normalize_windows_lint_path(raw_path);
    let without_drive = strip_drive_prefix(&norm);

    for entry in fleet_writable {
        if !entry.non_admin_writable {
            continue;
        }
        let target = normalize_windows_lint_path(&entry.path);
        let target_clean = target.trim_end_matches('\\');
        if target_clean.is_empty() {
            continue;
        }
        if norm == target_clean
            || norm.starts_with(&format!("{target_clean}\\"))
            || without_drive == strip_drive_prefix(target_clean)
            || without_drive.starts_with(&format!("{}\\", strip_drive_prefix(target_clean)))
        {
            return Some(format!(
                "fleet ACL shows `{}` has `{}` on `{}`",
                entry.principal, entry.rights, entry.path
            ));
        }
    }

    for &folder in KNOWN_USER_WRITABLE_SUBFOLDERS {
        if folder.starts_with('%') {
            if norm == folder || norm.starts_with(&format!("{folder}\\")) {
                return Some(format!("known user-writable folder `{folder}`"));
            }
        } else if without_drive == folder
            || without_drive.starts_with(&format!("{folder}\\"))
            || without_drive.contains(&format!("{folder}\\"))
            || without_drive.ends_with(folder)
        {
            return Some(format!("known user-writable subfolder `{folder}`"));
        }
    }
    None
}

fn strip_drive_prefix(path: &str) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &path[2..]
    } else {
        path
    }
}

fn check_overly_broad_wildcards(
    criteria: &[&Criterion],
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    let mut has_leaf_or_hash = false;
    let mut has_root_ca_only = false;

    for crit in criteria {
        if !crit.operator.is_positive() {
            continue;
        }
        match crit.field {
            Field::PathFull | Field::PathDirectory | Field::PathFileName => {
                for val in &crit.values {
                    if is_broad_path_wildcard(val) {
                        out.push(
                            RawDiagnostic::new(
                                "PAL2002",
                                format!(
                                    "allow rule `{}` uses overly broad wildcard pattern `{val}`",
                                    rule.name
                                ),
                            )
                            .on_rule(set_id, rule.id, set_idx, rule_idx),
                        );
                        return;
                    }
                }
            }
            Field::SignerRootThumbprint | Field::SignerRootThumbprintSha1 | Field::SignerPca => {
                has_root_ca_only = true;
            }
            Field::SignerTbsHash | Field::SignerSpkiSha256
                if crit.signer.as_deref().and_then(|s| s.position) == Some(TbsPosition::Root) =>
            {
                has_root_ca_only = true;
            }
            Field::SignerPublisher
            | Field::SignerLeafThumbprint
            | Field::HashSha256
            | Field::HashSha384
            | Field::HashSha512
            | Field::HashAuthenticodeSha256 => {
                has_leaf_or_hash = true;
            }
            _ => {}
        }
    }

    if has_root_ca_only && !has_leaf_or_hash {
        out.push(
            RawDiagnostic::new(
                "PAL2002",
                format!(
                    "allow rule `{}` trusts an entire root CA without leaf publisher or product constraints",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }
}

/// Checks whether a path/filename wildcard pattern is overly broad (`*`, `C:\*`,
/// `*.exe`, `%OSDrive%\*`, or a mid-path wildcard segment like `C:\*\App\*.exe`).
#[must_use]
pub fn is_broad_path_wildcard(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\").to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "*" | "**"
            | "*.*"
            | "*.exe"
            | "*.dll"
            | "*.ps1"
            | "*.bat"
            | "*.msi"
            | "%osdrive%\\*"
            | "%osdrive%\\**"
            | "%systemdrive%\\*"
    ) {
        return true;
    }
    let without_drive = strip_drive_prefix(&norm);
    if matches!(without_drive, "\\*" | "\\**" | "\\*.*" | "\\*.exe") {
        return true;
    }
    // Wildcard in a non-final path segment spans user-controlled directories (e.g. `C:\*\app\foo.exe`).
    let segments: Vec<&str> = without_drive
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    segments.len() >= 2
        && segments[..segments.len() - 1]
            .iter()
            .any(|seg| seg.contains('*') || seg.contains('?'))
}

fn check_publisher_without_product(
    criteria: &[&Criterion],
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    let has_publisher = criteria.iter().any(|c| {
        c.operator.is_positive()
            && matches!(
                c.field,
                Field::SignerPublisher | Field::SignerLeafThumbprint
            )
    });
    if !has_publisher {
        return;
    }
    let has_product_or_hash = criteria.iter().any(|c| {
        c.operator.is_positive()
            && matches!(
                c.field,
                Field::MetaProductName
                    | Field::MsiProductName
                    | Field::PackageFamilyName
                    | Field::HashSha256
                    | Field::HashSha384
                    | Field::HashSha512
                    | Field::HashAuthenticodeSha256
            )
    });
    if !has_product_or_hash {
        out.push(
            RawDiagnostic::new(
                "PAL2004",
                format!(
                    "signer rule `{}` trusts a publisher without constraining product name (ISM-1471)",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }
}

fn check_signer_catalogue(
    env: &LintEnv<'_>,
    criteria: &[&Criterion],
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    let Some(fleet) = env.fleet() else {
        return;
    };
    if fleet.certificates.is_empty() {
        return;
    }
    for crit in criteria {
        if !crit.operator.is_positive()
            || !matches!(
                crit.field,
                Field::SignerPublisher
                    | Field::SignerLeafThumbprint
                    | Field::SignerLeafThumbprintSha1
                    | Field::SignerRootThumbprint
                    | Field::SignerTbsHash
            )
        {
            continue;
        }
        for val in &crit.values {
            let key = val.trim().to_ascii_lowercase();
            let Some(entry) = fleet.certificates.get(&key) else {
                continue;
            };
            match entry.state {
                SignerCertState::Valid => {}
                SignerCertState::Revoked => {
                    out.push(
                        RawDiagnostic::new(
                            "PAL2005",
                            format!(
                                "rule `{}` references revoked signer certificate `{val}`",
                                rule.name
                            ),
                        )
                        .on_rule(set_id, rule.id, set_idx, rule_idx),
                    );
                }
                SignerCertState::Expired => {
                    let mut diag = RawDiagnostic::new(
                        "PAL2005",
                        format!(
                            "rule `{}` references expired signer certificate `{val}`{}",
                            rule.name,
                            if entry.timestamped {
                                " (timestamped-signature semantics apply)"
                            } else {
                                ""
                            }
                        ),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx);
                    if entry.timestamped {
                        diag = diag.with_severity_override(LintSeverity::Info);
                    }
                    out.push(diag);
                }
            }
        }
    }
}

fn check_allow_lolbin(
    env: &LintEnv<'_>,
    criteria: &[&Criterion],
    lolbins: &BTreeSet<String>,
    loc: (RuleSetId, usize, usize),
    rule: &Rule,
    out: &mut Vec<RawDiagnostic>,
) {
    let (set_id, set_idx, rule_idx) = loc;
    let subscribed = env
        .fleet()
        .is_some_and(|f| f.recommended_app_blocklist_subscribed)
        || env
            .doc
            .rule_sets
            .iter()
            .any(|s| s.mandatory && s.name.to_ascii_lowercase().contains("recommended"));

    for crit in criteria {
        if !crit.operator.is_positive()
            || !matches!(
                crit.field,
                Field::PathFull | Field::PathFileName | Field::MetaOriginalFilename
            )
        {
            continue;
        }
        for val in &crit.values {
            let basename = extract_basename(val);
            if lolbins.contains(&basename) {
                let note = if subscribed {
                    "the subscribed recommended application blocklist overrides this allow rule"
                } else {
                    "the recommended application blocklist is not subscribed, leaving this LOLBin exposed"
                };
                out.push(
                    RawDiagnostic::new(
                        "PAL2007",
                        format!(
                            "allow rule `{}` matches recommended-blocklist binary `{basename}` ({note})",
                            rule.name
                        ),
                    )
                    .on_rule(set_id, rule.id, set_idx, rule_idx),
                );
                return;
            }
        }
    }
}

fn check_unrestricted_interpreter(
    criteria: &[&Criterion],
    set_id: RuleSetId,
    set_idx: usize,
    rule: &Rule,
    rule_idx: usize,
    out: &mut Vec<RawDiagnostic>,
) {
    let mut matched_interp: Option<String> = None;
    let mut has_args_control = false;
    let mut has_admin_criterion = false;

    for crit in criteria {
        if matches!(
            crit.field,
            Field::ProcessCommandLine
                | Field::ProcessArgv
                | Field::ProcessParam
                | Field::ProcessArgCount
        ) {
            has_args_control = true;
        }
        if matches!(crit.field, Field::UserIsAdmin | Field::UserIsSystem)
            && crit.operator == Operator::IsTrue
        {
            has_admin_criterion = true;
        }
        if crit.operator.is_positive()
            && matches!(
                crit.field,
                Field::PathFull | Field::PathFileName | Field::MetaOriginalFilename
            )
        {
            for val in &crit.values {
                let base = extract_basename(val);
                if INTERPRETER_BINARIES.contains(&base.as_str()) {
                    matched_interp = Some(base);
                }
            }
        }
    }

    let admin_scoped = rule.scope.as_deref().is_some_and(scope_is_admin_only);
    if let Some(interp) = matched_interp
        && !has_args_control
        && !has_admin_criterion
        && !admin_scoped
    {
        out.push(
            RawDiagnostic::new(
                "PAL2008",
                format!(
                    "allow rule `{}` permits interpreter `{interp}` for unprivileged users without argument controls (ISM-1491)",
                    rule.name
                ),
            )
            .on_rule(set_id, rule.id, set_idx, rule_idx),
        );
    }
}

fn scope_is_admin_only(scope: &crate::scope::Scope) -> bool {
    let Some(principals) = &scope.principals else {
        return false;
    };
    !principals.include.is_empty()
        && principals.include.iter().all(|p| {
            matches!(
                p,
                PrincipalRef::WellKnown(WellKnown::Administrators | WellKnown::System)
            )
        })
}

fn extract_basename(raw: &str) -> String {
    let norm = raw.trim().replace('/', "\\");
    norm.rsplit('\\')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase()
}

fn is_production_policy(env: &LintEnv<'_>) -> bool {
    let tag_prod = env.doc.policy.metadata.tags.iter().any(|t| {
        let low = t.trim().to_ascii_lowercase().replace(' ', "");
        low == "env:prod" || low == "env:production"
    });
    let label_prod = env.fleet().is_some_and(|f| {
        f.policy_labels
            .get("env")
            .is_some_and(|v| v.eq_ignore_ascii_case("prod") || v.eq_ignore_ascii_case("production"))
    });
    tag_prod || label_prod
}
