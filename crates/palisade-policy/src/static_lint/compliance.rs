//! Essential Eight compliance lint pass (`PAL4001`–`PAL4009`) driven by
//! `e8-ml1`, `e8-ml2`, and `e8-ml3` maturity profiles (#191).

#![forbid(unsafe_code)]

use crate::model::{
    AllowedEventsMode, ControlLevel, Level, Mode, ObjectType, PreexistingPolicy, PromptOption,
    RuleSetKind, ScriptKind,
};
use crate::scripts::{CmdMode, PowerShellLanguageMode, ScriptMasterMode};

use super::{LintCheck, LintEnv, ProfileId, RawDiagnostic};

/// All 16 Essential Eight application-control file types (ISM-1657).
pub const E8_REQUIRED_FILE_TYPES: &[&str] = &[
    "exe", "com", "dll", "ocx", "ps1", "bat", "cmd", "vbs", "js", "wsf", "msi", "msp", "mst",
    "chm", "hta", "cpl",
];

/// Compliance pass implementing `PAL4001`–`PAL4009`.
pub struct CompliancePass;

impl LintCheck for CompliancePass {
    fn check(&self, env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
        check_recommended_app_blocklist(env, out);
        check_vulnerable_driver_blocklist(env, out);
        check_driver_control(env, out);
        check_file_type_coverage(env, out);
        check_allowed_event_logging(env, out);
        check_audit_mode(env, out);
        check_unassigned_servers(env, out);
        check_powershell_clm(env, out);
        check_self_approval_or_bypass(env, out);
    }
}

/// `PAL4001`: recommended application blocklist required at E8 ML2+ (ISM-1544).
fn check_recommended_app_blocklist(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let subscribed = env
        .fleet()
        .is_some_and(|f| f.recommended_app_blocklist_subscribed);
    let embedded = env.doc.rule_sets.iter().any(|set| {
        env.doc.policy.rule_sets.contains(&set.id)
            && set.kind == RuleSetKind::Blocklist
            && set.mandatory
            && has_marker(
                set,
                &[
                    "recommended",
                    "lolbin",
                    "app-blocklist",
                    "application blocklist",
                ],
            )
    });
    if !subscribed && !embedded {
        out.push(
            RawDiagnostic::new(
                "PAL4001",
                "policy does not include or subscribe to the mandatory recommended application blocklist (ISM-1544)",
            )
            .at_pointer("/policy/rule_sets"),
        );
    }
}

/// `PAL4002`: vulnerable driver blocklist required at E8 ML3 (ISM-1659).
fn check_vulnerable_driver_blocklist(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let subscribed = env
        .fleet()
        .is_some_and(|f| f.vulnerable_driver_blocklist_subscribed);
    let embedded = env.doc.rule_sets.iter().any(|set| {
        env.doc.policy.rule_sets.contains(&set.id)
            && set.kind == RuleSetKind::Blocklist
            && set.mandatory
            && has_marker(
                set,
                &[
                    "vulnerable-driver",
                    "vulnerable driver",
                    "driver-blocklist",
                    "driver blocklist",
                ],
            )
    });
    if !subscribed && !embedded {
        out.push(
            RawDiagnostic::new(
                "PAL4002",
                "policy does not include or subscribe to the mandatory vulnerable driver blocklist (ISM-1659)",
            )
            .at_pointer("/policy/rule_sets"),
        );
    }
}

/// `PAL4003`: kernel drivers must be controlled and blocked when unknown (ISM-1658).
fn check_driver_control(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let policy = &env.doc.policy;
    let driver_mode_weak = matches!(
        policy.mode_options.mode_by_type.get(&ObjectType::Driver),
        Some(Mode::Audit | Mode::Learning)
    );
    let driver_unknown_weak = policy
        .unknown
        .by_type
        .get(&ObjectType::Driver)
        .copied()
        .unwrap_or(policy.unknown.default)
        < Level::Block;
    if policy.settings.driver_control != ControlLevel::Enforce
        || driver_mode_weak
        || driver_unknown_weak
    {
        out.push(
            RawDiagnostic::new(
                "PAL4003",
                "kernel driver execution control is not fully enforced (ISM-1658)",
            )
            .at_pointer("/policy/settings/driver_control"),
        );
    }
}

/// `PAL4004`: all 16 Essential Eight file types must be enforced (ISM-1657).
fn check_file_type_coverage(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let policy = &env.doc.policy;
    let excluded_exts: Vec<String> = policy
        .settings
        .events
        .as_ref()
        .map(|ev| {
            ev.excluded_extensions
                .iter()
                .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    let scripts_off = policy
        .settings
        .scripts
        .as_ref()
        .is_some_and(|s| s.mode == ScriptMasterMode::Disabled);
    let cmd_off = policy
        .settings
        .scripts
        .as_ref()
        .is_some_and(|s| s.cmd.mode == CmdMode::Off);
    let msi_off = policy
        .settings
        .scripts
        .as_ref()
        .is_some_and(|s| s.msi.mode == ControlLevel::Off);

    let mut gaps = Vec::new();
    for &ext in E8_REQUIRED_FILE_TYPES {
        let obj_type = match ext {
            "exe" | "com" => ObjectType::Executable,
            "dll" | "ocx" => ObjectType::Library,
            "ps1" => ObjectType::Script(ScriptKind::Powershell),
            "bat" => ObjectType::Script(ScriptKind::Batch),
            "cmd" => ObjectType::Script(ScriptKind::Cmd),
            "vbs" => ObjectType::Script(ScriptKind::Vbscript),
            "js" => ObjectType::Script(ScriptKind::Jscript),
            "wsf" => ObjectType::Script(ScriptKind::Wsf),
            "msi" | "msp" | "mst" => ObjectType::Installer,
            "chm" => ObjectType::CompiledHtml,
            "hta" => ObjectType::HtmlApplication,
            _ => ObjectType::ControlPanelApplet,
        };

        let mode_disabled = matches!(
            policy.mode_options.mode_by_type.get(&obj_type),
            Some(Mode::Audit | Mode::Learning)
        );
        let unknown_weak = matches!(
            policy.unknown.by_type.get(&obj_type),
            Some(Level::Allow | Level::Detect)
        );
        let setting_disabled = match obj_type {
            ObjectType::Library => policy.settings.dll_control == ControlLevel::Off,
            ObjectType::Script(kind) => {
                scripts_off
                    || policy.settings.script_control == ControlLevel::Off
                    || policy.settings.script_control_by_kind.get(&kind) == Some(&ControlLevel::Off)
                    || (matches!(kind, ScriptKind::Batch | ScriptKind::Cmd) && cmd_off)
            }
            ObjectType::Installer => msi_off,
            _ => false,
        };
        let ext_excluded = excluded_exts.iter().any(|e| e == ext);

        if mode_disabled || unknown_weak || setting_disabled || ext_excluded {
            gaps.push(ext);
        }
    }

    if !gaps.is_empty() {
        out.push(
            RawDiagnostic::new(
                "PAL4004",
                format!(
                    "Essential Eight file-type coverage gap for: {} (ISM-1657)",
                    gaps.join(", ")
                ),
            )
            .at_pointer("/policy/settings"),
        );
    }
}

/// `PAL4005`: allowed events must be logged and forwarded off-host (ISM-1660).
fn check_allowed_event_logging(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let off_host = env.fleet().is_some_and(|f| f.off_host_forwarder_configured);
    let allowed_mode = env
        .doc
        .policy
        .settings
        .events
        .as_ref()
        .and_then(|e| e.allowed_mode)
        .unwrap_or(AllowedEventsMode::Summary);

    let gap = match allowed_mode {
        AllowedEventsMode::Off => true,
        AllowedEventsMode::Summary | AllowedEventsMode::PerRule => !off_host,
        AllowedEventsMode::Complete | AllowedEventsMode::FirstSeen => false,
    };
    if gap {
        out.push(
            RawDiagnostic::new(
                "PAL4005",
                "allowed execution events are disabled or summary-only without an off-host forwarder (ISM-1660)",
            )
            .at_pointer("/policy/settings/events"),
        );
    }
}

/// `PAL4006`: audit or learning mode counts as not effective in E8 ML profiles.
fn check_audit_mode(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let policy = &env.doc.policy;
    if matches!(policy.mode, Mode::Audit | Mode::Learning) {
        out.push(
            RawDiagnostic::new(
                "PAL4006",
                format!(
                    "policy base mode is `{:?}` which counts as not effective under Essential Eight",
                    policy.mode
                ),
            )
            .at_pointer("/policy/mode"),
        );
    }
    for (obj_type, mode) in &policy.mode_options.mode_by_type {
        if matches!(mode, Mode::Audit | Mode::Learning) {
            out.push(
                RawDiagnostic::new(
                    "PAL4006",
                    format!(
                        "object type `{obj_type}` runs in `{mode:?}` mode which counts as not effective under Essential Eight"
                    ),
                )
                .at_pointer("/policy/mode_options/mode_by_type"),
            );
        }
    }
}

/// `PAL4007`: unassigned servers (ML2 internet-facing ISM-1490, ML3 all servers ISM-1656).
fn check_unassigned_servers(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let Some(fleet) = env.fleet() else {
        return;
    };
    let all_servers_required =
        env.config.profile == ProfileId::E8Ml3 || env.config.profile == ProfileId::Strict;
    for group in &fleet.server_groups {
        if group.enforcing {
            continue;
        }
        if all_servers_required || group.internet_facing {
            let ism = if group.internet_facing {
                "ISM-1490"
            } else {
                "ISM-1656"
            };
            out.push(
                RawDiagnostic::new(
                    "PAL4007",
                    format!(
                        "server group `{}` has no enforcing application control policy assigned ({ism})",
                        group.name
                    ),
                )
                .at_pointer("/policy"),
            );
        }
    }
}

/// `PAL4008`: PowerShell Constrained Language Mode (CLM) not enforced.
fn check_powershell_clm(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let clm_enforced = env.doc.policy.settings.scripts.as_ref().is_some_and(|s| {
        matches!(
            s.powershell.language_mode,
            PowerShellLanguageMode::ConstrainedForUntrusted
                | PowerShellLanguageMode::ConstrainedAlways
        )
    });
    if !clm_enforced {
        out.push(
            RawDiagnostic::new(
                "PAL4008",
                "PowerShell Constrained Language Mode (CLM) is not enforced in `settings.scripts.powershell`",
            )
            .at_pointer("/policy/settings/scripts"),
        );
    }
}

/// `PAL4009`: self-approval or user bypass permitted (ISM-0846).
fn check_self_approval_or_bypass(env: &LintEnv<'_>, out: &mut Vec<RawDiagnostic>) {
    let u = &env.doc.policy.unknown;
    let prompt_active = u.default == Level::Prompt
        || u.by_location.values().any(|&l| l == Level::Prompt)
        || u.by_origin.values().any(|&l| l == Level::Prompt)
        || u.by_type.values().any(|&l| l == Level::Prompt);
    let prompt_bypass = prompt_active
        && u.prompt
            .options
            .iter()
            .any(|o| matches!(o, PromptOption::AllowOnce | PromptOption::AllowAlwaysLocal));

    if env.fleet().is_some_and(|f| f.self_approval_enabled)
        || prompt_bypass
        || u.default == Level::Allow
        || u.preexisting_policy == PreexistingPolicy::LocalApprove
    {
        out.push(
            RawDiagnostic::new(
                "PAL4009",
                "policy allows user self-approval, local pre-existing approval, or default-allow bypass (ISM-0846)",
            )
            .at_pointer("/policy/unknown"),
        );
    }
}

fn has_marker(set: &crate::model::RuleSet, needles: &[&str]) -> bool {
    let name_low = set.name.to_ascii_lowercase();
    let cat_low = set
        .category_path
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    needles.iter().any(|n| {
        name_low.contains(n)
            || cat_low.contains(n)
            || set
                .metadata
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(n))
    })
}
