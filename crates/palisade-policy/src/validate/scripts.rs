//! Script-policy semantic validation and security lints (#92, #94, #95, #96, #99).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::model::{
    ActionKind, Criterion, Field, FieldClass, Match, ObjectType, Operator, PolicyDocument, Rule,
};
use crate::scripts::amsi_rules::ContentRuleMatch;
use crate::scripts::mode::EffectiveScriptMode;
use crate::scripts::powershell::PowerShellLanguageMode;
use crate::scripts::registry::ScriptRegistry;

use super::{ErrorCode, Validator};

/// PowerShell flag fragments that indicate a fragile raw command-line match (#99).
const PS_PARAM_FRAGMENTS: &[&str] = &[
    "-enc",
    "-encodedcommand",
    "-ec ",
    "-command",
    "-ep ",
    "-executionpolicy",
    "-nop",
    "-noprofile",
    "-noni",
    "-noninteractive",
    "-w hidden",
    "-windowstyle",
    "-version ",
    "-v 2",
    "-file ",
    "/enc",
    "/encodedcommand",
    "/command",
    "/ep ",
    "/nop",
];

/// Common script host image names whose command-line-only allow rules are unsafe.
const SCRIPT_HOST_NAMES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "pwsh",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
    "python3.exe",
    "py.exe",
    "java.exe",
    "javaw.exe",
    "javaws.exe",
    "node.exe",
    "perl.exe",
    "ruby.exe",
    "tclsh.exe",
    "bash",
    "sh",
];

impl Validator {
    pub(super) fn scripts(&mut self, doc: &PolicyDocument) {
        self.validate_script_settings(doc);
        self.lint_script_rules(doc);
    }

    fn validate_script_settings(&mut self, doc: &PolicyDocument) {
        let Some(ref cfg) = doc.policy.settings.scripts else {
            return;
        };
        let base = "/policy/settings/scripts";

        // 1. Validate PowerShell full-language risk acknowledgement (#94).
        if cfg.powershell.language_mode == PowerShellLanguageMode::Full
            && !cfg.powershell.full_language_risk_acknowledged
        {
            self.push(
                ErrorCode::InvalidScriptSettings,
                &format!("{base}/powershell/language_mode"),
                "`powershell.language_mode: full` weakens script lockdown and requires `full_language_risk_acknowledged: true`",
            );
        }

        // 2. Validate AMSI buffer bounds and content rule regexes (#96).
        if !(16..=4096).contains(&cfg.amsi.max_buffer_kib) {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/amsi/max_buffer_kib"),
                format!(
                    "`amsi.max_buffer_kib` is {}; expected 16..=4096",
                    cfg.amsi.max_buffer_kib
                ),
            );
        }
        for (idx, rule) in cfg.amsi.content_rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                self.push(
                    ErrorCode::InvalidScriptSettings,
                    &format!("{base}/amsi/content_rules/{idx}/id"),
                    "AMSI content rule `id` must not be empty",
                );
            }
            if let ContentRuleMatch::Regex { ref pattern } = rule.matcher
                && regex_automata::meta::Regex::new(pattern).is_err()
            {
                self.push(
                    ErrorCode::InvalidRegex,
                    &format!("{base}/amsi/content_rules/{idx}/matcher/pattern"),
                    format!("invalid AMSI content rule regex `{pattern}`"),
                );
            }
        }

        // 2b. Validate office suite macro controls (#101).
        for (suffix, message) in cfg.office_macro.problems() {
            self.push(
                ErrorCode::InvalidScriptSettings,
                &format!("{base}/office_macro/{suffix}"),
                message,
            );
        }
        for (suffix, message) in cfg.office_macro_policy.problems() {
            self.push(
                ErrorCode::InvalidScriptSettings,
                &format!("{base}/office_macro_policy/{suffix}"),
                message,
            );
        }

        // 3. Validate custom types & registry invariants (#92).
        let registry = match cfg.build_registry() {
            Ok((reg, warnings)) => {
                for issue in warnings {
                    self.push(
                        ErrorCode::CustomScriptTypeExtensionOverlap,
                        &format!("{base}/custom_types"),
                        issue.message,
                    );
                }
                reg
            }
            Err(issues) => {
                for issue in issues {
                    let code = if issue.is_error {
                        ErrorCode::InvalidScriptSettings
                    } else {
                        ErrorCode::CustomScriptTypeExtensionOverlap
                    };
                    self.push(code, &format!("{base}/custom_types"), issue.message);
                }
                ScriptRegistry::builtin()
            }
        };

        // 4. Warn if any unenlightened script type is in effective `enforce` mode
        // without interpreter restriction or argument rules (#92).
        let (restricted_processors, has_argument_rules) = collect_script_controls(doc);
        for st in &registry.types {
            if st.enlightened || st.processors.is_empty() {
                continue;
            }
            let res = cfg.effective_mode_for(&st.id);
            if res.effective != EffectiveScriptMode::Enforce {
                continue;
            }
            let has_proc_control = st.processors.iter().any(|proc_id| {
                if restricted_processors.contains(proc_id.as_str()) {
                    return true;
                }
                registry.processor_by_id(proc_id).is_some_and(|p| {
                    p.image_names
                        .iter()
                        .any(|img| restricted_processors.contains(&img.to_ascii_lowercase()))
                })
            });
            if !has_proc_control && !has_argument_rules {
                self.push(
                    ErrorCode::UnenlightenedHostImplicitBypass,
                    &format!("{base}/types/{}", st.id.as_str()),
                    format!(
                        "implicit bypass: {} is not controlled unless the interpreter is restricted or argument rules exist",
                        st.id.as_str()
                    ),
                );
            }
        }
    }

    fn lint_script_rules(&mut self, doc: &PolicyDocument) {
        let strict_signers = doc
            .policy
            .settings
            .scripts
            .as_ref()
            .is_none_or(|s| s.strict_script_signers);

        for (rs_idx, rs) in doc.rule_sets.iter().enumerate() {
            for (r_idx, rule) in rs.rules.iter().enumerate() {
                if !rule.enabled {
                    continue;
                }
                let rpath = format!("/rule_sets/{rs_idx}/rules/{r_idx}");
                let mut criteria = Vec::new();
                collect_criteria(&rule.match_, &mut criteria);

                // A. Raw `contains`/`wildcard` on PowerShell command-line parameters (#99).
                for crit in &criteria {
                    if is_raw_ps_param_match(crit) {
                        let field_name = if crit.field == Field::ProcessCommandLine {
                            "process.command_line"
                        } else {
                            "process.argv"
                        };
                        self.push(
                            ErrorCode::RawPowerShellParamMatch,
                            &format!("{rpath}/match"),
                            format!(
                                "raw `{:?}` match on `{field_name}` for PowerShell parameters is easily bypassed by abbreviations or Unicode dashes; use `process.param` instead",
                                crit.operator
                            ),
                        );
                        break;
                    }
                }

                let is_permitting = matches!(
                    rule.action.kind(),
                    ActionKind::Allow
                        | ActionKind::AllowElevated
                        | ActionKind::AllowContained
                        | ActionKind::TrustSource
                );
                if !is_permitting {
                    continue;
                }

                // B. ISM-1471 strict script-signer lint (#95).
                if strict_signers && rule_targets_scripts(rule, &criteria) {
                    let has_broad_signer = criteria.iter().any(|c| {
                        matches!(
                            c.field,
                            Field::SignerPublisher
                                | Field::SignerIssuer
                                | Field::SignerRootThumbprint
                                | Field::SignerPca
                        )
                    });
                    let has_tight_pin = criteria.iter().any(|c| {
                        matches!(
                            c.field,
                            Field::MetaProductName
                                | Field::SignerLeafThumbprint
                                | Field::SignerTbsHash
                                | Field::HashSha256
                                | Field::HashScriptNormalisedSha256
                                | Field::HashAuthenticodeSha256
                        )
                    });
                    if has_broad_signer && !has_tight_pin {
                        self.push(
                            ErrorCode::ScriptSignerMissingProduct,
                            &format!("{rpath}/match"),
                            "script allow rule pins a publisher/issuer/root without `meta.product_name`, leaf thumbprint, or script hash (ISM-1471 strict script-signer check)",
                        );
                    }
                }

                // C. Command-line-only allow lint (#98, #99).
                if is_cmdline_only_script_host_allow(&criteria) {
                    self.push(
                        ErrorCode::CmdlineOnlyAllow,
                        &format!("{rpath}/match"),
                        "permitting a script host solely via filename and command-line or module criteria is fragile; pair with a script hash, signer, or protected path",
                    );
                }
            }
        }
    }
}

fn collect_criteria<'a>(node: &'a Match, out: &mut Vec<&'a Criterion>) {
    match node {
        Match::All(children) | Match::Any(children) => {
            for ch in children {
                collect_criteria(ch, out);
            }
        }
        Match::Not(child) => collect_criteria(child, out),
        Match::Criterion(c) => out.push(c),
        Match::Ref(_) => {}
    }
}

fn rule_targets_scripts(rule: &Rule, criteria: &[&Criterion]) -> bool {
    if rule
        .object_types
        .iter()
        .any(|t| matches!(t, ObjectType::Script(_)))
    {
        return true;
    }
    criteria.iter().any(|c| {
        matches!(
            c.field,
            Field::ScriptType | Field::ScriptProcessor | Field::HashScriptNormalisedSha256
        )
    })
}

fn is_raw_ps_param_match(crit: &Criterion) -> bool {
    if !matches!(crit.field, Field::ProcessCommandLine | Field::ProcessArgv) {
        return false;
    }
    if !matches!(
        crit.operator,
        Operator::Contains
            | Operator::Wildcard
            | Operator::StartsWith
            | Operator::EndsWith
            | Operator::Regex
    ) {
        return false;
    }
    crit.values.iter().any(|val| {
        let lower = val.to_ascii_lowercase();
        PS_PARAM_FRAGMENTS.iter().any(|frag| lower.contains(frag))
    })
}

fn is_cmdline_only_script_host_allow(criteria: &[&Criterion]) -> bool {
    let has_cmdline_or_module = criteria.iter().any(|c| {
        matches!(
            c.field,
            Field::ProcessCommandLine
                | Field::ProcessArgv
                | Field::ProcessParam
                | Field::ProcessDecodedCmdline
                | Field::PythonModule
        )
    });
    if !has_cmdline_or_module {
        return false;
    }

    let has_strong_identity = criteria.iter().any(|c| {
        matches!(
            c.field.class(),
            FieldClass::Hash { .. } | FieldClass::Digest
        ) || matches!(
            c.field,
            Field::SignerPublisher
                | Field::SignerLeafThumbprint
                | Field::SignerTbsHash
                | Field::PathFull
                | Field::PathDirectory
        )
    });
    if has_strong_identity {
        return false;
    }

    // Weak filename/original-filename match targeting a known script host,
    // or a `python.module` criterion without strong interpreter/script identity.
    criteria.iter().any(|c| {
        if c.field == Field::PythonModule {
            return true;
        }
        if matches!(
            c.field,
            Field::PathFileName | Field::MetaOriginalFilename | Field::ScriptProcessor
        ) {
            return c.values.iter().any(|v| {
                let lower = v.to_ascii_lowercase();
                SCRIPT_HOST_NAMES.iter().any(|h| *h == lower)
            });
        }
        false
    })
}

fn collect_script_controls(doc: &PolicyDocument) -> (BTreeSet<String>, bool) {
    let mut processors = BTreeSet::new();
    let mut has_arg_rules = false;

    for rs in &doc.rule_sets {
        for rule in &rs.rules {
            if !rule.enabled {
                continue;
            }
            let mut criteria = Vec::new();
            collect_criteria(&rule.match_, &mut criteria);
            for c in criteria {
                if matches!(
                    c.field,
                    Field::ProcessParam
                        | Field::ProcessCommandLine
                        | Field::ProcessDecodedCmdline
                        | Field::ProcessArgv
                ) {
                    has_arg_rules = true;
                }
                if matches!(
                    c.field,
                    Field::PathFileName
                        | Field::MetaOriginalFilename
                        | Field::ScriptProcessor
                        | Field::PathFull
                ) {
                    for v in &c.values {
                        let base = v
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(v)
                            .to_ascii_lowercase();
                        processors.insert(base);
                    }
                }
            }
        }
    }
    (processors, has_arg_rules)
}

#[cfg(test)]
mod tests {
    use crate::model::{Criterion, Field, Match, ObjectType, Operator, ScriptKind};
    use crate::scripts::{
        PowerShellLanguageMode, ScriptMasterMode, ScriptSettings, ScriptTypeId, ScriptTypeMode,
        ScriptTypePolicy,
    };
    use crate::test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder};
    use crate::validate::ErrorCode;

    #[test]
    fn ism_1471_strict_script_signer_warns_without_product_or_leaf_pin() {
        let rule = RuleBuilder::allow(
            1,
            Match::Criterion(Criterion::new(
                Field::SignerPublisher,
                Operator::Equals,
                ["Contoso Corp"],
            )),
        )
        .object_types(&[ObjectType::Script(ScriptKind::Powershell)]);
        let doc = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(rule))
            .build();
        let valid = doc.validate().expect("warning only, must still validate");
        assert!(
            valid
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::ScriptSignerMissingProduct),
            "expected ScriptSignerMissingProduct warning: {:?}",
            valid.warnings()
        );

        // Pairing publisher + meta.product_name clears the warning.
        let pinned_rule = RuleBuilder::allow(
            2,
            Match::All(vec![
                Match::Criterion(Criterion::new(
                    Field::SignerPublisher,
                    Operator::Equals,
                    ["Contoso Corp"],
                )),
                Match::Criterion(Criterion::new(
                    Field::MetaProductName,
                    Operator::Equals,
                    ["Contoso Admin Toolkit"],
                )),
            ]),
        )
        .object_types(&[ObjectType::Script(ScriptKind::Powershell)]);
        let doc2 = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(pinned_rule))
            .build();
        let valid2 = doc2.validate().expect("valid");
        assert!(
            !valid2
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::ScriptSignerMissingProduct)
        );
    }

    #[test]
    fn unenlightened_host_in_enforce_warns_without_interpreter_or_arg_rules() {
        let mut scripts = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };
        scripts.types.insert(
            ScriptTypeId::parse(ScriptTypeId::PYTHON).unwrap(),
            ScriptTypePolicy {
                mode: ScriptTypeMode::Enforce,
                ..Default::default()
            },
        );
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.scripts = Some(scripts);
        let valid = doc.validate().expect("valid with warning");
        assert!(
            valid.warnings().iter().any(|w| {
                w.code == ErrorCode::UnenlightenedHostImplicitBypass
                    && w.message.contains("implicit bypass: python")
            }),
            "warnings: {:?}",
            valid.warnings()
        );
    }

    #[test]
    fn raw_contains_on_powershell_param_emits_warning() {
        let rule = RuleBuilder::deny(
            1,
            Match::All(vec![
                Match::Criterion(Criterion::new(
                    Field::PathFileName,
                    Operator::Equals,
                    ["powershell.exe"],
                )),
                Match::Criterion(Criterion::new(
                    Field::ProcessCommandLine,
                    Operator::Contains,
                    ["-enc"],
                )),
            ]),
        );
        let doc = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::blocklist(1).rule(rule))
            .build();
        let valid = doc.validate().expect("valid with warning");
        assert!(
            valid
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::RawPowerShellParamMatch),
            "warnings: {:?}",
            valid.warnings()
        );
    }

    #[test]
    fn cmdline_only_allow_on_script_host_warns() {
        let rule = RuleBuilder::allow(
            1,
            Match::All(vec![
                Match::Criterion(Criterion::new(
                    Field::PathFileName,
                    Operator::Equals,
                    ["python.exe"],
                )),
                Match::Criterion(Criterion::new(
                    Field::ProcessCommandLine,
                    Operator::Contains,
                    ["helper.py"],
                )),
            ]),
        );
        let doc = PolicyBuilder::new()
            .rule_set(RuleSetBuilder::allowlist(1).rule(rule))
            .build();
        let valid = doc.validate().expect("valid with warning");
        assert!(
            valid
                .warnings()
                .iter()
                .any(|w| w.code == ErrorCode::CmdlineOnlyAllow),
            "warnings: {:?}",
            valid.warnings()
        );
    }

    #[test]
    fn full_language_mode_requires_explicit_acknowledgement() {
        let mut scripts = ScriptSettings::default();
        scripts.powershell.language_mode = PowerShellLanguageMode::Full;
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.scripts = Some(scripts);
        let errs = doc.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.code == ErrorCode::InvalidScriptSettings)
        );
    }

    #[test]
    fn office_macro_problems_are_reported_at_their_paths() {
        let mut scripts = ScriptSettings::default();
        scripts.office_macro.publisher_review_days = 0;
        scripts.office_macro_policy.office_version = "sixteen".to_owned();
        let mut doc = PolicyBuilder::new().build();
        doc.policy.settings.scripts = Some(scripts);
        let errs = doc.validate().unwrap_err();
        let paths: Vec<&str> = errs
            .iter()
            .filter(|e| e.code == ErrorCode::InvalidScriptSettings)
            .map(|e| e.path.as_str())
            .collect();
        assert!(
            paths.contains(&"/policy/settings/scripts/office_macro/publisher_review_days"),
            "{paths:?}"
        );
        assert!(
            paths.contains(&"/policy/settings/scripts/office_macro_policy/office_version"),
            "{paths:?}"
        );
    }
}
