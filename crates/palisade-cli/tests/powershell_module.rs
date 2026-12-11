//! Cross-platform validation tests for the Palisade PowerShell module (#195).
//!
//! Runs under `cargo test` / `cargo nextest` on macOS, Linux, and Windows without
//! requiring `pwsh` to be installed.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Official PowerShell approved verbs (`Get-Verb` across Windows PowerShell 5.1
/// and PowerShell 7.x).
const APPROVED_VERBS: &[&str] = &[
    // Common
    "Add",
    "Clear",
    "Close",
    "Copy",
    "Enter",
    "Exit",
    "Find",
    "Format",
    "Get",
    "Hide",
    "Join",
    "Lock",
    "Move",
    "New",
    "Open",
    "Optimize",
    "Pop",
    "Push",
    "Redo",
    "Remove",
    "Rename",
    "Reset",
    "Resize",
    "Search",
    "Select",
    "Set",
    "Show",
    "Skip",
    "Split",
    "Step",
    "Switch",
    "Undo",
    "Unlock",
    "Watch",
    // Communications
    "Connect",
    "Disconnect",
    "Read",
    "Receive",
    "Send",
    "Write",
    // Data
    "Backup",
    "Checkpoint",
    "Compare",
    "Compress",
    "Convert",
    "ConvertFrom",
    "ConvertTo",
    "Dismount",
    "Edit",
    "Expand",
    "Export",
    "Group",
    "Import",
    "Initialize",
    "Limit",
    "Merge",
    "Mount",
    "Out",
    "Publish",
    "Restore",
    "Save",
    "Sync",
    "Unpublish",
    "Update",
    // Diagnostic
    "Debug",
    "Measure",
    "Ping",
    "Repair",
    "Resolve",
    "Test",
    "Trace",
    // Lifecycle
    "Approve",
    "Assert",
    "Build",
    "Complete",
    "Confirm",
    "Deny",
    "Deploy",
    "Disable",
    "Enable",
    "Install",
    "Invoke",
    "Register",
    "Request",
    "Restart",
    "Resume",
    "Start",
    "Stop",
    "Submit",
    "Suspend",
    "Uninstall",
    "Unregister",
    "Wait",
    // Security
    "Block",
    "Grant",
    "Protect",
    "Revoke",
    "Unblock",
    "Unprotect",
    // Other
    "Use",
];

const EXPECTED_CMDLETS: &[&str] = &[
    // Connection
    "Connect-Palisade",
    "Disconnect-Palisade",
    "Get-PalisadeConnection",
    // Computers
    "Get-PalComputer",
    "Set-PalComputer",
    "Move-PalComputer",
    "Remove-PalComputer",
    "Invoke-PalComputerAction",
    "Get-PalEffectivePolicy",
    // Groups
    "Get-PalGroup",
    "New-PalGroup",
    "Set-PalGroup",
    "Remove-PalGroup",
    "Copy-PalGroup",
    "Get-PalGroupMember",
    "Get-PalGroupSetting",
    "Set-PalGroupSetting",
    "Get-PalGroupMapping",
    "New-PalGroupMapping",
    "Set-PalGroupMapping",
    "Remove-PalGroupMapping",
    "Test-PalGroupMapping",
    // Policies
    "Get-PalPolicy",
    "New-PalPolicy",
    "Set-PalPolicy",
    "Remove-PalPolicy",
    "Get-PalPolicyVersion",
    "Compare-PalPolicy",
    "Restore-PalPolicyVersion",
    "Publish-PalPolicy",
    "Export-PalPolicy",
    "Import-PalPolicy",
    // Rules
    "Get-PalRule",
    "New-PalRule",
    "Set-PalRule",
    "Remove-PalRule",
    "Enable-PalRule",
    "Disable-PalRule",
    "Get-PalRuleHit",
    "Find-PalMatchingRule",
    "Get-PalRuleGroup",
    "New-PalRuleGroup",
    "Set-PalRuleGroup",
    "Remove-PalRuleGroup",
    "Add-PalRuleGroupMember",
    "Remove-PalRuleGroupMember",
    // Files
    "Get-PalFile",
    "Find-PalFile",
    "Set-PalFileState",
    "Get-PalFileHistory",
    "Test-PalHash",
    // Requests
    "Get-PalRequest",
    "Approve-PalRequest",
    "Deny-PalRequest",
    "Invoke-PalRequestAction",
    // Governance
    "Get-PalException",
    "New-PalException",
    "Set-PalException",
    "New-PalOverrideCode",
    "Get-PalOverrideCode",
    "Revoke-PalOverrideCode",
    "Start-PalMaintenanceWindow",
    "Stop-PalMaintenanceWindow",
    // Events & Audit
    "Get-PalEvent",
    "Receive-PalEvent",
    "Get-PalAuditLog",
    // Admin
    "Get-PalUser",
    "New-PalUser",
    "Set-PalUser",
    "Remove-PalUser",
    "Get-PalRole",
    "New-PalRole",
    "Set-PalRole",
    "Remove-PalRole",
    "Get-PalRoleBinding",
    "New-PalRoleBinding",
    "Set-PalRoleBinding",
    "Remove-PalRoleBinding",
    "Get-PalApiClient",
    "New-PalApiClient",
    "Set-PalApiClient",
    "Remove-PalApiClient",
    "Reset-PalApiClientSecret",
    "Get-PalWebhook",
    "New-PalWebhook",
    "Set-PalWebhook",
    "Remove-PalWebhook",
    "Test-PalWebhook",
    // Jobs & Raw API
    "Get-PalJob",
    "Wait-PalJob",
    "Stop-PalJob",
    "Invoke-PalApi",
    // Offline Local Helpers
    "Get-PalFileInformation",
    "Test-PalPolicy",
    "Invoke-PalPolicyLint",
    "Invoke-PalPolicyTest",
    "Invoke-PalPolicySimulation",
    "Get-PalLocalPolicy",
    "Get-PalLocalEvent",
];

const HIGH_IMPACT_CMDLETS: &[&str] = &[
    "Remove-PalComputer",
    "Invoke-PalComputerAction",
    "Remove-PalGroup",
    "Remove-PalGroupMapping",
    "Remove-PalPolicy",
    "Restore-PalPolicyVersion",
    "Publish-PalPolicy",
    "Remove-PalRule",
    "Remove-PalRuleGroup",
    "Remove-PalRuleGroupMember",
    "New-PalOverrideCode",
    "Revoke-PalOverrideCode",
    "Remove-PalUser",
    "Remove-PalRole",
    "Remove-PalRoleBinding",
    "Remove-PalApiClient",
    "Reset-PalApiClientSecret",
    "Remove-PalWebhook",
    "Stop-PalJob",
];

const MUTATING_VERBS: &[&str] = &[
    "Set", "New", "Remove", "Move", "Copy", "Approve", "Deny", "Revoke", "Publish", "Restore",
    "Import", "Enable", "Disable", "Add", "Start", "Stop", "Reset",
];

const MUTATING_EXTRA: &[&str] = &[
    "Disconnect-Palisade",
    "Invoke-PalComputerAction",
    "Invoke-PalRequestAction",
    "Invoke-PalApi",
];

fn module_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../powershell/Palisade")
}

/// Extracts single-quoted string literals inside `Key = @( ... )` from a `.psd1` manifest.
fn parse_psd1_array(manifest: &str, key: &str) -> Vec<String> {
    let mut in_array = false;
    let mut items = Vec::new();
    let mut paren_depth: usize = 0;

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if !in_array {
            if let Some(rest) = line.strip_prefix(key) {
                let rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    let after_eq = after_eq.trim_start();
                    if let Some(after_at) = after_eq.strip_prefix("@(") {
                        in_array = true;
                        paren_depth = 1;
                        collect_single_quoted(after_at, &mut items);
                        for ch in after_at.chars() {
                            match ch {
                                '(' => paren_depth += 1,
                                ')' => {
                                    paren_depth = paren_depth.saturating_sub(1);
                                    if paren_depth == 0 {
                                        in_array = false;
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        } else {
            collect_single_quoted(line, &mut items);
            for ch in line.chars() {
                match ch {
                    '(' => paren_depth += 1,
                    ')' => {
                        paren_depth = paren_depth.saturating_sub(1);
                        if paren_depth == 0 {
                            in_array = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    items
}

fn collect_single_quoted(s: &str, out: &mut Vec<String>) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            if i < bytes.len() {
                out.push(s[start..i].to_owned());
                i += 1;
            }
        } else {
            i += 1;
        }
    }
}

/// Parses `function <Name> { ... }` blocks from all `Public/*.ps1` files.
fn load_public_functions() -> BTreeMap<String, String> {
    let public_dir = module_dir().join("Public");
    let mut entries: Vec<PathBuf> = fs::read_dir(&public_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ps1"))
        .collect();
    entries.sort();

    let mut functions = BTreeMap::new();
    for path in entries {
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mut idx = 0;
        while idx < lines.len() {
            let trimmed = lines[idx].trim_start();
            if let Some(after_fn) = trimmed.strip_prefix("function ") {
                let name = after_fn
                    .split(|c: char| c.is_whitespace() || c == '{' || c == '(')
                    .next()
                    .unwrap_or("")
                    .to_owned();
                if !name.is_empty() {
                    let start = idx;
                    let mut depth: i32 = 0;
                    let mut seen_open = false;
                    let mut end = idx;
                    while idx < lines.len() {
                        for ch in lines[idx].chars() {
                            if ch == '{' {
                                depth += 1;
                                seen_open = true;
                            } else if ch == '}' {
                                depth -= 1;
                            }
                        }
                        end = idx;
                        idx += 1;
                        if seen_open && depth == 0 {
                            break;
                        }
                    }
                    let body = lines[start..=end].join("\n");
                    let prev = functions.insert(name.clone(), body);
                    assert!(
                        prev.is_none(),
                        "duplicate function definition for {name} in {}",
                        path.display()
                    );
                    continue;
                }
            }
            idx += 1;
        }
    }

    functions
}

fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_all_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Validates basic XML well-formedness (balanced tags, valid declaration, no unclosed tags).
fn assert_well_formed_xml(xml: &str) {
    let trimmed = xml.trim();
    assert!(
        trimmed.starts_with("<?xml "),
        "XML must start with an XML declaration"
    );

    let mut stack: Vec<String> = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    let mut root_count = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(close_pos) = trimmed[i..].find('>').map(|rel| i + rel) else {
                panic!("unclosed XML tag '<'");
            };
            let token = trimmed[i + 1..close_pos].trim();
            assert!(!token.is_empty(), "empty XML tag '<>'");

            if token.starts_with('?') {
                assert!(
                    token.ends_with('?'),
                    "malformed XML processing instruction: <{token}>"
                );
            } else if token.starts_with("!--") {
                assert!(token.ends_with("--"), "unclosed XML comment");
            } else if let Some(closing) = token.strip_prefix('/') {
                let tag_name = closing.trim();
                let popped = stack
                    .pop()
                    .unwrap_or_else(|| panic!("unexpected closing tag </{tag_name}>"));
                assert_eq!(
                    popped, tag_name,
                    "mismatched closing tag: expected </{popped}>, found </{tag_name}>"
                );
            } else {
                let self_closing = token.ends_with('/');
                let name = token
                    .trim_end_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap();
                assert!(
                    !name.is_empty()
                        && name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':'),
                    "invalid XML tag name '{name}'"
                );
                if stack.is_empty() {
                    root_count += 1;
                }
                if !self_closing {
                    stack.push(name.to_owned());
                }
            }
            i = close_pos + 1;
        } else {
            i += 1;
        }
    }

    assert!(stack.is_empty(), "unclosed XML tags remaining: {stack:?}");
    assert_eq!(root_count, 1, "XML document must have exactly one root tag");
}

#[test]
fn manifest_declares_editions_exports_and_approved_verbs() {
    let manifest_path = module_dir().join("Palisade.psd1");
    let manifest = fs::read_to_string(&manifest_path).unwrap();

    assert!(
        manifest.contains("RootModule") && manifest.contains("'Palisade.psm1'"),
        "manifest must set RootModule = 'Palisade.psm1'"
    );
    assert!(
        manifest.contains("PowerShellVersion") && manifest.contains("'5.1'"),
        "manifest must declare PowerShellVersion = '5.1'"
    );

    let editions = parse_psd1_array(&manifest, "CompatiblePSEditions");
    assert!(
        editions.iter().any(|e| e == "Desktop") && editions.iter().any(|e| e == "Core"),
        "CompatiblePSEditions must include both Desktop and Core; found {editions:?}"
    );

    let formats = parse_psd1_array(&manifest, "FormatsToProcess");
    assert_eq!(
        formats,
        vec!["Palisade.Format.ps1xml".to_owned()],
        "FormatsToProcess must include Palisade.Format.ps1xml"
    );

    let exported = parse_psd1_array(&manifest, "FunctionsToExport");
    assert!(
        !exported.iter().any(|f| f.contains('*')),
        "FunctionsToExport must not contain wildcards"
    );

    let exported_set: BTreeSet<&str> = exported.iter().map(String::as_str).collect();
    assert_eq!(
        exported_set.len(),
        exported.len(),
        "FunctionsToExport must not contain duplicate entries"
    );

    for expected in EXPECTED_CMDLETS {
        assert!(
            exported_set.contains(expected),
            "expected cmdlet {expected} missing from Palisade.psd1 FunctionsToExport"
        );
    }

    let approved: BTreeSet<&str> = APPROVED_VERBS.iter().copied().collect();
    for cmdlet in &exported {
        let (verb, noun) = cmdlet
            .split_once('-')
            .unwrap_or_else(|| panic!("cmdlet '{cmdlet}' is not in Verb-Noun format"));
        assert!(
            approved.contains(verb),
            "cmdlet '{cmdlet}' uses unapproved PowerShell verb '{verb}'"
        );
        assert!(
            noun.starts_with("Pal"),
            "cmdlet '{cmdlet}' noun must use the Pal / Palisade prefix"
        );
    }
}

#[test]
fn every_exported_cmdlet_has_definition_help_and_psm1_export() {
    let manifest = fs::read_to_string(module_dir().join("Palisade.psd1")).unwrap();
    let psm1 = fs::read_to_string(module_dir().join("Palisade.psm1")).unwrap();
    let exported = parse_psd1_array(&manifest, "FunctionsToExport");
    let functions = load_public_functions();

    for cmdlet in &exported {
        assert!(
            psm1.contains(&format!("'{cmdlet}'")),
            "Palisade.psm1 must export '{cmdlet}'"
        );

        let body = functions
            .get(cmdlet)
            .unwrap_or_else(|| panic!("missing function definition for '{cmdlet}'"));
        assert!(
            body.contains(".SYNOPSIS"),
            "function '{cmdlet}' is missing comment-based .SYNOPSIS help"
        );
        assert!(
            body.contains(".EXAMPLE"),
            "function '{cmdlet}' is missing comment-based .EXAMPLE help"
        );
    }

    let exported_set: BTreeSet<String> = exported.into_iter().collect();
    for defined in functions.keys() {
        assert!(
            exported_set.contains(defined),
            "public function '{defined}' is defined in Public/*.ps1 but missing from FunctionsToExport"
        );
    }
}

#[test]
fn mutating_and_high_impact_cmdlets_declare_should_process() {
    let functions = load_public_functions();
    let mutating_verbs: BTreeSet<&str> = MUTATING_VERBS.iter().copied().collect();
    let mutating_extra: BTreeSet<&str> = MUTATING_EXTRA.iter().copied().collect();
    let high_impact: BTreeSet<&str> = HIGH_IMPACT_CMDLETS.iter().copied().collect();

    for (name, body) in &functions {
        let verb = name.split('-').next().unwrap_or("");
        let is_mutating = mutating_verbs.contains(verb) || mutating_extra.contains(name.as_str());

        if is_mutating {
            assert!(
                body.contains("SupportsShouldProcess = $true"),
                "mutating cmdlet '{name}' must declare SupportsShouldProcess = $true"
            );
            assert!(
                body.contains("$PSCmdlet.ShouldProcess("),
                "mutating cmdlet '{name}' must guard mutation with $PSCmdlet.ShouldProcess(...)"
            );
        }

        if high_impact.contains(name.as_str()) {
            assert!(
                body.contains("ConfirmImpact = 'High'"),
                "high-impact cmdlet '{name}' must declare ConfirmImpact = 'High'"
            );
        }
    }
}

#[test]
fn zero_tls_bypass_anywhere_in_powershell_module() {
    let mut files = Vec::new();
    collect_all_files(&module_dir(), &mut files);
    assert!(
        !files.is_empty(),
        "expected files under powershell/Palisade/"
    );

    let forbidden = [
        "-skipcertificatecheck",
        "servercertificatevalidationcallback",
        "servicepointmanager]::servercertificate",
        "trustallcerts",
        "ignorecertificateerrors",
    ];

    for file in files {
        let content = fs::read_to_string(&file).unwrap();
        let lower = content.to_ascii_lowercase();
        for needle in forbidden {
            assert!(
                !lower.contains(needle),
                "forbidden TLS bypass pattern '{needle}' found in {}",
                file.display()
            );
        }
    }
}

#[test]
fn format_ps1xml_is_well_formed_and_covers_core_types() {
    let format_path = module_dir().join("Palisade.Format.ps1xml");
    let xml = fs::read_to_string(&format_path).unwrap();
    assert_well_formed_xml(&xml);

    for expected_type in [
        "Palisade.Computer",
        "Palisade.Group",
        "Palisade.Policy",
        "Palisade.Rule",
        "Palisade.Request",
        "Palisade.Event",
        "Palisade.FileInformation",
        "Palisade.PolicyTestResult",
    ] {
        let needle = format!("<TypeName>{expected_type}</TypeName>");
        assert!(
            xml.contains(&needle),
            "Palisade.Format.ps1xml must define a view for {expected_type}"
        );
    }
}
