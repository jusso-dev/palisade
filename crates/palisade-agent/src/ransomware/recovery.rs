//! Shadow copy and recovery tamper rules (#180).
//!
//! Ransomware removes the ways back before it encrypts: it deletes the
//! volume shadow copies, shrinks their storage so the OS discards them,
//! deletes the backup catalogue, and turns off boot recovery. These rules
//! recognise that from a process's command line, from a direct shadow-copy
//! API deletion and from a stop or disable of the shadow copy and backup
//! services (#179).
//!
//! Command lines are compared after normalisation: lowercase, without
//! quotes and `^` escapes, with `-` and `/` switches treated alike, and with
//! a PowerShell `-EncodedCommand` payload decoded and appended. A tool is
//! recognised by its file name with or without a folder and `.exe`, so a
//! wrapper (`cmd /c ...`, a script host) is caught the same way.

#![forbid(unsafe_code)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use super::{Actor, Mode, Verdict, config::RansomwareProtection, matcher::any_matches};

/// The services that keep shadow copies and backups working.
pub const PROTECTED_SERVICES: &[&str] = &["vss", "swprv", "wbengine", "sdrsvc"];

/// The most bytes of a command line that are examined.
pub const MAX_COMMAND_LINE: usize = 32 * 1024;

/// How recovery was tampered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Technique {
    /// Shadow copies deleted from the command line (the shadow-copy admin
    /// tool, the management instrumentation CLI, the shadow scripting tool,
    /// or PowerShell).
    ShadowCopyDelete,
    /// Shadow-copy storage resized, which discards shadow copies.
    ShadowStorageResize,
    /// The backup catalogue, system-state backups or backups deleted.
    BackupDelete,
    /// Boot recovery turned off.
    BootRecoveryDisabled,
    /// The boot status policy set to ignore all failures.
    BootFailuresIgnored,
    /// Shadow copies deleted through the shadow-copy API.
    ShadowApiDelete,
    /// A shadow copy or backup service stopped.
    ServiceStopped,
    /// A shadow copy or backup service disabled or deleted.
    ServiceDisabled,
}

/// A change to a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceChange {
    /// Stopped.
    Stop,
    /// Start type set to disabled, or the service deleted.
    Disable,
}

/// The technique `command_line` uses to tamper with recovery, if any.
#[must_use]
pub fn classify(command_line: &str) -> Option<Technique> {
    let end = command_line.floor_char_boundary(MAX_COMMAND_LINE);
    let bounded = command_line.get(..end).unwrap_or_default();
    let mut text = normalise(bounded);
    for decoded in encoded_payloads(bounded) {
        text.push(' ');
        text.push_str(&normalise(&decoded));
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    classify_tokens(&tokens).or_else(|| classify_powershell(&text))
}

/// The verdict and technique for `actor` starting with its command line.
#[must_use]
pub fn check_process(config: &RansomwareProtection, actor: &Actor) -> Option<(Technique, Verdict)> {
    if !active(config, actor) {
        return None;
    }
    let technique = classify(actor.command_line.as_deref()?)?;
    Some((technique, Verdict::refused_in(config.mode)))
}

/// The verdict for `actor` deleting shadow copies through the API.
#[must_use]
pub fn check_api_delete(
    config: &RansomwareProtection,
    actor: &Actor,
) -> Option<(Technique, Verdict)> {
    active(config, actor).then_some((Technique::ShadowApiDelete, Verdict::refused_in(config.mode)))
}

/// The verdict for `actor` making `change` to `service`.
#[must_use]
pub fn check_service(
    config: &RansomwareProtection,
    actor: &Actor,
    service: &str,
    change: ServiceChange,
) -> Option<(Technique, Verdict)> {
    if !active(config, actor) || !is_protected_service(service) {
        return None;
    }
    let technique = match change {
        ServiceChange::Stop => Technique::ServiceStopped,
        ServiceChange::Disable => Technique::ServiceDisabled,
    };
    Some((technique, Verdict::refused_in(config.mode)))
}

/// Whether `service` (its short name) is a protected service.
#[must_use]
pub fn is_protected_service(service: &str) -> bool {
    PROTECTED_SERVICES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(service.trim()))
}

fn active(config: &RansomwareProtection, actor: &Actor) -> bool {
    config.mode != Mode::Off
        && config.recovery.enabled
        && !actor.is_agent
        && !any_matches(&config.recovery.allowlist, actor)
}

/// Lowercase, without quotes, `^` escapes and backticks, with `-` switches
/// spelled as `/` switches, `=` and `,` as spaces, and every token reduced
/// to its file name without `.exe` when it names a program.
fn normalise(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '^' | '`'))
        .map(|c| if matches!(c, '=' | ',') { ' ' } else { c })
        .collect::<String>()
        .to_lowercase();
    cleaned
        .split_whitespace()
        .map(|t| {
            if let Some(switch) = t.strip_prefix(['-', '/'])
                && !switch.contains(['\\', '/'])
            {
                return format!("/{switch}");
            }
            let base = t.rsplit(['\\', '/']).next().unwrap_or(t);
            base.strip_suffix(".exe").unwrap_or(base).to_owned()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether `tokens` has `tool`, followed later by every word of `then` in
/// order (each a set of alternatives).
fn has(tokens: &[&str], tool: &str, then: &[&[&str]]) -> bool {
    tokens.iter().enumerate().any(|(i, t)| {
        *t == tool && {
            let mut rest = tokens.get(i + 1..).unwrap_or_default().iter();
            then.iter().all(|alts| rest.any(|t| alts.contains(t)))
        }
    })
}

fn classify_tokens(t: &[&str]) -> Option<Technique> {
    let shadows: &[&str] = &["shadows", "shadow"];
    if has(t, "vssadmin", &[&["delete"], shadows]) || has(t, "diskshadow", &[&["delete"], shadows])
    {
        return Some(Technique::ShadowCopyDelete);
    }
    if has(t, "vssadmin", &[&["resize"], &["shadowstorage"]]) {
        return Some(Technique::ShadowStorageResize);
    }
    if has(
        t,
        "wmic",
        &[&["shadowcopy", "win32_shadowcopy"], &["delete"]],
    ) {
        return Some(Technique::ShadowCopyDelete);
    }
    if has(
        t,
        "wbadmin",
        &[&["delete"], &["catalog", "systemstatebackup", "backup"]],
    ) {
        return Some(Technique::BackupDelete);
    }
    let set: &[&str] = &["/set"];
    if has(
        t,
        "bcdedit",
        &[set, &["recoveryenabled"], &["no", "off", "false", "0"]],
    ) {
        return Some(Technique::BootRecoveryDisabled);
    }
    if has(
        t,
        "bcdedit",
        &[set, &["bootstatuspolicy"], &["ignoreallfailures"]],
    ) {
        return Some(Technique::BootFailuresIgnored);
    }
    for svc in PROTECTED_SERVICES {
        for tool in ["net", "net1", "sc"] {
            if has(t, tool, &[&["stop"], &[svc]]) {
                return Some(Technique::ServiceStopped);
            }
        }
        if has(t, "sc", &[&["config"], &[svc], &["disabled"]])
            || has(t, "sc", &[&["delete"], &[svc]])
        {
            return Some(Technique::ServiceDisabled);
        }
    }
    None
}

fn classify_powershell(text: &str) -> Option<Technique> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("win32_shadowcopy")
        && [
            "remove-wmiobject",
            "remove-ciminstance",
            ".delete()",
            "invoke-cimmethod",
            "rwmi",
            "rcim",
        ]
        .iter()
        .any(|v| compact.contains(v))
    {
        return Some(Technique::ShadowCopyDelete);
    }
    if [
        "remove-wbbackupset",
        "remove-wbcatalog",
        "remove-wbsystemstatebackup",
    ]
    .iter()
    .any(|v| compact.contains(v))
    {
        return Some(Technique::BackupDelete);
    }
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for svc in PROTECTED_SERVICES {
        if has(&tokens, "stop-service", &[&[svc]]) || has(&tokens, "spsv", &[&[svc]]) {
            return Some(Technique::ServiceStopped);
        }
        if has(&tokens, "set-service", &[&[svc], &["disabled"]]) {
            return Some(Technique::ServiceDisabled);
        }
    }
    None
}

fn is_encoded_command_switch(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let Some(name) = lower.strip_prefix(['-', '/']) else {
        return false;
    };
    // PowerShell accepts any prefix of a parameter name, and `-ec`.
    name == "ec" || (name.starts_with('e') && "encodedcommand".starts_with(name))
}

fn decode_utf16le_base64(payload: &str) -> Option<String> {
    let bytes = STANDARD.decode(payload).ok()?;
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16(&units).ok()
}

/// The decoded payloads of PowerShell `-EncodedCommand` switches (and their
/// abbreviations) in `raw`: base64 of UTF-16LE text.
fn encoded_payloads(raw: &str) -> Vec<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '^' | '`'))
        .collect();
    let tokens: Vec<&str> = cleaned.split_whitespace().collect();
    let mut out = Vec::new();
    for (i, &token) in tokens.iter().enumerate() {
        let candidate = if let Some((switch, inline_payload)) = token.split_once(':') {
            if is_encoded_command_switch(switch) {
                if !inline_payload.is_empty() {
                    Some(inline_payload)
                } else {
                    tokens.get(i + 1).copied()
                }
            } else {
                None
            }
        } else if is_encoded_command_switch(token) {
            tokens.get(i + 1).copied()
        } else {
            None
        };

        if let Some(payload) = candidate
            && let Some(text) = decode_utf16le_base64(payload)
        {
            out.push(text);
            if out.len() >= 4 {
                break;
            }
        }
    }
    out
}
