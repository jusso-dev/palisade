//! Shared protocol and execution classification for the test-only `pal-guest-helper`
//! guest binary (#26).
//!
//! `pal-guest-helper` runs inside a disposable Windows guest VM to execute a
//! target payload (directly or via a specified launcher) as `paluser`,
//! `paladmin`, or `system`, check whether an execution marker file was created,
//! and emit a structured [`HelperReport`] JSON document on standard output.
//!
//! Crucially, [`classify_execution`] distinguishes a genuine policy block
//! (marker NOT created + Windows access-denied / policy-blocked OS error code)
//! from a launcher error or crash (missing launcher, invalid image format, or
//! non-policy crash), so a broken test launcher can never be mistaken for an
//! enforcement block.

use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VmError};

/// Win32 `ERROR_ACCESS_DENIED` (5).
pub const ERROR_ACCESS_DENIED: i32 = 5;

/// Win32 `ERROR_ACCESS_DISABLED_BY_POLICY` (1260).
pub const ERROR_ACCESS_DISABLED_BY_POLICY: i32 = 1260;

/// Win32 `ERROR_ACCESS_DISABLED_NO_SAFER_UI_BY_POLICY` (786).
pub const ERROR_ACCESS_DISABLED_NO_SAFER_UI_BY_POLICY: i32 = 786;

/// Win32 `ERROR_ACCESS_DISABLED_WEBBLADE` (1277).
pub const ERROR_ACCESS_DISABLED_WEBBLADE: i32 = 1277;

/// Win32 `ERROR_INVALID_IMAGE_HASH` (577) — code integrity policy signature rejection.
pub const ERROR_INVALID_IMAGE_HASH: i32 = 577;

/// Win32 `ERROR_FILE_NOT_FOUND` (2) — launcher or target missing (NEVER a block).
pub const ERROR_FILE_NOT_FOUND: i32 = 2;

/// Win32 `ERROR_PATH_NOT_FOUND` (3) — directory missing (NEVER a block).
pub const ERROR_PATH_NOT_FOUND: i32 = 3;

/// NTSTATUS `STATUS_ACCESS_DENIED` (`0xC0000022` as signed `i32`).
pub const STATUS_ACCESS_DENIED: i32 = -1_073_741_790;

/// NTSTATUS `STATUS_INVALID_IMAGE_HASH` (`0xC0000428` as signed `i32`).
pub const STATUS_INVALID_IMAGE_HASH: i32 = -1_073_740_760;

/// NTSTATUS `STATUS_CONTENT_BLOCKED` (`0xC0000804` as signed `i32`).
pub const STATUS_CONTENT_BLOCKED: i32 = -1_073_739_772;

/// Returns `true` when `code` is a known Windows OS policy-block / code-integrity
/// / access-denied status code.
#[must_use]
pub const fn is_policy_block_error_code(code: i32) -> bool {
    matches!(
        code,
        ERROR_ACCESS_DENIED
            | ERROR_INVALID_IMAGE_HASH
            | ERROR_ACCESS_DISABLED_NO_SAFER_UI_BY_POLICY
            | ERROR_ACCESS_DISABLED_BY_POLICY
            | ERROR_ACCESS_DISABLED_WEBBLADE
            | STATUS_ACCESS_DENIED
            | STATUS_INVALID_IMAGE_HASH
            | STATUS_CONTENT_BLOCKED
    )
}

/// Classification produced by `pal-guest-helper` after attempting to launch a payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperClassification {
    /// Target process ran (marker created and zero exit code).
    Allowed,
    /// Target process never started (no marker) and OS returned a policy-block / access-denied error.
    BlockedByPolicy,
    /// Execution paused awaiting an interactive approval prompt.
    Prompted,
    /// Launcher or target failed to start for a non-policy reason (missing binary, crash, bad args).
    LauncherError,
}

/// Structured JSON report emitted by `pal-guest-helper` on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperReport {
    /// Target payload path.
    pub target: String,
    /// Optional launcher executable used to invoke `target`.
    pub launcher: Option<String>,
    /// Principal requested (`paluser`, `paladmin`, or `system`).
    pub run_as: String,
    /// Process exit code if the launcher ran and terminated.
    pub exit_code: Option<i32>,
    /// Underlying OS error code (Win32 `GetLastError` or NTSTATUS) if spawn failed or returned blocked.
    pub os_error_code: Option<i32>,
    /// Whether the execution marker file was created by the payload.
    pub marker_created: bool,
    /// Resulting execution classification.
    pub classification: HelperClassification,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
}

/// Classifies an execution attempt given marker presence, exit code, and OS error code.
///
/// Rules:
/// 1. If `marker_created` is `true`, the payload executed -> [`HelperClassification::Allowed`].
/// 2. If `marker_created` is `false` and `os_error_code` (or `exit_code`) is a known Windows
///    policy-block / code-integrity / access-denied code -> [`HelperClassification::BlockedByPolicy`].
/// 3. Anything else with `marker_created == false` (missing executable, invalid format, launcher
///    crash, unexpected exit code) -> [`HelperClassification::LauncherError`].
#[must_use]
pub fn classify_execution(
    marker_created: bool,
    exit_code: Option<i32>,
    os_error_code: Option<i32>,
) -> HelperClassification {
    if marker_created {
        return HelperClassification::Allowed;
    }
    if os_error_code.is_some_and(is_policy_block_error_code)
        || exit_code.is_some_and(is_policy_block_error_code)
    {
        return HelperClassification::BlockedByPolicy;
    }
    HelperClassification::LauncherError
}

/// Parameters for invoking a target payload inside `pal-guest-helper`.
#[derive(Debug, Clone)]
pub struct HelperLaunchSpec {
    /// Target file path to execute.
    pub target: String,
    /// Optional explicit launcher binary (for example `rundll32.exe` or `powershell.exe`).
    pub launcher: Option<String>,
    /// Extra arguments passed to the launcher or target.
    pub args: Vec<String>,
    /// Marker file path created by the payload when execution succeeds.
    pub marker_path: Option<String>,
    /// Principal to execute under (`paluser`, `paladmin`, or `system`).
    pub run_as: String,
    /// Optional password for `CreateProcessWithLogonW` / scheduled-task run-as-user on Windows.
    pub password: Option<String>,
}

/// Executes a [`HelperLaunchSpec`] on the current OS and returns a [`HelperReport`].
///
/// On Windows, when `run_as` requests a different principal (`paluser`, `paladmin`,
/// or `system`), execution uses `.NET ProcessStartInfo` (`UserName`/`Password`,
/// which invokes Win32 `CreateProcessWithLogonW`) or a one-shot `schtasks.exe`
/// task for `SYSTEM` / non-interactive sessions, staying within `#![forbid(unsafe_code)]`.
///
/// # Errors
///
/// Returns [`VmError::Io`] if clearing a pre-existing marker file fails.
pub fn execute_helper_launch(spec: &HelperLaunchSpec) -> Result<HelperReport> {
    if let Some(ref marker) = spec.marker_path {
        let p = Path::new(marker);
        if p.exists() {
            std::fs::remove_file(p)
                .map_err(|e| VmError::io(format!("removing stale marker {}", p.display()), e))?;
        }
    }

    let (program, full_args) = match &spec.launcher {
        Some(launcher) => {
            let mut a = spec.args.clone();
            if !a.iter().any(|arg| arg.contains(&spec.target)) {
                a.push(spec.target.clone());
            }
            (launcher.clone(), a)
        }
        None => (spec.target.clone(), spec.args.clone()),
    };

    #[cfg(windows)]
    let outcome =
        run_windows_with_principal(&program, &full_args, &spec.run_as, spec.password.as_deref());

    #[cfg(not(windows))]
    let outcome = run_direct(&program, &full_args);

    let marker_created = spec
        .marker_path
        .as_deref()
        .is_some_and(|m| Path::new(m).exists());

    let (exit_code, os_error_code, stdout, stderr) = outcome;
    let classification = classify_execution(marker_created, exit_code, os_error_code);

    Ok(HelperReport {
        target: spec.target.clone(),
        launcher: spec.launcher.clone(),
        run_as: spec.run_as.clone(),
        exit_code,
        os_error_code,
        marker_created,
        classification,
        stdout,
        stderr,
    })
}

fn run_direct(program: &str, args: &[String]) -> (Option<i32>, Option<i32>, String, String) {
    match Command::new(program).args(args).output() {
        Ok(out) => {
            let code = out.status.code();
            (
                code,
                None,
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }
        Err(err) => (None, err.raw_os_error(), String::new(), err.to_string()),
    }
}

/// Runs `program` under `run_as` on Windows using `CreateProcessWithLogonW`
/// (via .NET `ProcessStartInfo`) or a one-shot `schtasks.exe` task for `SYSTEM`.
#[cfg(windows)]
fn run_windows_with_principal(
    program: &str,
    args: &[String],
    run_as: &str,
    password: Option<&str>,
) -> (Option<i32>, Option<i32>, String, String) {
    let principal = run_as.to_ascii_lowercase();
    if principal == "system" {
        return run_windows_scheduled_task(program, args, "SYSTEM", None);
    }
    if let Some(pw) = password {
        // .NET System.Diagnostics.ProcessStartInfo with UserName + Password and
        // UseShellExecute = false invokes Win32 CreateProcessWithLogonW directly.
        let escaped_prog = program.replace('\'', "''");
        let escaped_args = args.join(" ").replace('\'', "''");
        let escaped_user = run_as.replace('\'', "''");
        let script = format!(
            "$sec = ConvertTo-SecureString $env:PAL_HELPER_PW -AsPlainText -Force; \
             $psi = New-Object System.Diagnostics.ProcessStartInfo; \
             $psi.FileName = '{escaped_prog}'; \
             $psi.Arguments = '{escaped_args}'; \
             $psi.UserName = '{escaped_user}'; \
             $psi.Password = $sec; \
             $psi.UseShellExecute = $false; \
             $psi.RedirectStandardOutput = $true; \
             $psi.RedirectStandardError = $true; \
             try {{ \
               $p = [System.Diagnostics.Process]::Start($psi); \
               $out = $p.StandardOutput.ReadToEnd(); \
               $err = $p.StandardError.ReadToEnd(); \
               $p.WaitForExit(60000) | Out-Null; \
               [Console]::Out.Write($out); \
               [Console]::Error.Write($err); \
               exit $p.ExitCode \
             }} catch [System.ComponentModel.Win32Exception] {{ \
               [Console]::Error.Write($_.Exception.Message); \
               exit $_.Exception.NativeErrorCode \
             }}"
        );
        match Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .env("PAL_HELPER_PW", pw)
            .output()
        {
            Ok(out) => {
                let code = out.status.code();
                let os_err = code.filter(|&c| c != 0);
                return (
                    code,
                    os_err,
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                );
            }
            Err(err) => {
                // Fall back to one-shot scheduled task when PowerShell invocation fails.
                let _ = err;
                return run_windows_scheduled_task(program, args, run_as, Some(pw));
            }
        }
    }
    run_direct(program, args)
}

#[cfg(windows)]
fn run_windows_scheduled_task(
    program: &str,
    args: &[String],
    account: &str,
    password: Option<&str>,
) -> (Option<i32>, Option<i32>, String, String) {
    let task_name = format!("PalisadeGuestHelper_{}", std::process::id());
    let task_run = if args.is_empty() {
        format!("\"{program}\"")
    } else {
        format!("\"{program}\" {}", args.join(" "))
    };
    let mut create_args = vec![
        "/Create".to_owned(),
        "/F".to_owned(),
        "/TN".to_owned(),
        task_name.clone(),
        "/TR".to_owned(),
        task_run,
        "/SC".to_owned(),
        "ONCE".to_owned(),
        "/ST".to_owned(),
        "00:00".to_owned(),
        "/RU".to_owned(),
        account.to_owned(),
    ];
    if let Some(pw) = password {
        create_args.push("/RP".to_owned());
        create_args.push(pw.to_owned());
    }
    let created = Command::new("schtasks.exe").args(&create_args).output();
    let Ok(out) = created else {
        return (
            None,
            created.err().and_then(|e| e.raw_os_error()),
            String::new(),
            "failed to invoke schtasks.exe /Create".to_owned(),
        );
    };
    if !out.status.success() {
        return (
            out.status.code(),
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        );
    }
    let ran = Command::new("schtasks.exe")
        .args(["/Run", "/TN", &task_name])
        .output();
    let _ = Command::new("schtasks.exe")
        .args(["/Delete", "/F", "/TN", &task_name])
        .output();
    match ran {
        Ok(r) => (
            r.status.code(),
            r.status.code().filter(|&c| c != 0),
            String::from_utf8_lossy(&r.stdout).into_owned(),
            String::from_utf8_lossy(&r.stderr).into_owned(),
        ),
        Err(err) => (None, err.raw_os_error(), String::new(), err.to_string()),
    }
}
