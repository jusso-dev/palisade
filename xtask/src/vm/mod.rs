//! `cargo xtask vm`: the Windows VM integration test harness (#26).
//!
//! This first part runs on what GitHub-hosted Windows runners offer. They are
//! themselves disposable VMs, so the harness installs Palisade directly on
//! the runner, with no nested hypervisor:
//!
//! ```text
//! cargo xtask vm scenarios                    list every scenario, and which are local-only
//! cargo xtask vm hosted --current <dir> --next <dir> [--out <dir>] [--scenario <name>]...
//!                       [--corpus-command <cmd>] [--offline-scan-script <file>] [--disposable]
//! ```
//!
//! `vm hosted` builds and starts `palisade-server dev-server`, then runs the
//! scenarios in [`SCENARIOS`] in order. It installs the package from
//! `--current`, points the service at the dev server, waits for enrolment
//! and a check-in, upgrades to the package in `--next`, checks the
//! protection hooks, and uninstalls. Each scenario passes, fails, or is
//! skipped with a reason. A scenario whose prerequisite did not pass is
//! skipped, never run on a broken machine. The results go to `junit.xml`
//! and `summary.md` in `--out`, and the evidence goes beside them: agent
//! logs, server log and events, installer logs, the System and Application
//! event logs, and the service configuration. The dev server's registration
//! code is redacted from every collected text file.
//!
//! Scenarios that need things a hosted runner cannot do (reboots, Server
//! Core, a domain controller, a session host, sysprep, test signing) are in
//! the list as local-only, and always skipped here with that reason. They
//! belong to the hypervisor back ends of #26.
//!
//! `corpus-check` is the hook for the OS-file corpus of #331. With
//! `--corpus-command`, it runs that command on the runner after the
//! upgrade, with `PALISADE_PAL` set to the installed `pal.exe` and
//! `PALISADE_CORPUS_OUT` set to a folder inside `--out`. Without the
//! option, it is skipped.

pub mod harness;
pub mod hosted;

use std::fmt::Write as _;

fn update_trial(name: &str) -> bool {
    matches!(name, "self-update-commit" | "self-update-rollback")
}

/// One scenario: what it checks, what must pass first, and whether it can
/// run on a hosted runner at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scenario {
    pub name: &'static str,
    pub description: &'static str,
    /// Scenarios that must pass before this one runs.
    pub needs: &'static [&'static str],
    /// `Some(reason)` for a scenario that needs a real VM.
    pub local_only: Option<&'static str>,
}

const fn scenario(
    name: &'static str,
    description: &'static str,
    needs: &'static [&'static str],
) -> Scenario {
    Scenario {
        name,
        description,
        needs,
        local_only: None,
    }
}

const fn local(name: &'static str, description: &'static str, reason: &'static str) -> Scenario {
    Scenario {
        name,
        description,
        needs: &[],
        local_only: Some(reason),
    }
}

/// Every scenario, in the order they run.
pub const SCENARIOS: &[Scenario] = &[
    scenario(
        "install",
        "Install the current package silently; the service is running",
        &[],
    ),
    scenario(
        "enrol",
        "The service enrols with the dev server and stores its identity",
        &["install"],
    ),
    scenario(
        "check-in",
        "The enrolled service checks in with the dev server",
        &["enrol"],
    ),
    scenario(
        "inventory-delta",
        "Time four PE changes in the installed inventory and verify the next authenticated deltas",
        &["check-in"],
    ),
    scenario(
        "policy-delivery",
        "The service downloads, verifies and activates a published policy bundle",
        &["check-in"],
    ),
    scenario(
        "self-update-commit",
        "Signed rollout of a healthy N+1 through the detached updater",
        &["policy-delivery"],
    ),
    scenario(
        "self-update-rollback",
        "Signed rollout of N+1 with failing ETW health restores N and halts the canary",
        &["policy-delivery"],
    ),
    scenario(
        "upgrade",
        "Upgrade to the next package; the service runs the new version and keeps its data",
        &["install"],
    ),
    scenario(
        "check-in-after-upgrade",
        "After the upgrade the service checks in again without enrolling again",
        &["upgrade", "check-in"],
    ),
    scenario(
        "offline-scan-roundtrip",
        "Import a signed scan from the upgraded pal.exe and simulate its held recommendations (#73)",
        &["upgrade"],
    ),
    scenario(
        "uninstall-protection",
        "Standard users cannot stop, reconfigure or delete the service, or change its files",
        &["install"],
    ),
    scenario(
        "uninstall-needs-token",
        "On an enrolled device, removal without an unlock token fails and the service keeps running (#222)",
        &["check-in-after-upgrade"],
    ),
    scenario(
        "corpus-check",
        "The OS-file corpus command runs against the upgraded pal.exe (#331)",
        &["upgrade"],
    ),
    scenario(
        "audit-enforce-parity",
        "Compare Audit predictions with launches of the same packaged executables in Enforce (#71)",
        &["check-in"],
    ),
    scenario(
        "installer-learning",
        "Verify installed MSI and per-user payloads against signed-window learning events (#70)",
        &["check-in"],
    ),
    scenario(
        "uninstall",
        "Remove the package; the service and the program files are gone",
        &["install"],
    ),
    local(
        "T-POLICY-ACTIVATION-CRASH",
        "Terminate a writer on both sides of the durable rename and recover a verified policy",
        "run the agent lib test terminating_the_writer_before_and_after_rename_recovers_a_verified_policy on the VM filesystem",
    ),
    local(
        "T-POLICY-TAMPER",
        "Restore or fall back from a corrupt active cache and report the integrity finding",
        "needs two signed generations and controlled access to the protected cache",
    ),
    local(
        "T-POLICY-ROLLBACK",
        "Keep the recorded floor when a correctly signed older generation arrives",
        "needs a signed policy replay fixture and retained rollback records",
    ),
    local(
        "T-POLICY-WRONGTARGET",
        "Reject a valid policy signed for another group or tenant",
        "needs two enrolled target identities and independent signed policies",
    ),
    local(
        "T-POLICY-CORRUPT-BOTH",
        "Enforce the emergency policy when both cache generations fail verification",
        "needs a disposable enrolled VM with two recoverable policy generations",
    ),
    local(
        "T-POLICY-STALE",
        "Enforce the cached policy through 30 offline days and report staleness on reconnect",
        "needs an isolated device clock and controlled network reconnect",
    ),
    local(
        "reboot-persistence",
        "The service starts at boot and keeps enforcing",
        "needs a reboot, which ends a hosted runner's job",
    ),
    local(
        "server-core",
        "Install and run on Server Core",
        "hosted runners are Desktop Experience images",
    ),
    local(
        "domain-controller",
        "Install and run on a domain controller",
        "needs a domain controller VM",
    ),
    local(
        "rds-session-host",
        "Install and run on a multi-session host",
        "needs a session host VM with several users",
    ),
    local(
        "sysprep-clone",
        "Seal, generalise and clone an image; each clone enrols as itself",
        "needs sysprep and a second VM",
    ),
    local(
        "driver-test-signing",
        "Load the test-signed kernel driver (#8)",
        "needs test signing on, Secure Boot off and a reboot",
    ),
];

/// Looks a scenario up by name.
pub fn find(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|s| s.name == name)
}

/// The scenarios to run for `selected` (the default suite if empty), with their
/// prerequisites added, in [`SCENARIOS`] order. Whenever `install` is in
/// the plan, `uninstall` is too, so the runner is left clean.
pub fn plan(selected: &[String]) -> Result<Vec<&'static Scenario>, String> {
    if selected.is_empty() {
        return Ok(SCENARIOS
            .iter()
            .filter(|s| {
                !update_trial(s.name)
                    && !matches!(s.name, "audit-enforce-parity" | "inventory-delta")
            })
            .collect());
    }
    if selected.len() != 1 && selected.iter().any(|s| s == "audit-enforce-parity") {
        return Err("select audit-enforce-parity alone on a clean disposable guest".into());
    }
    if selected.len() != 1 && selected.iter().any(|s| update_trial(s)) {
        return Err("select one self-update trial per clean disposable guest".into());
    }
    let mut wanted: Vec<&str> = Vec::new();
    let mut stack: Vec<&str> = Vec::new();
    for name in selected {
        let s = find(name).ok_or_else(|| {
            let all: Vec<&str> = SCENARIOS.iter().map(|s| s.name).collect();
            format!("no scenario `{name}`; there are: {}", all.join(", "))
        })?;
        stack.push(s.name);
    }
    while let Some(name) = stack.pop() {
        if wanted.contains(&name) {
            continue;
        }
        wanted.push(name);
        if let Some(s) = find(name) {
            stack.extend(s.needs.iter().copied());
        }
    }
    if wanted.contains(&"install") && !wanted.contains(&"uninstall") {
        wanted.push("uninstall");
    }
    Ok(SCENARIOS
        .iter()
        .filter(|s| wanted.contains(&s.name))
        .collect())
}

/// What happened to a scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Failed(String),
    Skipped(String),
}

/// One scenario's result.
#[derive(Debug, Clone, PartialEq)]
pub struct ScenarioResult {
    pub name: &'static str,
    pub outcome: Outcome,
    pub seconds: f64,
}

/// Why `scenario` cannot run, given the results so far: it is local-only,
/// or a prerequisite did not pass.
pub fn blocked(scenario: &Scenario, results: &[ScenarioResult]) -> Option<String> {
    if let Some(reason) = scenario.local_only {
        return Some(format!("local-only: {reason} (#26)"));
    }
    for need in scenario.needs {
        let passed = results
            .iter()
            .any(|r| r.name == *need && r.outcome == Outcome::Passed);
        if !passed {
            return Some(format!("needs `{need}`, which did not pass"));
        }
    }
    None
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // XML 1.0 excludes these characters even in a numeric reference.
            '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {
                out.push('\u{fffd}');
            }
            _ => out.push(c),
        }
    }
    out
}

/// The JUnit report, in the shape `cargo xtask test-summary` reads.
pub fn junit(suite: &str, results: &[ScenarioResult]) -> String {
    let count = |f: fn(&Outcome) -> bool| results.iter().filter(|r| f(&r.outcome)).count();
    let failures = count(|o| matches!(o, Outcome::Failed(_)));
    let skipped = count(|o| matches!(o, Outcome::Skipped(_)));
    let time: f64 = results.iter().map(|r| r.seconds).sum();
    let suite = xml_escape(suite);
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<testsuites name=\"{suite}\" tests=\"{}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\" time=\"{time:.3}\">",
        results.len()
    );
    let _ = writeln!(
        out,
        "  <testsuite name=\"{suite}\" tests=\"{}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\" time=\"{time:.3}\">",
        results.len()
    );
    for r in results {
        let head = format!(
            "    <testcase classname=\"{suite}\" name=\"{}\" time=\"{:.3}\"",
            xml_escape(r.name),
            r.seconds
        );
        match &r.outcome {
            Outcome::Passed => {
                let _ = writeln!(out, "{head}/>");
            }
            Outcome::Failed(why) => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <failure message=\"{}\"/>\n    </testcase>",
                    xml_escape(why)
                );
            }
            Outcome::Skipped(why) => {
                let _ = writeln!(
                    out,
                    "{head}>\n      <skipped message=\"{}\"/>\n    </testcase>",
                    xml_escape(why)
                );
            }
        }
    }
    out.push_str("  </testsuite>\n</testsuites>\n");
    out
}

/// The Markdown summary: one row per scenario.
pub fn summary(suite: &str, results: &[ScenarioResult]) -> String {
    let mut out =
        format!("### {suite}\n\n| Scenario | Result | Seconds | Detail |\n|---|---|---|---|\n");
    for r in results {
        let (result, detail) = match &r.outcome {
            Outcome::Passed => ("passed", String::new()),
            Outcome::Failed(why) => ("**failed**", why.clone()),
            Outcome::Skipped(why) => ("skipped", why.clone()),
        };
        let detail = detail.replace('|', "\\|").replace('\n', " ");
        let _ = writeln!(
            out,
            "| `{}` | {result} | {:.1} | {detail} |",
            r.name, r.seconds
        );
    }
    out
}

/// Service rights a non-administrator must not have, by bit: start
/// (`RP`), stop (`WP`), pause (`DT`), change the configuration (`DC`),
/// delete (`SD`), change the DACL (`WD`) and take ownership (`WO`).
/// Query, enumerate, interrogate, read control and user-defined controls
/// (`CC LC SW LO RC CR`) are allowed.
const SERVICE_CONTROL_BITS: &[(u32, &str)] = &[
    (0x10, "RP"),
    (0x20, "WP"),
    (0x40, "DT"),
    (0x2, "DC"),
    (0x1_0000, "SD"),
    (0x4_0000, "WD"),
    (0x8_0000, "WO"),
];

/// `mask` with its generic rights replaced by the service rights they
/// stand for (the service control manager's generic mapping):
/// `GENERIC_READ` queries, `GENERIC_WRITE` changes the configuration,
/// `GENERIC_EXECUTE` starts, stops, pauses and sends controls, and
/// `GENERIC_ALL` is `SERVICE_ALL_ACCESS`.
fn map_service_generic(mask: u32) -> u32 {
    const READ_CONTROL: u32 = 0x2_0000;
    let mut mapped = mask & 0x0FFF_FFFF;
    if mask & 0x8000_0000 != 0 {
        mapped |= READ_CONTROL | 0x1 | 0x4 | 0x8 | 0x80;
    }
    if mask & 0x4000_0000 != 0 {
        mapped |= READ_CONTROL | 0x2;
    }
    if mask & 0x2000_0000 != 0 {
        mapped |= READ_CONTROL | 0x10 | 0x20 | 0x40 | 0x100;
    }
    if mask & 0x1000_0000 != 0 {
        mapped |= 0xF_01FF;
    }
    mapped
}

/// Trustees that cover standard users: built-in Users, interactive,
/// authenticated users, everyone, and the Users SID written out.
const NON_ADMIN_TRUSTEES: &[&str] = &[
    "BU",
    "IU",
    "AU",
    "WD",
    "S-1-5-32-545",
    "S-1-5-4",
    "S-1-5-11",
    "S-1-1-0",
];

/// The `(rights, trustee)` of each allow entry in the DACL of `sddl`.
/// Deny entries and the SACL are left out.
fn allow_aces(sddl: &str) -> Vec<(&str, &str)> {
    let dacl = sddl
        .split_once("D:")
        .map_or("", |(_, rest)| rest.split("S:").next().unwrap_or(rest));
    dacl.split(['(', ')'])
        .filter_map(|ace| {
            let fields: Vec<&str> = ace.split(';').collect();
            match fields.as_slice() {
                ["A", _flags, rights, _, _, trustee, ..] => Some((*rights, *trustee)),
                _ => None,
            }
        })
        .collect()
}

/// The allow entries in a service's SDDL (`sc.exe sdshow`) that give a
/// standard user a right to stop, reconfigure or delete it. Empty when the
/// service is protected.
pub fn service_dacl_problems(sddl: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for (rights, trustee) in allow_aces(sddl) {
        if !NON_ADMIN_TRUSTEES.contains(&trustee) {
            continue;
        }
        // Symbolic, generic and numeric forms all reduce to one mask, so
        // `GX` or `0x20` is caught like `WP`. A form not understood fails
        // closed.
        let Some(mask) = rights_mask(rights) else {
            problems.push(format!("{trustee} holds rights `{rights}` not understood"));
            continue;
        };
        let mapped = map_service_generic(mask);
        let held: Vec<&str> = SERVICE_CONTROL_BITS
            .iter()
            .filter(|(bit, _)| mapped & bit != 0)
            .map(|(_, name)| *name)
            .collect();
        if held.is_empty() {
            continue;
        }
        problems.push(format!(
            "{trustee} holds {} (as `{rights}`)",
            held.join(",")
        ));
    }
    problems
}

/// File access bits that let a trustee change a folder or what is in it:
/// add files or folders, write extended attributes or attributes, delete
/// children, delete, change the DACL, take ownership, and generic all or
/// write. Read and execute bits are not among them.
const FILE_WRITE_RIGHTS: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// The access mask an SDDL rights string stands for: hex (`0x1200a9`),
/// decimal, or two-letter codes (`FA`, `GXGR`, `CCDCLC…`). `None` for
/// anything else, so an unexpected form is never read as "no rights".
fn rights_mask(rights: &str) -> Option<u32> {
    if let Some(hex) = rights
        .strip_prefix("0x")
        .or_else(|| rights.strip_prefix("0X"))
    {
        return u32::from_str_radix(hex, 16).ok();
    }
    if !rights.is_empty() && rights.bytes().all(|b| b.is_ascii_digit()) {
        return rights.parse().ok();
    }
    if rights.is_empty() || !rights.len().is_multiple_of(2) {
        return None;
    }
    let mut mask = 0u32;
    for code in rights.as_bytes().chunks(2) {
        mask |= match code {
            b"FA" => 0x1F_01FF,
            b"FR" => 0x12_0089,
            b"FW" => 0x12_0116,
            b"FX" => 0x12_00A0,
            b"GA" => 0x1000_0000,
            b"GX" => 0x2000_0000,
            b"GW" => 0x4000_0000,
            b"GR" => 0x8000_0000,
            b"SD" => 0x1_0000,
            b"RC" => 0x2_0000,
            b"WD" => 0x4_0000,
            b"WO" => 0x8_0000,
            b"CC" => 0x1,
            b"DC" => 0x2,
            b"LC" => 0x4,
            b"SW" => 0x8,
            b"RP" => 0x10,
            b"WP" => 0x20,
            b"DT" => 0x40,
            b"LO" => 0x80,
            b"CR" => 0x100,
            _ => return None,
        };
    }
    Some(mask)
}

/// The allow entries in a folder's SDDL that let a standard user change
/// the folder or its files (inherit-only entries included: the files get
/// them). Empty when the folder is protected. A descriptor without a DACL,
/// a null DACL, or rights in a form this does not know are problems too:
/// the check fails closed.
pub fn folder_dacl_problems(sddl: &str) -> Vec<String> {
    let Some((_, dacl)) = sddl.trim().split_once("D:") else {
        return vec![format!("no DACL in `{}`", sddl.trim())];
    };
    if dacl
        .trim_start_matches(['P', 'A', 'I', 'R'])
        .starts_with("NO_ACCESS_CONTROL")
    {
        return vec!["the folder has a null DACL: everyone has full control".to_owned()];
    }
    let mut problems = Vec::new();
    for (rights, trustee) in allow_aces(sddl) {
        if !NON_ADMIN_TRUSTEES.contains(&trustee) {
            continue;
        }
        match rights_mask(rights) {
            Some(mask) if mask & FILE_WRITE_RIGHTS != 0 => {
                problems.push(format!("{trustee} can change it ({rights})"));
            }
            Some(_) => {}
            None => problems.push(format!("{trustee} holds rights `{rights}` not understood")),
        }
    }
    problems
}

/// One step of pointing the service at the dev server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrolStep {
    /// Write [`service_env`] to the service's `Environment` value.
    SetEnvironment,
    /// Restart the service. The service control manager hands a service
    /// its `Environment` only when it starts the process, so a service that
    /// was already running keeps running without the server settings.
    RestartService,
    /// Wait for the dev server to log `enrol.succeeded`.
    WaitForEnrolment,
    /// Wait for the identity file.
    WaitForIdentity,
}

/// The `enrol` scenario's steps, in order. The restart comes after the
/// environment is written and before any wait.
pub const ENROL_STEPS: &[EnrolStep] = &[
    EnrolStep::SetEnvironment,
    EnrolStep::RestartService,
    EnrolStep::WaitForEnrolment,
    EnrolStep::WaitForIdentity,
];

/// One step of the `upgrade` scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeStep {
    /// Run the next package's installer.
    RunInstaller,
    /// Count the dev server's `agent.checkin` events so far. Once the
    /// installer has returned, the old service has stopped, so every later
    /// check-in comes from the upgraded one.
    RecordCheckinBaseline,
    /// Wait for the service to be running.
    WaitForService,
    /// Check `pal.exe`'s version resource.
    CheckVersion,
}

/// The `upgrade` scenario's steps, in order. The check-in baseline is taken
/// after the installer returns, never before: a check-in the old service
/// made during the upgrade must not count as one from the new service.
pub const UPGRADE_STEPS: &[UpgradeStep] = &[
    UpgradeStep::RunInstaller,
    UpgradeStep::RecordCheckinBaseline,
    UpgradeStep::WaitForService,
    UpgradeStep::CheckVersion,
];

/// Whether a plan has a scenario that runs here, and so needs the packages
/// and the dev server. A plan of local-only scenarios only reports skips.
pub fn needs_server(plan: &[&Scenario]) -> bool {
    plan.iter().any(|s| s.local_only.is_none())
}

/// Snapshot file suffix for the first failure and a subsequent failed uninstall.
fn failure_snapshot(results: &[ScenarioResult]) -> Option<&'static str> {
    let (last, before) = results.split_last()?;
    if !matches!(last.outcome, Outcome::Failed(_)) {
        return None;
    }
    if before
        .iter()
        .any(|r| matches!(r.outcome, Outcome::Failed(_)))
    {
        return (last.name == "uninstall").then_some("at-uninstall-failure");
    }
    Some("at-failure")
}

/// The executables the package installs into the program folder, each
/// checked for its own ACL by `uninstall-protection`: a protected folder
/// does not stop a file from carrying a writable ACL of its own. The
/// watchdog is packaged only when it is built, so it is checked if present.
pub const INSTALLED_EXECUTABLES: &[(&str, bool)] = &[
    ("pal.exe", true),
    ("palisade-agent.exe", true),
    ("palisade-session.exe", true),
    ("palisade-tray.exe", true),
    ("palisade-updater.exe", true),
    ("palisade-watchdog.exe", false),
];

/// Whether a verbose `msiexec` log shows the custom action `action`
/// failing the run: its "returned actual error code" line, or the 1722
/// error ("a program run as part of the setup did not finish") naming it.
/// Another failure, such as 1618 (another installation in progress), never
/// reaches the action and does not match.
pub fn msi_action_failed(log: &str, action: &str) -> bool {
    let returned = format!("CustomAction {action} returned actual error code");
    let named = format!("Action: {action},");
    log.lines().any(|l| {
        (l.contains(&returned) && !l.contains("error code 0 "))
            || (l.contains("1722") && l.contains(&named))
    })
}

/// What `sc.exe query <service>` says about the service: `Ok(true)` if it
/// is registered, `Ok(false)` only for `ERROR_SERVICE_DOES_NOT_EXIST`
/// (1060), and an error for anything else, so a failed query is never
/// taken for a removed service.
pub fn sc_query_presence(code: Option<i32>, output: &str) -> Result<bool, String> {
    match code {
        Some(0) if output.contains("STATE") => Ok(true),
        Some(1060) => Ok(false),
        _ if output.contains("FAILED 1060") => Ok(false),
        _ => Err(format!(
            "sc query failed ({}): {}",
            code.map_or_else(|| "no exit code".to_owned(), |c| c.to_string()),
            output.trim()
        )),
    }
}

/// `msiexec`'s "this product is not installed" (`ERROR_UNKNOWN_PRODUCT`).
pub const MSI_UNKNOWN_PRODUCT: i32 = 1605;

/// Whether the `uninstall` scenario's `msiexec /x` exit codes are fine: the
/// next package's, then (only if that one was not installed) the current
/// package's. Neither installed, as after an install that rolled back, is
/// fine too; the residue checks that follow decide whether the machine is
/// clean.
pub fn uninstall_codes_ok(next: i32, current: Option<i32>) -> Result<(), String> {
    match (next, current) {
        (0, _) => Ok(()),
        (MSI_UNKNOWN_PRODUCT, Some(0 | MSI_UNKNOWN_PRODUCT)) => Ok(()),
        (MSI_UNKNOWN_PRODUCT, Some(code)) => {
            Err(format!("msiexec /x of the current package exited {code}"))
        }
        (code, _) => Err(format!("msiexec /x exited {code}")),
    }
}

/// The path of `bin`'s executable in `cargo build --message-format=json`
/// output, wherever the build put it (`CARGO_BUILD_TARGET` adds a
/// `<triple>` folder, for one).
pub fn built_executable(cargo_json: &str, bin: &str) -> Option<std::path::PathBuf> {
    cargo_json
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.get("reason").and_then(|r| r.as_str()) == Some("compiler-artifact"))
        .filter(|v| v.pointer("/target/name").and_then(|n| n.as_str()) == Some(bin))
        .filter_map(|v| v.get("executable")?.as_str().map(std::path::PathBuf::from))
        .next_back()
}

/// UTF-16LE text, with or without a byte-order mark (`icacls /save` writes
/// none), or else UTF-8.
pub fn decode_text(bytes: &[u8]) -> String {
    let utf16 = |b: &[u8]| {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest);
    }
    // No mark: ASCII-range UTF-16LE has a zero in every odd byte.
    let odd: Vec<u8> = bytes.iter().skip(1).step_by(2).copied().collect();
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) && odd.iter().all(|b| *b == 0) {
        return utf16(bytes);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// The SDDL in an `icacls <path> /save <file>` file: each saved object is
/// a name line followed by its descriptor line. Returns the first
/// descriptor, the first line with a DACL or owner.
pub fn icacls_saved_sddl(bytes: &[u8]) -> Option<String> {
    decode_text(bytes)
        .lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}'))
        .find(|l| l.starts_with("O:") || l.starts_with("G:") || l.starts_with("D:"))
        .map(str::to_owned)
}

/// The settings the harness gives the service, in its `Environment`
/// registry value: the dev server's enrolment URL (the admin listener),
/// its CA pin, and the registration code. The URL has the form the agent's
/// `comms::config_from_env` accepts, `https://host:port` with nothing after
/// it, and names `localhost`, which the dev server's certificate covers.
pub fn service_env(admin_port: u16, pin: &str, code: &str) -> [(&'static str, String); 3] {
    [
        ("PALISADE_SERVER", format!("https://localhost:{admin_port}")),
        ("PALISADE_CA_PIN", pin.to_owned()),
        ("PALISADE_REGCODE", code.to_owned()),
    ]
}

/// The events in `wevtutil qe … /f:text` output that mention `needle`
/// (case-insensitively), newest first as `wevtutil /rd:true` gives them.
pub fn events_mentioning<'a>(text: &'a str, needle: &str) -> Vec<&'a str> {
    let needle = needle.to_ascii_lowercase();
    let mut events = Vec::new();
    let mut start = None;
    for (i, _) in text.match_indices("Event[") {
        if text[..i].is_empty() || text[..i].ends_with('\n') {
            if let Some(s) = start {
                events.push(&text[s..i]);
            }
            start = Some(i);
        }
    }
    if let Some(s) = start {
        events.push(&text[s..]);
    }
    events
        .into_iter()
        .map(str::trim_end)
        .filter(|e| e.to_ascii_lowercase().contains(&needle))
        .collect()
}

/// The first whole events of newest-first `wevtutil` text (as
/// [`events_mentioning`] splits it) that fit in `max_lines` non-empty
/// lines, so the newest ones are kept, each with its header. An event
/// longer than the limit on its own is cut to its first lines.
pub fn newest_events(text: &str, max_lines: usize) -> String {
    let mut kept: Vec<String> = Vec::new();
    let mut used = 0;
    for event in events_mentioning(text, "") {
        let lines: Vec<&str> = event.lines().filter(|l| !l.trim().is_empty()).collect();
        if used + lines.len() > max_lines {
            if kept.is_empty() {
                kept.push(lines[..max_lines.min(lines.len())].join("\n"));
            }
            break;
        }
        used += lines.len();
        kept.push(lines.join("\n"));
    }
    kept.join("\n\n")
}

/// The part of a verbose `msiexec /l*vx` log that says why it failed: the
/// lines before and just after the first action that returned 3 (failed),
/// which hold the action's own errors, or else the first internal error
/// (`Note: 1: <code>`, such as 2613), or else the last lines. At most
/// `before + after + 1` non-empty lines.
pub fn msi_failure_excerpt(text: &str, before: usize, after: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let at = lines
        .iter()
        .position(|l| l.contains("Return value 3"))
        .or_else(|| lines.iter().position(|l| l.contains("Note: 1: ")));
    match at {
        Some(i) => lines[i.saturating_sub(before)..lines.len().min(i + after + 1)].to_vec(),
        None => lines[lines.len().saturating_sub(before + after + 1)..].to_vec(),
    }
}

/// The last `n` non-empty lines of `text`.
pub fn tail(text: &str, n: usize) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

/// How many lines of the dev server's JSON log have the message
/// `listening`: one per listener that is up.
pub fn count_listening(log: &str) -> usize {
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.pointer("/fields/message").and_then(|m| m.as_str()) == Some("listening"))
        .count()
}

/// The device the dev server's JSON log last recorded enrolling
/// (`enrol.succeeded`), if any.
pub fn enrolled_device_id(log: &str) -> Option<String> {
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v.pointer("/fields/event").and_then(|e| e.as_str()) == Some("enrol.succeeded"))
        .filter_map(|v| {
            v.pointer("/fields/device")
                .and_then(|d| d.as_str())
                .map(str::to_owned)
        })
        .next_back()
}

/// Replaces every occurrence of each of `secrets` in `text`.
pub fn redact_all(text: &str, secrets: &[String]) -> String {
    secrets.iter().fold(text.to_owned(), |t, s| redact(&t, s))
}

/// Replaces every occurrence of `secret` in `text`.
pub fn redact(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "<redacted>")
    }
}

/// How many lines of the dev server's JSON log record `event`.
pub fn count_server_events(log: &str, event: &str) -> usize {
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| {
            v.pointer("/fields/event").and_then(|e| e.as_str()) == Some(event)
                || v.get("event").and_then(|e| e.as_str()) == Some(event)
        })
        .count()
}

/// Whether the dev server's JSON log contains an `agent.checkin` line whose
/// `policy_version` equals `version` (#451).
pub fn checkin_reported_policy_version(log: &str, version: u64) -> bool {
    log.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| {
            v.pointer("/fields/event").and_then(|e| e.as_str()) == Some("agent.checkin")
                || v.get("event").and_then(|e| e.as_str()) == Some("agent.checkin")
        })
        .any(|v| {
            v.pointer("/fields/policy_version")
                .or_else(|| v.get("policy_version"))
                .and_then(serde_json::Value::as_u64)
                == Some(version)
        })
}

/// A minimal valid audit-mode policy document (JSON) at `revision`, for
/// `POST /dev/v1/policy` in the `policy-delivery` scenario (#451).
pub fn dev_audit_policy_json(revision: u64) -> String {
    serde_json::json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "019a0000-0000-7000-8000-0000000000d1",
            "name": "Hosted VM harness audit policy",
            "revision": revision.max(1),
            "mode": "audit",
            "rule_sets": []
        },
        "rule_sets": []
    })
    .to_string()
}

/// The version in a package name, `Palisade-<version>-<arch>.msi`.
pub fn package_version(file_name: &str) -> Option<&str> {
    let rest = file_name.strip_prefix("Palisade-")?.strip_suffix(".msi")?;
    let (version, arch) = rest.rsplit_once('-')?;
    matches!(arch, "x64" | "arm64").then_some(version)
}

/// `cargo xtask vm scenarios`: the list, as text.
pub fn list() -> String {
    let mut out = String::new();
    for s in SCENARIOS {
        let tag = match s.local_only {
            Some(reason) => format!("  [local-only: {reason}]"),
            None => String::new(),
        };
        let _ = writeln!(out, "{:<24} {}{tag}", s.name, s.description);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_msi_excerpt_shows_the_failed_action() {
        let log = "MSI (s) start\n\nAction start 1: InstallInitialize.\nMSI (s) Note: 1: 2613\nDEBUG: Error 2613\nAction ended 1: InstallInitialize. Return value 3.\nrollback 1\nrollback 2\nrollback 3\n";
        assert_eq!(
            msi_failure_excerpt(log, 2, 1),
            [
                "MSI (s) Note: 1: 2613",
                "DEBUG: Error 2613",
                "Action ended 1: InstallInitialize. Return value 3.",
                "rollback 1",
            ]
        );
        // No failed action: the first internal error.
        let log = "a\nb\nMSI (c) Note: 1: 2205 2:  3: Error\nc\nd\n";
        assert_eq!(
            msi_failure_excerpt(log, 1, 0),
            ["b", "MSI (c) Note: 1: 2205 2:  3: Error"]
        );
        // Neither: the last lines.
        assert_eq!(msi_failure_excerpt("a\nb\nc\n", 1, 0), ["b", "c"]);
        assert!(msi_failure_excerpt("", 5, 5).is_empty());
        // The start of the log, with fewer lines than asked for before it.
        assert_eq!(
            msi_failure_excerpt("x Return value 3.\ny\n", 10, 10),
            ["x Return value 3.", "y"]
        );
    }

    fn names(plan: &[&Scenario]) -> Vec<&'static str> {
        plan.iter().map(|s| s.name).collect()
    }

    #[test]
    fn scenarios_are_well_formed() {
        for (i, s) in SCENARIOS.iter().enumerate() {
            assert_eq!(SCENARIOS.iter().filter(|o| o.name == s.name).count(), 1);
            for need in s.needs {
                let at = SCENARIOS.iter().position(|o| o.name == *need).unwrap();
                assert!(at < i, "{} needs {need}, which runs later", s.name);
            }
            assert!(s.local_only.is_none() || s.needs.is_empty());
        }
        // The hooks issue #26 and #331 ask for are there.
        for name in [
            "install",
            "enrol",
            "check-in",
            "policy-delivery",
            "upgrade",
            "uninstall-protection",
            "uninstall-needs-token",
            "uninstall",
            "corpus-check",
            "offline-scan-roundtrip",
        ] {
            assert!(find(name).is_some(), "{name}");
        }
    }

    #[test]
    fn plans_add_prerequisites_and_cleanup() {
        assert!(plan(&[]).unwrap().iter().all(|s| !update_trial(s.name)));
        assert!(!names(&plan(&[]).unwrap()).contains(&"inventory-delta"));
        assert_eq!(
            names(&plan(&["inventory-delta".into()]).unwrap()),
            [
                "install",
                "enrol",
                "check-in",
                "inventory-delta",
                "uninstall"
            ]
        );
        let parity = "audit-enforce-parity";
        assert!(!names(&plan(&[]).unwrap()).contains(&parity));
        assert_eq!(
            names(&plan(&[parity.into()]).unwrap()),
            ["install", "enrol", "check-in", parity, "uninstall"]
        );
        assert!(plan(&[parity.into(), "installer-learning".into()]).is_err());
        for trial in ["self-update-commit", "self-update-rollback"] {
            assert_eq!(
                names(&plan(&[trial.into()]).unwrap()),
                [
                    "install",
                    "enrol",
                    "check-in",
                    "policy-delivery",
                    trial,
                    "uninstall"
                ]
            );
            assert!(plan(&[trial.into(), "upgrade".into()]).is_err());
        }
        assert_eq!(
            names(&plan(&["check-in".into()]).unwrap()),
            ["install", "enrol", "check-in", "uninstall"]
        );
        assert_eq!(
            names(&plan(&["check-in-after-upgrade".into()]).unwrap()),
            [
                "install",
                "enrol",
                "check-in",
                "upgrade",
                "check-in-after-upgrade",
                "uninstall"
            ]
        );
        assert_eq!(
            names(&plan(&["server-core".into()]).unwrap()),
            ["server-core"]
        );
        assert!(
            plan(&["nope".into()])
                .unwrap_err()
                .contains("no scenario `nope`")
        );
    }

    #[test]
    fn the_signed_scan_runs_against_the_upgraded_package() {
        let plan = plan(&["offline-scan-roundtrip".into()]).unwrap();
        assert!(needs_server(&plan));
        assert_eq!(
            names(&plan),
            ["install", "upgrade", "offline-scan-roundtrip", "uninstall"]
        );
    }

    #[test]
    fn the_corpus_check_runs_against_the_upgraded_package() {
        assert_eq!(
            names(&plan(&["corpus-check".into()]).unwrap()),
            ["install", "upgrade", "corpus-check", "uninstall"]
        );
    }

    #[test]
    fn the_upgrade_checkin_baseline_is_taken_after_the_installer_returns() {
        let at = |step| UPGRADE_STEPS.iter().position(|s| *s == step).unwrap();
        assert_eq!(UPGRADE_STEPS[0], UpgradeStep::RunInstaller);
        assert_eq!(
            at(UpgradeStep::RecordCheckinBaseline),
            at(UpgradeStep::RunInstaller) + 1
        );
        assert!(at(UpgradeStep::RecordCheckinBaseline) < at(UpgradeStep::WaitForService));
        assert!(at(UpgradeStep::WaitForService) < at(UpgradeStep::CheckVersion));
    }

    #[test]
    fn local_only_plans_need_no_server() {
        assert!(!needs_server(&plan(&["server-core".into()]).unwrap()));
        assert!(!needs_server(
            &plan(&["server-core".into(), "sysprep-clone".into()]).unwrap()
        ));
        assert!(needs_server(
            &plan(&["server-core".into(), "check-in".into()]).unwrap()
        ));
        assert!(needs_server(&plan(&[]).unwrap()));
    }

    #[test]
    fn a_failed_uninstall_keeps_its_own_snapshot_after_a_corpus_failure() {
        let r = |name, outcome| ScenarioResult {
            name,
            outcome,
            seconds: 0.0,
        };
        let failed = || Outcome::Failed("x".into());
        assert_eq!(failure_snapshot(&[]), None);
        assert_eq!(failure_snapshot(&[r("install", Outcome::Passed)]), None);
        let mut results = vec![
            r("offline-scan-roundtrip", Outcome::Passed),
            r("corpus-check", failed()),
        ];
        assert_eq!(failure_snapshot(&results), Some("at-failure"));
        results.push(r("installer-learning", Outcome::Skipped("local".into())));
        assert_eq!(failure_snapshot(&results), None);
        results.push(r("uninstall", failed()));
        assert_eq!(failure_snapshot(&results), Some("at-uninstall-failure"));
        assert_eq!(
            failure_snapshot(&[r("uninstall", failed())]),
            Some("at-failure")
        );
    }

    #[test]
    fn uninstall_exit_codes() {
        assert_eq!(uninstall_codes_ok(0, None), Ok(()));
        assert_eq!(uninstall_codes_ok(1605, Some(0)), Ok(()));
        // Neither package installed: an install that rolled back.
        assert_eq!(uninstall_codes_ok(1605, Some(1605)), Ok(()));
        assert_eq!(
            uninstall_codes_ok(1605, Some(1603)).unwrap_err(),
            "msiexec /x of the current package exited 1603"
        );
        assert_eq!(
            uninstall_codes_ok(1603, None).unwrap_err(),
            "msiexec /x exited 1603"
        );
    }

    #[test]
    fn the_newest_whole_events_are_kept() {
        // Newest first, as `wevtutil /rd:true` writes them.
        let text = "Event[0]:\n  Log Name: System\n  Description: newest failure\n\nEvent[1]:\n  Log Name: System\n  Description: older\n\nEvent[2]:\n  Log Name: System\n  Description: oldest\n";
        let kept = newest_events(text, 7);
        assert!(kept.starts_with("Event[0]:") && kept.contains("newest failure"));
        assert!(kept.contains("Event[1]:") && kept.contains("older"));
        assert!(!kept.contains("Event[2]") && !kept.contains("oldest"));
        // A header is never kept without its body.
        assert!(!newest_events(text, 4).contains("Event[1]"));
        // One event over the limit on its own still shows its start.
        assert_eq!(newest_events(text, 2), "Event[0]:\n  Log Name: System");
        assert_eq!(newest_events("", 10), "");
    }

    #[test]
    fn the_built_server_is_found_in_cargo_output() {
        let json = r#"{"reason":"compiler-artifact","target":{"name":"palisade_core"},"executable":null}
{"reason":"compiler-artifact","target":{"name":"palisade-server"},"executable":"/t/x86_64-pc-windows-msvc/debug/palisade-server.exe"}
{"reason":"build-finished","success":true}
"#;
        assert_eq!(
            built_executable(json, "palisade-server"),
            Some(std::path::PathBuf::from(
                "/t/x86_64-pc-windows-msvc/debug/palisade-server.exe"
            ))
        );
        assert_eq!(built_executable(json, "pal"), None);
        assert_eq!(built_executable("not json", "palisade-server"), None);
    }

    #[test]
    fn failures_skip_their_dependants() {
        let r = |name, outcome| ScenarioResult {
            name,
            outcome,
            seconds: 0.0,
        };
        let results = vec![
            r("install", Outcome::Passed),
            r("enrol", Outcome::Failed("timed out".into())),
        ];
        assert_eq!(blocked(find("upgrade").unwrap(), &results), None);
        assert_eq!(
            blocked(find("check-in").unwrap(), &results).unwrap(),
            "needs `enrol`, which did not pass"
        );
        assert!(
            blocked(find("sysprep-clone").unwrap(), &results)
                .unwrap()
                .starts_with("local-only:")
        );
    }

    #[test]
    fn junit_accepts_diagnostics_with_console_control_characters() {
        let diagnostic = "before\u{1b}[31m<&\0\u{ffff}\tafter\n";
        let results = [ScenarioResult {
            name: "preflight",
            outcome: Outcome::Failed(diagnostic.to_owned()),
            seconds: 0.0,
        }];
        let xml = junit("vm", &results);
        assert!(xml.contains("before\u{fffd}[31m&lt;&amp;\u{fffd}\u{fffd}\tafter\n"));
        assert!(!xml.contains(['\u{1b}', '\0', '\u{ffff}']));
    }

    #[test]
    fn junit_is_what_test_summary_reads() {
        let results = vec![
            ScenarioResult {
                name: "install",
                outcome: Outcome::Passed,
                seconds: 12.5,
            },
            ScenarioResult {
                name: "enrol",
                outcome: Outcome::Failed("no <identity> & \"timeout\"".into()),
                seconds: 120.0,
            },
            ScenarioResult {
                name: "server-core",
                outcome: Outcome::Skipped("local-only".into()),
                seconds: 0.0,
            },
        ];
        let xml = junit("vm-hosted x64", &results);
        let report = crate::junit::parse(&xml).unwrap();
        assert_eq!((report.tests, report.failures, report.skipped), (3, 1, 1));
        assert_eq!(report.failed, ["vm-hosted x64 enrol"]);
        assert!(xml.contains("no &lt;identity&gt; &amp; &quot;timeout&quot;"));
        let md = summary("vm-hosted x64", &results);
        assert!(md.contains("| `enrol` | **failed** | 120.0 |"));
        assert!(md.contains("| `server-core` | skipped |"));
    }

    #[test]
    fn every_packaged_executable_has_its_acl_checked() {
        let wxs = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../packaging/wix/Palisade.wxs"),
        )
        .unwrap();
        let packaged: Vec<&str> = wxs
            .match_indices(r"$(var.BinDir)\")
            .map(|(i, m)| {
                let rest = &wxs[i + m.len()..];
                &rest[..rest.find('"').unwrap()]
            })
            .collect();
        assert!(packaged.len() >= 4, "{packaged:?}");
        let checked: Vec<&str> = INSTALLED_EXECUTABLES.iter().map(|(n, _)| *n).collect();
        for exe in &packaged {
            assert!(
                checked.contains(exe),
                "{exe} is installed but its ACL is not checked"
            );
        }
    }

    #[test]
    fn a_refused_removal_is_attributed_to_the_unlock_action() {
        let refused = "Action start 10:00:01: UnlockForUninstall.\n\
            CustomAction UnlockForUninstall returned actual error code 1 (note this may not be 100% accurate if translation happened inside sandbox)\n\
            MSI (s) (A0:B4) [10:00:02:000]: Product: Palisade -- Error 1722. There is a problem with this Windows Installer package. A program run as part of the setup did not finish as expected. Contact your support personnel or package vendor.  Action: UnlockForUninstall, location: C:\\Program Files\\Palisade\\, command: \n\
            Action ended 10:00:02: InstallFinalize. Return value 3.\n";
        assert!(msi_action_failed(refused, "UnlockForUninstall"));
        let only_1722 = "Error 1722. ... Action: UnlockForUninstall, location: C:\\, command:";
        assert!(msi_action_failed(only_1722, "UnlockForUninstall"));
        // Another installation in progress: the action never ran.
        let busy = "MSI (s) (A0:B4): Error 1618. Another installation is already in progress.\n\
            MSI (s): MainEngineThread is returning 1618\n";
        assert!(!msi_action_failed(busy, "UnlockForUninstall"));
        // The action ran and succeeded; something else failed.
        let other = "CustomAction UnlockForUninstall returned actual error code 0 (note ...)\n\
            Error 1722. ... Action: SomethingElse, location: x, command:\n";
        assert!(!msi_action_failed(other, "UnlockForUninstall"));
        assert!(!msi_action_failed(refused, "UnlockForUpgrade"));
    }

    #[test]
    fn a_failed_service_query_is_not_a_removed_service() {
        let running = "SERVICE_NAME: PalisadeAgent\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : 4  RUNNING\n";
        assert_eq!(sc_query_presence(Some(0), running), Ok(true));
        let absent = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n";
        assert_eq!(sc_query_presence(Some(1060), absent), Ok(false));
        assert_eq!(sc_query_presence(Some(1), absent), Ok(false));
        // Access denied, a missing sc.exe, or output without a state.
        assert!(
            sc_query_presence(Some(5), "[SC] OpenService FAILED 5:\n\nAccess is denied.").is_err()
        );
        assert!(sc_query_presence(None, "cannot run sc.exe").is_err());
        assert!(sc_query_presence(Some(0), "").is_err());
    }

    #[test]
    fn service_dacls() {
        // The default for a service installed by Windows Installer: only
        // SYSTEM and Administrators can control it; users may query and
        // read (`CC LC SW RP` is a problem only because of `RP`).
        let protected = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        assert_eq!(service_dacl_problems(protected), Vec::<String>::new());
        let open = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPLOCRRC;;;BU)(D;;WP;;;WD)";
        assert_eq!(
            service_dacl_problems(open),
            ["BU holds RP,WP (as `CCLCSWRPWPLOCRRC`)"]
        );
        // Deny entries and the SACL never count as grants.
        assert!(service_dacl_problems("D:(D;;RPWP;;;IU)S:(AU;FA;RPWP;;;WD)").is_empty());
        // Every representation of a control right counts: generic execute
        // (start, stop, pause), generic write (change the configuration),
        // generic all, and numeric masks, in hex or decimal.
        let one = |rights: &str| service_dacl_problems(&format!("D:(A;;{rights};;;BU)"));
        assert_eq!(one("RP"), ["BU holds RP (as `RP`)"]);
        assert_eq!(one("GX"), ["BU holds RP,WP,DT (as `GX`)"]);
        assert_eq!(one("GW"), ["BU holds DC (as `GW`)"]);
        assert_eq!(one("GA"), ["BU holds RP,WP,DT,DC,SD,WD,WO (as `GA`)"]);
        assert_eq!(one("0x20"), ["BU holds WP (as `0x20`)"]);
        assert_eq!(one("32"), ["BU holds WP (as `32`)"]);
        assert_eq!(one("0x2"), ["BU holds DC (as `0x2`)"]);
        assert_eq!(one("0x10000"), ["BU holds SD (as `0x10000`)"]);
        assert_eq!(one("0x40000"), ["BU holds WD (as `0x40000`)"]);
        assert_eq!(one("0x80000"), ["BU holds WO (as `0x80000`)"]);
        assert_eq!(one("0x20000000"), ["BU holds RP,WP,DT (as `0x20000000`)"]);
        assert_eq!(one("FA"), ["BU holds RP,WP,DT,DC,SD,WD,WO (as `FA`)"]);
        // Query-only rights stay allowed, in any form.
        for ok in ["CCLCSWLOCRRC", "GR", "0x2018d", "131469", "GRRC"] {
            assert_eq!(one(ok), Vec::<String>::new(), "{ok}");
        }
        assert_eq!(one("ZZ"), ["BU holds rights `ZZ` not understood"]);
    }

    #[test]
    fn folder_dacls() {
        // What the package gives Program Files\Palisade: inherited from
        // Program Files, users read and execute only (FX/FR, GXGR).
        let protected = "O:SYG:SYD:AI(A;OICIID;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIOID;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;OICIID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)";
        assert_eq!(folder_dacl_problems(protected), Vec::<String>::new());
        // Users may modify (0x1301bf), and generic write on what is inside.
        let open = "O:BAD:(A;OICI;0x1301bf;;;BU)(A;OICIIO;GW;;;AU)(A;;FA;;;BA)";
        assert_eq!(
            folder_dacl_problems(open),
            ["BU can change it (0x1301bf)", "AU can change it (GW)"]
        );
        assert_eq!(
            folder_dacl_problems("D:(A;;FA;;;WD)"),
            ["WD can change it (FA)"]
        );
        // Deny entries never count; unknown rights and odd descriptors fail
        // closed.
        assert!(folder_dacl_problems("D:(D;OICI;FA;;;BU)").is_empty());
        assert_eq!(
            folder_dacl_problems("D:(A;;ZZ;;;BU)"),
            ["BU holds rights `ZZ` not understood"]
        );
        assert_eq!(folder_dacl_problems("O:SYG:SY").len(), 1);
        assert_eq!(
            folder_dacl_problems("D:NO_ACCESS_CONTROL"),
            ["the folder has a null DACL: everyone has full control"]
        );
        assert_eq!(rights_mask("FA"), Some(0x1F_01FF));
        assert_eq!(rights_mask("0x1200a9"), Some(0x12_00A9));
        assert_eq!(rights_mask("1179817"), Some(0x12_00A9));
        assert_eq!(rights_mask("GXGR"), Some(0xA000_0000));
        assert_eq!(rights_mask("F"), None);
        assert_eq!(rights_mask(""), None);
        // Read and execute masks are not write rights; modify is.
        assert_eq!(0x12_00A9 & FILE_WRITE_RIGHTS, 0);
        assert_eq!(0xA000_0000 & FILE_WRITE_RIGHTS, 0);
        assert_ne!(0x13_01BF & FILE_WRITE_RIGHTS, 0);
    }

    fn utf16le(text: &str, bom: bool) -> Vec<u8> {
        let mut out = if bom { vec![0xFF, 0xFE] } else { Vec::new() };
        for u in text.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    #[test]
    fn icacls_save_files_are_read() {
        // `icacls <folder> /save <file>` writes UTF-16LE without a mark:
        // the object's name, then its SDDL.
        let sddl = "O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)";
        let saved = format!("Palisade\r\n{sddl}\r\n");
        for bytes in [
            utf16le(&saved, false),
            utf16le(&saved, true),
            saved.clone().into_bytes(),
        ] {
            assert_eq!(icacls_saved_sddl(&bytes).as_deref(), Some(sddl));
        }
        assert_eq!(icacls_saved_sddl(b"Palisade\r\n"), None);
        assert_eq!(icacls_saved_sddl(b""), None);
        assert_eq!(decode_text(&utf16le("héllo", false)), "héllo");
        assert_eq!(decode_text(b"plain"), "plain");
    }

    #[test]
    fn the_service_is_restarted_after_its_environment_is_set_and_before_any_wait() {
        let at = |step| ENROL_STEPS.iter().position(|s| *s == step).unwrap();
        assert_eq!(ENROL_STEPS[0], EnrolStep::SetEnvironment);
        assert_eq!(
            at(EnrolStep::RestartService),
            at(EnrolStep::SetEnvironment) + 1
        );
        assert!(at(EnrolStep::RestartService) < at(EnrolStep::WaitForEnrolment));
        assert!(at(EnrolStep::WaitForEnrolment) < at(EnrolStep::WaitForIdentity));
    }

    #[test]
    fn the_service_environment_is_what_the_agent_reads() {
        let env = service_env(50443, "sha256/00ff", "ABCD-EFGH-JKMN");
        assert_eq!(
            env,
            [
                ("PALISADE_SERVER", "https://localhost:50443".to_owned()),
                ("PALISADE_CA_PIN", "sha256/00ff".to_owned()),
                ("PALISADE_REGCODE", "ABCD-EFGH-JKMN".to_owned()),
            ]
        );
        // The agent takes `https://host[:port]` with nothing after it, and
        // the multi-string value takes NAME=value entries.
        let url = &env[0].1;
        let rest = url.strip_prefix("https://").unwrap();
        assert!(!rest.contains(['/', '?', '#', '@']));
        for (k, v) in &env {
            assert!(!k.contains('=') && !v.contains(['\0', '\n']));
        }
    }

    #[test]
    fn failure_reports() {
        assert_eq!(tail("a\n\nb\nc\n", 2), ["b", "c"]);
        assert_eq!(tail("a\n", 5), ["a"]);
        assert!(tail("", 3).is_empty());
        let log = r#"{"fields":{"message":"listening","listener":"admin"}}
{"fields":{"message":"listening","listener":"agent"}}
{"fields":{"message":"cannot read server.crt"}}
"#;
        assert_eq!(count_listening(log), 2);
        assert_eq!(count_listening("not json\n"), 0);
        let events = "Event[0]:\r\n  Log Name: System\r\n  Description: \r\nThe Palisade Agent service entered the running state.\r\n\r\nEvent[1]:\r\n  Log Name: System\r\n  Description: Windows Update\r\n\r\nEvent[2]:\r\n  Description: palisade-agent: comms failed\r\n";
        let found = events_mentioning(events, "Palisade");
        assert_eq!(found.len(), 2);
        assert!(found[0].starts_with("Event[0]:") && found[0].contains("running state"));
        assert!(found[1].starts_with("Event[2]:"));
        assert!(events_mentioning("", "palisade").is_empty());
    }

    #[test]
    fn the_enrolled_device_and_every_secret_are_found() {
        let log = r#"{"fields":{"event":"agent.checkin","device":"019a-old"}}
{"fields":{"device":"019a0000-0000-7000-8000-000000000001","event":"enrol.succeeded","message":"device enrolled"}}
not json
"#;
        assert_eq!(
            enrolled_device_id(log).as_deref(),
            Some("019a0000-0000-7000-8000-000000000001")
        );
        assert_eq!(
            enrolled_device_id("{\"fields\":{\"event\":\"agent.checkin\"}}"),
            None
        );
        assert_eq!(
            redact_all(
                "code ABC token T0K-EN",
                &["ABC".into(), "T0K-EN".into(), String::new()]
            ),
            "code <redacted> token <redacted>"
        );
        // Removal without a token is checked on a service that started
        // enrolled: the one started by the upgrade.
        assert_eq!(
            names(&plan(&["uninstall-needs-token".into()]).unwrap()),
            [
                "install",
                "enrol",
                "check-in",
                "upgrade",
                "check-in-after-upgrade",
                "uninstall-needs-token",
                "uninstall"
            ]
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(
            redact("code ABC-DEF here", "ABC-DEF"),
            "code <redacted> here"
        );
        assert_eq!(redact("x", ""), "x");
        let log = r#"{"fields":{"event":"agent.checkin","message":"check-in"}}
{"fields":{"event":"enrol.succeeded"}}
not json
{"event":"agent.checkin"}
"#;
        assert_eq!(count_server_events(log, "agent.checkin"), 2);
        assert_eq!(count_server_events(log, "enrol.succeeded"), 1);
        let policy_log = r#"{"fields":{"event":"agent.checkin","policy_version":0}}
{"fields":{"event":"agent.checkin","policy_version":3}}
"#;
        assert!(checkin_reported_policy_version(policy_log, 0));
        assert!(checkin_reported_policy_version(policy_log, 3));
        assert!(!checkin_reported_policy_version(policy_log, 2));
        let policy_doc: serde_json::Value =
            serde_json::from_str(&dev_audit_policy_json(1)).unwrap();
        assert_eq!(policy_doc["policy"]["mode"], "audit");
        assert_eq!(policy_doc["policy"]["revision"], 1);
        assert_eq!(package_version("Palisade-0.1.1-arm64.msi"), Some("0.1.1"));
        assert_eq!(
            package_version("Palisade-0.2.0-rc.1-x64.msi"),
            Some("0.2.0-rc.1")
        );
        assert_eq!(package_version("palisade-0.1.0-x64-symbols.zip"), None);
        assert!(list().contains("sysprep-clone"));
    }
}
