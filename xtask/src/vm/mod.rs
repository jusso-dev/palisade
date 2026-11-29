//! `cargo xtask vm`: the Windows VM integration test harness (#26).
//!
//! This first part runs on what GitHub-hosted Windows runners offer. They are
//! themselves disposable VMs, so the harness installs Palisade directly on
//! the runner, with no nested hypervisor:
//!
//! ```text
//! cargo xtask vm scenarios                    list every scenario, and which are local-only
//! cargo xtask vm hosted --current <dir> --next <dir> [--out <dir>] [--scenario <name>]...
//!                       [--corpus-command <cmd>] [--disposable]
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

pub mod hosted;

use std::fmt::Write as _;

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
        "policy-delivery",
        "The service downloads, verifies and activates a published policy bundle",
        &["check-in"],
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
        "uninstall-protection",
        "Standard users cannot stop, reconfigure or delete the service, or change its files",
        &["install"],
    ),
    scenario(
        "corpus-check",
        "The OS-file corpus command runs against the installed pal.exe (#331)",
        &["install"],
    ),
    scenario(
        "uninstall",
        "Remove the package; the service and the program files are gone",
        &["install"],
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

/// Why `policy-delivery` cannot run yet. The dev server has no way to
/// publish a bundle from outside the process.
pub const POLICY_DELIVERY_PENDING: &str =
    "the dev server cannot publish a policy bundle yet; see the follow-up issue linked from #26";

/// Looks a scenario up by name.
pub fn find(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|s| s.name == name)
}

/// The scenarios to run for `selected` (every one if empty), with their
/// prerequisites added, in [`SCENARIOS`] order. Whenever `install` is in
/// the plan, `uninstall` is too, so the runner is left clean.
pub fn plan(selected: &[String]) -> Result<Vec<&'static Scenario>, String> {
    if selected.is_empty() {
        return Ok(SCENARIOS.iter().collect());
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
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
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

/// Rights a non-administrator must not have on the service: start (`RP`),
/// stop (`WP`), pause (`DT`), change the configuration (`DC`), delete
/// (`SD`), change the DACL (`WD`), take ownership (`WO`), and generic all
/// or write (`GA`, `GW`).
const SERVICE_CONTROL_RIGHTS: &[&str] = &["RP", "WP", "DT", "DC", "SD", "WD", "WO", "GA", "GW"];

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

/// The allow entries in a service's SDDL (`sc.exe sdshow`) that give a
/// standard user a right to stop, reconfigure or delete it. Empty when the
/// service is protected.
pub fn service_dacl_problems(sddl: &str) -> Vec<String> {
    let dacl = sddl
        .split_once("D:")
        .map_or("", |(_, rest)| rest.split("S:").next().unwrap_or(rest));
    let mut problems = Vec::new();
    for ace in dacl.split(['(', ')']).filter(|a| !a.is_empty()) {
        let fields: Vec<&str> = ace.split(';').collect();
        let [kind, _flags, rights, _, _, trustee, ..] = fields.as_slice() else {
            continue;
        };
        if *kind != "A" || !NON_ADMIN_TRUSTEES.contains(trustee) {
            continue;
        }
        let held: Vec<&str> = rights
            .as_bytes()
            .chunks(2)
            .filter_map(|c| std::str::from_utf8(c).ok())
            .filter(|r| SERVICE_CONTROL_RIGHTS.contains(r))
            .collect();
        if !held.is_empty() {
            problems.push(format!("{trustee} holds {}", held.join(",")));
        }
    }
    problems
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
            "uninstall",
            "corpus-check",
        ] {
            assert!(find(name).is_some(), "{name}");
        }
    }

    #[test]
    fn plans_add_prerequisites_and_cleanup() {
        assert_eq!(plan(&[]).unwrap().len(), SCENARIOS.len());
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
    fn service_dacls() {
        // The default for a service installed by Windows Installer: only
        // SYSTEM and Administrators can control it; users may query and
        // read (`CC LC SW RP` is a problem only because of `RP`).
        let protected = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        assert_eq!(service_dacl_problems(protected), Vec::<String>::new());
        let open = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPLOCRRC;;;BU)(D;;WP;;;WD)";
        assert_eq!(service_dacl_problems(open), ["BU holds RP,WP"]);
        // Deny entries and the SACL never count as grants.
        assert!(service_dacl_problems("D:(D;;RPWP;;;IU)S:(AU;FA;RPWP;;;WD)").is_empty());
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
        assert_eq!(package_version("Palisade-0.1.1-arm64.msi"), Some("0.1.1"));
        assert_eq!(
            package_version("Palisade-0.2.0-rc.1-x64.msi"),
            Some("0.2.0-rc.1")
        );
        assert_eq!(package_version("palisade-0.1.0-x64-symbols.zip"), None);
        assert!(list().contains("sysprep-clone"));
    }
}
