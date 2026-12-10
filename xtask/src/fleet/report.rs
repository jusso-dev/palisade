//! What the fleet lab prints and writes (#240): the `status` table and the
//! Markdown reports of `exec` and `console-check`.

use std::fmt::Write as _;
use std::path::Path;

use super::api::Device;
use super::{LabState, Member};

/// One `status` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Hostname.
    pub hostname: String,
    /// Device ID, or `-` before enrolment.
    pub device_id: String,
    /// Agent version.
    pub agent_version: String,
    /// Running policy revision.
    pub policy_revision: String,
    /// Reported mode.
    pub mode: String,
    /// The network path the server saw the device on.
    pub connected_via: String,
    /// Latest check-in.
    pub last_check_in: String,
    /// Online.
    pub online: bool,
}

/// The device the lab knows as `member`: by device ID once known, else by
/// hostname (the newest non-revoked enrolment).
pub fn match_device<'a>(member: &Member, devices: &'a [Device]) -> Option<&'a Device> {
    if let Some(id) = &member.device_id {
        return devices.iter().find(|d| &d.device_id == id);
    }
    devices
        .iter()
        .filter(|d| !d.revoked && d.hostname.eq_ignore_ascii_case(&member.hostname))
        .max_by(|a, b| a.enrolled_at.cmp(&b.enrolled_at))
}

/// The `status` rows for `state`'s members against the server's device
/// list. `versions` maps a hostname to the agent version read from the
/// guest (the device list does not carry it).
pub fn rows(
    state: &LabState,
    devices: &[Device],
    versions: &std::collections::BTreeMap<String, String>,
) -> Vec<Row> {
    let dash = || "-".to_owned();
    state
        .members
        .iter()
        .map(|m| {
            let device = match_device(m, devices);
            Row {
                hostname: m.hostname.clone(),
                device_id: device.map_or_else(dash, |d| d.device_id.clone()),
                agent_version: versions.get(&m.hostname).cloned().unwrap_or_else(dash),
                policy_revision: device
                    .and_then(Device::running_revision)
                    .map_or_else(dash, |r| r.to_string()),
                mode: device
                    .and_then(Device::mode)
                    .map_or_else(dash, str::to_owned),
                connected_via: device
                    .map_or_else(dash, |d| connected_via(state.network, d.last_ip.as_deref())),
                last_check_in: device
                    .and_then(|d| d.last_seen.clone())
                    .unwrap_or_else(dash),
                online: device.is_some_and(Device::online),
            }
        })
        .collect()
}

/// `nat via 10.0.2.2`, `overlay via 100.64.0.7`.
pub fn connected_via(network: super::NetworkProfile, ip: Option<&str>) -> String {
    match ip {
        Some(ip) => format!("{network} via {ip}"),
        None => network.to_string(),
    }
}

/// The `status` table.
pub fn table(rows: &[Row]) -> String {
    let headers = [
        "HOSTNAME",
        "DEVICE ID",
        "AGENT",
        "POLICY",
        "MODE",
        "CONNECTED VIA",
        "LAST CHECK-IN",
        "ONLINE",
    ];
    let cells: Vec<[String; 8]> = rows
        .iter()
        .map(|r| {
            [
                r.hostname.clone(),
                r.device_id.clone(),
                r.agent_version.clone(),
                r.policy_revision.clone(),
                r.mode.clone(),
                r.connected_via.clone(),
                r.last_check_in.clone(),
                if r.online { "yes" } else { "no" }.to_owned(),
            ]
        })
        .collect();
    let mut widths = headers.map(str::len);
    for row in &cells {
        for (w, c) in widths.iter_mut().zip(row) {
            *w = (*w).max(c.len());
        }
    }
    let mut out = String::new();
    let line = |out: &mut String, items: &[&str]| {
        let joined = items
            .iter()
            .zip(widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect::<Vec<_>>()
            .join("  ");
        let _ = writeln!(out, "{}", joined.trim_end());
    };
    line(&mut out, &headers);
    for row in &cells {
        line(
            &mut out,
            &row.iter().map(String::as_str).collect::<Vec<_>>(),
        );
    }
    out
}

/// One VM's outcome in `exec`.
#[derive(Debug, Clone, PartialEq)]
pub struct VmOutcome {
    /// Hostname.
    pub hostname: String,
    /// `passed`, `failed: …`, `error: …`.
    pub status: String,
    /// Passed.
    pub passed: bool,
    /// Wall time.
    pub seconds: f64,
    /// The evidence folder, relative to the report.
    pub evidence: String,
}

/// The `exec` report.
#[derive(Debug, Clone)]
pub struct ExecReport<'a> {
    /// The scenario.
    pub scenario: &'a str,
    /// The lab.
    pub state: &'a LabState,
    /// Per VM.
    pub outcomes: Vec<VmOutcome>,
    /// The whole run's wall time.
    pub seconds: f64,
    /// When it started (RFC 3339).
    pub started: String,
}

/// Renders `report` as Markdown.
pub fn exec_markdown(report: &ExecReport<'_>) -> String {
    let passed = report.outcomes.iter().filter(|o| o.passed).count();
    let mut out = String::new();
    let _ = writeln!(out, "# Fleet lab run: `{}`\n", report.scenario);
    let _ = writeln!(out, "| | |\n|---|---|");
    let _ = writeln!(out, "| Started | {} |", report.started);
    let _ = writeln!(out, "| Network profile | `{}` |", report.state.network);
    let _ = writeln!(out, "| Backend | `{}` |", report.state.backend);
    let _ = writeln!(out, "| VMs (N) | {} |", report.outcomes.len());
    let _ = writeln!(out, "| Server | {} |", report.state.server.admin_url);
    if let Some(up) = report.state.up_seconds {
        let _ = writeln!(out, "| `fleet up` to all online | {up:.1} s |");
    }
    let _ = writeln!(out, "| Scenario wall time | {:.1} s |", report.seconds);
    let _ = writeln!(out, "| Passed | {passed} of {} |\n", report.outcomes.len());
    let _ = writeln!(out, "| VM | Result | Time | Evidence |\n|---|---|---|---|");
    for o in &report.outcomes {
        let _ = writeln!(
            out,
            "| `{}` | {} | {:.1} s | [{}]({}) |",
            o.hostname,
            o.status.replace('|', "\\|").replace('\n', " "),
            o.seconds,
            o.evidence,
            o.evidence
        );
    }
    out
}

/// One `console-check` step.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    /// What was done.
    pub step: String,
    /// The target, in seconds.
    pub target: f64,
    /// How long it took, if it finished.
    pub took: Option<f64>,
    /// What was seen.
    pub detail: String,
}

impl Check {
    /// Finished within its target.
    pub fn passed(&self) -> bool {
        self.took.is_some_and(|t| t <= self.target)
    }
}

/// The `console-check` report.
pub fn console_markdown(server: &str, from: &str, checks: &[Check]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Fleet lab console check\n");
    let _ = writeln!(out, "Server `{server}`, from host `{from}`.\n");
    let _ = writeln!(
        out,
        "| Step | Target | Took | Result | Detail |\n|---|---|---|---|---|"
    );
    for c in checks {
        let _ = writeln!(
            out,
            "| {} | {:.0} s | {} | {} | {} |",
            c.step,
            c.target,
            c.took
                .map_or_else(|| "-".to_owned(), |t| format!("{t:.1} s")),
            if c.passed() { "pass" } else { "FAIL" },
            c.detail.replace('|', "\\|")
        );
    }
    out
}

/// The path of `path` relative to `base`, with `/` separators, for links.
pub fn relative(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::api::{ClassDefaults, ReportedMode};
    use crate::fleet::{NetworkProfile, ServerState};

    fn device(id: &str, host: &str, enrolled: &str) -> Device {
        Device {
            device_id: id.into(),
            group_id: "g".into(),
            hostname: host.into(),
            status: "active".into(),
            revoked: false,
            enrolled_at: enrolled.into(),
            last_seen: Some("2026-12-10T14:20:13.166691Z".into()),
            last_ip: Some("10.0.2.15".into()),
            last_reported_mode: Some(ReportedMode {
                stale: false,
                mode: "enforce".into(),
                class_defaults: Some(ClassDefaults { policy_version: 7 }),
            }),
            desired_policy_mode: None,
        }
    }

    fn state() -> LabState {
        LabState {
            network: NetworkProfile::Nat,
            backend: "mock".into(),
            fake_agents: true,
            server: ServerState {
                admin_url: "https://localhost:8443".into(),
                guest_url: "https://localhost:8443".into(),
                group: crate::fleet::DEV_GROUP.into(),
                pid: None,
                dir: None,
                code_hash: None,
            },
            members: (1..=2)
                .map(|i| Member {
                    hostname: crate::fleet::hostname(i),
                    os: "win11-24h2".into(),
                    vm: None,
                    device_id: None,
                    agent_pid: None,
                })
                .collect(),
            up_seconds: Some(42.0),
        }
    }

    #[test]
    fn members_match_the_newest_enrolment_of_their_hostname() {
        let devices = [
            device("old", "PAL-FLEET-01", "2026-12-10T10:00:00.000000Z"),
            device("new", "pal-fleet-01", "2026-12-10T11:00:00.000000Z"),
        ];
        let s = state();
        assert_eq!(
            match_device(&s.members[0], &devices).unwrap().device_id,
            "new"
        );
        assert!(match_device(&s.members[1], &devices).is_none());
        let mut pinned = s.members[0].clone();
        pinned.device_id = Some("old".into());
        assert_eq!(match_device(&pinned, &devices).unwrap().device_id, "old");
    }

    #[test]
    fn the_status_table_has_every_column() {
        let devices = [device("d1", "pal-fleet-01", "2026-12-10T10:00:00.000000Z")];
        let versions = [("pal-fleet-01".to_owned(), "0.1.0".to_owned())].into();
        let rows = rows(&state(), &devices, &versions);
        assert!(rows[0].online);
        assert_eq!(rows[0].connected_via, "nat via 10.0.2.15");
        assert!(!rows[1].online);
        let text = table(&rows);
        let lines: Vec<&str> = text.lines().collect();
        let header: Vec<&str> = lines[0]
            .split("  ")
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .collect();
        assert_eq!(
            header,
            [
                "HOSTNAME",
                "DEVICE ID",
                "AGENT",
                "POLICY",
                "MODE",
                "CONNECTED VIA",
                "LAST CHECK-IN",
                "ONLINE"
            ]
        );
        assert!(lines[1].contains("d1") && lines[1].contains("0.1.0") && lines[1].contains(" 7 "));
        assert!(lines[2].starts_with("pal-fleet-02  -"));
        assert!(lines[2].ends_with("no"));
    }

    #[test]
    fn the_exec_report_records_profile_count_timings_and_evidence() {
        let s = state();
        let md = exec_markdown(&ExecReport {
            scenario: "block-fixture",
            state: &s,
            outcomes: vec![VmOutcome {
                hostname: "pal-fleet-01".into(),
                status: "failed: a|b".into(),
                passed: false,
                seconds: 1.25,
                evidence: "evidence/pal-fleet-01".into(),
            }],
            seconds: 3.0,
            started: "2026-12-10T00:00:00Z".into(),
        });
        assert!(md.contains("| Network profile | `nat` |"));
        assert!(md.contains("| VMs (N) | 1 |"));
        assert!(md.contains("| `fleet up` to all online | 42.0 s |"));
        assert!(md.contains("[evidence/pal-fleet-01](evidence/pal-fleet-01)"));
        assert!(md.contains("failed: a\\|b"));
    }

    #[test]
    fn console_checks_pass_only_within_target() {
        let ok = Check {
            step: "a".into(),
            target: 60.0,
            took: Some(12.0),
            detail: String::new(),
        };
        let late = Check {
            took: Some(61.0),
            ..ok.clone()
        };
        let never = Check {
            took: None,
            ..ok.clone()
        };
        assert!(ok.passed() && !late.passed() && !never.passed());
        let md = console_markdown("https://x", "host", &[ok, never]);
        assert!(md.contains("| a | 60 s | 12.0 s | pass |"));
        assert!(md.contains("| - | FAIL |"));
    }
}
