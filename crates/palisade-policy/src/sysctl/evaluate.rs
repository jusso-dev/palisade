//! Pure decisions for the system controls (#179).
//!
//! Nothing here reads the clock, the registry or a process: the agent
//! collects the facts and passes `now` in. Every function is deterministic
//! and total over untrusted input.

use std::collections::BTreeSet;

use super::model::{
    AppTerminationControl, BuiltinGroup, ControlKind, ControlMode, DefaultServiceOptions,
    EventLogAction, EventLogControl, GroupProtectionMode, LocalGroupControl, Override,
    OverrideSource, ProcessMatch, ServiceAction, ServiceControl, ServiceDaclLevel,
    ServiceOperation, TerminationControl, TerminationTrigger, TerminationWarning, TriggerSettings,
    UninstallAction, UninstallControl, UninstallOperation,
};
use crate::context::cmdline::split_args;
use crate::exceptions::windows::wildcard_fold_match;

/// The registered event names the system controls raise.
pub mod events {
    /// An uninstall, modify or repair was refused.
    pub const UNINSTALL_DENIED: &str = "system.uninstall.denied";
    /// An uninstall, modify or repair was allowed by a rule.
    pub const UNINSTALL_ALLOWED: &str = "system.uninstall.allowed";
    /// A service operation was refused.
    pub const SERVICE_DENIED: &str = "system.service.denied";
    /// A service operation was allowed by a rule.
    pub const SERVICE_ALLOWED: &str = "system.service.allowed";
    /// Clearing an event-log channel was refused.
    pub const EVENTLOG_CLEAR_DENIED: &str = "system.eventlog_clear.denied";
    /// A forced termination of a protected process was refused.
    pub const TERMINATE_DENIED: &str = "system.terminate.denied";
    /// A running application was ended after a policy change.
    pub const APP_TERMINATED: &str = "system.app_terminated";
    /// A protected local group's membership changed.
    pub const LOCAL_GROUP_CHANGED: &str = "identity.local_group.changed";

    /// Every event name above.
    pub const ALL: [&str; 8] = [
        UNINSTALL_DENIED,
        UNINSTALL_ALLOWED,
        SERVICE_DENIED,
        SERVICE_ALLOWED,
        EVENTLOG_CLEAR_DENIED,
        TERMINATE_DENIED,
        APP_TERMINATED,
        LOCAL_GROUP_CHANGED,
    ];
}

/// Case-insensitive (OS upcase) wildcard match: `*` any run, `?` one character.
#[must_use]
pub fn wildcard(pattern: &str, text: &str) -> bool {
    wildcard_fold_match(pattern, text)
}

/// How specific a pattern is: its literal (non-wildcard) characters.
fn literal_len(pattern: &str) -> usize {
    pattern.chars().filter(|c| !matches!(c, '*' | '?')).count()
}

/// The file name of a Windows or portable path.
#[must_use]
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

// ---------------------------------------------------------------------------
// Common
// ---------------------------------------------------------------------------

/// What happens to the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// It runs.
    Allow,
    /// A standard user may run it through elevation (E12).
    Elevate,
    /// It is refused (or reverted).
    Deny,
}

/// Why the verdict was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The control is off.
    Off,
    /// No rule or default covers the target.
    NoMatch,
    /// A policy rule decided.
    Rule,
    /// A built-in default (protected services or channels) decided.
    DefaultProtected,
    /// The Palisade agent's own protection decided.
    SelfProtection,
    /// The caller is exempt (Palisade itself, or the OS shutdown path).
    CallerExempt,
    /// A server-issued override relaxed a refusal.
    Override,
    /// An elevation request was approved (E12).
    ElevationApproved,
}

/// One decision of the uninstall, service or event-log control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlDecision {
    /// What the agent does: in audit mode, never [`Verdict::Deny`].
    pub verdict: Verdict,
    /// What enforce mode would do.
    pub would_have_been: Verdict,
    /// The mode it was decided in.
    pub mode: ControlMode,
    /// Why.
    pub reason: Reason,
    /// The deciding rule's ID, if a rule decided.
    pub rule: Option<String>,
    /// The override that relaxed a refusal, if one did.
    pub override_source: Option<OverrideSource>,
    /// The event to raise, if any.
    pub event: Option<&'static str>,
}

impl ControlDecision {
    fn off(mode: ControlMode) -> Self {
        Self {
            verdict: Verdict::Allow,
            would_have_been: Verdict::Allow,
            mode,
            reason: Reason::Off,
            rule: None,
            override_source: None,
            event: None,
        }
    }

    fn allow(mode: ControlMode, reason: Reason) -> Self {
        Self {
            reason,
            ..Self::off(mode)
        }
    }

    /// Whether the decision was reached in audit mode and would have
    /// refused the operation.
    #[must_use]
    pub fn audited(&self) -> bool {
        self.mode == ControlMode::Audit && self.would_have_been != Verdict::Allow
    }
}

/// The first unexpired override for `control` whose pattern matches any of
/// `targets`.
#[must_use]
pub fn active_override(
    overrides: &[Override],
    control: ControlKind,
    targets: &[&str],
    now: i64,
) -> Option<OverrideSource> {
    overrides
        .iter()
        .find(|o| {
            o.control == control
                && now < o.expires_at
                && targets.iter().any(|t| wildcard(&o.target_pattern, t))
        })
        .map(|o| o.source)
}

/// Turns an enforce-mode verdict into the decision, applying the mode, an
/// override and the event names. An allow verdict always comes from a rule.
#[expect(clippy::too_many_arguments, reason = "every part of one decision")]
fn finish(
    mode: ControlMode,
    verdict: Verdict,
    reason: Reason,
    rule: Option<String>,
    ov: Option<OverrideSource>,
    denied: &'static str,
    allowed: Option<&'static str>,
    approved: bool,
) -> ControlDecision {
    match verdict {
        Verdict::Allow => ControlDecision {
            event: allowed,
            rule,
            ..ControlDecision::allow(mode, reason)
        },
        Verdict::Elevate if approved => ControlDecision {
            event: allowed,
            rule,
            ..ControlDecision::allow(mode, Reason::ElevationApproved)
        },
        _ if ov.is_some() => ControlDecision {
            would_have_been: verdict,
            override_source: ov,
            event: allowed,
            rule,
            ..ControlDecision::allow(mode, Reason::Override)
        },
        _ => ControlDecision {
            verdict: if mode == ControlMode::Audit {
                Verdict::Allow
            } else {
                verdict
            },
            would_have_been: verdict,
            mode,
            reason,
            rule,
            override_source: None,
            event: Some(denied),
        },
    }
}

/// Picks the most specific candidate; ties go to the most restrictive.
fn best<'a>(
    candidates: impl Iterator<Item = (usize, Verdict, &'a str)>,
) -> Option<(Verdict, &'a str)> {
    candidates
        .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| b.2.cmp(a.2)))
        .map(|(_, v, id)| (v, id))
}

// ---------------------------------------------------------------------------
// Uninstall control
// ---------------------------------------------------------------------------

/// The facts an uninstall rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstalledProductRef<'a> {
    /// The display name.
    pub name: &'a str,
    /// The publisher.
    pub publisher: &'a str,
    /// The display version.
    pub version: &'a str,
}

/// One installed product, from the Uninstall registry keys (HKLM,
/// `WOW6432Node`, HKCU) or the packaged-app inventory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledProduct {
    /// The display name.
    pub name: String,
    /// The publisher.
    pub publisher: String,
    /// The display version.
    pub version: String,
    /// The Windows Installer product code (`{GUID}`), for MSI products.
    pub product_code: Option<String>,
    /// `UninstallString`.
    pub uninstall_string: Option<String>,
    /// `QuietUninstallString`.
    pub quiet_uninstall_string: Option<String>,
    /// The package family or full name, for packaged apps.
    pub package_name: Option<String>,
}

impl InstalledProduct {
    /// A borrowed view, for rule matching.
    #[must_use]
    pub fn as_ref(&self) -> InstalledProductRef<'_> {
        InstalledProductRef {
            name: &self.name,
            publisher: &self.publisher,
            version: &self.version,
        }
    }
}

/// How an uninstall was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UninstallVia {
    /// `msiexec` (or the installer API) with the product code.
    WindowsInstaller,
    /// The product's own uninstaller, from `UninstallString`.
    ExeUninstaller,
    /// Packaged-app removal (`Remove-AppxPackage`, Settings).
    PackageRemoval,
}

/// An uninstall attempt found on a command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectedUninstall {
    /// The index of the product in the list given.
    pub product: usize,
    /// The operation.
    pub operation: UninstallOperation,
    /// How.
    pub via: UninstallVia,
}

fn is_program(arg0: &str, names: &[&str]) -> bool {
    let name = file_name(arg0).to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    names.iter().any(|n| stem.eq_ignore_ascii_case(n))
}

fn same_path(a: &str, b: &str) -> bool {
    let norm = |s: &str| palisade_core::upcase::fold(&s.trim().replace('/', "\\"));
    norm(a) == norm(b)
}

/// The `{GUID}` in `arg`, upper-cased, if it holds one.
fn guid_in(arg: &str) -> Option<String> {
    let start = arg.find('{')?;
    let end = start + arg[start..].find('}')?;
    let g = &arg[start..=end];
    (g.len() == 38).then(|| g.to_ascii_uppercase())
}

fn msi_operation(args: &[String]) -> Option<(UninstallOperation, String)> {
    let mut op = None;
    let mut guid = None;
    let mut modify = false;
    for a in args {
        let lower = a.to_ascii_lowercase();
        let switch = lower.strip_prefix('/').or_else(|| lower.strip_prefix('-'));
        if let Some(s) = switch {
            if s.starts_with('x') || s.starts_with("uninstall") {
                op = Some(UninstallOperation::Uninstall);
            } else if s.starts_with('f') {
                op = op.or(Some(UninstallOperation::Repair));
            } else if s.starts_with('i') || s.starts_with("package") {
                op = op.or(Some(UninstallOperation::Modify));
            }
        }
        if lower.starts_with("remove=")
            || lower.starts_with("addlocal=")
            || lower.starts_with("reinstall=")
        {
            modify = true;
        }
        if guid.is_none() {
            guid = guid_in(a);
        }
    }
    let op = match op? {
        UninstallOperation::Modify if !modify => return None,
        o => o,
    };
    Some((op, guid?))
}

/// Finds the uninstall, modify or repair a process creation would start.
/// `products` is the device's installed-product inventory.
#[must_use]
pub fn detect_uninstall(
    command_line: &str,
    products: &[InstalledProduct],
) -> Option<DetectedUninstall> {
    let args = split_args(command_line);
    let program = args.first()?;
    if is_program(program, &["msiexec"]) {
        let (operation, guid) = msi_operation(&args[1..])?;
        let product = products.iter().position(|p| {
            p.product_code
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(&guid))
        })?;
        return Some(DetectedUninstall {
            product,
            operation,
            via: UninstallVia::WindowsInstaller,
        });
    }
    if is_program(program, &["powershell", "pwsh"]) {
        let lower = command_line.to_ascii_lowercase();
        if !lower.contains("remove-appxpackage") && !lower.contains("remove-appxprovisionedpackage")
        {
            return None;
        }
        let product = products.iter().position(|p| {
            p.package_name
                .as_deref()
                .is_some_and(|n| !n.is_empty() && lower.contains(&n.to_ascii_lowercase()))
        })?;
        return Some(DetectedUninstall {
            product,
            operation: UninstallOperation::Uninstall,
            via: UninstallVia::PackageRemoval,
        });
    }
    let product = products.iter().position(|p| {
        [&p.uninstall_string, &p.quiet_uninstall_string]
            .into_iter()
            .flatten()
            .filter_map(|s| split_args(s).into_iter().next())
            .any(|exe| same_path(&exe, program))
    })?;
    Some(DetectedUninstall {
        product,
        operation: UninstallOperation::Uninstall,
        via: UninstallVia::ExeUninstaller,
    })
}

/// A packaged-app removal through Settings or the package manager API.
#[must_use]
pub fn detect_package_removal(
    package_name: &str,
    products: &[InstalledProduct],
) -> Option<DetectedUninstall> {
    let product = products.iter().position(|p| {
        p.package_name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(package_name))
    })?;
    Some(DetectedUninstall {
        product,
        operation: UninstallOperation::Uninstall,
        via: UninstallVia::PackageRemoval,
    })
}

/// One uninstall to decide.
#[derive(Clone, Copy, Debug)]
pub struct UninstallRequest<'a> {
    /// The product.
    pub product: InstalledProductRef<'a>,
    /// The operation.
    pub operation: UninstallOperation,
    /// Whether an elevation request for it was approved (E12).
    pub elevation_approved: bool,
}

/// Decides one uninstall, modify or repair.
#[must_use]
pub fn decide_uninstall(
    control: &UninstallControl,
    req: &UninstallRequest<'_>,
    overrides: &[Override],
    now: i64,
) -> ControlDecision {
    if control.mode == ControlMode::Off {
        return ControlDecision::off(control.mode);
    }
    let p = req.product;
    let hit = best(
        control
            .rules
            .iter()
            .filter(|r| {
                r.operations.contains(&req.operation)
                    && wildcard(&r.product_name_pattern, p.name)
                    && wildcard(&r.publisher_pattern, p.publisher)
                    && wildcard(&r.version_pattern, p.version)
            })
            .map(|r| {
                let spec = literal_len(&r.product_name_pattern)
                    + literal_len(&r.publisher_pattern)
                    + literal_len(&r.version_pattern);
                let v = match r.action {
                    UninstallAction::Allow => Verdict::Allow,
                    UninstallAction::Elevate => Verdict::Elevate,
                    UninstallAction::Deny => Verdict::Deny,
                };
                (spec, v, r.id.as_str())
            }),
    );
    let Some((verdict, id)) = hit else {
        return ControlDecision::allow(control.mode, Reason::NoMatch);
    };
    let ov = active_override(overrides, ControlKind::Uninstall, &[p.name], now);
    finish(
        control.mode,
        verdict,
        Reason::Rule,
        Some(id.to_owned()),
        ov,
        events::UNINSTALL_DENIED,
        Some(events::UNINSTALL_ALLOWED),
        req.elevation_approved,
    )
}

// ---------------------------------------------------------------------------
// Service control
// ---------------------------------------------------------------------------

/// The Palisade agent's own services and driver.
pub const PALISADE_SERVICES: [&str; 3] =
    ["PalisadeAgent", "PalisadeWatchdog", "PalisadeMiniFilter"];

/// The default protected services, by service (key) name.
#[must_use]
pub fn default_protected_services(opts: &DefaultServiceOptions) -> Vec<&'static str> {
    let mut out = PALISADE_SERVICES.to_vec();
    // The event log service and the OS firewall service.
    out.extend(["EventLog", "MpsSvc"]);
    if opts.application_identity {
        out.push("AppIDSvc");
    }
    if opts.windows_update {
        out.push("wuauserv");
    }
    if opts.volume_shadow_copy {
        out.push("VSS");
    }
    out
}

/// One service operation to decide.
#[derive(Clone, Copy, Debug)]
pub struct ServiceRequest<'a> {
    /// The service (key) name.
    pub service_name: &'a str,
    /// The display name.
    pub display_name: &'a str,
    /// The operation.
    pub operation: ServiceOperation,
    /// The user, `DOMAIN\name`.
    pub user_name: Option<&'a str>,
    /// The user's SID.
    pub user_sid: Option<&'a str>,
    /// Whether the caller is a verified Palisade process.
    pub caller_is_palisade: bool,
}

/// Decides one service control operation.
#[must_use]
pub fn decide_service(
    control: &ServiceControl,
    req: &ServiceRequest<'_>,
    overrides: &[Override],
    now: i64,
) -> ControlDecision {
    if control.mode == ControlMode::Off {
        return ControlDecision::off(control.mode);
    }
    if req.caller_is_palisade {
        return ControlDecision::allow(control.mode, Reason::CallerExempt);
    }
    let user_matches = |users: &[String]| {
        users.is_empty()
            || users.iter().any(|u| {
                req.user_name.is_some_and(|n| wildcard(u, n))
                    || req.user_sid.is_some_and(|s| wildcard(u, s))
            })
    };
    let hit = best(control.rules.iter().filter_map(|r| {
        let name_hit = match (&r.service_name_pattern, &r.display_name_pattern) {
            (Some(p), _) => wildcard(p, req.service_name).then(|| literal_len(p)),
            (None, Some(p)) => wildcard(p, req.display_name).then(|| literal_len(p)),
            (None, None) => None,
        };
        let spec =
            name_hit.filter(|_| r.operations.contains(&req.operation) && user_matches(&r.users))?;
        let v = match r.action {
            ServiceAction::Allow => Verdict::Allow,
            ServiceAction::Deny => Verdict::Deny,
        };
        Some((spec, v, r.id.as_str()))
    }));
    let (verdict, reason, rule) = match hit {
        Some((v, id)) => (v, Reason::Rule, Some(id.to_owned())),
        None if control.default_protected
            && ServiceOperation::TAMPER.contains(&req.operation)
            && default_protected_services(&control.default_options)
                .iter()
                .any(|s| s.eq_ignore_ascii_case(req.service_name)) =>
        {
            let reason = if PALISADE_SERVICES
                .iter()
                .any(|s| s.eq_ignore_ascii_case(req.service_name))
            {
                Reason::SelfProtection
            } else {
                Reason::DefaultProtected
            };
            (Verdict::Deny, reason, None)
        }
        None => return ControlDecision::allow(control.mode, Reason::NoMatch),
    };
    let ov = active_override(
        overrides,
        ControlKind::Service,
        &[req.service_name, req.display_name],
        now,
    );
    finish(
        control.mode,
        verdict,
        reason,
        rule,
        ov,
        events::SERVICE_DENIED,
        Some(events::SERVICE_ALLOWED),
        false,
    )
}

/// The service DACL policy for `service_name`: the first that matches.
#[must_use]
pub fn dacl_policy_for(control: &ServiceControl, service_name: &str) -> Option<ServiceDaclLevel> {
    control
        .dacl_policies
        .iter()
        .find(|d| wildcard(&d.service_name_pattern, service_name))
        .map(|d| d.level)
}

/// Every service right (`SERVICE_ALL_ACCESS`), in SDDL.
const ALL_RIGHTS: &str = "CCDCLCSWRPWPDTLOCRSDRCWDWO";
/// Query, start, stop, pause, continue, interrogate, user control, read.
const START_STOP_RIGHTS: &str = "CCLCSWRPWPDTLOCRRC";
/// Query and read only.
const QUERY_RIGHTS: &str = "CCLCSWLORC";

/// The deterministic security descriptor (SDDL DACL) for `level`. `SYSTEM`
/// always keeps every right, so the agent can re-apply it.
#[must_use]
pub fn service_sddl(level: ServiceDaclLevel) -> String {
    let system = format!("(A;;{ALL_RIGHTS};;;SY)");
    let rest = match level {
        ServiceDaclLevel::FullControl => {
            format!("(A;;{ALL_RIGHTS};;;BA)(A;;{QUERY_RIGHTS};;;IU)(A;;{QUERY_RIGHTS};;;SU)")
        }
        ServiceDaclLevel::StartStop => {
            format!("(A;;{START_STOP_RIGHTS};;;BA)(A;;{QUERY_RIGHTS};;;IU)(A;;{QUERY_RIGHTS};;;SU)")
        }
        ServiceDaclLevel::QueryOnly => {
            format!("(A;;{QUERY_RIGHTS};;;BA)(A;;{QUERY_RIGHTS};;;IU)(A;;{QUERY_RIGHTS};;;SU)")
        }
        ServiceDaclLevel::NoAccess => String::new(),
    };
    format!("D:{system}{rest}")
}

/// The DACL of an SDDL string as a canonical set: each ACE upper-cased,
/// with its rights split into sorted two-letter tokens. `None` if there is
/// no DACL or an ACE is malformed.
fn canonical_dacl(sddl: &str) -> Option<BTreeSet<String>> {
    let upper = sddl.to_ascii_uppercase();
    let start = upper.find("D:")? + 2;
    let dacl = upper[start..].split("S:").next().unwrap_or_default();
    // Skip DACL flags such as `P` or `AI` before the first ACE.
    let body = &dacl[dacl.find('(').unwrap_or(dacl.len())..];
    let mut out = BTreeSet::new();
    for ace in body.split(')').filter(|a| !a.is_empty()) {
        let fields: Vec<&str> = ace.strip_prefix('(')?.split(';').collect();
        if fields.len() != 6 || !fields[2].len().is_multiple_of(2) || !fields[2].is_ascii() {
            return None;
        }
        let mut rights: Vec<&str> = (0..fields[2].len())
            .step_by(2)
            .map(|i| &fields[2][i..i + 2])
            .collect();
        rights.sort_unstable();
        rights.dedup();
        out.insert(format!(
            "{};{};{};{};{};{}",
            fields[0],
            fields[1],
            rights.concat(),
            fields[3],
            fields[4],
            fields[5]
        ));
    }
    Some(out)
}

/// Whether the service's current SDDL has drifted from `level`. A string
/// that cannot be read counts as drift.
#[must_use]
pub fn dacl_drifted(current_sddl: &str, level: ServiceDaclLevel) -> bool {
    canonical_dacl(current_sddl) != canonical_dacl(&service_sddl(level))
}

// ---------------------------------------------------------------------------
// Event-log clear control
// ---------------------------------------------------------------------------

/// The default protected channels, as wildcard patterns over the full
/// channel name: Security, System, Application, the code integrity
/// operational channel, the legacy rule-collection channels, the
/// PowerShell operational channels and the Palisade channels.
pub const DEFAULT_PROTECTED_CHANNELS: [&str; 11] = [
    "Security",
    "System",
    "Application",
    "*-Windows-CodeIntegrity/Operational",
    "*/EXE and DLL",
    "*/MSI and Script",
    "*/Packaged app-Deployment",
    "*/Packaged app-Execution",
    "*-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
    "Palisade*",
];

/// Decides clearing one channel.
#[must_use]
pub fn decide_eventlog_clear(
    control: &EventLogControl,
    channel: &str,
    overrides: &[Override],
    now: i64,
) -> ControlDecision {
    if control.mode == ControlMode::Off {
        return ControlDecision::off(control.mode);
    }
    let hit = best(
        control
            .rules
            .iter()
            .filter(|r| wildcard(&r.channel_pattern, channel))
            .map(|r| {
                let v = match r.action {
                    EventLogAction::Allow => Verdict::Allow,
                    EventLogAction::Deny => Verdict::Deny,
                };
                (literal_len(&r.channel_pattern), v, r.id.as_str())
            }),
    );
    let (verdict, reason, rule) = match hit {
        Some((v, id)) => (v, Reason::Rule, Some(id.to_owned())),
        None if control.default_protected
            && DEFAULT_PROTECTED_CHANNELS
                .iter()
                .any(|p| wildcard(p, channel)) =>
        {
            (Verdict::Deny, Reason::DefaultProtected, None)
        }
        None => return ControlDecision::allow(control.mode, Reason::NoMatch),
    };
    let ov = active_override(overrides, ControlKind::EventLog, &[channel], now);
    finish(
        control.mode,
        verdict,
        reason,
        rule,
        ov,
        events::EVENTLOG_CLEAR_DENIED,
        None,
        false,
    )
}

/// Something done to an event log, found on a command line or in an OS event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventLogActivity {
    /// The channel is being cleared (blocked by the control).
    Clear {
        /// The channel.
        channel: String,
    },
    /// The channel is being disabled (alert only).
    Disable {
        /// The channel.
        channel: String,
    },
    /// The channel's maximum size is being set (alert if it shrinks).
    SetMaxSize {
        /// The channel.
        channel: String,
        /// The new size, in bytes.
        bytes: u64,
    },
    /// The audit policy is being changed (alert only).
    AuditPolicyChange,
}

fn switch_value<'a>(arg: &'a str, names: &[&str]) -> Option<&'a str> {
    let rest = arg.strip_prefix('/').or_else(|| arg.strip_prefix('-'))?;
    let (key, value) = rest.split_once([':', '='])?;
    names
        .iter()
        .any(|n| key.eq_ignore_ascii_case(n))
        .then_some(value)
}

/// The values of `-LogName` (or the first positional argument) after a
/// cmdlet in a PowerShell command.
fn cmdlet_logs(command_line: &str, cmdlet: &str) -> Vec<String> {
    let lower = command_line.to_ascii_lowercase();
    let Some(at) = lower.find(cmdlet) else {
        return Vec::new();
    };
    let rest = &command_line[at + cmdlet.len()..];
    let rest = rest.split([';', '|', '\n']).next().unwrap_or_default();
    let tokens: Vec<&str> = rest
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|t| t.trim_matches(['"', '\'']))
        .filter(|t| !t.is_empty())
        .collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut named = false;
    while i < tokens.len() {
        let t = tokens[i];
        if t.starts_with('-') {
            named = t.eq_ignore_ascii_case("-logname") || t.eq_ignore_ascii_case("-log");
        } else if named || (out.is_empty() && i == 0) {
            out.push(t.to_owned());
        }
        i += 1;
    }
    out
}

/// Finds the event-log activity a process creation would start:
/// `wevtutil cl|sl`, `Clear-EventLog`, `Remove-EventLog`, `Limit-EventLog`
/// and `auditpol /set`.
#[must_use]
pub fn detect_eventlog_command(command_line: &str) -> Vec<EventLogActivity> {
    let args = split_args(command_line);
    let Some(program) = args.first() else {
        return Vec::new();
    };
    if is_program(program, &["wevtutil"]) {
        let (Some(verb), Some(channel)) = (args.get(1), args.get(2)) else {
            return Vec::new();
        };
        let verb = verb.to_ascii_lowercase();
        let channel = channel.clone();
        return match verb.as_str() {
            "cl" | "clear-log" => vec![EventLogActivity::Clear { channel }],
            "sl" | "set-log" => {
                let mut out = Vec::new();
                for a in &args[3..] {
                    if let Some(v) = switch_value(a, &["e", "enabled"]) {
                        if v.eq_ignore_ascii_case("false") || v == "0" {
                            out.push(EventLogActivity::Disable {
                                channel: channel.clone(),
                            });
                        }
                    } else if let Some(v) = switch_value(a, &["ms", "maxsize"])
                        && let Ok(bytes) = v.parse()
                    {
                        out.push(EventLogActivity::SetMaxSize {
                            channel: channel.clone(),
                            bytes,
                        });
                    }
                }
                out
            }
            _ => Vec::new(),
        };
    }
    if is_program(program, &["auditpol"]) {
        return if args[1..].iter().any(|a| {
            let l = a.to_ascii_lowercase();
            l == "/set" || l == "/clear" || l == "/remove" || l == "/restore"
        }) {
            vec![EventLogActivity::AuditPolicyChange]
        } else {
            Vec::new()
        };
    }
    if is_program(program, &["powershell", "pwsh"]) {
        let mut out: Vec<EventLogActivity> = ["clear-eventlog", "remove-eventlog"]
            .iter()
            .flat_map(|c| cmdlet_logs(command_line, c))
            .map(|channel| EventLogActivity::Clear { channel })
            .collect();
        out.extend(
            cmdlet_logs(command_line, "limit-eventlog")
                .into_iter()
                .map(|channel| EventLogActivity::SetMaxSize { channel, bytes: 0 }),
        );
        return out;
    }
    Vec::new()
}

/// The channel whose log file `path` is, for a write or delete of an
/// `.evtx` file under `%SystemRoot%\System32\winevt\Logs`. The OS writes
/// `/` in a channel name as `%4` in the file name.
#[must_use]
pub fn evtx_channel(path: &str) -> Option<String> {
    let norm = path.replace('/', "\\");
    let lower = norm.to_ascii_lowercase();
    let dir = "\\system32\\winevt\\logs\\";
    let at = lower.find(dir)? + dir.len();
    let name = &norm[at..];
    if name.contains('\\') {
        return None;
    }
    let stem = name.get(..name.len().checked_sub(5)?)?;
    name[stem.len()..]
        .eq_ignore_ascii_case(".evtx")
        .then(|| stem.replace("%4", "/"))
}

/// An alert about event-log tampering that is detected, not blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventLogAlert {
    /// A channel was disabled.
    ChannelDisabled,
    /// A channel's maximum size was reduced.
    MaxSizeReduced,
    /// The audit policy changed (Security 4719).
    AuditPolicyChanged,
    /// A log was cleared (Security 1102, System 104): the backstop.
    LogCleared,
}

impl EventLogAlert {
    /// The registered event name.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::AuditPolicyChanged => "detection.audit_policy_changed",
            Self::LogCleared => "detection.log_cleared",
            Self::ChannelDisabled | Self::MaxSizeReduced => "agent.tamper",
        }
    }
}

/// The alert for an OS event, if it is one of the backstop records.
#[must_use]
pub fn alert_for_os_event(channel: &str, event_id: u32) -> Option<EventLogAlert> {
    match event_id {
        1102 if channel.eq_ignore_ascii_case("Security") => Some(EventLogAlert::LogCleared),
        4719 if channel.eq_ignore_ascii_case("Security") => Some(EventLogAlert::AuditPolicyChanged),
        104 if channel.eq_ignore_ascii_case("System") => Some(EventLogAlert::LogCleared),
        _ => None,
    }
}

/// The alert for an activity, given the channel's current maximum size.
/// Clears are decided by [`decide_eventlog_clear`], not alerted.
#[must_use]
pub fn alert_for_activity(
    activity: &EventLogActivity,
    current_max_bytes: Option<u64>,
) -> Option<EventLogAlert> {
    match activity {
        EventLogActivity::Clear { .. } => None,
        EventLogActivity::Disable { .. } => Some(EventLogAlert::ChannelDisabled),
        EventLogActivity::SetMaxSize { bytes, .. } => current_max_bytes
            .is_none_or(|cur| *bytes < cur)
            .then_some(EventLogAlert::MaxSizeReduced),
        EventLogActivity::AuditPolicyChange => Some(EventLogAlert::AuditPolicyChanged),
    }
}

// ---------------------------------------------------------------------------
// Process-termination protection
// ---------------------------------------------------------------------------

/// Process access rights, as the OS defines them.
pub mod access {
    /// `PROCESS_TERMINATE`.
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    /// `PROCESS_CREATE_THREAD`.
    pub const PROCESS_CREATE_THREAD: u32 = 0x0002;
    /// `PROCESS_VM_WRITE`.
    pub const PROCESS_VM_WRITE: u32 = 0x0020;
    /// `PROCESS_SET_INFORMATION`.
    pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
    /// `PROCESS_SUSPEND_RESUME`.
    pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    /// The rights stripped from handles to a protected process.
    pub const STRIP_MASK: u32 = PROCESS_TERMINATE
        | PROCESS_CREATE_THREAD
        | PROCESS_VM_WRITE
        | PROCESS_SET_INFORMATION
        | PROCESS_SUSPEND_RESUME;
}

/// A process, as the agent knows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    /// The process ID.
    pub pid: u32,
    /// The full image path.
    pub path: String,
    /// The verified signer, if the image is signed.
    pub publisher: Option<String>,
    /// Whether the agent verified it as one of its own processes.
    pub palisade_component: bool,
}

impl ProcessMatch {
    /// Whether `p` matches every field that is set. A match with no field
    /// set matches nothing.
    #[must_use]
    pub fn matches(&self, p: &ProcessInfo) -> bool {
        if self.path_pattern.is_none()
            && self.name_pattern.is_none()
            && self.publisher_pattern.is_none()
        {
            return false;
        }
        self.path_pattern
            .as_deref()
            .is_none_or(|pat| wildcard(pat, &p.path))
            && self
                .name_pattern
                .as_deref()
                .is_none_or(|pat| wildcard(pat, file_name(&p.path)))
            && self
                .publisher_pattern
                .as_deref()
                .is_none_or(|pat| p.publisher.as_deref().is_some_and(|s| wildcard(pat, s)))
    }
}

/// Whether `caller` is an OS shutdown-path process (`csrss`, `wininit`)
/// running from the system directory.
fn os_shutdown_caller(caller: &ProcessInfo) -> bool {
    let lower = caller.path.replace('/', "\\").to_ascii_lowercase();
    ["csrss.exe", "wininit.exe"]
        .iter()
        .any(|n| lower.ends_with(&format!(":\\windows\\system32\\{n}")))
}

/// One handle open (or duplicate) to decide.
#[derive(Clone, Copy, Debug)]
pub struct HandleRequest<'a> {
    /// The process the handle is to.
    pub target: &'a ProcessInfo,
    /// The process opening it.
    pub caller: &'a ProcessInfo,
    /// The access asked for.
    pub desired_access: u32,
}

/// What to do with one handle open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminationPlan {
    /// The rights to strip from the handle (zero when nothing is stripped).
    pub strip: u32,
    /// The rights the caller keeps.
    pub granted: u32,
    /// The rights that would be stripped in enforce mode.
    pub would_strip: u32,
    /// Why.
    pub reason: Reason,
    /// The protecting rule's ID, if a policy rule protects the target.
    pub rule: Option<String>,
    /// Whether graceful close (`WM_CLOSE`) must also be refused.
    pub block_graceful: bool,
    /// Whether the decision was audit only.
    pub audited: bool,
    /// The override that relaxed the protection, if one did.
    pub override_source: Option<OverrideSource>,
    /// The event to raise, if any.
    pub event: Option<&'static str>,
}

/// Decides one handle open to a process.
#[must_use]
pub fn plan_handle_access(
    control: &TerminationControl,
    req: &HandleRequest<'_>,
    overrides: &[Override],
    now: i64,
) -> TerminationPlan {
    let wanted = req.desired_access & access::STRIP_MASK;
    let mut plan = TerminationPlan {
        strip: 0,
        granted: req.desired_access,
        would_strip: 0,
        reason: Reason::NoMatch,
        rule: None,
        block_graceful: false,
        audited: false,
        override_source: None,
        event: None,
    };
    // The agent's own processes are always protected, whatever the mode.
    let (reason, rule, block_graceful) = if req.target.palisade_component {
        (Reason::SelfProtection, None, false)
    } else if control.mode == ControlMode::Off {
        plan.reason = Reason::Off;
        return plan;
    } else if let Some(r) = control
        .rules
        .iter()
        .find(|r| r.protected_process_match.matches(req.target))
    {
        if r.exempt_callers.iter().any(|m| m.matches(req.caller)) {
            plan.reason = Reason::CallerExempt;
            return plan;
        }
        (Reason::Rule, Some(r.id.clone()), !r.allow_graceful)
    } else {
        return plan;
    };
    if req.caller.palisade_component
        || os_shutdown_caller(req.caller)
        || req.caller.pid == req.target.pid
    {
        plan.reason = Reason::CallerExempt;
        return plan;
    }
    plan.reason = reason;
    plan.rule = rule;
    plan.block_graceful = block_graceful;
    if wanted == 0 {
        return plan;
    }
    plan.would_strip = wanted;
    plan.event = Some(events::TERMINATE_DENIED);
    if reason != Reason::SelfProtection {
        let name = file_name(&req.target.path);
        if let Some(ov) = active_override(
            overrides,
            ControlKind::Terminate,
            &[name, &req.target.path],
            now,
        ) {
            plan.reason = Reason::Override;
            plan.override_source = Some(ov);
            plan.event = None;
            plan.block_graceful = false;
            return plan;
        }
        if control.mode == ControlMode::Audit {
            plan.audited = true;
            plan.block_graceful = false;
            return plan;
        }
    }
    plan.strip = wanted;
    plan.granted = req.desired_access & !wanted;
    plan
}

// ---------------------------------------------------------------------------
// Application termination on policy change
// ---------------------------------------------------------------------------

/// How the current policy treats one running process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunningVerdict {
    /// The policy allows it.
    Allowed,
    /// The policy denies it in enforce mode.
    Denied,
    /// The policy would deny it, but the deciding rule is in audit mode.
    DeniedAudit,
}

/// One running process, with the facts the termination pass needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningProcess {
    /// The process.
    pub info: ProcessInfo,
    /// How the policy treats its image.
    pub verdict: RunningVerdict,
    /// Whether a self-service or temporary exception allows it.
    pub excepted: bool,
    /// The paths of loaded modules the policy now denies.
    pub banned_modules: Vec<String>,
}

/// Why a process is ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminationCause {
    /// Its image is denied.
    DeniedImage,
    /// It has a denied module loaded.
    DeniedModule(String),
}

/// One process to end, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminationJob {
    /// The process.
    pub process: ProcessInfo,
    /// Why.
    pub cause: TerminationCause,
    /// The trigger.
    pub trigger: TerminationTrigger,
    /// The warning to show first, if any.
    pub warning: Option<TerminationWarning>,
    /// Whether `WM_CLOSE` is sent first.
    pub send_close: bool,
    /// Milliseconds between `WM_CLOSE` and termination.
    pub wait_ms: u64,
    /// Report only (audit mode).
    pub audit: bool,
    state: JobState,
}

/// Picks the processes a trigger ends. Empty when the control is off or
/// the trigger is not configured.
#[must_use]
pub fn plan_app_termination(
    control: &AppTerminationControl,
    trigger: TerminationTrigger,
    running: &[RunningProcess],
) -> Vec<TerminationJob> {
    if control.mode == ControlMode::Off {
        return Vec::new();
    }
    let Some(settings) = control.triggers.iter().find(|t| t.trigger == trigger) else {
        return Vec::new();
    };
    running
        .iter()
        .filter(|p| !p.excepted && !p.info.palisade_component)
        .filter(|p| !control.never_terminate.iter().any(|m| m.matches(&p.info)))
        .filter_map(|p| {
            let cause = match p.verdict {
                RunningVerdict::Denied => TerminationCause::DeniedImage,
                RunningVerdict::DeniedAudit => return None,
                RunningVerdict::Allowed if control.include_modules => {
                    TerminationCause::DeniedModule(p.banned_modules.first()?.clone())
                }
                RunningVerdict::Allowed => return None,
            };
            Some(TerminationJob::new(
                p.info.clone(),
                cause,
                settings,
                control.mode,
            ))
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobState {
    Start,
    Warned,
    Closing { deadline_ms: u64 },
    Killed,
    Done,
}

/// The next step of a termination job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobStep {
    /// Show the warning to the process's user.
    ShowWarning(TerminationWarning),
    /// Send `WM_CLOSE` to the process's windows.
    SendClose,
    /// Wait until this time (milliseconds), then call again.
    WaitUntil(u64),
    /// End the process.
    Terminate,
    /// Raise the event; the job is finished.
    Report(JobOutcome),
    /// Nothing more to do.
    Finished,
}

/// How a termination job ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JobOutcome {
    /// It exited after the warning or `WM_CLOSE`.
    Closed,
    /// It was ended.
    Terminated,
    /// Audit mode: it would have been ended.
    Audited,
}

impl JobOutcome {
    /// The event name.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        events::APP_TERMINATED
    }
}

impl TerminationJob {
    fn new(
        process: ProcessInfo,
        cause: TerminationCause,
        s: &TriggerSettings,
        mode: ControlMode,
    ) -> Self {
        Self {
            process,
            cause,
            trigger: s.trigger,
            warning: s.warning.clone(),
            send_close: s.send_close,
            wait_ms: u64::from(s.wait_seconds.min(super::model::MAX_WAIT_SECONDS)) * 1000,
            audit: mode == ControlMode::Audit,
            state: JobState::Start,
        }
    }

    /// Advances the job. `now_ms` is the agent's monotonic clock and
    /// `running` whether the process still exists.
    pub fn step(&mut self, now_ms: u64, running: bool) -> JobStep {
        match self.state {
            JobState::Done => JobStep::Finished,
            JobState::Killed => {
                self.state = JobState::Done;
                JobStep::Report(JobOutcome::Terminated)
            }
            _ if self.audit => {
                self.state = JobState::Done;
                JobStep::Report(JobOutcome::Audited)
            }
            _ if !running => {
                self.state = JobState::Done;
                JobStep::Report(JobOutcome::Closed)
            }
            JobState::Start => {
                self.state = JobState::Warned;
                match &self.warning {
                    Some(w) => JobStep::ShowWarning(w.clone()),
                    None => self.step(now_ms, running),
                }
            }
            JobState::Warned => {
                let deadline_ms = now_ms.saturating_add(self.wait_ms);
                self.state = JobState::Closing { deadline_ms };
                if self.send_close {
                    JobStep::SendClose
                } else {
                    self.step(now_ms, running)
                }
            }
            JobState::Closing { deadline_ms } if now_ms < deadline_ms && self.send_close => {
                JobStep::WaitUntil(deadline_ms)
            }
            JobState::Closing { .. } => {
                self.state = JobState::Killed;
                JobStep::Terminate
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Protected local groups
// ---------------------------------------------------------------------------

/// Who made a group change, as far as the agent knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupActor {
    /// The process ran with an elevated (administrator) token.
    pub elevated: bool,
    /// The process is a verified Palisade process.
    pub palisade: bool,
    /// The change came from Group Policy refresh.
    pub group_policy: bool,
}

/// One membership change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupChange {
    /// The group's SID.
    pub group_sid: String,
    /// The group's name.
    pub group_name: String,
    /// The member's SID.
    pub member_sid: String,
    /// Added (`true`) or removed.
    pub added: bool,
    /// Who made it, when known (an event names the actor; a poll does not).
    pub actor: Option<GroupActor>,
}

/// The change that undoes a reverted one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevertOp {
    /// Remove the member that was added.
    RemoveMember {
        /// The group's SID.
        group_sid: String,
        /// The member's SID.
        member_sid: String,
    },
    /// Re-add the member that was removed.
    AddMember {
        /// The group's SID.
        group_sid: String,
        /// The member's SID.
        member_sid: String,
    },
}

/// The decision for one membership change. Every change of a protected
/// group raises [`events::LOCAL_GROUP_CHANGED`] (ISM-1650).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupDecision {
    /// Whether the group is protected at all.
    pub protected: bool,
    /// The revert to apply (`None` when the change stays, or in audit mode).
    pub revert: Option<RevertOp>,
    /// Whether enforce mode would revert it.
    pub would_revert: bool,
    /// Why.
    pub reason: Reason,
    /// The override that kept the change, if one did.
    pub override_source: Option<OverrideSource>,
    /// The event to raise, if any.
    pub event: Option<&'static str>,
}

/// Whether `group_sid` or `group_name` names a protected group.
#[must_use]
pub fn is_protected_group(control: &LocalGroupControl, group_sid: &str, group_name: &str) -> bool {
    control
        .groups
        .iter()
        .any(|g| g.sid().eq_ignore_ascii_case(group_sid))
        || control
            .custom_groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(group_sid) || g.eq_ignore_ascii_case(group_name))
}

/// The SIDs or names of every protected group, built-ins first.
#[must_use]
pub fn protected_groups(control: &LocalGroupControl) -> Vec<String> {
    let mut out: Vec<String> = control
        .groups
        .iter()
        .map(|g| BuiltinGroup::sid(*g).to_owned())
        .collect();
    for g in &control.custom_groups {
        if !out.iter().any(|o| o.eq_ignore_ascii_case(g)) {
            out.push(g.clone());
        }
    }
    out
}

/// Decides one membership change.
#[must_use]
pub fn decide_group_change(
    control: &LocalGroupControl,
    change: &GroupChange,
    overrides: &[Override],
    now: i64,
) -> GroupDecision {
    let mut d = GroupDecision {
        protected: false,
        revert: None,
        would_revert: false,
        reason: Reason::Off,
        override_source: None,
        event: None,
    };
    if control.mode == ControlMode::Off {
        return d;
    }
    if !is_protected_group(control, &change.group_sid, &change.group_name) {
        d.reason = Reason::NoMatch;
        return d;
    }
    d.protected = true;
    d.event = Some(events::LOCAL_GROUP_CHANGED);
    let revert = match (control.protection, change.actor) {
        (_, Some(a)) if a.palisade || a.group_policy => {
            d.reason = Reason::CallerExempt;
            false
        }
        (GroupProtectionMode::ProtectFromElevatedApps, Some(a)) => a.elevated,
        // A poll cannot name the actor: in elevated-apps mode the change is
        // reported, not reverted.
        (GroupProtectionMode::ProtectFromElevatedApps, None) => false,
        (GroupProtectionMode::ProtectFromEveryone, _) => true,
    };
    if !revert {
        if d.reason != Reason::CallerExempt {
            d.reason = Reason::NoMatch;
        }
        return d;
    }
    d.reason = Reason::Rule;
    d.would_revert = true;
    if let Some(ov) = active_override(
        overrides,
        ControlKind::LocalGroups,
        &[&change.group_sid, &change.group_name],
        now,
    ) {
        d.reason = Reason::Override;
        d.override_source = Some(ov);
        return d;
    }
    if control.mode == ControlMode::Enforce {
        d.revert = Some(revert_op(change));
    }
    d
}

/// The change that undoes `change`.
#[must_use]
pub fn revert_op(change: &GroupChange) -> RevertOp {
    let group_sid = change.group_sid.clone();
    let member_sid = change.member_sid.clone();
    if change.added {
        RevertOp::RemoveMember {
            group_sid,
            member_sid,
        }
    } else {
        RevertOp::AddMember {
            group_sid,
            member_sid,
        }
    }
}
