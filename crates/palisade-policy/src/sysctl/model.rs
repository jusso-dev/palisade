//! The system controls policy model (#179).
//!
//! [`SystemControls`] is read with strict serde: unknown fields are refused
//! and enums are `snake_case` strings. [`SystemControls::validate`] reports
//! every problem in one pass.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The most rules one control may hold.
pub const MAX_RULES: usize = 4096;
/// The longest pattern or identifier, in Unicode scalar values.
pub const MAX_PATTERN_CHARS: usize = 512;
/// The longest application-termination warning caption, in characters.
pub const MAX_CAPTION_CHARS: usize = 100;
/// The longest application-termination warning body, in characters.
pub const MAX_BODY_CHARS: usize = 10_000;
/// The longest wait between `WM_CLOSE` and termination, in seconds.
pub const MAX_WAIT_SECONDS: u16 = 120;
/// The default wait between `WM_CLOSE` and termination, in seconds.
pub const DEFAULT_WAIT_SECONDS: u16 = 30;

/// Whether one control runs, and whether it blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    /// The control does nothing.
    #[default]
    Off,
    /// Decisions are made and reported, but nothing is blocked or reverted.
    Audit,
    /// Decisions are enforced.
    Enforce,
}

/// The six system controls.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    /// Uninstall, modify and repair of installed products.
    Uninstall,
    /// Service control operations.
    Service,
    /// Clearing of event-log channels.
    EventLog,
    /// Forced termination of protected processes.
    Terminate,
    /// Termination of running applications on policy change.
    AppTermination,
    /// Membership of protected local groups.
    LocalGroups,
}

/// Where an override comes from. There is deliberately no local source:
/// a local administrator cannot grant one (E09).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OverrideSource {
    /// A server-issued policy exception.
    ServerException,
    /// A server-defined maintenance window.
    MaintenanceWindow,
    /// A verified offline unlock code.
    OfflineCode,
}

/// One active override, already verified by the exception machinery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Override {
    /// Its source.
    pub source: OverrideSource,
    /// The control it relaxes.
    pub control: ControlKind,
    /// The target it relaxes (product, service, channel, process image or
    /// group), as a wildcard pattern. `*` relaxes every target.
    pub target_pattern: String,
    /// When it lapses, UTC seconds (exclusive).
    pub expires_at: i64,
}

// ---------------------------------------------------------------------------
// Uninstall control
// ---------------------------------------------------------------------------

/// What an uninstall rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UninstallAction {
    /// The operation runs.
    Allow,
    /// The operation is refused.
    Deny,
    /// A standard user may run the operation through elevation (E12).
    Elevate,
}

/// What is done to an installed product.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum UninstallOperation {
    /// Remove the product.
    Uninstall,
    /// Change the installed features.
    Modify,
    /// Repair the installation.
    Repair,
}

/// One uninstall rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UninstallRule {
    /// Stable identifier, unique in the control.
    pub id: String,
    /// What the rule does.
    pub action: UninstallAction,
    /// The product display name, as a wildcard pattern.
    #[serde(default = "star")]
    pub product_name_pattern: String,
    /// The publisher, as a wildcard pattern.
    #[serde(default = "star")]
    pub publisher_pattern: String,
    /// The version, as a wildcard pattern.
    #[serde(default = "star")]
    pub version_pattern: String,
    /// The operations it covers; empty is refused.
    pub operations: Vec<UninstallOperation>,
}

/// The uninstall control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UninstallControl {
    /// Whether it runs.
    #[serde(default)]
    pub mode: ControlMode,
    /// The rules. The most specific match wins; ties go to the most
    /// restrictive action.
    #[serde(default)]
    pub rules: Vec<UninstallRule>,
}

// ---------------------------------------------------------------------------
// Service control
// ---------------------------------------------------------------------------

/// What a service rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    /// The operation runs.
    Allow,
    /// The operation is refused.
    Deny,
}

/// A service control operation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOperation {
    /// Stop the service.
    Stop,
    /// Start the service.
    Start,
    /// Pause the service.
    Pause,
    /// Continue a paused service.
    Continue,
    /// Change its configuration (start type, binary path, account).
    ChangeConfig,
    /// Change its security descriptor.
    ChangeDacl,
    /// Delete it.
    Delete,
}

impl ServiceOperation {
    /// Every operation.
    pub const ALL: [Self; 7] = [
        Self::Stop,
        Self::Start,
        Self::Pause,
        Self::Continue,
        Self::ChangeConfig,
        Self::ChangeDacl,
        Self::Delete,
    ];
    /// Every operation that weakens a running service: all but start and
    /// continue.
    pub const TAMPER: [Self; 5] = [
        Self::Stop,
        Self::Pause,
        Self::ChangeConfig,
        Self::ChangeDacl,
        Self::Delete,
    ];
}

/// One service rule. Exactly one of the two name patterns is set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceRule {
    /// Stable identifier, unique in the control.
    pub id: String,
    /// What the rule does.
    pub action: ServiceAction,
    /// The service (key) name, as a wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name_pattern: Option<String>,
    /// The display name, as a wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_pattern: Option<String>,
    /// The operations it covers; empty is refused.
    pub operations: Vec<ServiceOperation>,
    /// The users it applies to (`DOMAIN\name` or SID wildcard patterns);
    /// empty is everyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
}

/// The rights a service DACL policy leaves administrators and users.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceDaclLevel {
    /// Administrators keep every right.
    FullControl,
    /// Administrators may query, start, stop, pause and continue.
    StartStop,
    /// Administrators and users may only query.
    QueryOnly,
    /// Only `SYSTEM` has rights.
    NoAccess,
}

/// One service security descriptor policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceDaclPolicy {
    /// The service (key) name, as a wildcard pattern.
    pub service_name_pattern: String,
    /// The rights it leaves.
    pub level: ServiceDaclLevel,
}

/// Which optional services the default protected set covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefaultServiceOptions {
    /// The Application Identity service, when legacy rule-collection policy
    /// is deployed (E06).
    #[serde(default)]
    pub application_identity: bool,
    /// The OS update service.
    #[serde(default = "yes")]
    pub windows_update: bool,
    /// The volume shadow copy service (#180).
    #[serde(default = "yes")]
    pub volume_shadow_copy: bool,
}

impl Default for DefaultServiceOptions {
    fn default() -> Self {
        Self {
            application_identity: false,
            windows_update: true,
            volume_shadow_copy: true,
        }
    }
}

/// The service control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceControl {
    /// Whether it runs.
    #[serde(default)]
    pub mode: ControlMode,
    /// The rules.
    #[serde(default)]
    pub rules: Vec<ServiceRule>,
    /// Whether the default protected set applies, under the rules.
    #[serde(default)]
    pub default_protected: bool,
    /// The optional members of the default protected set.
    #[serde(default)]
    pub default_options: DefaultServiceOptions,
    /// Security descriptor policies. The first matching policy applies.
    #[serde(default)]
    pub dacl_policies: Vec<ServiceDaclPolicy>,
}

// ---------------------------------------------------------------------------
// Event-log clear control
// ---------------------------------------------------------------------------

/// What an event-log rule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventLogAction {
    /// Clearing is refused.
    Deny,
    /// Clearing runs.
    Allow,
}

/// One event-log rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventLogRule {
    /// Stable identifier, unique in the control.
    pub id: String,
    /// What the rule does.
    pub action: EventLogAction,
    /// The channel name, as a wildcard pattern.
    pub channel_pattern: String,
}

/// The event-log clear control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EventLogControl {
    /// Whether it runs.
    #[serde(default)]
    pub mode: ControlMode,
    /// The rules, under which the default protected channels apply.
    #[serde(default)]
    pub rules: Vec<EventLogRule>,
    /// Whether the default protected channels apply.
    #[serde(default = "yes")]
    pub default_protected: bool,
}

impl Default for EventLogControl {
    fn default() -> Self {
        Self {
            mode: ControlMode::Off,
            rules: Vec::new(),
            default_protected: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Process-termination protection
// ---------------------------------------------------------------------------

/// A process, matched by image path, file name and signer. Unset fields
/// match anything; a match with no field set is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessMatch {
    /// The full image path, as a wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    /// The image file name, as a wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_pattern: Option<String>,
    /// The verified signer, as a wildcard pattern. An unsigned image never
    /// matches a set publisher pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_pattern: Option<String>,
}

/// One process-termination rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TerminationRule {
    /// Stable identifier, unique in the control.
    pub id: String,
    /// The processes it protects.
    pub protected_process_match: ProcessMatch,
    /// Whether graceful close (window messages, session end) still works.
    #[serde(default = "yes")]
    pub allow_graceful: bool,
    /// Callers, beyond the built-in exemptions, that keep every right.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exempt_callers: Vec<ProcessMatch>,
}

/// The process-termination control. The built-in protection of the
/// Palisade agent's own processes applies whatever its mode.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TerminationControl {
    /// Whether the policy's rules run.
    #[serde(default)]
    pub mode: ControlMode,
    /// The rules.
    #[serde(default)]
    pub rules: Vec<TerminationRule>,
}

// ---------------------------------------------------------------------------
// Application termination on policy change
// ---------------------------------------------------------------------------

/// What starts an application-termination pass.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TerminationTrigger {
    /// The agent started.
    AgentStart,
    /// A new policy was applied.
    PolicyApplied,
    /// The device's addresses changed.
    IpChange,
    /// A device was attached or removed.
    DeviceChange,
    /// The console or API asked.
    Manual,
}

/// The warning shown before an application is closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TerminationWarning {
    /// The caption, at most [`MAX_CAPTION_CHARS`].
    pub caption: String,
    /// The body, at most [`MAX_BODY_CHARS`].
    pub body: String,
}

/// The sequence for one trigger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriggerSettings {
    /// The trigger.
    pub trigger: TerminationTrigger,
    /// The warning, if one is shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<TerminationWarning>,
    /// Whether `WM_CLOSE` is sent before termination.
    #[serde(default = "yes")]
    pub send_close: bool,
    /// Seconds between `WM_CLOSE` and termination, `0..=120`.
    #[serde(default = "default_wait")]
    pub wait_seconds: u16,
}

/// The application-termination control. Off by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppTerminationControl {
    /// Whether it runs.
    #[serde(default)]
    pub mode: ControlMode,
    /// The triggers it reacts to. A trigger not listed does nothing.
    #[serde(default)]
    pub triggers: Vec<TriggerSettings>,
    /// Also end processes that have a newly banned module loaded.
    #[serde(default)]
    pub include_modules: bool,
    /// Processes that are never ended.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub never_terminate: Vec<ProcessMatch>,
}

// ---------------------------------------------------------------------------
// Protected local groups
// ---------------------------------------------------------------------------

/// Who may not change a protected group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupProtectionMode {
    /// Changes made from elevated applications are reverted.
    #[default]
    ProtectFromElevatedApps,
    /// Every change is reverted, except Palisade's and Group Policy
    /// refresh.
    ProtectFromEveryone,
}

/// A built-in local group.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinGroup {
    /// `Administrators`.
    Administrators,
    /// `Remote Desktop Users`.
    RemoteDesktopUsers,
    /// `Backup Operators`.
    BackupOperators,
    /// `Hyper-V Administrators`.
    HyperVAdministrators,
    /// `Remote Management Users`.
    RemoteManagementUsers,
}

impl BuiltinGroup {
    /// Every built-in group.
    pub const ALL: [Self; 5] = [
        Self::Administrators,
        Self::RemoteDesktopUsers,
        Self::BackupOperators,
        Self::HyperVAdministrators,
        Self::RemoteManagementUsers,
    ];

    /// The group's well-known SID, the same on every device and language.
    #[must_use]
    pub const fn sid(self) -> &'static str {
        match self {
            Self::Administrators => "S-1-5-32-544",
            Self::RemoteDesktopUsers => "S-1-5-32-555",
            Self::BackupOperators => "S-1-5-32-551",
            Self::HyperVAdministrators => "S-1-5-32-578",
            Self::RemoteManagementUsers => "S-1-5-32-580",
        }
    }

    /// The group's English name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Administrators => "Administrators",
            Self::RemoteDesktopUsers => "Remote Desktop Users",
            Self::BackupOperators => "Backup Operators",
            Self::HyperVAdministrators => "Hyper-V Administrators",
            Self::RemoteManagementUsers => "Remote Management Users",
        }
    }
}

/// The protected local groups control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalGroupControl {
    /// Whether it runs.
    #[serde(default)]
    pub mode: ControlMode,
    /// Who may not change the groups.
    #[serde(default)]
    pub protection: GroupProtectionMode,
    /// The built-in groups it protects.
    #[serde(default)]
    pub groups: Vec<BuiltinGroup>,
    /// Other local groups, by name or SID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_groups: Vec<String>,
}

// ---------------------------------------------------------------------------
// All of them
// ---------------------------------------------------------------------------

/// Every system control.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SystemControls {
    /// Uninstall control.
    #[serde(default)]
    pub uninstall: UninstallControl,
    /// Service control.
    #[serde(default)]
    pub service: ServiceControl,
    /// Event-log clear control.
    #[serde(default)]
    pub event_log: EventLogControl,
    /// Process-termination protection.
    #[serde(default)]
    pub terminate: TerminationControl,
    /// Application termination on policy change.
    #[serde(default)]
    pub app_termination: AppTerminationControl,
    /// Protected local groups.
    #[serde(default)]
    pub local_groups: LocalGroupControl,
}

fn star() -> String {
    "*".to_owned()
}

const fn yes() -> bool {
    true
}

const fn default_wait() -> u16 {
    DEFAULT_WAIT_SECONDS
}

/// One problem found by [`SystemControls::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysctlError {
    /// Where, as a dotted path such as `service.rules[2].operations`.
    pub path: String,
    /// What is wrong.
    pub message: &'static str,
}

impl std::fmt::Display for SysctlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for SysctlError {}

struct Checker {
    errors: Vec<SysctlError>,
}

impl Checker {
    fn err(&mut self, path: String, message: &'static str) {
        self.errors.push(SysctlError { path, message });
    }

    fn pattern(&mut self, path: String, p: &str) {
        if p.is_empty() {
            self.err(path, "pattern is empty");
        } else if p.chars().count() > MAX_PATTERN_CHARS {
            self.err(path, "pattern is too long");
        }
    }

    fn ids<'a>(&mut self, path: &str, count: usize, ids: impl Iterator<Item = &'a str>) {
        if count > MAX_RULES {
            self.err(path.to_owned(), "too many rules");
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, id) in ids.enumerate() {
            let at = format!("{path}[{i}].id");
            if id.is_empty() {
                self.err(at, "id is empty");
            } else if !seen.insert(id) {
                self.err(at, "id is not unique");
            } else {
                self.pattern(at, id);
            }
        }
    }

    fn process_match(&mut self, path: &str, m: &ProcessMatch) {
        let fields = [
            ("path_pattern", &m.path_pattern),
            ("name_pattern", &m.name_pattern),
            ("publisher_pattern", &m.publisher_pattern),
        ];
        if fields.iter().all(|(_, f)| f.is_none()) {
            self.err(path.to_owned(), "process match sets no field");
        }
        for (name, f) in fields {
            if let Some(p) = f {
                self.pattern(format!("{path}.{name}"), p);
            }
        }
    }
}

impl SystemControls {
    /// Checks every control and reports every problem.
    ///
    /// # Errors
    ///
    /// Every problem found, in policy order.
    pub fn validate(&self) -> Result<(), Vec<SysctlError>> {
        let mut c = Checker { errors: Vec::new() };

        let u = &self.uninstall.rules;
        c.ids("uninstall.rules", u.len(), u.iter().map(|r| r.id.as_str()));
        for (i, r) in u.iter().enumerate() {
            let at = format!("uninstall.rules[{i}]");
            c.pattern(
                format!("{at}.product_name_pattern"),
                &r.product_name_pattern,
            );
            c.pattern(format!("{at}.publisher_pattern"), &r.publisher_pattern);
            c.pattern(format!("{at}.version_pattern"), &r.version_pattern);
            if r.operations.is_empty() {
                c.err(format!("{at}.operations"), "no operations");
            }
        }

        let s = &self.service.rules;
        c.ids("service.rules", s.len(), s.iter().map(|r| r.id.as_str()));
        for (i, r) in s.iter().enumerate() {
            let at = format!("service.rules[{i}]");
            match (&r.service_name_pattern, &r.display_name_pattern) {
                (Some(p), None) => c.pattern(format!("{at}.service_name_pattern"), p),
                (None, Some(p)) => c.pattern(format!("{at}.display_name_pattern"), p),
                _ => c.err(at.clone(), "set exactly one of the name patterns"),
            }
            if r.operations.is_empty() {
                c.err(format!("{at}.operations"), "no operations");
            }
            for (j, user) in r.users.iter().enumerate() {
                c.pattern(format!("{at}.users[{j}]"), user);
            }
        }
        for (i, d) in self.service.dacl_policies.iter().enumerate() {
            c.pattern(
                format!("service.dacl_policies[{i}].service_name_pattern"),
                &d.service_name_pattern,
            );
        }

        let e = &self.event_log.rules;
        c.ids("event_log.rules", e.len(), e.iter().map(|r| r.id.as_str()));
        for (i, r) in e.iter().enumerate() {
            c.pattern(
                format!("event_log.rules[{i}].channel_pattern"),
                &r.channel_pattern,
            );
        }

        let t = &self.terminate.rules;
        c.ids("terminate.rules", t.len(), t.iter().map(|r| r.id.as_str()));
        for (i, r) in t.iter().enumerate() {
            let at = format!("terminate.rules[{i}]");
            c.process_match(
                &format!("{at}.protected_process_match"),
                &r.protected_process_match,
            );
            for (j, m) in r.exempt_callers.iter().enumerate() {
                c.process_match(&format!("{at}.exempt_callers[{j}]"), m);
            }
        }

        let a = &self.app_termination;
        let mut triggers = std::collections::BTreeSet::new();
        for (i, t) in a.triggers.iter().enumerate() {
            let at = format!("app_termination.triggers[{i}]");
            if !triggers.insert(t.trigger) {
                c.err(format!("{at}.trigger"), "trigger is listed twice");
            }
            if t.wait_seconds > MAX_WAIT_SECONDS {
                c.err(
                    format!("{at}.wait_seconds"),
                    "wait is longer than 120 seconds",
                );
            }
            if let Some(w) = &t.warning {
                if w.caption.chars().count() > MAX_CAPTION_CHARS {
                    c.err(
                        format!("{at}.warning.caption"),
                        "caption is longer than 100 characters",
                    );
                }
                if w.body.chars().count() > MAX_BODY_CHARS {
                    c.err(
                        format!("{at}.warning.body"),
                        "body is longer than 10000 characters",
                    );
                }
            }
        }
        for (i, m) in a.never_terminate.iter().enumerate() {
            c.process_match(&format!("app_termination.never_terminate[{i}]"), m);
        }

        for (i, g) in self.local_groups.custom_groups.iter().enumerate() {
            c.pattern(format!("local_groups.custom_groups[{i}]"), g);
        }

        if c.errors.is_empty() {
            Ok(())
        } else {
            Err(c.errors)
        }
    }
}
