//! Elevation event kinds and outcomes, the common field set, stable
//! `Palisade/Elevation` event log IDs, child-event aggregation and the
//! schema conformance validator (#162).
//!
//! The common fields are a superset of ISM-0585 (date and time, relevant
//! user or process, event description, ICT equipment involved) and follow
//! the E16 structured event model (ISM-1959).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::pseudonym::is_pseudonym;

/// The manifested Windows Event Log channel elevation events are written to.
pub const EVENT_LOG_CHANNEL: &str = "Palisade/Elevation";

/// How many ancestor processes an event carries (parent, grandparent and
/// great-grandparent).
pub const MAX_PARENT_DEPTH: usize = 3;

/// The well-known SID of the local Administrators group.
pub const ADMINISTRATORS_GROUP_SID: &str = "S-1-5-32-544";

/// Most sample paths a child-event summary keeps.
pub const MAX_CHILD_SAMPLES: usize = 5;

/// Groups of event kinds, each owning one block of event log IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventCategory {
    /// Elevation decisions, risk checks and child events (3000–3099).
    Decision,
    /// Prompts and challenge/response (3100–3199).
    PromptChallenge,
    /// Grants and session admin (3200–3299).
    Grant,
    /// Service control and content (3300–3399).
    ServiceContent,
    /// Privileged group and admin membership changes (3400–3499).
    GroupAdmin,
    /// Privilege discovery and logons (3500–3599).
    Discovery,
    /// Configuration, service lifecycle and errors (3900–3999).
    ConfigError,
}

impl EventCategory {
    /// The event log ID block this category owns.
    #[must_use]
    pub const fn id_range(self) -> RangeInclusive<u16> {
        match self {
            Self::Decision => 3000..=3099,
            Self::PromptChallenge => 3100..=3199,
            Self::Grant => 3200..=3299,
            Self::ServiceContent => 3300..=3399,
            Self::GroupAdmin => 3400..=3499,
            Self::Discovery => 3500..=3599,
            Self::ConfigError => 3900..=3999,
        }
    }
}

macro_rules! event_kinds {
    ($( $(#[$m:meta])* $variant:ident = $name:literal, $id:literal, $cat:ident; )+) => {
        /// An elevation or privilege event kind (`event.kind`).
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum EventKind {
            $( $(#[$m])* $variant, )+
        }

        impl EventKind {
            /// Every kind, in event log ID order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The dotted wire name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// The event log ID. `elevation.decision` adds the outcome's
            /// offset; see [`event_log_id`].
            #[must_use]
            pub const fn base_event_id(self) -> u16 {
                match self {
                    $(Self::$variant => $id,)+
                }
            }

            /// The category, which owns the ID block.
            #[must_use]
            pub const fn category(self) -> EventCategory {
                match self {
                    $(Self::$variant => EventCategory::$cat,)+
                }
            }

            /// Parses a dotted wire name.
            #[must_use]
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

event_kinds! {
    /// The terminal decision for one elevation attempt; carries an outcome.
    Decision = "elevation.decision", 3000, Decision;
    /// A pre-elevation risk check that did not pass (or any, in verbose mode).
    RiskCheck = "elevation.risk_check", 3020, Decision;
    /// A child process inherited the parent's elevation.
    ChildInherited = "elevation.child.inherited", 3030, Decision;
    /// A child process was re-evaluated against the rules.
    ChildReevaluated = "elevation.child.reevaluated", 3031, Decision;
    /// A child process was blocked from inheriting elevation.
    ChildBlocked = "elevation.child.blocked", 3032, Decision;

    /// An elevation prompt was shown and answered (#156).
    Prompt = "elevation.prompt", 3100, PromptChallenge;
    /// A challenge code was issued to the user (#159).
    ChallengeIssued = "elevation.challenge.issued", 3110, PromptChallenge;
    /// A response code was accepted.
    ChallengeSucceeded = "elevation.challenge.succeeded", 3111, PromptChallenge;
    /// A response code was rejected.
    ChallengeFailed = "elevation.challenge.failed", 3112, PromptChallenge;
    /// Too many rejected response codes locked the target out.
    ChallengeLockedOut = "elevation.challenge.locked_out", 3113, PromptChallenge;
    /// A help desk operator generated a response code (server-side audit).
    ChallengeGenerated = "elevation.challenge.generated", 3114, PromptChallenge;

    /// A JIT grant was requested (#158).
    GrantCreated = "elevation.grant.created", 3200, Grant;
    /// An approver approved a grant.
    GrantApproved = "elevation.grant.approved", 3201, Grant;
    /// An approved grant was delivered to the device.
    GrantArmed = "elevation.grant.armed", 3202, Grant;
    /// A grant was used for an elevation.
    GrantUsed = "elevation.grant.used", 3203, Grant;
    /// A grant reached its expiry.
    GrantExpired = "elevation.grant.expired", 3204, Grant;
    /// A grant was revoked before expiry.
    GrantRevoked = "elevation.grant.revoked", 3205, Grant;
    /// The requester approved their own grant under a self-approval policy.
    GrantSelfApproved = "elevation.grant.self_approved", 3206, Grant;
    /// A triage rule approved a grant automatically.
    GrantAutoApproved = "elevation.grant.auto_approved", 3207, Grant;
    /// A session-admin window started (never Essential Eight compliant).
    SessionAdminStarted = "elevation.session_admin.started", 3220, Grant;
    /// A session-admin window was extended.
    SessionAdminExtended = "elevation.session_admin.extended", 3221, Grant;
    /// A session-admin window ended.
    SessionAdminEnded = "elevation.session_admin.ended", 3222, Grant;
    /// A session-admin window was revoked.
    SessionAdminRevoked = "elevation.session_admin.revoked", 3223, Grant;
    /// Removing session-admin rights at the end of the window failed.
    SessionAdminCleanupFailed = "elevation.session_admin.cleanup_failed", 3224, Grant;

    /// A service start request was handled with admin rights.
    ServiceStartHandled = "elevation.service_control.start.handled", 3300, ServiceContent;
    /// A service start request was blocked.
    ServiceStartBlocked = "elevation.service_control.start.blocked", 3301, ServiceContent;
    /// A service start ran as the authorising user.
    ServiceStartRunAsAuthoriser = "elevation.service_control.start.run_as_authoriser", 3302, ServiceContent;
    /// A service start was cancelled by the user.
    ServiceStartCancelled = "elevation.service_control.start.cancelled", 3303, ServiceContent;
    /// A service stop request was handled with admin rights.
    ServiceStopHandled = "elevation.service_control.stop.handled", 3304, ServiceContent;
    /// A service stop request was blocked.
    ServiceStopBlocked = "elevation.service_control.stop.blocked", 3305, ServiceContent;
    /// A service stop ran as the authorising user.
    ServiceStopRunAsAuthoriser = "elevation.service_control.stop.run_as_authoriser", 3306, ServiceContent;
    /// A service stop was cancelled by the user.
    ServiceStopCancelled = "elevation.service_control.stop.cancelled", 3307, ServiceContent;
    /// A service pause request was handled with admin rights.
    ServicePauseHandled = "elevation.service_control.pause.handled", 3308, ServiceContent;
    /// A service pause request was blocked.
    ServicePauseBlocked = "elevation.service_control.pause.blocked", 3309, ServiceContent;
    /// A service pause ran as the authorising user.
    ServicePauseRunAsAuthoriser = "elevation.service_control.pause.run_as_authoriser", 3310, ServiceContent;
    /// A service pause was cancelled by the user.
    ServicePauseCancelled = "elevation.service_control.pause.cancelled", 3311, ServiceContent;
    /// A service configure request was handled with admin rights.
    ServiceConfigureHandled = "elevation.service_control.configure.handled", 3312, ServiceContent;
    /// A service configure request was blocked.
    ServiceConfigureBlocked = "elevation.service_control.configure.blocked", 3313, ServiceContent;
    /// A service configure ran as the authorising user.
    ServiceConfigureRunAsAuthoriser = "elevation.service_control.configure.run_as_authoriser", 3314, ServiceContent;
    /// A service configure was cancelled by the user.
    ServiceConfigureCancelled = "elevation.service_control.configure.cancelled", 3315, ServiceContent;
    /// Protected content was updated with admin rights.
    ContentUpdatedAdmin = "elevation.content.updated.admin", 3320, ServiceContent;
    /// Protected content was updated with a custom token.
    ContentUpdatedCustom = "elevation.content.updated.custom", 3321, ServiceContent;
    /// Protected content was updated with admin rights dropped.
    ContentUpdatedDrop = "elevation.content.updated.drop", 3322, ServiceContent;
    /// Protected content was updated in passive mode.
    ContentUpdatedPassive = "elevation.content.updated.passive", 3323, ServiceContent;
    /// Protected content was updated with default rights enforced.
    ContentUpdatedDefault = "elevation.content.updated.default", 3324, ServiceContent;
    /// A protected content update was blocked.
    ContentBlocked = "elevation.content.blocked", 3325, ServiceContent;
    /// A protected content update was cancelled by the user.
    ContentCancelled = "elevation.content.cancelled", 3326, ServiceContent;

    /// A privileged group's membership changed (#161, ISM-1650).
    GroupMembershipChanged = "privilege.group_membership_changed", 3400, GroupAdmin;
    /// An unauthorised privileged group change was reverted.
    GroupChangeReverted = "privilege.group_change_reverted", 3401, GroupAdmin;
    /// A privileged group modification was blocked.
    GroupChangeBlocked = "privilege.group_change_blocked", 3402, GroupAdmin;
    /// A standing admin was removed from the Administrators group.
    AdminRemoved = "privilege.admin_removed", 3403, GroupAdmin;
    /// A removed admin was restored.
    AdminRestored = "privilege.admin_restored", 3404, GroupAdmin;

    /// A process started with a full admin token (#160).
    ProcessAdminToken = "privilege.process_admin_token", 3500, Discovery;
    /// A UAC prompt was observed (#160).
    UacPrompt = "privilege.uac_prompt", 3501, Discovery;
    /// Privilege monitor activity summary (#160).
    MonitorActivity = "privilege.monitor.activity", 3502, Discovery;
    /// A user logged on (admin flag, session type, RDP client host and IP).
    UserLogon = "elevation.user_logon", 3510, Discovery;

    /// The elevation configuration loaded.
    ConfigLoaded = "elevation.config.loaded", 3900, ConfigError;
    /// The elevation configuration loaded with warnings.
    ConfigLoadWarning = "elevation.config.load_warning", 3901, ConfigError;
    /// The elevation configuration failed to load.
    ConfigLoadError = "elevation.config.load_error", 3902, ConfigError;
    /// A configuration download succeeded.
    ConfigDownloadSucceeded = "elevation.config.download_succeeded", 3903, ConfigError;
    /// A configuration download failed.
    ConfigDownloadFailed = "elevation.config.download_failed", 3904, ConfigError;
    /// The elevation broker service started.
    ServiceStarted = "elevation.service.started", 3910, ConfigError;
    /// The elevation broker service stopped.
    ServiceStopped = "elevation.service.stopped", 3911, ConfigError;
    /// A rule script failed to run.
    RuleScriptFailed = "elevation.rule_script_failed", 3920, ConfigError;
}

impl EventKind {
    /// Whether this kind ends a privilege-changing code path. Every such
    /// path emits exactly one terminal event: an `elevation.decision`, the
    /// service-control or content outcome for those target types, or a
    /// group/admin event.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Decision)
            || matches!(
                self.category(),
                EventCategory::ServiceContent | EventCategory::GroupAdmin
            )
    }

    /// Whether the kind is one of the `elevation.child.*` events.
    #[must_use]
    pub const fn is_child(self) -> bool {
        matches!(
            self,
            Self::ChildInherited | Self::ChildReevaluated | Self::ChildBlocked
        )
    }

    /// Whether the kind is one of the `elevation.session_admin.*` events.
    #[must_use]
    pub const fn is_session_admin(self) -> bool {
        matches!(
            self,
            Self::SessionAdminStarted
                | Self::SessionAdminExtended
                | Self::SessionAdminEnded
                | Self::SessionAdminRevoked
                | Self::SessionAdminCleanupFailed
        )
    }

    /// Whether the kind is one of the `elevation.grant.*` events.
    #[must_use]
    pub const fn is_grant(self) -> bool {
        matches!(
            self,
            Self::GrantCreated
                | Self::GrantApproved
                | Self::GrantArmed
                | Self::GrantUsed
                | Self::GrantExpired
                | Self::GrantRevoked
                | Self::GrantSelfApproved
                | Self::GrantAutoApproved
        )
    }

    /// Whether events of this kind belong to one elevation and must carry
    /// an `elevation_id`.
    #[must_use]
    pub const fn requires_elevation_id(self) -> bool {
        match self.category() {
            EventCategory::Decision | EventCategory::ServiceContent => true,
            EventCategory::PromptChallenge => !matches!(self, Self::ChallengeGenerated),
            _ => false,
        }
    }

    /// The Essential Eight compliance flag for this kind: per-process
    /// methods are compliant, session admin never is.
    #[must_use]
    pub const fn default_e8_compliant(self) -> bool {
        !self.is_session_admin()
    }
}

impl Serialize for EventKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EventKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown elevation event kind `{s}`")))
    }
}

/// The outcome of an `elevation.decision`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// Admin rights were added by a rule.
    Elevated,
    /// Admin rights were added through the on-demand verb.
    ElevatedOnDemand,
    /// A custom token profile was applied.
    CustomToken,
    /// Admin rights were dropped or default rights enforced.
    DeElevated,
    /// Passive (audit-only) match; the process ran unchanged.
    Passive,
    /// The process asked for elevation (UAC manifest detected).
    RequiresElevationDetected,
    /// The elevation was blocked.
    Blocked,
    /// The user cancelled the prompt.
    CancelledByUser,
    /// The prompt timed out.
    Timeout,
    /// The process ran as the authorising user.
    RunAsAuthoriser,
    /// Too many failed challenge responses locked the target out.
    ChallengeFailedLockout,
    /// The elevation broker failed.
    BrokerError,
}

impl DecisionOutcome {
    /// Every outcome, in event log ID order.
    pub const ALL: &'static [Self] = &[
        Self::Elevated,
        Self::ElevatedOnDemand,
        Self::CustomToken,
        Self::DeElevated,
        Self::Passive,
        Self::RequiresElevationDetected,
        Self::Blocked,
        Self::CancelledByUser,
        Self::Timeout,
        Self::RunAsAuthoriser,
        Self::ChallengeFailedLockout,
        Self::BrokerError,
    ];

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elevated => "elevated",
            Self::ElevatedOnDemand => "elevated_on_demand",
            Self::CustomToken => "custom_token",
            Self::DeElevated => "de_elevated",
            Self::Passive => "passive",
            Self::RequiresElevationDetected => "requires_elevation_detected",
            Self::Blocked => "blocked",
            Self::CancelledByUser => "cancelled_by_user",
            Self::Timeout => "timeout",
            Self::RunAsAuthoriser => "run_as_authoriser",
            Self::ChallengeFailedLockout => "challenge_failed_lockout",
            Self::BrokerError => "broker_error",
        }
    }

    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|o| o.as_str() == s)
    }

    /// The event log ID: 3000 plus the outcome's position.
    #[must_use]
    pub const fn event_id(self) -> u16 {
        3000 + match self {
            Self::Elevated => 0,
            Self::ElevatedOnDemand => 1,
            Self::CustomToken => 2,
            Self::DeElevated => 3,
            Self::Passive => 4,
            Self::RequiresElevationDetected => 5,
            Self::Blocked => 6,
            Self::CancelledByUser => 7,
            Self::Timeout => 8,
            Self::RunAsAuthoriser => 9,
            Self::ChallengeFailedLockout => 10,
            Self::BrokerError => 11,
        }
    }

    /// Whether the outcome granted the process more rights than the user
    /// holds.
    #[must_use]
    pub const fn is_elevation(self) -> bool {
        matches!(
            self,
            Self::Elevated | Self::ElevatedOnDemand | Self::CustomToken | Self::RunAsAuthoriser
        )
    }

    /// Whether the outcome is user friction (the user did not get to run
    /// what they asked for).
    #[must_use]
    pub const fn is_friction(self) -> bool {
        matches!(
            self,
            Self::Blocked | Self::CancelledByUser | Self::Timeout | Self::ChallengeFailedLockout
        )
    }

    /// Whether a matching rule must be recorded for this outcome.
    #[must_use]
    pub const fn requires_rule(self) -> bool {
        matches!(
            self,
            Self::Elevated
                | Self::ElevatedOnDemand
                | Self::CustomToken
                | Self::DeElevated
                | Self::Passive
                | Self::RunAsAuthoriser
        )
    }
}

/// The event log ID for a kind and (for decisions) its outcome.
#[must_use]
pub const fn event_log_id(kind: EventKind, outcome: Option<DecisionOutcome>) -> u16 {
    match (kind, outcome) {
        (EventKind::Decision, Some(o)) => o.event_id(),
        _ => kind.base_event_id(),
    }
}

/// How a de-elevation was applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeElevationMode {
    /// The admin group was removed from the process token.
    DropAdmin,
    /// The user's default (filtered) rights were enforced.
    EnforceDefault,
}

impl DeElevationMode {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DropAdmin => "drop_admin",
            Self::EnforceDefault => "enforce_default",
        }
    }
}

/// Whether the rule enforced its result or only recorded it.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// The result was applied.
    #[default]
    Enforce,
    /// The result was only recorded.
    Audit,
}

impl Mode {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Audit => "audit",
        }
    }
}

/// The audit level of a rule (or the tenant-wide default for non-rule events).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AuditLevel {
    /// User, host and client identifiers are recorded.
    #[default]
    Full,
    /// User, host and client identifiers are replaced with keyed pseudonyms.
    Anonymous,
}

/// What kind of object the elevation acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    /// An executable process.
    Process,
    /// A Windows service operation.
    Service,
    /// Protected file or registry content.
    Content,
    /// A Windows Installer package.
    Installer,
    /// A script run by an interpreter.
    Script,
    /// An elevated COM object.
    ComObject,
    /// A Control Panel item or settings page.
    ControlPanel,
    /// Anything else.
    Other,
}

/// How the user launched the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchSource {
    /// A normal launch matched by a rule.
    Direct,
    /// The on-demand "run with elevation" verb.
    OnDemandVerb,
    /// The OS elevation prompt was intercepted.
    UacIntercept,
    /// The tray or self-service portal.
    SelfService,
    /// A scheduled task.
    ScheduledTask,
    /// A service or system component.
    System,
    /// A child of an elevated process.
    ChildInheritance,
    /// Anything else.
    Other,
}

/// How child processes of an elevated process are treated (#154).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildrenPolicy {
    /// Children run with the user's normal rights.
    None,
    /// Children inherit the elevation.
    Inherit,
    /// Children are evaluated against the rules on their own.
    Reevaluate,
    /// Children are blocked.
    Block,
}

/// The kind of account behind a logon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserType {
    /// A standard user.
    Standard,
    /// A member of the local Administrators group.
    LocalAdmin,
    /// A domain admin.
    DomainAdmin,
}

impl UserType {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LocalAdmin => "local_admin",
            Self::DomainAdmin => "domain_admin",
        }
    }
}

/// The device the event happened on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// The enrolled device ID.
    pub id: String,
    /// The host name (a pseudonym under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The OS name and build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
}

/// The user the event is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    /// The SID (a pseudonym under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// The account name (removed under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The user principal name (removed under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    /// Whether the user is a member of the local Administrators group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_admin: Option<bool>,
}

/// The logon session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// The session ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The session type (`console`, `rdp`, `service`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "type")]
    pub session_type: Option<String>,
    /// The remote client host name, for remote sessions (a pseudonym
    /// under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_host: Option<String>,
    /// The remote client IP address, for remote sessions (a pseudonym
    /// under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
}

/// A process: the target, or one of its ancestors.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// The process ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// The process creation time (RFC 3339 UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_time: Option<String>,
    /// The image path.
    pub path: String,
    /// The SHA-256 of the image, lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The verified signer (publisher).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// The product name from the version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The original file name from the version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// The command line after the shared E18 redaction rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_redacted: Option<String>,
}

/// The rule that matched.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRef {
    /// The rule ID.
    pub id: String,
    /// The rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The policy the rule belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// The policy version that was in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u64>,
}

/// The token profile applied by a custom-token elevation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenProfileRef {
    /// The profile ID.
    pub id: String,
    /// The hash of the profile definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// Claims from the MFA step of a prompt.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaClaims {
    /// Issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// Subject (a pseudonym under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// Authentication context class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Authentication methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
}

/// The result of one risk check (#157).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskResult {
    /// The check ID.
    pub check: String,
    /// The result: `pass`, `warn` or `deny`.
    pub result: String,
    /// Why it did not pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl RiskResult {
    /// Whether the check denied the elevation.
    #[must_use]
    pub fn is_denial(&self) -> bool {
        self.result.eq_ignore_ascii_case("deny")
    }
}

/// A privileged group change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupChange {
    /// The group SID.
    pub group_sid: String,
    /// The group name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// The member SID (a pseudonym under anonymous auditing).
    pub member_sid: String,
    /// The member name (removed under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    /// Whether the change left the member in the group.
    pub member_present: bool,
}

/// Details of an `elevation.user_logon`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogonInfo {
    /// The kind of account.
    pub user_type: UserType,
}

/// One elevation or privilege event with the common field set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationEvent {
    /// The event kind.
    pub kind: EventKind,
    /// The decision outcome (`elevation.decision` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<DecisionOutcome>,
    /// How a de-elevation was applied (`de_elevated` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub de_elevation: Option<DeElevationMode>,
    /// When it happened, RFC 3339 UTC from a synced clock.
    pub ts: String,
    /// The device.
    pub device: DeviceInfo,
    /// The user.
    #[serde(default)]
    pub user: UserInfo,
    /// The logon session.
    #[serde(default)]
    pub session: SessionInfo,
    /// The target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    /// Up to [`MAX_PARENT_DEPTH`] ancestors, nearest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent: Vec<ProcessInfo>,
    /// What the elevation acted on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_type: Option<TargetType>,
    /// How the target was launched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_source: Option<LaunchSource>,
    /// The rule that matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleRef>,
    /// The token profile applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_profile: Option<TokenProfileRef>,
    /// How child processes are treated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub children_policy: Option<ChildrenPolicy>,
    /// Correlates every event of one elevation and its process tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elevation_id: Option<String>,
    /// The JIT grant used or affected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// The elevation request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// The user's justification (removed under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    /// The change or incident ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// The SID of the authorising user (a pseudonym under anonymous auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoriser_sid: Option<String>,
    /// MFA claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa: Option<MfaClaims>,
    /// Risk check results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_results: Vec<RiskResult>,
    /// `true` for per-process methods, `false` for session admin and
    /// ephemeral session use.
    pub e8_compliant: bool,
    /// Enforce or audit.
    #[serde(default)]
    pub mode: Mode,
    /// The audit level the event was recorded at.
    #[serde(default)]
    pub audit_level: AuditLevel,
    /// Whether the event matched through child inheritance rather than a
    /// rule of its own.
    #[serde(default)]
    pub matched_via_inheritance: bool,
    /// The privileged group change (group/admin events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupChange>,
    /// The logon details (`elevation.user_logon`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logon: Option<LogonInfo>,
    /// Admin hygiene flags raised by the privilege monitor (#161).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hygiene_flags: Vec<String>,
    /// Free-text detail for configuration and error events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ElevationEvent {
    /// A new event with the defaults for its kind and no optional fields.
    #[must_use]
    pub fn new(kind: EventKind, ts: impl Into<String>, device_id: impl Into<String>) -> Self {
        Self {
            kind,
            outcome: None,
            de_elevation: None,
            ts: ts.into(),
            device: DeviceInfo {
                id: device_id.into(),
                ..DeviceInfo::default()
            },
            user: UserInfo::default(),
            session: SessionInfo::default(),
            process: None,
            parent: Vec::new(),
            target_type: None,
            launch_source: None,
            rule: None,
            token_profile: None,
            children_policy: None,
            elevation_id: None,
            grant_id: None,
            request_id: None,
            justification: None,
            ticket_ref: None,
            authoriser_sid: None,
            mfa: None,
            risk_results: Vec::new(),
            e8_compliant: kind.default_e8_compliant(),
            mode: Mode::Enforce,
            audit_level: AuditLevel::Full,
            matched_via_inheritance: false,
            group: None,
            logon: None,
            hygiene_flags: Vec::new(),
            detail: None,
        }
    }

    /// The event log ID.
    #[must_use]
    pub const fn event_log_id(&self) -> u16 {
        event_log_id(self.kind, self.outcome)
    }

    /// Whether the event counts as matched through child inheritance (for
    /// the console include/exclude filter).
    #[must_use]
    pub const fn via_inheritance(&self) -> bool {
        self.matched_via_inheritance || self.kind.is_child()
    }

    /// The user identity used for per-user counts: the SID or its pseudonym,
    /// then the UPN, then the name.
    #[must_use]
    pub fn user_key(&self) -> Option<&str> {
        self.user
            .sid
            .as_deref()
            .or(self.user.upn.as_deref())
            .or(self.user.name.as_deref())
    }
}

/// Why an event failed schema conformance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConformanceError {
    /// A mandatory field is missing or empty.
    MissingField {
        /// The event kind.
        kind: EventKind,
        /// The dotted field path.
        field: &'static str,
    },
    /// A field has a value the schema does not allow.
    InvalidField {
        /// The event kind.
        kind: EventKind,
        /// The dotted field path.
        field: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// An elevation emitted no terminal event, or more than one.
    TerminalCount {
        /// The elevation.
        elevation_id: String,
        /// How many terminal events it emitted.
        count: usize,
    },
}

crate::impl_display_error!(ConformanceError, |s, f| match s {
    ConformanceError::MissingField { kind, field } => {
        write!(f, "{}: missing mandatory field `{field}`", kind.as_str())
    }
    ConformanceError::InvalidField {
        kind,
        field,
        reason,
    } => write!(f, "{}: invalid `{field}`: {reason}", kind.as_str()),
    ConformanceError::TerminalCount {
        elevation_id,
        count,
    } => write!(
        f,
        "elevation {elevation_id} emitted {count} terminal events, expected exactly one"
    ),
});

fn present(v: Option<&str>) -> bool {
    v.is_some_and(|s| !s.trim().is_empty())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks one event against the schema: the common mandatory fields, the
/// per-kind fields, and (for terminal events) the full ISM-0585 field set.
///
/// # Errors
///
/// Every violation found.
pub fn validate(ev: &ElevationEvent) -> Result<(), Vec<ConformanceError>> {
    let kind = ev.kind;
    let mut errs = Vec::new();
    let mut missing =
        |field: &'static str| errs.push(ConformanceError::MissingField { kind, field });

    if !present(Some(&ev.device.id)) {
        missing("device.id");
    }
    if ev.kind.requires_elevation_id() && !present(ev.elevation_id.as_deref()) {
        missing("elevation_id");
    }
    if kind.is_grant() && !present(ev.grant_id.as_deref()) {
        missing("grant_id");
    }
    if kind.is_session_admin() && !present(ev.grant_id.as_deref()) {
        missing("grant_id");
    }
    if kind == EventKind::RiskCheck && ev.risk_results.is_empty() {
        missing("risk_results");
    }
    if kind == EventKind::UserLogon && ev.logon.is_none() {
        missing("logon");
    }
    if kind == EventKind::Decision && ev.outcome.is_none() {
        missing("outcome");
    }
    if ev.outcome == Some(DecisionOutcome::DeElevated) && ev.de_elevation.is_none() {
        missing("de_elevation");
    }
    if kind.is_terminal() || kind.is_session_admin() || kind == EventKind::UserLogon {
        if !present(ev.user.sid.as_deref()) {
            missing("user.sid");
        }
        if kind.category() != EventCategory::GroupAdmin && !present(ev.session.id.as_deref()) {
            missing("session.id");
        }
    }
    if kind == EventKind::Decision || kind.category() == EventCategory::ServiceContent {
        match &ev.process {
            None => missing("process"),
            Some(p) => {
                if !present(Some(&p.path)) {
                    missing("process.path");
                }
                if !present(p.sha256.as_deref()) {
                    missing("process.sha256");
                }
            }
        }
        if ev.target_type.is_none() {
            missing("target_type");
        }
        if ev.launch_source.is_none() {
            missing("launch_source");
        }
    }
    if let Some(o) = ev.outcome {
        if o.requires_rule() && ev.rule.as_ref().is_none_or(|r| r.id.trim().is_empty()) {
            missing("rule.id");
        }
        if o == DecisionOutcome::CustomToken && ev.token_profile.is_none() {
            missing("token_profile");
        }
        if o == DecisionOutcome::RunAsAuthoriser && !present(ev.authoriser_sid.as_deref()) {
            missing("authoriser_sid");
        }
    }
    if kind.category() == EventCategory::GroupAdmin {
        match &ev.group {
            None => missing("group"),
            Some(g) => {
                if !present(Some(&g.group_sid)) {
                    missing("group.group_sid");
                }
                if !present(Some(&g.member_sid)) {
                    missing("group.member_sid");
                }
            }
        }
    }

    let mut invalid = |field: &'static str, reason: &'static str| {
        errs.push(ConformanceError::InvalidField {
            kind,
            field,
            reason,
        });
    };
    if !ev.ts.ends_with('Z') || ev.ts.parse::<jiff::Timestamp>().is_err() {
        invalid("ts", "must be an RFC 3339 UTC timestamp ending in `Z`");
    }
    if ev.outcome.is_some() && kind != EventKind::Decision {
        invalid("outcome", "only `elevation.decision` carries an outcome");
    }
    if ev.de_elevation.is_some() && ev.outcome != Some(DecisionOutcome::DeElevated) {
        invalid("de_elevation", "only a `de_elevated` outcome carries it");
    }
    if ev.parent.len() > MAX_PARENT_DEPTH {
        invalid("parent", "at most three ancestor levels");
    }
    if kind.is_session_admin() && ev.e8_compliant {
        invalid(
            "e8_compliant",
            "session admin is never Essential Eight compliant",
        );
    }
    if let Some(p) = &ev.process
        && p.sha256.as_deref().is_some_and(|h| !is_sha256_hex(h))
    {
        invalid("process.sha256", "must be 64 hex digits");
    }
    if ev.audit_level == AuditLevel::Anonymous {
        if ev.user.name.is_some() || ev.user.upn.is_some() {
            invalid("user", "anonymous events carry no user name or UPN");
        }
        if ev.justification.is_some() {
            invalid("justification", "anonymous events carry no justification");
        }
        let identifiers = [
            ev.user.sid.as_deref(),
            ev.device.hostname.as_deref(),
            ev.session.client_ip.as_deref(),
            ev.session.client_host.as_deref(),
            ev.authoriser_sid.as_deref(),
        ];
        if identifiers.into_iter().flatten().any(|v| !is_pseudonym(v)) {
            invalid(
                "user.sid",
                "anonymous events carry only pseudonymous identifiers",
            );
        }
        if ev
            .mfa
            .as_ref()
            .and_then(|m| m.sub.as_deref())
            .is_some_and(|s| !is_pseudonym(s))
        {
            invalid(
                "mfa.sub",
                "anonymous events carry only pseudonymous MFA subjects",
            );
        }
        if let Some(g) = &ev.group {
            if g.member_name.is_some() {
                invalid(
                    "group.member_name",
                    "anonymous events carry no group member name",
                );
            }
            if !is_pseudonym(&g.member_sid) {
                invalid(
                    "group.member_sid",
                    "anonymous events carry only pseudonymous group member SIDs",
                );
            }
        }
    }

    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Checks that every elevation that started a decision path (a decision,
/// prompt, challenge, risk check or child event) emitted exactly one
/// terminal event.
///
/// # Errors
///
/// One [`ConformanceError::TerminalCount`] per offending elevation.
pub fn check_single_terminal<'a>(
    events: impl IntoIterator<Item = &'a ElevationEvent>,
) -> Result<(), Vec<ConformanceError>> {
    let mut terminals: BTreeMap<&str, usize> = BTreeMap::new();
    for ev in events {
        let Some(id) = ev.elevation_id.as_deref() else {
            continue;
        };
        if !ev.kind.requires_elevation_id() {
            continue;
        }
        let n = terminals.entry(id).or_insert(0);
        if ev.kind.is_terminal() {
            *n += 1;
        }
    }
    let errs: Vec<_> = terminals
        .into_iter()
        .filter(|(_, n)| *n != 1)
        .map(|(id, count)| ConformanceError::TerminalCount {
            elevation_id: id.to_owned(),
            count,
        })
        .collect();
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Aggregated `elevation.child.*` counts for one elevation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSummary {
    /// The elevation.
    pub elevation_id: String,
    /// The device.
    pub device_id: String,
    /// The rule that started the elevation, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Children that inherited the elevation.
    pub inherited: u64,
    /// Children that were re-evaluated.
    pub reevaluated: u64,
    /// Children that were blocked.
    pub blocked: u64,
    /// The first child event time.
    pub first_ts: String,
    /// The last child event time.
    pub last_ts: String,
    /// Up to [`MAX_CHILD_SAMPLES`] distinct child image paths.
    pub sample_paths: Vec<String>,
}

/// Aggregates noisy child events per `elevation_id`, as the agent does by
/// default. Rules listed as verbose pass every child event through, and
/// `elevation.child.blocked` always passes through (it is also counted).
#[derive(Clone, Debug, Default)]
pub struct ChildAggregator {
    verbose_rules: BTreeSet<String>,
    buckets: BTreeMap<String, ChildSummary>,
}

impl ChildAggregator {
    /// An aggregator; child events of `verbose_rules` are not aggregated.
    #[must_use]
    pub fn new(verbose_rules: impl IntoIterator<Item = String>) -> Self {
        Self {
            verbose_rules: verbose_rules.into_iter().collect(),
            buckets: BTreeMap::new(),
        }
    }

    /// Offers an event. Returns it when it must be emitted as is; returns
    /// `None` when it was folded into a summary.
    pub fn offer(&mut self, ev: ElevationEvent) -> Option<ElevationEvent> {
        if !ev.kind.is_child() {
            return Some(ev);
        }
        let rule_id = ev.rule.as_ref().map(|r| r.id.clone());
        if rule_id
            .as_ref()
            .is_some_and(|r| self.verbose_rules.contains(r))
        {
            return Some(ev);
        }
        let Some(elevation_id) = ev.elevation_id.clone() else {
            return Some(ev);
        };
        let s = self
            .buckets
            .entry(elevation_id.clone())
            .or_insert_with(|| ChildSummary {
                elevation_id,
                device_id: ev.device.id.clone(),
                rule_id: rule_id.clone(),
                first_ts: ev.ts.clone(),
                last_ts: ev.ts.clone(),
                ..ChildSummary::default()
            });
        match ev.kind {
            EventKind::ChildInherited => s.inherited += 1,
            EventKind::ChildReevaluated => s.reevaluated += 1,
            _ => s.blocked += 1,
        }
        if ev.ts < s.first_ts {
            s.first_ts.clone_from(&ev.ts);
        }
        if ev.ts > s.last_ts {
            s.last_ts.clone_from(&ev.ts);
        }
        if s.rule_id.is_none() {
            s.rule_id = rule_id;
        }
        if let Some(p) = &ev.process
            && s.sample_paths.len() < MAX_CHILD_SAMPLES
            && !s.sample_paths.contains(&p.path)
        {
            s.sample_paths.push(p.path.clone());
        }
        (ev.kind == EventKind::ChildBlocked).then_some(ev)
    }

    /// Takes the summaries collected so far.
    pub fn drain(&mut self) -> Vec<ChildSummary> {
        std::mem::take(&mut self.buckets).into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSEUDONYM: &str = "anon:0123456789abcdef0123456789abcdef";

    fn anon_group_event() -> ElevationEvent {
        let mut ev = ElevationEvent::new(
            EventKind::GroupMembershipChanged,
            "2026-12-01T10:00:00Z",
            "dev-1",
        );
        ev.audit_level = AuditLevel::Anonymous;
        ev.user.sid = Some(PSEUDONYM.to_owned());
        ev.group = Some(GroupChange {
            group_sid: ADMINISTRATORS_GROUP_SID.to_owned(),
            group_name: Some("Administrators".to_owned()),
            member_sid: PSEUDONYM.to_owned(),
            member_name: None,
            member_present: true,
        });
        ev
    }

    #[test]
    fn anonymous_validate_rejects_raw_mfa_sub_and_group_member_pii() {
        let base = anon_group_event();
        assert_eq!(validate(&base), Ok(()));

        // Raw mfa.sub is rejected; pseudonymised or absent mfa.sub is accepted.
        let mut with_raw_mfa = base.clone();
        with_raw_mfa.mfa = Some(MfaClaims {
            iss: Some("https://idp.example.test".to_owned()),
            sub: Some("alice@example.test".to_owned()),
            acr: None,
            amr: Vec::new(),
        });
        let errs = validate(&with_raw_mfa).unwrap_err();
        assert!(errs.iter().any(|e| matches!(
            e,
            ConformanceError::InvalidField {
                field: "mfa.sub",
                ..
            }
        )));

        let mut with_anon_mfa = base.clone();
        with_anon_mfa.mfa = Some(MfaClaims {
            iss: Some("https://idp.example.test".to_owned()),
            sub: Some(PSEUDONYM.to_owned()),
            acr: None,
            amr: Vec::new(),
        });
        assert_eq!(validate(&with_anon_mfa), Ok(()));

        // Raw group.member_name is rejected.
        let mut with_member_name = base.clone();
        if let Some(g) = &mut with_member_name.group {
            g.member_name = Some("alice".to_owned());
        }
        let errs = validate(&with_member_name).unwrap_err();
        assert!(errs.iter().any(|e| matches!(
            e,
            ConformanceError::InvalidField {
                field: "group.member_name",
                ..
            }
        )));

        // Raw group.member_sid is rejected.
        let mut with_member_sid = base;
        if let Some(g) = &mut with_member_sid.group {
            g.member_sid = "S-1-5-21-1-2-3-1001".to_owned();
        }
        let errs = validate(&with_member_sid).unwrap_err();
        assert!(errs.iter().any(|e| matches!(
            e,
            ConformanceError::InvalidField {
                field: "group.member_sid",
                ..
            }
        )));
    }
}
