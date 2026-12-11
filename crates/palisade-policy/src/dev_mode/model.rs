//! Policy model for developer device profiles, supplemental rule sets,
//! device guards, audit windows, and discovery-to-toolchain proposals (#163).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::state::DevModeError;
use crate::model::{Date, Timestamp};

/// Default developer-mode session duration: 8 hours.
pub const DEFAULT_SESSION_DURATION_SECS: u64 = 8 * 3600;

/// Maximum tenant-permitted developer-mode session duration: 24 hours.
pub const MAX_TENANT_DURATION_SECS: u64 = 24 * 3600;

/// Minimum developer-mode session duration: 1 minute.
pub const MIN_SESSION_DURATION_SECS: u64 = 60;

/// Default lead time before expiry during which a session enters [`super::state::DevModeState::Expiring`]: 15 minutes.
pub const DEFAULT_EXPIRING_LEAD_SECS: u64 = 15 * 60;

/// Default length of a new developer profile's audit-only discovery window: 14 days.
pub const DEFAULT_AUDIT_WINDOW_DAYS: u16 = 14;

/// Maximum tolerated backward wall-clock jump (in seconds) before fail-closed expiry.
pub const MAX_CLOCK_JUMP_DRIFT_SECS: i64 = 300;

/// Canonical device tags that can never activate developer mode.
pub const FORBIDDEN_DEVICE_TAGS: &[&str] = &["server", "privileged_access_workstation", "kiosk"];

/// Seconds in one UTC day.
const DAY_SECS: i64 = 86_400;

/// Device tag permanently barred from activating developer mode (#163).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForbiddenDeviceTag {
    /// Server-class endpoint.
    Server,
    /// Privileged access workstation (PAW).
    PrivilegedAccessWorkstation,
    /// Single-purpose or shared kiosk endpoint.
    Kiosk,
}

impl ForbiddenDeviceTag {
    /// Returns the canonical snake-case tag string.
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::PrivilegedAccessWorkstation => "privileged_access_workstation",
            Self::Kiosk => "kiosk",
        }
    }

    /// Parses a raw device tag (case-insensitive, trimming whitespace and
    /// normalising hyphens/spaces to underscores) if it is forbidden.
    #[must_use]
    pub fn from_tag(raw: &str) -> Option<Self> {
        let norm: String = raw
            .trim()
            .chars()
            .map(|c| match c {
                '-' | ' ' => '_',
                other => other.to_ascii_lowercase(),
            })
            .collect();
        match norm.as_str() {
            "server" => Some(Self::Server),
            "privileged_access_workstation" => Some(Self::PrivilegedAccessWorkstation),
            "kiosk" => Some(Self::Kiosk),
            _ => None,
        }
    }
}

impl fmt::Display for ForbiddenDeviceTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_tag())
    }
}

/// Hard device-level guard: rejects any device carrying `server`,
/// `privileged_access_workstation`, or `kiosk`.
///
/// # Errors
///
/// Returns [`DevModeError::ForbiddenDeviceTag`] on the first forbidden tag found.
pub fn check_device_guard(device_tags: &[String]) -> Result<(), DevModeError> {
    for tag in device_tags {
        if let Some(forbidden) = ForbiddenDeviceTag::from_tag(tag) {
            return Err(DevModeError::ForbiddenDeviceTag(forbidden));
        }
    }
    Ok(())
}

/// Kind of supplemental rule set referenced by a [`DeveloperProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplementalRuleSetKind {
    /// Scoped developer workspace folders (#164).
    DevFolders,
    /// Trusted developer toolchains (#165).
    Toolchains,
    /// Ephemeral local build output trust (#168).
    EphemeralBuildTrust,
    /// Non-standing developer elevation privileges (#169).
    DevPrivileges,
    /// Local container and subsystem runtimes (#170).
    Containers,
    /// Reviewed developer policy templates (#171).
    Templates,
}

/// Controls whether a supplemental rule set applies continuously or only
/// while developer mode is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationMode {
    /// Active whenever the developer profile applies to the device and user.
    AlwaysOn,
    /// Active only inside an active, session-scoped developer mode window.
    DevModeOnly,
}

/// Reference to a reviewed supplemental rule set attached to a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplementalRuleSetRef {
    /// Category of supplemental rule set.
    pub kind: SupplementalRuleSetKind,
    /// Unique identifier of the referenced rule set.
    pub rule_set_id: String,
    /// Whether this rule set is always active or gated behind developer mode.
    pub activation: ActivationMode,
}

/// Device matching scope for a [`DeveloperProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTarget {
    /// Device groups eligible for this profile (matched case-insensitively).
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// Glob hostname patterns (`*` and `?`, matched case-insensitively).
    #[serde(default)]
    pub hostname_patterns: Vec<String>,
}

impl DeviceTarget {
    /// Returns `true` if `device` matches at least one configured device group
    /// or hostname pattern.
    #[must_use]
    pub fn matches(&self, device: &DeviceContext) -> bool {
        let group_match = self.device_groups.iter().any(|want| {
            device
                .device_groups
                .iter()
                .any(|have| have.eq_ignore_ascii_case(want))
        });
        if group_match {
            return true;
        }
        self.hostname_patterns
            .iter()
            .any(|pattern| glob_matches_ci(pattern, &device.hostname))
    }
}

/// User matching scope for a [`DeveloperProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserTarget {
    /// Directory groups eligible for this profile (matched case-insensitively).
    #[serde(default)]
    pub directory_groups: Vec<String>,
    /// Local OS groups eligible for this profile (matched case-insensitively).
    #[serde(default)]
    pub local_groups: Vec<String>,
}

impl UserTarget {
    /// Returns `true` if `user` belongs to at least one configured directory or
    /// local group.
    #[must_use]
    pub fn matches(&self, user: &UserContext) -> bool {
        let dir_match = self.directory_groups.iter().any(|want| {
            user.directory_groups
                .iter()
                .any(|have| have.eq_ignore_ascii_case(want))
        });
        if dir_match {
            return true;
        }
        self.local_groups.iter().any(|want| {
            user.local_groups
                .iter()
                .any(|have| have.eq_ignore_ascii_case(want))
        })
    }
}

/// Combined device and user scope for a [`DeveloperProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAppliesTo {
    /// Device group and hostname constraints.
    #[serde(default)]
    pub devices: DeviceTarget,
    /// Directory and local user-group constraints.
    #[serde(default)]
    pub users: UserTarget,
}

/// Weekly working-hours window used by [`EntryMethod::Scheduled`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingHoursWindow {
    /// ISO days of week (`1` = Monday .. `7` = Sunday).
    pub days_of_week: Vec<u8>,
    /// Start minute of local day (`0..=1439`).
    pub start_minute: u16,
    /// Exclusive end minute of local day (`1..=1440`, strictly greater than `start_minute`).
    pub end_minute: u16,
    /// Offset from UTC in minutes (`-840..=840`).
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl WorkingHoursWindow {
    /// Returns `true` when the window bounds and weekday numbers are well-formed.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.days_of_week.is_empty()
            && self.days_of_week.iter().all(|d| (1..=7).contains(d))
            && self.start_minute < self.end_minute
            && self.end_minute <= 1440
            && self.utc_offset_minutes.unsigned_abs() <= 14 * 60
    }

    /// Returns `true` if `utc_secs` falls within this working-hours window.
    #[must_use]
    pub fn contains(&self, utc_secs: i64) -> bool {
        if !self.is_valid() {
            return false;
        }
        let local_secs = utc_secs.saturating_add(i64::from(self.utc_offset_minutes) * 60);
        let day_index = local_secs.div_euclid(DAY_SECS);
        // 1970-01-01 (day_index 0) was Thursday (ISO day 4).
        let iso_weekday = u8::try_from((day_index + 3).rem_euclid(7) + 1).unwrap_or(1);
        if !self.days_of_week.contains(&iso_weekday) {
            return false;
        }
        let sec_of_day = local_secs.rem_euclid(DAY_SECS);
        let minute_of_day = u16::try_from(sec_of_day / 60).unwrap_or(0);
        minute_of_day >= self.start_minute && minute_of_day < self.end_minute
    }
}

/// Configurable entry method for activating developer mode on a profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EntryMethod {
    /// Developer activates directly with justification and optional MFA/ticket.
    SelfService {
        /// Require fresh MFA verification before activation/renewal.
        #[serde(default)]
        require_mfa: bool,
        /// Require a non-empty ticket reference.
        #[serde(default)]
        require_ticket: bool,
    },
    /// Activation requires explicit approver sign-off before transitioning to active.
    Approval {
        /// Optional approver group identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approver_group: Option<String>,
        /// Require a non-empty ticket reference when requesting.
        #[serde(default)]
        require_ticket: bool,
    },
    /// Activation permitted during a recurring working-hours window.
    Scheduled {
        /// Recurring local working-hours window.
        window: WorkingHoursWindow,
    },
    /// Profile's `dev_mode_only` rule sets are always active (lint warning + standing exception).
    Always {
        /// Optional governance standing-exception identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        standing_exception_id: Option<String>,
    },
}

impl Default for EntryMethod {
    fn default() -> Self {
        Self::SelfService {
            require_mfa: false,
            require_ticket: false,
        }
    }
}

/// Session-scoped developer mode configuration on a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModePolicySettings {
    /// Entry method for activating developer mode.
    #[serde(default)]
    pub entry: EntryMethod,
    /// Default duration when a caller omits an explicit duration (default 8 hours).
    #[serde(default = "default_session_duration_secs")]
    pub default_duration_secs: u64,
    /// Maximum session duration for this profile (capped at 24 hours).
    #[serde(default = "default_max_duration_secs")]
    pub max_duration_secs: u64,
    /// Lead time before expiry during which state transitions to `Expiring`.
    #[serde(default = "default_expiring_lead_secs")]
    pub expiring_lead_secs: u64,
    /// Whether an active session survives user logoff (default `false`).
    #[serde(default)]
    pub persist_across_logoff: bool,
    /// Whether high/critical device risk suspends an active session (default `true`).
    #[serde(default = "default_true")]
    pub suspend_on_high_risk: bool,
    /// Whether offline self-service activation is permitted on the agent (default `true`).
    #[serde(default = "default_true")]
    pub allow_offline_self_service: bool,
}

impl Default for DevModePolicySettings {
    fn default() -> Self {
        Self {
            entry: EntryMethod::default(),
            default_duration_secs: DEFAULT_SESSION_DURATION_SECS,
            max_duration_secs: MAX_TENANT_DURATION_SECS,
            expiring_lead_secs: DEFAULT_EXPIRING_LEAD_SECS,
            persist_across_logoff: false,
            suspend_on_high_risk: true,
            allow_offline_self_service: true,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_session_duration_secs() -> u64 {
    DEFAULT_SESSION_DURATION_SECS
}

const fn default_max_duration_secs() -> u64 {
    MAX_TENANT_DURATION_SECS
}

const fn default_expiring_lead_secs() -> u64 {
    DEFAULT_EXPIRING_LEAD_SECS
}

const fn default_audit_window_days() -> u16 {
    DEFAULT_AUDIT_WINDOW_DAYS
}

/// Optional onboarding audit window for a new developer profile (#163).
///
/// During the first `duration_days` (default 14), developer allowances execute
/// in audit-only mode while discovery collects observed developer tooling to
/// generate scoped toolchain proposals instead of blanket allowances.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeveloperAuditWindowConfig {
    /// Whether the onboarding audit window is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Duration of the audit window in days (default `14`).
    #[serde(default = "default_audit_window_days")]
    pub duration_days: u16,
    /// UTC timestamp when the audit window began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// Whether discovery output should generate toolchain rule proposals.
    #[serde(default = "default_true")]
    pub propose_toolchain_rules: bool,
}

impl Default for DeveloperAuditWindowConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            duration_days: DEFAULT_AUDIT_WINDOW_DAYS,
            started_at: None,
            propose_toolchain_rules: true,
        }
    }
}

impl DeveloperAuditWindowConfig {
    /// Returns the exclusive UTC end timestamp of the audit window, if enabled
    /// and started.
    #[must_use]
    pub fn ends_at(&self) -> Option<Timestamp> {
        if !self.enabled {
            return None;
        }
        let start = self.started_at?;
        start.plus_days(i64::from(self.duration_days))
    }

    /// Returns `true` if `now` falls inside the active audit window.
    #[must_use]
    pub fn is_active(&self, now: Timestamp) -> bool {
        let Some(start) = self.started_at else {
            return false;
        };
        let Some(end) = self.ends_at() else {
            return false;
        };
        now >= start && now < end
    }
}

/// Discovery execution sample collected during a developer audit window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredExecution {
    /// Full normalised executable path observed on the endpoint.
    pub binary_path: String,
    /// Lowercase SHA-256 digest of the executable.
    pub sha256: String,
    /// Verified Authenticode publisher name, when signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Product name from version metadata, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Whether the OS verified a valid signature chain.
    pub signer_verified: bool,
    /// Total observed executions in the audit window.
    pub observed_count: u64,
    /// Number of distinct developer users who ran this binary.
    pub distinct_users: u32,
}

/// Scoped rule matcher proposed from developer audit-window discovery.
///
/// Proposals never emit bare filenames or `any_application` matchers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposalMatcher {
    /// Publisher + product rule for verified signed toolchain binaries.
    PublisherProduct {
        /// Verified code-signing publisher subject.
        publisher: String,
        /// Product name.
        product: String,
    },
    /// Pinned SHA-256 hash rule for unsigned or unattributed toolchain binaries.
    PinnedHash {
        /// Lowercase SHA-256 hex digest.
        sha256: String,
        /// Representative executable path for reviewer context.
        normalized_path: String,
    },
}

/// Candidate toolchain rule produced from developer audit-window discovery (#165).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainProposal {
    /// Target developer profile identifier.
    pub profile_id: String,
    /// Proposed narrow matcher (never bare filename or `any_application`).
    pub matcher: ProposalMatcher,
    /// Aggregated execution count across matching observations.
    pub observed_count: u64,
    /// Maximum distinct user count observed for this proposal.
    pub distinct_users: u32,
    /// Human-readable review rationale.
    pub rationale: String,
}

/// Converts discovery observations from a developer audit window into
/// deduplicated, ranked [`ToolchainProposal`] candidates.
#[must_use]
pub fn propose_toolchain_rules(
    profile_id: &str,
    observations: &[DiscoveredExecution],
    min_observations: u64,
) -> Vec<ToolchainProposal> {
    let mut aggregated: BTreeMap<ProposalMatcher, (u64, u32)> = BTreeMap::new();
    for obs in observations {
        if obs.observed_count == 0 {
            continue;
        }
        let matcher = match (
            obs.signer_verified,
            obs.publisher.as_deref().map(str::trim),
            obs.product.as_deref().map(str::trim),
        ) {
            (true, Some(pub_name), Some(prod_name))
                if !pub_name.is_empty() && !prod_name.is_empty() =>
            {
                ProposalMatcher::PublisherProduct {
                    publisher: pub_name.to_owned(),
                    product: prod_name.to_owned(),
                }
            }
            _ => ProposalMatcher::PinnedHash {
                sha256: obs.sha256.to_ascii_lowercase(),
                normalized_path: obs.binary_path.clone(),
            },
        };
        let entry = aggregated.entry(matcher).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(obs.observed_count);
        entry.1 = entry.1.max(obs.distinct_users);
    }

    let mut proposals: Vec<ToolchainProposal> = aggregated
        .into_iter()
        .filter(|(_, (count, _))| *count >= min_observations)
        .map(|(matcher, (observed_count, distinct_users))| {
            let rationale = match &matcher {
                ProposalMatcher::PublisherProduct { publisher, product } => format!(
                    "Observed {observed_count} verified executions of {product} signed by {publisher}"
                ),
                ProposalMatcher::PinnedHash {
                    normalized_path, ..
                } => format!(
                    "Observed {observed_count} unsigned executions of {normalized_path}; pinning SHA-256 hash"
                ),
            };
            ToolchainProposal {
                profile_id: profile_id.to_owned(),
                matcher,
                observed_count,
                distinct_users,
                rationale,
            }
        })
        .collect();

    proposals.sort_by(|a, b| {
        b.observed_count
            .cmp(&a.observed_count)
            .then_with(|| a.matcher.cmp(&b.matcher))
    });
    proposals
}

/// Action taken by an inline rule inside a [`DeveloperProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevRuleAction {
    /// Permit matching execution under the developer profile.
    Allow,
    /// Block matching execution.
    Deny,
}

/// Matcher shape of an inline rule inside a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DevRuleMatcher {
    /// Matches every application (forbidden on `Allow` rules in developer profiles).
    AnyApplication,
    /// Matches solely by bare file name without path/hash/publisher (forbidden on `Allow` rules).
    BareFileName {
        /// Bare executable filename (e.g. `tool.exe`).
        file_name: String,
    },
    /// Matches a pinned SHA-256 content hash.
    PinnedHash {
        /// Lowercase 64-char hex SHA-256 digest.
        sha256: String,
    },
    /// Matches a verified code-signing publisher and product name.
    PublisherProduct {
        /// Publisher subject.
        publisher: String,
        /// Product name.
        product: String,
        /// Optional minimum version floor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
    },
    /// Matches a full directory prefix with optional publisher or owner binding.
    ScopedPath {
        /// Scoped directory prefix (e.g. `C:\Dev\Workspace\`).
        path_prefix: String,
        /// Optional required publisher.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publisher: Option<String>,
        /// Whether NTFS/OS owner verification is required.
        #[serde(default)]
        requires_owner_match: bool,
    },
}

/// One rule defined directly on a [`DeveloperProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevProfileRule {
    /// Unique rule identifier within the profile.
    pub id: String,
    /// Rule action (`allow` or `deny`).
    pub action: DevRuleAction,
    /// Rule matcher.
    pub matcher: DevRuleMatcher,
    /// Whether this rule attempts to override a baseline `final` deny rule.
    #[serde(default)]
    pub overrides_baseline_deny: bool,
    /// Named exception record ID (#172), required whenever `overrides_baseline_deny` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_record_id: Option<String>,
}

/// Runtime attributes of a device evaluated against a [`DeveloperProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceContext {
    /// Unique enrolled device identifier.
    pub device_id: String,
    /// Device hostname.
    pub hostname: String,
    /// Computer groups the device belongs to.
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// Device classification tags (e.g. `developer`, `server`, `kiosk`).
    #[serde(default)]
    pub device_tags: Vec<String>,
}

/// Runtime attributes of a user evaluated against a [`DeveloperProfile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserContext {
    /// Canonical user security identifier (e.g. `S-1-5-21-...`).
    pub user_sid: String,
    /// Human-readable username.
    pub username: String,
    /// Directory groups the user belongs to.
    #[serde(default)]
    pub directory_groups: Vec<String>,
    /// Local OS groups the user belongs to.
    #[serde(default)]
    pub local_groups: Vec<String>,
}

/// Outcome of evaluating whether a `(device, user)` pair qualifies for a [`DeveloperProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMatchResult {
    /// Overall eligibility result taking `requires_both` into account.
    pub matched: bool,
    /// Whether the device matched `applies_to.devices`.
    pub device_matched: bool,
    /// Whether the user matched `applies_to.users`.
    pub user_matched: bool,
}

/// First-class `developer_profile` policy object (#163).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeveloperProfile {
    /// Stable profile identifier.
    pub id: String,
    /// Human-readable profile name.
    pub name: String,
    /// Device and user scope for the profile.
    pub applies_to: ProfileAppliesTo,
    /// When `true` (the default), both device and user must match so developer
    /// credentials cannot activate a developer profile on a non-dev device.
    #[serde(default = "default_true")]
    pub requires_both: bool,
    /// Reviewed supplemental rule sets attached to this profile.
    #[serde(default)]
    pub supplemental_rule_sets: Vec<SupplementalRuleSetRef>,
    /// Developer mode session settings.
    #[serde(default)]
    pub dev_mode: DevModePolicySettings,
    /// Onboarding developer audit window settings (default 14 days when enabled).
    #[serde(default)]
    pub audit_window: DeveloperAuditWindowConfig,
    /// Mandatory periodic review date (ISM-1582).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_by: Option<Date>,
    /// Inline profile rules checked by the developer profile linter.
    #[serde(default)]
    pub rules: Vec<DevProfileRule>,
}

impl DeveloperProfile {
    /// Evaluates hard device guards and `(device, user)` eligibility for this profile.
    ///
    /// # Errors
    ///
    /// Returns [`DevModeError::ForbiddenDeviceTag`] immediately if the device carries
    /// `server`, `privileged_access_workstation`, or `kiosk`.
    pub fn evaluate_eligibility(
        &self,
        device: &DeviceContext,
        user: &UserContext,
    ) -> Result<ProfileMatchResult, DevModeError> {
        check_device_guard(&device.device_tags)?;
        let device_matched = self.applies_to.devices.matches(device);
        let user_matched = self.applies_to.users.matches(user);
        let matched = if self.requires_both {
            device_matched && user_matched
        } else {
            device_matched || user_matched
        };
        Ok(ProfileMatchResult {
            matched,
            device_matched,
            user_matched,
        })
    }

    /// Returns the supplemental rule sets active for the given developer-mode state.
    #[must_use]
    pub fn active_rule_sets(&self, dev_mode_active: bool) -> Vec<&SupplementalRuleSetRef> {
        self.supplemental_rule_sets
            .iter()
            .filter(|rs| rs.activation == ActivationMode::AlwaysOn || dev_mode_active)
            .collect()
    }

    /// Returns the identifiers of all `dev_mode_only` supplemental rule sets.
    #[must_use]
    pub fn dev_mode_only_rule_set_ids(&self) -> Vec<String> {
        self.supplemental_rule_sets
            .iter()
            .filter(|rs| rs.activation == ActivationMode::DevModeOnly)
            .map(|rs| rs.rule_set_id.clone())
            .collect()
    }

    /// Returns `true` when `dev_mode.entry` is [`EntryMethod::Always`], which
    /// requires a standing exception record.
    #[must_use]
    pub const fn is_standing_exception(&self) -> bool {
        matches!(self.dev_mode.entry, EntryMethod::Always { .. })
    }
}

/// Case-insensitive ASCII glob matcher supporting `*` (zero or more chars)
/// and `?` (single char) in linear time without backtracking blowup.
#[must_use]
pub fn glob_matches_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}
