//! Policy validator and linter for access token profiles and rule bindings (#150).
//!
//! Validation enforces hard safety invariants (rejecting invalid profiles or
//! policy bindings before publication), while lint warnings highlight elevated
//! risk such as high-risk privileges, `system` integrity, `ui_access`,
//! `anti_tamper_exempt`, or pairing a strong token with a weak rule matcher.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use palisade_core::token::{
    GroupAttributes, GroupEntry, GroupTarget, IntegrityLevel, MAX_GROUP_ENTRIES,
    MAX_PROFILES_PER_POLICY, OWNER_RIGHTS_SID, PRINCIPAL_SELF_SID, PrivilegeState, TokenProfile,
    TokenProfileBase, TokenProfileId, WellKnownGroup, WindowsPrivilege, is_logon_sid,
    is_privileged_local_group_sid, is_valid_sid_syntax,
};
use serde::{Deserialize, Serialize};

use super::builtins::{SUPPORT_PROFILE_ID, is_builtin_id, is_builtin_name};

/// Severity of a token-profile validation or lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Advisory warning; policy publication is permitted.
    Warning,
    /// Hard validation failure; policy publication must be rejected.
    Error,
}

/// Authentication requirement configured on an elevation rule referencing a token profile.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RuleAuthRequirement {
    /// No additional user authentication.
    #[default]
    None,
    /// Standard password/credential re-authentication.
    Reauth,
    /// Multi-factor authentication challenge.
    Mfa,
    /// Out-of-band administrator challenge/response code.
    ChallengeResponse,
}

impl RuleAuthRequirement {
    /// Whether this requirement counts as strong authentication (`Mfa` or `ChallengeResponse`).
    #[must_use]
    pub const fn is_strong(self) -> bool {
        matches!(self, Self::Mfa | Self::ChallengeResponse)
    }
}

/// Strength of the criteria matching an elevation rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchStrength {
    /// Strong cryptographic or signed identity (Authenticode signer + product, hash, package).
    Strong,
    /// Weak matcher based only on filesystem path.
    PathOnly,
    /// Weak matcher based only on file name.
    FilenameOnly,
}

impl RuleMatchStrength {
    /// Whether the matcher is weak (`PathOnly` or `FilenameOnly`).
    #[must_use]
    pub const fn is_weak(self) -> bool {
        matches!(self, Self::PathOnly | Self::FilenameOnly)
    }

    /// The `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strong => "strong",
            Self::PathOnly => "path_only",
            Self::FilenameOnly => "filename_only",
        }
    }
}

/// Summary of an elevation rule's reference to a token profile for policy linting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProfileReference {
    /// Rule identifier for diagnostics.
    pub rule_id: String,
    /// Referenced token profile name.
    pub profile_name: String,
    /// User authentication requirement on the rule.
    pub auth: RuleAuthRequirement,
    /// Strength of the rule's target matcher.
    pub match_strength: RuleMatchStrength,
}

/// Compile-time context supplied to the validator and linter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LintContext {
    /// Resolved directory group references (`directory_ref -> Windows SID`).
    pub directory_sids: BTreeMap<String, String>,
    /// Optional known user SIDs that must never be removed by a profile.
    pub protected_user_sids: BTreeSet<String>,
}

impl LintContext {
    /// Registers a resolved directory reference to SID mapping.
    #[must_use]
    pub fn with_directory_sid(
        mut self,
        directory_ref: impl Into<String>,
        sid: impl Into<String>,
    ) -> Self {
        self.directory_sids.insert(directory_ref.into(), sid.into());
        self
    }

    /// Registers a protected user SID that cannot be removed by `groups_remove`.
    #[must_use]
    pub fn with_protected_user_sid(mut self, sid: impl Into<String>) -> Self {
        self.protected_user_sids.insert(sid.into());
        self
    }
}

/// Machine-readable code identifying a token-profile validation error or lint warning.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "code", content = "detail")]
pub enum ProfileLintCode {
    /// Profile name is blank or whitespace-only.
    EmptyName,
    /// Profile version must be at least 1.
    InvalidVersion,
    /// Profile exceeds [`MAX_GROUP_ENTRIES`] total group entries.
    TooManyGroupEntries {
        /// Actual number of group entries.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Policy exceeds [`MAX_PROFILES_PER_POLICY`] profiles.
    TooManyProfiles {
        /// Actual number of profiles.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Duplicate profile name within a policy.
    DuplicateProfileName(String),
    /// Duplicate profile UUID within a policy.
    DuplicateProfileId(TokenProfileId),
    /// Custom profile attempts to shadow or mutate an immutable built-in profile.
    BuiltinMutationAttempt(String),
    /// Profile attempts to remove the user's own SID.
    CannotRemoveUserSid(String),
    /// Profile attempts to remove a Windows logon session SID (`S-1-5-5-*`).
    CannotRemoveLogonSid(String),
    /// Group entry carries a malformed Windows SID.
    InvalidSid(String),
    /// Group entry carries an empty `local_name` or `directory_ref`.
    EmptyGroupTarget,
    /// `directory_ref` could not be resolved to a valid SID at policy compile time.
    UnresolvedDirectoryRef(String),
    /// Same group target appears in both `groups_add` and `groups_remove`.
    ConflictingGroupEntry(String),
    /// Rule references a profile name that is neither built-in nor defined in the policy.
    UnknownProfile(String),
    /// Rule uses `support` or `anti_tamper_exempt` without MFA or challenge/response.
    StrongAuthRequired {
        /// Profile name requiring strong auth.
        profile: String,
        /// Explanation of why strong auth is mandatory.
        reason: String,
    },
    /// Profile sets High or System integrity above a non-admin base without adding
    /// an enabled privileged group to justify it.
    IntegrityAboveBaseWithoutGroups {
        /// Base token mode.
        base: TokenProfileBase,
        /// Target integrity level.
        integrity: IntegrityLevel,
    },
    /// Profile grants one of the 11 high-risk `Se*` privileges.
    HighRiskPrivilegeGranted(WindowsPrivilege),
    /// Profile sets mandatory integrity level to `system`.
    SystemIntegrityEnabled,
    /// Profile sets `ui_access: true`.
    UiAccessEnabled,
    /// Profile sets `anti_tamper_exempt: true`.
    AntiTamperExemptEnabled,
    /// Strong token profile is paired with a weak rule matcher (`path_only` or `filename_only`).
    WeakMatchWithStrongToken {
        /// Strong profile name.
        profile: String,
        /// Weak matcher strength.
        match_strength: RuleMatchStrength,
    },
}

/// One diagnostic produced by [`lint_profile`] or [`lint_policy_profiles`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileLintFinding {
    /// Machine-readable diagnostic code.
    #[serde(flatten)]
    pub code: ProfileLintCode,
    /// Error or warning severity.
    pub severity: LintSeverity,
    /// Profile name or rule identifier where the finding occurred.
    pub target: String,
    /// Human-readable explanation.
    pub message: String,
}

impl fmt::Display for ProfileLintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}: {}", self.severity, self.target, self.message)
    }
}

fn push_finding(
    out: &mut Vec<ProfileLintFinding>,
    severity: LintSeverity,
    target: &str,
    code: ProfileLintCode,
    message: impl Into<String>,
) {
    out.push(ProfileLintFinding {
        code,
        severity,
        target: target.to_owned(),
        message: message.into(),
    });
}

fn canonical_group_key(entry: &GroupEntry, ctx: &LintContext) -> Option<String> {
    match &entry.target {
        GroupTarget::Sid(sid) => Some(sid.trim().to_ascii_uppercase()),
        GroupTarget::WellKnown(group) => Some(group.sid().to_owned()),
        GroupTarget::LocalName(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(format!("local:{}", trimmed.to_ascii_lowercase()))
            }
        }
        GroupTarget::DirectoryRef(reference) => ctx
            .directory_sids
            .get(reference.trim())
            .filter(|sid| is_valid_sid_syntax(sid))
            .map(|sid| sid.trim().to_ascii_uppercase()),
    }
}

fn is_user_sid_target(entry: &GroupEntry, ctx: &LintContext) -> Option<String> {
    match &entry.target {
        GroupTarget::WellKnown(WellKnownGroup::PrincipalSelf | WellKnownGroup::OwnerRights) => {
            Some(entry.target_label())
        }
        GroupTarget::Sid(sid) => {
            let trimmed = sid.trim();
            if trimmed.eq_ignore_ascii_case(PRINCIPAL_SELF_SID)
                || trimmed.eq_ignore_ascii_case(OWNER_RIGHTS_SID)
                || ctx
                    .protected_user_sids
                    .iter()
                    .any(|u| u.trim().eq_ignore_ascii_case(trimmed))
            {
                Some(trimmed.to_owned())
            } else {
                None
            }
        }
        GroupTarget::DirectoryRef(reference) => {
            let sid = ctx.directory_sids.get(reference.trim())?;
            if ctx
                .protected_user_sids
                .iter()
                .any(|u| u.trim().eq_ignore_ascii_case(sid.trim()))
            {
                Some(sid.trim().to_owned())
            } else {
                None
            }
        }
        GroupTarget::LocalName(_) | GroupTarget::WellKnown(_) => None,
    }
}

trait GroupEntryLabel {
    fn target_label(&self) -> String;
}

impl GroupEntryLabel for GroupEntry {
    fn target_label(&self) -> String {
        match &self.target {
            GroupTarget::Sid(s) => s.clone(),
            GroupTarget::WellKnown(g) => g.as_str().to_owned(),
            GroupTarget::LocalName(n) => n.clone(),
            GroupTarget::DirectoryRef(r) => r.clone(),
        }
    }
}

fn validate_group_entry(
    entry: &GroupEntry,
    is_remove: bool,
    target_name: &str,
    ctx: &LintContext,
    out: &mut Vec<ProfileLintFinding>,
) {
    match &entry.target {
        GroupTarget::Sid(sid) => {
            let trimmed = sid.trim();
            if !is_valid_sid_syntax(trimmed) {
                push_finding(
                    out,
                    LintSeverity::Error,
                    target_name,
                    ProfileLintCode::InvalidSid(sid.clone()),
                    format!("invalid Windows SID `{sid}`"),
                );
                return;
            }
            if is_remove && is_logon_sid(trimmed) {
                push_finding(
                    out,
                    LintSeverity::Error,
                    target_name,
                    ProfileLintCode::CannotRemoveLogonSid(trimmed.to_owned()),
                    format!("profiles cannot remove logon session SID `{trimmed}`"),
                );
            }
        }
        GroupTarget::LocalName(name) => {
            if name.trim().is_empty() {
                push_finding(
                    out,
                    LintSeverity::Error,
                    target_name,
                    ProfileLintCode::EmptyGroupTarget,
                    "group local_name must not be empty",
                );
            }
        }
        GroupTarget::DirectoryRef(reference) => {
            let trimmed = reference.trim();
            if trimmed.is_empty() {
                push_finding(
                    out,
                    LintSeverity::Error,
                    target_name,
                    ProfileLintCode::EmptyGroupTarget,
                    "group directory_ref must not be empty",
                );
                return;
            }
            match ctx.directory_sids.get(trimmed) {
                Some(sid) if is_valid_sid_syntax(sid) => {
                    if is_remove && is_logon_sid(sid) {
                        push_finding(
                            out,
                            LintSeverity::Error,
                            target_name,
                            ProfileLintCode::CannotRemoveLogonSid(sid.clone()),
                            format!(
                                "directory reference `{trimmed}` resolves to logon SID `{sid}`, which cannot be removed"
                            ),
                        );
                    }
                }
                _ => {
                    push_finding(
                        out,
                        LintSeverity::Error,
                        target_name,
                        ProfileLintCode::UnresolvedDirectoryRef(reference.clone()),
                        format!("unresolved directory group reference `{reference}`"),
                    );
                }
            }
        }
        GroupTarget::WellKnown(_) => {}
    }

    if is_remove && let Some(user_sid) = is_user_sid_target(entry, ctx) {
        push_finding(
            out,
            LintSeverity::Error,
            target_name,
            ProfileLintCode::CannotRemoveUserSid(user_sid.clone()),
            format!("profiles cannot remove the user's own SID (`{user_sid}`)"),
        );
    }
}

fn adds_enabled_privileged_group(profile: &TokenProfile, ctx: &LintContext) -> bool {
    profile.groups_add.iter().any(|entry| {
        if entry.attributes == GroupAttributes::DenyOnly {
            return false;
        }
        match &entry.target {
            GroupTarget::WellKnown(g) => g.is_privileged_local_group(),
            GroupTarget::Sid(sid) => is_privileged_local_group_sid(sid),
            GroupTarget::DirectoryRef(reference) => ctx
                .directory_sids
                .get(reference.trim())
                .is_some_and(|sid| is_privileged_local_group_sid(sid)),
            GroupTarget::LocalName(_) => false,
        }
    })
}

/// Computes the set of high-risk privileges effectively granted by `profile`.
#[must_use]
pub fn granted_high_risk_privileges(profile: &TokenProfile) -> BTreeSet<WindowsPrivilege> {
    let mut granted = BTreeSet::new();
    if profile.base == TokenProfileBase::AddAdmin && !profile.privileges.clear_all_first {
        for p in WindowsPrivilege::ADMIN_ADDED {
            if p.is_high_risk() && profile.privileges.state_for(p) != PrivilegeState::Removed {
                granted.insert(p);
            }
        }
    }
    for (&privilege, &state) in &profile.privileges.entries {
        if privilege.is_high_risk()
            && matches!(state, PrivilegeState::Enabled | PrivilegeState::Disabled)
        {
            granted.insert(privilege);
        }
    }
    granted
}

/// Returns `true` when `profile` grants elevated capabilities that should not
/// be paired with weak path-only or filename-only rule matchers.
#[must_use]
pub fn is_strong_token(profile: &TokenProfile, ctx: &LintContext) -> bool {
    profile.base == TokenProfileBase::AddAdmin
        || matches!(
            profile.integrity,
            IntegrityLevel::High | IntegrityLevel::System
        )
        || profile.anti_tamper_exempt
        || profile.ui_access
        || adds_enabled_privileged_group(profile, ctx)
        || !granted_high_risk_privileges(profile).is_empty()
}

/// Validates and lints a single [`TokenProfile`].
#[must_use]
pub fn lint_profile(profile: &TokenProfile, ctx: &LintContext) -> Vec<ProfileLintFinding> {
    let mut out = Vec::new();
    let target = if profile.name.trim().is_empty() {
        "<unnamed>"
    } else {
        profile.name.as_str()
    };

    if profile.name.trim().is_empty() {
        push_finding(
            &mut out,
            LintSeverity::Error,
            target,
            ProfileLintCode::EmptyName,
            "token profile name must not be empty",
        );
    }

    if profile.version == 0 {
        push_finding(
            &mut out,
            LintSeverity::Error,
            target,
            ProfileLintCode::InvalidVersion,
            "token profile version must be >= 1",
        );
    }

    let total_groups = profile.total_group_entries();
    if total_groups > MAX_GROUP_ENTRIES {
        push_finding(
            &mut out,
            LintSeverity::Error,
            target,
            ProfileLintCode::TooManyGroupEntries {
                count: total_groups,
                max: MAX_GROUP_ENTRIES,
            },
            format!(
                "token profile has {total_groups} group entries, exceeding maximum of {MAX_GROUP_ENTRIES}"
            ),
        );
    }

    let mut added_keys = BTreeSet::new();
    for entry in &profile.groups_add {
        validate_group_entry(entry, false, target, ctx, &mut out);
        if let Some(key) = canonical_group_key(entry, ctx) {
            added_keys.insert(key);
        }
    }

    for entry in &profile.groups_remove {
        validate_group_entry(entry, true, target, ctx, &mut out);
        if let Some(key) = canonical_group_key(entry, ctx)
            && added_keys.contains(&key)
        {
            push_finding(
                &mut out,
                LintSeverity::Error,
                target,
                ProfileLintCode::ConflictingGroupEntry(entry.target_label()),
                format!(
                    "group `{}` appears in both groups_add and groups_remove",
                    entry.target_label()
                ),
            );
        }
    }

    // Warning: integrity raised to High/System above a non-admin base without justifying groups.
    if profile.base != TokenProfileBase::AddAdmin
        && matches!(
            profile.integrity,
            IntegrityLevel::High | IntegrityLevel::System
        )
        && !adds_enabled_privileged_group(profile, ctx)
    {
        push_finding(
            &mut out,
            LintSeverity::Warning,
            target,
            ProfileLintCode::IntegrityAboveBaseWithoutGroups {
                base: profile.base,
                integrity: profile.integrity,
            },
            format!(
                "integrity `{}` exceeds base `{}` without adding an enabled privileged group",
                profile.integrity, profile.base
            ),
        );
    }

    for privilege in granted_high_risk_privileges(profile) {
        push_finding(
            &mut out,
            LintSeverity::Warning,
            target,
            ProfileLintCode::HighRiskPrivilegeGranted(privilege),
            format!("profile grants high-risk privilege `{privilege}`"),
        );
    }

    if profile.integrity == IntegrityLevel::System {
        push_finding(
            &mut out,
            LintSeverity::Warning,
            target,
            ProfileLintCode::SystemIntegrityEnabled,
            "profile raises mandatory integrity to `system`",
        );
    }

    if profile.ui_access {
        push_finding(
            &mut out,
            LintSeverity::Warning,
            target,
            ProfileLintCode::UiAccessEnabled,
            "profile enables TokenUIAccess (intended for signed assistive-technology tools only)",
        );
    }

    if profile.anti_tamper_exempt {
        push_finding(
            &mut out,
            LintSeverity::Warning,
            target,
            ProfileLintCode::AntiTamperExemptEnabled,
            "profile exempts the process from Palisade anti-tamper protection",
        );
    }

    out
}

/// Validates a full policy's custom token profiles alongside built-ins and rule bindings.
#[must_use]
pub fn lint_policy_profiles(
    custom_profiles: &[TokenProfile],
    rules: &[RuleProfileReference],
    ctx: &LintContext,
) -> Vec<ProfileLintFinding> {
    let mut out = Vec::new();
    let builtins = super::builtins::builtin_profiles();
    let total_profiles = builtins.len() + custom_profiles.len();

    if total_profiles > MAX_PROFILES_PER_POLICY {
        push_finding(
            &mut out,
            LintSeverity::Error,
            "policy",
            ProfileLintCode::TooManyProfiles {
                count: total_profiles,
                max: MAX_PROFILES_PER_POLICY,
            },
            format!(
                "policy defines {total_profiles} profiles (including built-ins), exceeding maximum of {MAX_PROFILES_PER_POLICY}"
            ),
        );
    }

    let mut by_name: BTreeMap<String, TokenProfile> = BTreeMap::new();
    let mut seen_ids: BTreeSet<TokenProfileId> = BTreeSet::new();

    for builtin in builtins {
        seen_ids.insert(builtin.id);
        by_name.insert(builtin.name.clone(), builtin);
    }

    for profile in custom_profiles {
        if is_builtin_name(&profile.name) || is_builtin_id(profile.id) || profile.builtin {
            push_finding(
                &mut out,
                LintSeverity::Error,
                &profile.name,
                ProfileLintCode::BuiltinMutationAttempt(profile.name.clone()),
                format!(
                    "custom profile `{}` cannot override or mutate an immutable built-in profile",
                    profile.name
                ),
            );
        } else {
            if !seen_ids.insert(profile.id) {
                push_finding(
                    &mut out,
                    LintSeverity::Error,
                    &profile.name,
                    ProfileLintCode::DuplicateProfileId(profile.id),
                    format!("duplicate token profile ID `{}`", profile.id),
                );
            }
            if by_name.contains_key(&profile.name) {
                push_finding(
                    &mut out,
                    LintSeverity::Error,
                    &profile.name,
                    ProfileLintCode::DuplicateProfileName(profile.name.clone()),
                    format!("duplicate token profile name `{}`", profile.name),
                );
            } else {
                by_name.insert(profile.name.clone(), profile.clone());
            }
        }

        out.extend(lint_profile(profile, ctx));
    }

    for rule in rules {
        let Some(profile) = by_name.get(&rule.profile_name) else {
            push_finding(
                &mut out,
                LintSeverity::Error,
                &rule.rule_id,
                ProfileLintCode::UnknownProfile(rule.profile_name.clone()),
                format!(
                    "rule references unknown token profile `{}`",
                    rule.profile_name
                ),
            );
            continue;
        };

        let is_support = profile.name == "support" || profile.id == SUPPORT_PROFILE_ID;
        if (is_support || profile.anti_tamper_exempt) && !rule.auth.is_strong() {
            let reason = if is_support {
                "the `support` built-in profile requires MFA or challenge/response".to_owned()
            } else {
                "profiles with `anti_tamper_exempt: true` require MFA or challenge/response"
                    .to_owned()
            };
            push_finding(
                &mut out,
                LintSeverity::Error,
                &rule.rule_id,
                ProfileLintCode::StrongAuthRequired {
                    profile: profile.name.clone(),
                    reason: reason.clone(),
                },
                reason,
            );
        }

        if rule.match_strength.is_weak() && is_strong_token(profile, ctx) {
            push_finding(
                &mut out,
                LintSeverity::Warning,
                &rule.rule_id,
                ProfileLintCode::WeakMatchWithStrongToken {
                    profile: profile.name.clone(),
                    match_strength: rule.match_strength,
                },
                format!(
                    "rule uses weak matcher `{}` with strong token profile `{}`",
                    rule.match_strength.as_str(),
                    profile.name
                ),
            );
        }
    }

    out
}

/// Returns `true` when no finding in `findings` has [`LintSeverity::Error`].
#[must_use]
pub fn is_valid(findings: &[ProfileLintFinding]) -> bool {
    !findings.iter().any(|f| f.severity == LintSeverity::Error)
}

/// Compiles `profile` by resolving every `GroupTarget::DirectoryRef` to its cached
/// literal SID from `ctx.directory_sids`.
///
/// Returns `Err` with the list of unresolved directory references if any fail resolution.
pub fn resolve_directory_refs(
    profile: &TokenProfile,
    ctx: &LintContext,
) -> Result<TokenProfile, Vec<String>> {
    let mut unresolved = Vec::new();
    let mut resolve_list = |entries: &[GroupEntry]| -> Vec<GroupEntry> {
        entries
            .iter()
            .map(|entry| match &entry.target {
                GroupTarget::DirectoryRef(reference) => {
                    match ctx.directory_sids.get(reference.trim()) {
                        Some(sid) if is_valid_sid_syntax(sid) => GroupEntry {
                            target: GroupTarget::Sid(sid.trim().to_owned()),
                            attributes: entry.attributes,
                        },
                        _ => {
                            unresolved.push(reference.clone());
                            entry.clone()
                        }
                    }
                }
                _ => entry.clone(),
            })
            .collect()
    };

    let mut compiled = profile.clone();
    compiled.groups_add = resolve_list(&profile.groups_add);
    compiled.groups_remove = resolve_list(&profile.groups_remove);

    if unresolved.is_empty() {
        Ok(compiled)
    } else {
        Err(unresolved)
    }
}
