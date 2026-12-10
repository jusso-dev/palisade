//! Developer elevation rules, the elevation linter, child-process
//! resolution and time-bounded elevated sessions (#169).
//!
//! This is the slice of the E12 rule model (#151, #154) that the developer
//! templates need: a rule targets an application (publisher + product) or a
//! catalogue, names a token profile from [`ProfileSet`], says what the user
//! must do first, and says what its child processes get. [`lint_rule`]
//! enforces each profile's [`ProfileRequirements`](super::ProfileRequirements);
//! [`ElevatedSession::start`] enforces them again at run time and bounds the
//! session by its `run_duration_limit`.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::builtin_profiles::{MAX_RUN_DURATION_SECS, ProfileSet, TokenProfile, TokenSpec};
use crate::model::{ElevationAuth, Timestamp};
use crate::ops::fold;

/// An application identity as the agent reports it: the verified signer's
/// publisher and the version resource's product name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdentity {
    /// The verified publisher, if signed and verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The product name from the version resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The file name, for display only. Rules never match on it.
    pub file_name: String,
}

impl AppIdentity {
    /// A signed application.
    #[must_use]
    pub fn signed(publisher: &str, product: &str, file_name: &str) -> Self {
        Self {
            publisher: Some(publisher.to_owned()),
            product: Some(product.to_owned()),
            file_name: file_name.to_owned(),
        }
    }

    /// An application without a verified signature.
    #[must_use]
    pub fn unsigned(file_name: &str) -> Self {
        Self {
            publisher: None,
            product: None,
            file_name: file_name.to_owned(),
        }
    }
}

/// Matches an application by publisher and product, the recommended form
/// (ISM-1471). Both compare case-insensitively after trimming, with the
/// policy crate's Unicode folding ([`fold`]: NFC, then the simple upper-case
/// mapping), so `Outil Éditeur` matches `outil éditeur`. An unsigned
/// application, or a blank publisher or product, never matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMatcher {
    /// The verified publisher.
    pub publisher: String,
    /// The product name.
    pub product: String,
}

impl AppMatcher {
    /// A publisher + product matcher.
    #[must_use]
    pub fn new(publisher: &str, product: &str) -> Self {
        Self {
            publisher: publisher.to_owned(),
            product: product.to_owned(),
        }
    }

    /// Whether `app` is this publisher's product.
    #[must_use]
    pub fn matches(&self, app: &AppIdentity) -> bool {
        let eq = |want: &str, have: Option<&String>| {
            have.is_some_and(|h| fold(h.trim(), false) == fold(want.trim(), false))
        };
        !self.publisher.trim().is_empty()
            && !self.product.trim().is_empty()
            && eq(&self.publisher, app.publisher.as_ref())
            && eq(&self.product, app.product.as_ref())
    }
}

/// One application in a catalogue, under a generic family name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueEntry {
    /// The generic family, such as `user_mode_debugger`.
    pub family: String,
    /// The signer mapping.
    pub matcher: AppMatcher,
}

/// A named catalogue of applications, such as the debugger hosts. The
/// built-in catalogues name generic families only; the template pack
/// (#171) or the tenant maps each family to signers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalogue {
    /// The catalogue name.
    pub name: String,
    /// The generic families it covers.
    pub families: Vec<String>,
    /// The signer mappings.
    #[serde(default)]
    pub entries: Vec<CatalogueEntry>,
}

impl Catalogue {
    /// Whether any entry matches `app`.
    #[must_use]
    pub fn matches(&self, app: &AppIdentity) -> bool {
        self.entries.iter().any(|e| e.matcher.matches(app))
    }

    /// Adds a signer mapping for `family`.
    #[must_use]
    pub fn with_entry(mut self, family: &str, matcher: AppMatcher) -> Self {
        self.entries.push(CatalogueEntry {
            family: family.to_owned(),
            matcher,
        });
        self
    }
}

/// Catalogues by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Catalogues {
    by_name: BTreeMap<String, Catalogue>,
}

impl Catalogues {
    /// Adds or replaces a catalogue.
    pub fn insert(&mut self, catalogue: Catalogue) {
        self.by_name.insert(catalogue.name.clone(), catalogue);
    }

    /// The catalogue named `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Catalogue> {
        self.by_name.get(name)
    }

    /// A mutable reference to the catalogue named `name`.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Catalogue> {
        self.by_name.get_mut(name)
    }
}

/// What a rule targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTarget {
    /// One application by publisher and product.
    App(AppMatcher),
    /// Every application in a catalogue.
    Catalogue(String),
}

/// How a rule elevates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationMode {
    /// Runs with the rule's profile every time, without asking.
    Always,
    /// Runs as the user's standard token unless the user asks to elevate.
    OnDemandElevate,
}

/// The fallback for a child process no child rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildFallback {
    /// The child is evaluated against policy on its own, from the user's
    /// standard token. Nothing is inherited.
    Reevaluate,
    /// The child runs with the user's standard token.
    Standard,
}

/// A child rule: children in `catalogue` get `profile`, or the parent's
/// profile when `profile` is `None` (`inherit_matching`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildRule {
    /// The catalogue the child must be in.
    pub catalogue: String,
    /// The profile it gets; `None` inherits the parent's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// What a rule's child processes get (#154).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildPolicy {
    /// Child rules, first match wins.
    #[serde(default)]
    pub rules: Vec<ChildRule>,
    /// What any other child gets.
    pub otherwise: ChildFallback,
}

impl ChildPolicy {
    /// Every child is re-evaluated.
    #[must_use]
    pub const fn reevaluate() -> Self {
        Self {
            rules: Vec::new(),
            otherwise: ChildFallback::Reevaluate,
        }
    }

    /// Children in `catalogues` inherit the parent's profile; others are
    /// re-evaluated.
    #[must_use]
    pub fn inherit_matching(catalogues: &[&str]) -> Self {
        Self {
            rules: catalogues
                .iter()
                .map(|c| ChildRule {
                    catalogue: (*c).to_owned(),
                    profile: None,
                })
                .collect(),
            otherwise: ChildFallback::Reevaluate,
        }
    }
}

/// Exception hook for rules that overlap recommended-blocklist entries:
/// creating the rule also creates a developer exemption (#172) for the
/// catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistExceptionHook {
    /// The catalogue whose entries overlap the blocklist.
    pub catalogue: String,
    /// The recorded reason.
    pub reason: String,
}

/// A developer elevation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevElevationRule {
    /// Stable identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// What the rule applies to.
    pub target: RuleTarget,
    /// How it elevates.
    pub mode: ElevationMode,
    /// The token profile, by name.
    pub token_profile: String,
    /// Add the profile's optional groups (such as the performance-log users
    /// group of `dev_profiler`) to the token. Off by default; the linter
    /// rejects it for a profile without optional groups.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub optional_groups: bool,
    /// What the user must do to confirm.
    #[serde(default)]
    pub auth: ElevationAuth,
    /// The user must give a justification.
    #[serde(default)]
    pub justification_required: bool,
    /// The rule applies only in an audited developer-mode session (#163).
    #[serde(default)]
    pub dev_mode_session_only: bool,
    /// The longest an elevated process may run, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_duration_limit_secs: Option<u64>,
    /// Device groups the device must be in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_groups: Vec<String>,
    /// Block shells and script hosts launched from the elevated process (#154).
    #[serde(default)]
    pub shell_guard: bool,
    /// What child processes get.
    pub children: ChildPolicy,
    /// The blocklist exemption created with the rule, if any (#172).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocklist_exception: Option<BlocklistExceptionHook>,
}

impl DevElevationRule {
    /// Whether this rule applies to `app`.
    #[must_use]
    pub fn matches(&self, app: &AppIdentity, catalogues: &Catalogues) -> bool {
        match &self.target {
            RuleTarget::App(m) => m.matches(app),
            RuleTarget::Catalogue(name) => catalogues.get(name).is_some_and(|c| c.matches(app)),
        }
    }
}

/// How serious a lint finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Worth fixing; publishing is allowed.
    Warning,
    /// Blocks publishing.
    Error,
}

/// What a lint finding is about.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "code", content = "detail")]
pub enum LintCode {
    /// The rule or a child rule names a profile that does not exist.
    UnknownProfile(String),
    /// The rule or a child rule names a catalogue that does not exist.
    UnknownCatalogue(String),
    /// The profile requires MFA and the rule does not ask for it.
    MfaRequired(String),
    /// The profile requires a justification and the rule does not ask for one.
    JustificationRequired(String),
    /// The profile is only allowed in a developer-mode session.
    DevModeSessionRequired(String),
    /// The profile requires a `run_duration_limit`.
    RunDurationLimitRequired(String),
    /// The `run_duration_limit` exceeds what the profile allows.
    RunDurationLimitTooLong(String),
    /// The profile requires the device to be in this group.
    DeviceGroupRequired(String),
    /// An administrator profile that elevates every time without asking.
    AdminWithoutConfirmation(String),
    /// An administrator profile whose children may inherit it, with the
    /// shell guard off.
    ShellGuardOff,
    /// A zero `run_duration_limit`.
    ZeroRunDuration,
    /// A `run_duration_limit` above the 24-hour ceiling
    /// ([`MAX_RUN_DURATION_SECS`]).
    RunDurationAboveCeiling,
    /// The rule selects optional groups and the profile has none.
    NoOptionalGroups(String),
    /// The profile lists the Administrators SID as an added or optional
    /// group; administrator rights come from the profile's base token only.
    AdministratorsGroupInProfile(String),
}

/// One lint finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    /// What it is about.
    #[serde(flatten)]
    pub code: LintCode,
    /// How serious it is.
    pub severity: LintSeverity,
    /// Where: `rule` or `children/<n>`.
    pub at: String,
}

impl fmt::Display for LintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at {}: {:?}", self.severity, self.at, self.code)
    }
}

fn check_profile_requirements(
    rule: &DevElevationRule,
    profile: &TokenProfile,
    at: &str,
    out: &mut Vec<LintFinding>,
) {
    let req = &profile.requirements;
    let name = profile.name.clone();
    let mut err = |code| {
        out.push(LintFinding {
            code,
            severity: LintSeverity::Error,
            at: at.to_owned(),
        });
    };
    if req.mfa && rule.auth != ElevationAuth::Mfa {
        err(LintCode::MfaRequired(name.clone()));
    }
    if req.justification && !rule.justification_required {
        err(LintCode::JustificationRequired(name.clone()));
    }
    if req.dev_mode_session && !rule.dev_mode_session_only {
        err(LintCode::DevModeSessionRequired(name.clone()));
    }
    match rule.run_duration_limit_secs {
        None if req.run_duration_limit => err(LintCode::RunDurationLimitRequired(name.clone())),
        Some(limit) if req.max_run_duration_secs.is_some_and(|max| limit > max) => {
            err(LintCode::RunDurationLimitTooLong(name.clone()));
        }
        _ => {}
    }
    for group in &req.device_groups {
        if !rule
            .device_groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(group))
        {
            err(LintCode::DeviceGroupRequired(group.clone()));
        }
    }
}

/// Lints one rule against `profiles` and `catalogues`. Errors block
/// publishing ([`is_publishable`]).
#[must_use]
pub fn lint_rule(
    rule: &DevElevationRule,
    profiles: &ProfileSet,
    catalogues: &Catalogues,
) -> Vec<LintFinding> {
    let mut out = Vec::new();
    let error = |code, at: &str| LintFinding {
        code,
        severity: LintSeverity::Error,
        at: at.to_owned(),
    };

    if let RuleTarget::Catalogue(name) = &rule.target
        && catalogues.get(name).is_none()
    {
        out.push(error(LintCode::UnknownCatalogue(name.clone()), "rule"));
    }
    match rule.run_duration_limit_secs {
        Some(0) => out.push(error(LintCode::ZeroRunDuration, "rule")),
        Some(limit) if limit > MAX_RUN_DURATION_SECS => {
            out.push(error(LintCode::RunDurationAboveCeiling, "rule"));
        }
        _ => {}
    }

    let parent = profiles.get(&rule.token_profile);
    match parent {
        None => out.push(error(
            LintCode::UnknownProfile(rule.token_profile.clone()),
            "rule",
        )),
        Some(profile) => {
            check_profile_requirements(rule, profile, "rule", &mut out);
            if profile.lists_administrators_group() {
                out.push(error(
                    LintCode::AdministratorsGroupInProfile(profile.name.clone()),
                    "rule",
                ));
            }
            if rule.optional_groups && profile.optional_groups.is_empty() {
                out.push(error(
                    LintCode::NoOptionalGroups(profile.name.clone()),
                    "rule",
                ));
            }
            if profile.is_admin()
                && rule.mode == ElevationMode::Always
                && rule.auth == ElevationAuth::None
            {
                out.push(LintFinding {
                    code: LintCode::AdminWithoutConfirmation(profile.name.clone()),
                    severity: LintSeverity::Warning,
                    at: "rule".to_owned(),
                });
            }
        }
    }

    let mut admin_child = false;
    for (i, child) in rule.children.rules.iter().enumerate() {
        let at = format!("children/{i}");
        if catalogues.get(&child.catalogue).is_none() {
            out.push(error(
                LintCode::UnknownCatalogue(child.catalogue.clone()),
                &at,
            ));
        }
        let child_profile = match &child.profile {
            None => parent,
            Some(name) => {
                let p = profiles.get(name);
                if p.is_none() {
                    out.push(error(LintCode::UnknownProfile(name.clone()), &at));
                }
                p
            }
        };
        if let Some(p) = child_profile {
            // A child profile cannot get round the parent rule's gates:
            // the rule's own confirmation is all the user did.
            check_profile_requirements(rule, p, &at, &mut out);
            admin_child |= p.is_admin();
            if child.profile.is_some() && p.lists_administrators_group() {
                out.push(error(
                    LintCode::AdministratorsGroupInProfile(p.name.clone()),
                    &at,
                ));
            }
        }
    }
    if admin_child && !rule.shell_guard {
        out.push(LintFinding {
            code: LintCode::ShellGuardOff,
            severity: LintSeverity::Warning,
            at: "rule".to_owned(),
        });
    }
    out
}

/// Whether no finding is an error.
#[must_use]
pub fn is_publishable(findings: &[LintFinding]) -> bool {
    findings.iter().all(|f| f.severity != LintSeverity::Error)
}

/// What the user and device offered when starting an elevated session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantContext {
    /// The user passed a multi-factor challenge.
    pub mfa_passed: bool,
    /// The user re-authenticated (MFA also counts).
    pub reauthenticated: bool,
    /// The justification given.
    pub justification: Option<String>,
    /// The session is an audited developer-mode session (#163).
    pub dev_mode_session: bool,
    /// The device's groups.
    pub device_groups: Vec<String>,
}

/// Why an elevated session could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The rule fails the linter.
    Lint(Vec<LintFinding>),
    /// The application is not the rule's target.
    NotTarget,
    /// The rule asks for MFA and the user did not pass it.
    MfaNotPassed,
    /// The rule asks for re-authentication and the user did not.
    ReauthNotPassed,
    /// The rule asks for a justification and none was given.
    MissingJustification,
    /// The rule applies only in a developer-mode session.
    NotDevModeSession,
    /// The device is not in this required group.
    DeviceNotInGroup(String),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lint(findings) => {
                write!(f, "the rule fails the linter ({} findings)", findings.len())
            }
            Self::NotTarget => f.write_str("the application is not the rule's target"),
            Self::MfaNotPassed => f.write_str("multi-factor authentication is required"),
            Self::ReauthNotPassed => f.write_str("re-authentication is required"),
            Self::MissingJustification => f.write_str("a justification is required"),
            Self::NotDevModeSession => f.write_str("only allowed in a developer-mode session"),
            Self::DeviceNotInGroup(g) => write!(f, "the device is not in group `{g}`"),
        }
    }
}

impl std::error::Error for StartError {}

/// What a child process of an elevated or rule-governed process gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChildDecision {
    /// Runs with this profile.
    Profile {
        /// The profile.
        profile: TokenProfile,
        /// The token includes the profile's optional groups: an inheriting
        /// child keeps the parent rule's selection; a named child profile
        /// never gets them.
        optional_groups: bool,
    },
    /// Runs with the user's standard token.
    Standard,
    /// Evaluated against policy on its own, from the standard token.
    Reevaluate,
    /// The parent's session is over: the child gets the standard token.
    SessionExpired,
}

impl ChildDecision {
    /// The token the child starts with. Re-evaluation starts from the
    /// user's standard token; policy may then elevate it under its own rule.
    #[must_use]
    pub fn token(&self) -> TokenSpec {
        match self {
            Self::Profile {
                profile,
                optional_groups,
            } => profile.build(*optional_groups),
            Self::Standard | Self::Reevaluate | Self::SessionExpired => TokenSpec::standard(),
        }
    }
}

/// A process running under a rule, bounded by the rule's
/// `run_duration_limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevatedSession {
    /// The rule.
    pub rule: DevElevationRule,
    /// The profile it runs with.
    pub profile: TokenProfile,
    /// When it started.
    pub started_at: Timestamp,
    /// When it must end, if bounded.
    pub ends_at: Option<Timestamp>,
    /// The justification given.
    pub justification: Option<String>,
    /// The profile of each child rule, in rule order, resolved and checked
    /// against the grant at start. `None` inherits [`Self::profile`].
    /// Child decisions use these, never a later profile set.
    child_profiles: Vec<Option<TokenProfile>>,
}

impl ElevatedSession {
    /// Starts `app` under `rule`, checking the linter and then every gate
    /// against what the user offered (`grant`).
    ///
    /// # Errors
    ///
    /// [`StartError`] for the first gate that fails.
    pub fn start(
        rule: &DevElevationRule,
        app: &AppIdentity,
        profiles: &ProfileSet,
        catalogues: &Catalogues,
        grant: &GrantContext,
        now: Timestamp,
    ) -> Result<Self, StartError> {
        let findings = lint_rule(rule, profiles, catalogues);
        if !is_publishable(&findings) {
            return Err(StartError::Lint(findings));
        }
        let Some(profile) = profiles.get(&rule.token_profile) else {
            return Err(StartError::Lint(findings));
        };
        if !rule.matches(app, catalogues) {
            return Err(StartError::NotTarget);
        }
        match rule.auth {
            ElevationAuth::Mfa if !grant.mfa_passed => return Err(StartError::MfaNotPassed),
            ElevationAuth::Reauth if !(grant.reauthenticated || grant.mfa_passed) => {
                return Err(StartError::ReauthNotPassed);
            }
            _ => {}
        }
        let justification = grant
            .justification
            .as_deref()
            .map(str::trim)
            .filter(|j| !j.is_empty())
            .map(str::to_owned);
        if rule.justification_required && justification.is_none() {
            return Err(StartError::MissingJustification);
        }
        if rule.dev_mode_session_only && !grant.dev_mode_session {
            return Err(StartError::NotDevModeSession);
        }
        for group in &rule.device_groups {
            if !grant
                .device_groups
                .iter()
                .any(|g| g.eq_ignore_ascii_case(group))
            {
                return Err(StartError::DeviceNotInGroup(group.clone()));
            }
        }
        // The linter rejected unknown child profiles, so each resolves.
        let mut child_profiles = Vec::with_capacity(rule.children.rules.len());
        for child in &rule.children.rules {
            child_profiles.push(match &child.profile {
                None => None,
                Some(name) => Some(
                    profiles
                        .get(name)
                        .cloned()
                        .ok_or_else(|| StartError::Lint(findings.clone()))?,
                ),
            });
        }
        let ends_at = rule.run_duration_limit_secs.map(|secs| {
            let secs = i64::try_from(secs).unwrap_or(i64::MAX);
            Timestamp(now.0.saturating_add(secs))
        });
        Ok(Self {
            rule: rule.clone(),
            profile: profile.clone(),
            started_at: now,
            ends_at,
            justification,
            child_profiles,
        })
    }

    /// Whether the session may still run at `now`. Past `ends_at` the
    /// broker terminates the process.
    #[must_use]
    pub fn is_active(&self, now: Timestamp) -> bool {
        self.ends_at.is_none_or(|end| now.0 < end.0)
    }

    /// The token of the session's process, with the profile's optional
    /// groups when the rule selects them.
    #[must_use]
    pub fn token(&self) -> TokenSpec {
        self.profile.build(self.rule.optional_groups)
    }

    /// What a child process `child` gets at `now`. Child profiles are the
    /// ones resolved and checked against the grant when the session started.
    #[must_use]
    pub fn child(
        &self,
        child: &AppIdentity,
        catalogues: &Catalogues,
        now: Timestamp,
    ) -> ChildDecision {
        if !self.is_active(now) {
            return ChildDecision::SessionExpired;
        }
        for (rule, bound) in self.rule.children.rules.iter().zip(&self.child_profiles) {
            if catalogues
                .get(&rule.catalogue)
                .is_some_and(|c| c.matches(child))
            {
                return match bound {
                    None => ChildDecision::Profile {
                        profile: self.profile.clone(),
                        optional_groups: self.rule.optional_groups,
                    },
                    Some(profile) => ChildDecision::Profile {
                        profile: profile.clone(),
                        optional_groups: false,
                    },
                };
            }
        }
        match self.rule.children.otherwise {
            ChildFallback::Reevaluate => ChildDecision::Reevaluate,
            ChildFallback::Standard => ChildDecision::Standard,
        }
    }
}
