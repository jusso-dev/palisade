//! Pre-elevation risk checks and sandboxed decision hooks (#157).
//!
//! Before minting an elevated access token, Palisade runs an ordered chain of
//! pure [`RiskCheck`]s that can pass, downgrade, escalate, or deny an elevation
//! that policy would otherwise grant, followed by an optional sandboxed
//! decision hook with strict timeout, fail-closed fallback, and `max_outcome`
//! clamping.
//!
//! - [`checks`]: the [`RiskCheck`] trait, all 12 configurable checks from #157,
//!   and [`evaluate_chain`].
//! - [`local_rep`]: offline 0–10 local reputation scoring and bands.
//! - [`hook`]: decision hook descriptors, JSON input/output schema, allowlisted
//!   `http_get` host checks, and `max_outcome` clamping.
//! - [`lint`]: strict restrictiveness linter ensuring checks and hooks can
//!   never widen a rule.

#![forbid(unsafe_code)]

pub mod checks;
pub mod hook;
pub mod lint;
pub mod local_rep;

#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use checks::{
    ChainOutcome, DEFAULT_CVSS_THRESHOLD, DEFAULT_DETECTION_LOOKBACK_DAYS,
    DEFAULT_OS_SHELLS_AND_LOLBINS, DEFAULT_RATE_LIMIT_PER_HOUR, DEFAULT_REPUTATION_MIN_SCORE,
    DenyOsShellsCheck, DeviceRiskLevelCheck, LocalReputationScoreCheck, ProvenanceCheck,
    RateLimitCheck, RecentDetectionsCheck, ReputationCheck, RevocationMode,
    RevocationNetworkFailure, RiskCheck, RiskCheckConfig, SignatureRequiredCheck,
    TimeAndNetworkCheck, TimeWindow, UserRiskCheck, UserWritableLocationCheck,
    VulnerabilityContextCheck, evaluate_chain, normalized_basename,
};
pub use hook::{
    ClampedHookOutput, DEFAULT_HOOK_TIMEOUT_MS, DEFAULT_HTTP_MAX_RESPONSE_BYTES,
    DecisionHookConfig, HookDeviceInfo, HookEvent, HookExecutionStatus, HookHostCapabilities,
    HookInput, HookOutcome, HookOutput, HookProcessNode, HookRuleInfo, HookRuntimeDescriptor,
    HookRuntimeKind, HookTargetFile, HookUserInfo, HostCheckError, HttpGetPolicy,
    MAX_HOOK_TIMEOUT_MS, PowerShellHookPolicy, PowerShellRunAs, SealedHookSettings,
    SettingsSealScheme, WasmHookPolicy, check_http_host_allowed, clamp_hook_output,
    effective_max_outcome,
};
pub use lint::{
    RiskLintCode, RiskLintFinding, RiskLintSeverity, has_lint_errors, lint_elevation_risk_rule,
};
pub use local_rep::{
    InstallerTrust, LocalReputationBand, LocalReputationScore, LocalReputationSignals,
    LocalSignatureSignal, LocalSourceKind, OsReputationVerdict,
};

/// Base or effective action on an elevation rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action", content = "target")]
pub enum ElevationAction {
    /// Grant full administrator elevation.
    #[default]
    Elevate,
    /// Grant elevation using a named reduced / custom access token profile.
    CustomToken(String),
    /// Launch from a protected, non-user-writable copy (#154).
    LaunchFromProtectedCopy,
    /// Prompt the user for a business justification before elevating.
    PromptJustification,
    /// Require multi-factor authentication before elevating.
    PromptMfa,
    /// Require both justification and multi-factor authentication.
    PromptJustificationAndMfa,
    /// Escalate to an approval request in the approver queue.
    RequestApproval,
    /// Drop administrator rights and run with a standard user token.
    DropAdmin,
    /// Run passively without elevating.
    Passive,
    /// Deny elevation outright.
    Deny,
}

impl ElevationAction {
    /// Numeric restrictiveness rank (higher = strictly more restrictive).
    #[must_use]
    pub const fn restrictiveness_rank(&self) -> u8 {
        match self {
            Self::Elevate => 10,
            Self::CustomToken(_) => 20,
            Self::LaunchFromProtectedCopy => 25,
            Self::PromptJustification => 30,
            Self::PromptMfa => 40,
            Self::PromptJustificationAndMfa => 50,
            Self::RequestApproval => 60,
            Self::DropAdmin | Self::Passive => 70,
            Self::Deny => 100,
        }
    }
}

impl fmt::Display for ElevationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elevate => f.write_str("elevate"),
            Self::CustomToken(name) => write!(f, "custom_token({name})"),
            Self::LaunchFromProtectedCopy => f.write_str("launch_from_protected_copy"),
            Self::PromptJustification => f.write_str("prompt_justification"),
            Self::PromptMfa => f.write_str("prompt_mfa"),
            Self::PromptJustificationAndMfa => f.write_str("prompt_justification_and_mfa"),
            Self::RequestApproval => f.write_str("request_approval"),
            Self::DropAdmin => f.write_str("drop_admin"),
            Self::Passive => f.write_str("passive"),
            Self::Deny => f.write_str("deny"),
        }
    }
}

/// Target for a `downgrade` risk-check verdict.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "target", content = "name")]
pub enum DowngradeTarget {
    /// Copy the target into a protected, non-user-writable directory before launch (#154).
    LaunchFromProtectedCopy,
    /// Substitute a named reduced custom access token profile.
    CustomToken(String),
    /// Downgrade to requiring user justification.
    Justification,
    /// Drop administrator rights and run as a standard user.
    DropAdmin,
    /// Run passively without elevation.
    Passive,
}

impl DowngradeTarget {
    /// Converts this downgrade target into its corresponding [`ElevationAction`].
    #[must_use]
    pub fn to_action(&self) -> ElevationAction {
        match self {
            Self::LaunchFromProtectedCopy => ElevationAction::LaunchFromProtectedCopy,
            Self::CustomToken(name) => ElevationAction::CustomToken(name.clone()),
            Self::Justification => ElevationAction::PromptJustification,
            Self::DropAdmin => ElevationAction::DropAdmin,
            Self::Passive => ElevationAction::Passive,
        }
    }
}

/// Target for an `escalate` risk-check verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalateTarget {
    /// Require user justification.
    Justification,
    /// Require multi-factor authentication.
    Mfa,
    /// Require both justification and multi-factor authentication.
    JustificationAndMfa,
    /// Require approver review via an approval request.
    Request,
}

impl EscalateTarget {
    /// Converts this escalate target into its corresponding [`ElevationAction`].
    #[must_use]
    pub const fn to_action(self) -> ElevationAction {
        match self {
            Self::Justification => ElevationAction::PromptJustification,
            Self::Mfa => ElevationAction::PromptMfa,
            Self::JustificationAndMfa => ElevationAction::PromptJustificationAndMfa,
            Self::Request => ElevationAction::RequestApproval,
        }
    }
}

/// Verdict returned by an individual [`RiskCheck`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "verdict", content = "target")]
pub enum RiskVerdict {
    /// Check passed without restricting elevation.
    #[default]
    Pass,
    /// Downgrade elevation to a reduced token or safer launch mode.
    Downgrade(DowngradeTarget),
    /// Escalate elevation to require additional verification or approval.
    Escalate(EscalateTarget),
    /// Deny elevation outright.
    Deny,
}

impl RiskVerdict {
    /// Maps a restricting verdict to its [`ElevationAction`], or `None` for [`Self::Pass`].
    #[must_use]
    pub fn to_action(&self) -> Option<ElevationAction> {
        match self {
            Self::Pass => None,
            Self::Downgrade(t) => Some(t.to_action()),
            Self::Escalate(t) => Some(t.to_action()),
            Self::Deny => Some(ElevationAction::Deny),
        }
    }

    /// Numeric restrictiveness rank (`0` for `Pass`).
    #[must_use]
    pub fn restrictiveness_rank(&self) -> u8 {
        self.to_action()
            .map_or(0, |action| action.restrictiveness_rank())
    }
}

/// One entry in `risk_results[]` recorded in the decision trace and event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskCheckResult {
    /// Stable check identifier (e.g. `"deny_os_shells"`).
    pub check_id: String,
    /// Verdict produced by the check.
    pub verdict: RiskVerdict,
    /// Human-readable evidence summary naming the check and finding.
    pub evidence: String,
    /// Non-authoritative key-value annotations for approvers and telemetry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// `true` when active JIT elevation grants must be revoked immediately (#158).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub revoke_active_jit: bool,
    /// `true` when auto-approval must be disabled (e.g. CVSS >= 7.0).
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub disable_auto_approval: bool,
    /// `true` when the approval queue should display a red warning indicator.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub approver_warning: bool,
}

impl RiskCheckResult {
    /// Constructs a result with the given check ID, verdict and evidence summary.
    #[must_use]
    pub fn new(
        check_id: impl Into<String>,
        verdict: RiskVerdict,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            check_id: check_id.into(),
            verdict,
            evidence: evidence.into(),
            annotations: BTreeMap::new(),
            revoke_active_jit: false,
            disable_auto_approval: false,
            approver_warning: false,
        }
    }

    /// Shorthand for a passing [`RiskCheckResult`].
    #[must_use]
    pub fn pass(check_id: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self::new(check_id, RiskVerdict::Pass, evidence)
    }
}

/// Origin of the elevation request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationSource {
    /// Policy auto-elevates the application without an explicit user request.
    Automatic,
    /// User explicitly invoked on-demand elevation (e.g. UAC / context menu).
    #[default]
    OnDemand,
    /// User submitted an approval request.
    Request,
    /// User elevated through the self-service catalogue.
    SelfService,
}

impl fmt::Display for ElevationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Automatic => "automatic",
            Self::OnDemand => "on_demand",
            Self::Request => "request",
            Self::SelfService => "self_service",
        };
        f.write_str(s)
    }
}

/// Authenticode / code-signature status of the target binary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// Binary carries no digital signature.
    #[default]
    Unsigned,
    /// Binary has a valid embedded Authenticode signature.
    ValidEmbedded,
    /// Binary is validly signed via an OS security catalog.
    ValidCatalog,
    /// Signature is corrupt, tampered, or untrusted.
    Invalid,
    /// Signer certificate is known to be revoked.
    Revoked,
}

/// Result of checking certificate revocation status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationCheckState {
    /// Revocation was not checked.
    #[default]
    NotChecked,
    /// Signer certificate is not revoked.
    Good,
    /// Signer certificate is revoked.
    Revoked,
    /// Revocation lookup failed due to a network or timeout error.
    NetworkFailure,
    /// Cached revocation check had no valid cached entry.
    CacheMiss,
}

/// Signature facts supplied to [`SignatureRequiredCheck`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// Overall signature status.
    #[serde(default)]
    pub status: SignatureStatus,
    /// Whether the certificate chain validates to a trusted root.
    #[serde(default)]
    pub chain_valid: bool,
    /// Outcome of revocation checking.
    #[serde(default)]
    pub revocation: RevocationCheckState,
    /// Verified publisher name, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

/// Windows Mark-of-the-Web URL zone classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotwZone {
    /// Local machine (Zone 0).
    LocalMachine,
    /// Local intranet (Zone 1).
    Intranet,
    /// Trusted sites (Zone 2).
    TrustedSites,
    /// Internet (Zone 3).
    Internet,
    /// Restricted sites (Zone 4).
    Restricted,
}

/// Palisade file origin provenance tag (E09).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginTag {
    /// Local fixed volume.
    Local,
    /// Downloaded from the internet.
    Internet,
    /// Located on or copied from removable media.
    Removable,
    /// Located on or copied from a network share.
    NetworkShare,
}

/// SOC/server-driven risk state of an endpoint device.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRiskLevel {
    /// Normal baseline risk.
    #[default]
    Low,
    /// Elevated risk: MFA required for any elevation by default.
    Medium,
    /// High risk: all elevation denied and active JIT grants revoked.
    High,
}

/// User risk level derived from IdP risk claims or server-side flags.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UserRiskLevel {
    /// Normal user risk.
    #[default]
    Low,
    /// Medium user risk (default: require MFA).
    Medium,
    /// High user risk (default: deny elevation).
    High,
}

/// Source of a recent security detection on the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionSource {
    /// Local antimalware / security-centre status.
    LocalAntimalware,
    /// Server detection feed / EDR alert.
    ServerDetectionFeed,
}

/// One recent antimalware or EDR detection record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRecord {
    /// Source of the detection.
    pub source: DetectionSource,
    /// Age of the detection in whole days (`0` = today).
    pub age_days: u32,
    /// Short summary of the detection.
    pub summary: String,
}

/// Validated CVSS base score in `0.0..=10.0` stored internally as tenths (`0..=100`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CvssScore(u8);

impl CvssScore {
    /// Standard high-severity CVSS threshold (`7.0`).
    pub const SEVEN_POINT_ZERO: Self = Self(70);

    /// Constructs a [`CvssScore`] from tenths (`0..=100`).
    #[must_use]
    pub const fn from_tenths(tenths: u8) -> Option<Self> {
        if tenths <= 100 {
            Some(Self(tenths))
        } else {
            None
        }
    }

    /// Constructs a [`CvssScore`] from a floating-point value in `0.0..=10.0`.
    #[must_use]
    pub fn from_f64(score: f64) -> Option<Self> {
        if !score.is_finite() || !(0.0..=10.0).contains(&score) {
            return None;
        }
        let formatted = format!("{score:.1}");
        let (whole, frac) = formatted.split_once('.')?;
        let whole_n: u8 = whole.parse().ok()?;
        let frac_n: u8 = frac.parse().ok()?;
        let tenths = whole_n.checked_mul(10)?.checked_add(frac_n)?;
        Self::from_tenths(tenths)
    }

    /// Returns the score in tenths (`0..=100`).
    #[must_use]
    pub const fn as_tenths(self) -> u8 {
        self.0
    }
}

impl fmt::Display for CvssScore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.0 / 10, self.0 % 10)
    }
}

impl Serialize for CvssScore {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(f64::from(self.0) / 10.0)
    }
}

impl<'de> Deserialize<'de> for CvssScore {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(deserializer)?;
        Self::from_f64(value).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "CVSS score {value} must be finite and in 0.0..=10.0"
            ))
        })
    }
}

/// Vulnerability lookup result for the target product and version (E16).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityInfo {
    /// Highest known CVSS score for this product+version.
    pub max_cvss: CvssScore,
    /// Associated CVE identifiers, if any.
    #[serde(default)]
    pub cve_ids: Vec<String>,
}

/// Day of the week in UTC for pure schedule checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

/// Trusted UTC time snapshot supplied by the agent clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationTimeUtc {
    /// Current UTC day of week.
    pub weekday: Weekday,
    /// Minutes elapsed since UTC midnight (`0..=1439`).
    pub minute_of_day_utc: u16,
}

/// Network location facts supplied by the agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkStatus {
    /// `true` when connected to a verified corporate network or VPN.
    #[serde(default)]
    pub is_corporate: bool,
    /// Optional network zone name (e.g. `"corp-lan"`, `"branch-wifi"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
}

/// Pure facts context evaluated by the pre-elevation risk-check chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationContext {
    /// Source of the elevation request.
    #[serde(default)]
    pub source: ElevationSource,
    /// Normalised target file path.
    #[serde(default)]
    pub target_path: String,
    /// Target file basename (falls back to basename of `target_path` if empty).
    #[serde(default)]
    pub target_file_name: String,
    /// Target Authenticode signature facts.
    #[serde(default)]
    pub signature: SignatureInfo,
    /// Mark-of-the-Web zone, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motw_zone: Option<MotwZone>,
    /// Palisade origin tag (E09), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_tag: Option<OriginTag>,
    /// `true` if the target binary itself lives in a user-writable folder.
    #[serde(default)]
    pub target_user_writable: bool,
    /// Loaded side-by-side files (DLLs, configs) in user-writable locations.
    #[serde(default)]
    pub writable_side_by_side_files: Vec<String>,
    /// Current SOC/server-driven device risk level.
    #[serde(default)]
    pub device_risk: DeviceRiskLevel,
    /// Recent antimalware / EDR detections reported on the device.
    #[serde(default)]
    pub recent_detections: Vec<DetectionRecord>,
    /// `true` if local antimalware / security-centre status is unhealthy.
    #[serde(default)]
    pub antimalware_unhealthy: bool,
    /// Optional vulnerability context from an E16 provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerability: Option<VulnerabilityInfo>,
    /// Optional pluggable file-reputation score (`0..=100`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reputation_score: Option<u8>,
    /// Offline local reputation signals.
    #[serde(default)]
    pub local_reputation: LocalReputationSignals,
    /// IdP risk claim from the MFA step.
    #[serde(default)]
    pub idp_user_risk: UserRiskLevel,
    /// Server-side user risk flag.
    #[serde(default)]
    pub server_user_risk: UserRiskLevel,
    /// Number of elevations already performed by this user in the past hour.
    #[serde(default)]
    pub user_elevations_last_hour: u32,
    /// Trusted UTC time snapshot (`None` if clock is untrusted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<EvaluationTimeUtc>,
    /// Current network status.
    #[serde(default)]
    pub network: NetworkStatus,
}

impl ElevationContext {
    /// Returns the more severe of `idp_user_risk` and `server_user_risk`.
    #[must_use]
    pub fn effective_user_risk(&self) -> UserRiskLevel {
        if self.idp_user_risk >= self.server_user_risk {
            self.idp_user_risk
        } else {
            self.server_user_risk
        }
    }
}

/// Complete risk-check and decision-hook policy attached to an elevation rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElevationRiskRule {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Human-readable rule name.
    pub rule_name: String,
    /// Source of elevation requests matched by this rule.
    #[serde(default)]
    pub source: ElevationSource,
    /// Base action granted by the rule before risk checks narrow it.
    #[serde(default)]
    pub base_action: ElevationAction,
    /// Ordered risk checks evaluated before elevation.
    #[serde(default)]
    pub risk_checks: Vec<RiskCheckConfig>,
    /// Optional sandboxed decision hook evaluated after risk checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_hook: Option<DecisionHookConfig>,
}

impl ElevationRiskRule {
    /// Evaluates this rule's risk-check chain against `ctx`.
    #[must_use]
    pub fn evaluate_risk_checks(&self, ctx: &ElevationContext) -> ChainOutcome {
        evaluate_chain(&self.base_action, &self.risk_checks, ctx)
    }
}
