//! Ordered pre-elevation risk checks (#157).
//!
//! Each check implements [`RiskCheck`] and evaluates a pure
//! [`ElevationContext`] into a [`RiskCheckResult`] whose verdict is one of
//! `Pass | Downgrade(target) | Escalate(target) | Deny`.
//!
//! All 12 checks from #157 are provided:
//! 1. `deny_os_shells`
//! 2. `signature_required`
//! 3. `provenance`
//! 4. `user_writable_location`
//! 5. `device_risk_level`
//! 6. `recent_detections`
//! 7. `vulnerability_context`
//! 8. `reputation`
//! 9. `local_reputation_score`
//! 10. `user_risk`
//! 11. `rate_limit`
//! 12. `time_and_network`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::local_rep::{LocalReputationBand, LocalReputationScore};
use super::{
    CvssScore, DeviceRiskLevel, DowngradeTarget, ElevationAction, ElevationContext,
    ElevationSource, EscalateTarget, MotwZone, OriginTag, RevocationCheckState, RiskCheckResult,
    RiskVerdict, SignatureStatus, UserRiskLevel, Weekday,
};

/// Default built-in list of OS shells, admin consoles and living-off-the-land
/// binaries denied by [`DenyOsShellsCheck`].
pub const DEFAULT_OS_SHELLS_AND_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "regedit.exe",
    "reg.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "msiexec.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "services.msc",
    "mmc.exe",
    "taskmgr.exe",
    "compmgmt.msc",
    "diskmgmt.msc",
    "gpedit.msc",
    "secpol.msc",
    "net.exe",
    "net1.exe",
    "sc.exe",
    "schtasks.exe",
    "bash.exe",
    "wsl.exe",
    "sh",
    "bash",
    "zsh",
];

/// Default detection lookback window in days (`recent_detections`).
pub const DEFAULT_DETECTION_LOOKBACK_DAYS: u32 = 7;
/// Default CVSS threshold (`7.0`, stored as `70` tenths) for `vulnerability_context`.
pub const DEFAULT_CVSS_THRESHOLD: CvssScore = CvssScore::SEVEN_POINT_ZERO;
/// Default minimum file reputation score (`0..=100`) for `reputation`.
pub const DEFAULT_REPUTATION_MIN_SCORE: u8 = 50;
/// Default maximum elevations per user per hour for `rate_limit`.
pub const DEFAULT_RATE_LIMIT_PER_HOUR: u32 = 30;

/// Pure pre-elevation risk check trait (#157).
pub trait RiskCheck: Send + Sync {
    /// Stable identifier for this check (recorded in `risk_results[]`).
    fn id(&self) -> &'static str;

    /// Evaluates the check and returns its verdict.
    fn evaluate(&self, ctx: &ElevationContext) -> RiskVerdict {
        self.evaluate_detailed(ctx).verdict
    }

    /// Evaluates the check and returns the full [`RiskCheckResult`] with
    /// evidence summary and metadata flags.
    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult;
}

/// Extracts the lowercased file basename from a Windows or POSIX path.
#[must_use]
pub fn normalized_basename(path_or_name: &str) -> String {
    path_or_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path_or_name)
        .trim()
        .to_ascii_lowercase()
}

// ---------------------------------------------------------------------------
// 1. deny_os_shells
// ---------------------------------------------------------------------------

/// Denies (or escalates) elevation of OS shells, admin consoles and LOLBins.
///
/// Enabled by default for `on_demand`, `request` and `self_service` sources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenyOsShellsCheck {
    /// Elevation sources for which this check is active.
    #[serde(default = "default_shell_check_sources")]
    pub enabled_for_sources: Vec<ElevationSource>,
    /// Additional binary names beyond [`DEFAULT_OS_SHELLS_AND_LOLBINS`].
    #[serde(default)]
    pub extra_targets: Vec<String>,
    /// Verdict applied on match (default `deny`; may be `escalate: request`).
    #[serde(default = "default_deny")]
    pub outcome: RiskVerdict,
}

impl Default for DenyOsShellsCheck {
    fn default() -> Self {
        Self {
            enabled_for_sources: default_shell_check_sources(),
            extra_targets: Vec::new(),
            outcome: RiskVerdict::Deny,
        }
    }
}

fn default_shell_check_sources() -> Vec<ElevationSource> {
    vec![
        ElevationSource::OnDemand,
        ElevationSource::Request,
        ElevationSource::SelfService,
    ]
}

const fn default_deny() -> RiskVerdict {
    RiskVerdict::Deny
}

const fn default_true() -> bool {
    true
}

impl RiskCheck for DenyOsShellsCheck {
    fn id(&self) -> &'static str {
        "deny_os_shells"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        if !self.enabled_for_sources.contains(&ctx.source) {
            return RiskCheckResult::pass(
                self.id(),
                format!(
                    "deny_os_shells: skipped for elevation source '{}'",
                    ctx.source
                ),
            );
        }

        let target_name = if ctx.target_file_name.is_empty() {
            normalized_basename(&ctx.target_path)
        } else {
            normalized_basename(&ctx.target_file_name)
        };

        let matched = DEFAULT_OS_SHELLS_AND_LOLBINS.contains(&target_name.as_str())
            || self
                .extra_targets
                .iter()
                .any(|extra| normalized_basename(extra) == target_name);

        if matched {
            let mut result = RiskCheckResult::new(
                self.id(),
                self.outcome.clone(),
                format!(
                    "deny_os_shells: elevation of OS shell or admin binary '{target_name}' is blocked by policy"
                ),
            );
            result
                .annotations
                .insert("matched_binary".to_owned(), target_name);
            result
        } else {
            RiskCheckResult::pass(
                self.id(),
                format!("deny_os_shells: '{target_name}' is not an OS shell or LOLBin"),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 2. signature_required
// ---------------------------------------------------------------------------

/// Revocation checking mode for [`SignatureRequiredCheck`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationMode {
    /// Do not check certificate revocation.
    Off,
    /// Check cached CRL/OCSP state only.
    #[default]
    Cached,
    /// Perform online CRL/OCSP revocation check.
    Online,
}

/// Behaviour when an online/cached revocation lookup fails due to network error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationNetworkFailure {
    /// Allow execution with an annotation when revocation lookup cannot reach the network.
    FailOpen,
    /// Deny or escalate when revocation status cannot be verified (default for elevation).
    #[default]
    FailClosed,
}

/// Requires a valid Authenticode signature, chain, catalog handling and revocation check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureRequiredCheck {
    /// Require a verified certificate chain to a trusted root (default `true`).
    #[serde(default = "default_true")]
    pub require_valid_chain: bool,
    /// Accept catalog-signed binaries in addition to embedded signatures (default `true`).
    #[serde(default = "default_true")]
    pub allow_catalog_signed: bool,
    /// Revocation verification mode (default `cached`).
    #[serde(default)]
    pub check_revocation: RevocationMode,
    /// Behaviour on revocation network/cache failure (default `fail_closed`).
    #[serde(default)]
    pub revocation_network_failure: RevocationNetworkFailure,
    /// Verdict when the signature requirement fails (default `deny`).
    #[serde(default = "default_deny")]
    pub on_failure: RiskVerdict,
}

impl Default for SignatureRequiredCheck {
    fn default() -> Self {
        Self {
            require_valid_chain: true,
            allow_catalog_signed: true,
            check_revocation: RevocationMode::Cached,
            revocation_network_failure: RevocationNetworkFailure::FailClosed,
            on_failure: RiskVerdict::Deny,
        }
    }
}

impl RiskCheck for SignatureRequiredCheck {
    fn id(&self) -> &'static str {
        "signature_required"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let sig = &ctx.signature;
        match sig.status {
            SignatureStatus::Unsigned => {
                return RiskCheckResult::new(
                    self.id(),
                    self.on_failure.clone(),
                    "signature_required: target binary is unsigned",
                );
            }
            SignatureStatus::Invalid => {
                return RiskCheckResult::new(
                    self.id(),
                    self.on_failure.clone(),
                    "signature_required: target binary signature is invalid",
                );
            }
            SignatureStatus::Revoked => {
                return RiskCheckResult::new(
                    self.id(),
                    self.on_failure.clone(),
                    "signature_required: signer certificate is revoked",
                );
            }
            SignatureStatus::ValidCatalog if !self.allow_catalog_signed => {
                return RiskCheckResult::new(
                    self.id(),
                    self.on_failure.clone(),
                    "signature_required: catalog-signed binary is not permitted by policy",
                );
            }
            SignatureStatus::ValidEmbedded | SignatureStatus::ValidCatalog => {}
        }

        if self.require_valid_chain && !sig.chain_valid {
            return RiskCheckResult::new(
                self.id(),
                self.on_failure.clone(),
                "signature_required: certificate chain failed validation",
            );
        }

        if self.check_revocation != RevocationMode::Off {
            match sig.revocation {
                RevocationCheckState::Good => {}
                RevocationCheckState::Revoked => {
                    return RiskCheckResult::new(
                        self.id(),
                        self.on_failure.clone(),
                        "signature_required: revocation check reported certificate revoked",
                    );
                }
                RevocationCheckState::NetworkFailure
                | RevocationCheckState::CacheMiss
                | RevocationCheckState::NotChecked => {
                    let reason = match sig.revocation {
                        RevocationCheckState::NetworkFailure => "revocation network failure",
                        RevocationCheckState::CacheMiss => "revocation cache miss",
                        _ => "revocation not checked",
                    };
                    if self.revocation_network_failure == RevocationNetworkFailure::FailClosed {
                        return RiskCheckResult::new(
                            self.id(),
                            self.on_failure.clone(),
                            format!("signature_required: {reason} (fail_closed)"),
                        );
                    }
                    let mut pass = RiskCheckResult::pass(
                        self.id(),
                        format!("signature_required: {reason} (fail_open)"),
                    );
                    pass.annotations
                        .insert("revocation_warning".to_owned(), reason.to_owned());
                    return pass;
                }
            }
        }

        RiskCheckResult::pass(
            self.id(),
            "signature_required: target signature verified".to_owned(),
        )
    }
}

// ---------------------------------------------------------------------------
// 3. provenance
// ---------------------------------------------------------------------------

/// Restricts elevation of files downloaded from the internet or hosted on
/// removable media / network shares (MOTW or Palisade origin tag).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceCheck {
    /// Verdict when MOTW >= Internet or origin tag is `internet`.
    #[serde(default = "default_just_mfa")]
    pub internet_outcome: RiskVerdict,
    /// Verdict when origin tag is `removable`.
    #[serde(default = "default_just_mfa")]
    pub removable_outcome: RiskVerdict,
    /// Verdict when origin tag is `network_share`.
    #[serde(default = "default_just_mfa")]
    pub network_share_outcome: RiskVerdict,
}

impl Default for ProvenanceCheck {
    fn default() -> Self {
        Self {
            internet_outcome: default_just_mfa(),
            removable_outcome: default_just_mfa(),
            network_share_outcome: default_just_mfa(),
        }
    }
}

const fn default_just_mfa() -> RiskVerdict {
    RiskVerdict::Escalate(EscalateTarget::JustificationAndMfa)
}

impl RiskCheck for ProvenanceCheck {
    fn id(&self) -> &'static str {
        "provenance"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let mut triggers: Vec<(&'static str, &RiskVerdict)> = Vec::new();

        if matches!(
            ctx.motw_zone,
            Some(MotwZone::Internet | MotwZone::Restricted)
        ) {
            triggers.push(("motw_internet", &self.internet_outcome));
        }

        if let Some(tag) = ctx.origin_tag {
            match tag {
                OriginTag::Internet => triggers.push(("origin_internet", &self.internet_outcome)),
                OriginTag::Removable => {
                    triggers.push(("origin_removable", &self.removable_outcome));
                }
                OriginTag::NetworkShare => {
                    triggers.push(("origin_network_share", &self.network_share_outcome));
                }
                OriginTag::Local => {}
            }
        }

        if triggers.is_empty() {
            return RiskCheckResult::pass(
                self.id(),
                "provenance: target has local/trusted provenance",
            );
        }

        let mut chosen_verdict = RiskVerdict::Pass;
        let mut labels = Vec::with_capacity(triggers.len());
        for (label, verdict) in triggers {
            labels.push(label);
            if verdict.restrictiveness_rank() > chosen_verdict.restrictiveness_rank() {
                chosen_verdict = verdict.clone();
            }
        }

        let joined = labels.join(", ");
        let mut result = RiskCheckResult::new(
            self.id(),
            chosen_verdict,
            format!("provenance: restricted file origin detected ({joined})"),
        );
        result
            .annotations
            .insert("provenance_signals".to_owned(), joined);
        result
    }
}

// ---------------------------------------------------------------------------
// 4. user_writable_location
// ---------------------------------------------------------------------------

/// Restricts elevation when the target or any loaded side-by-side file lives
/// in a user-writable location (#154).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserWritableLocationCheck {
    /// Verdict on writable target or side-by-side file (default
    /// `downgrade: launch_from_protected_copy`; may be `deny`).
    #[serde(default = "default_protected_copy")]
    pub outcome: RiskVerdict,
}

impl Default for UserWritableLocationCheck {
    fn default() -> Self {
        Self {
            outcome: default_protected_copy(),
        }
    }
}

const fn default_protected_copy() -> RiskVerdict {
    RiskVerdict::Downgrade(DowngradeTarget::LaunchFromProtectedCopy)
}

impl RiskCheck for UserWritableLocationCheck {
    fn id(&self) -> &'static str {
        "user_writable_location"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        if !ctx.target_user_writable && ctx.writable_side_by_side_files.is_empty() {
            return RiskCheckResult::pass(
                self.id(),
                "user_writable_location: target and side-by-side files are in protected locations",
            );
        }

        let evidence = if ctx.target_user_writable && !ctx.writable_side_by_side_files.is_empty() {
            format!(
                "user_writable_location: target and {} side-by-side file(s) are user-writable",
                ctx.writable_side_by_side_files.len()
            )
        } else if ctx.target_user_writable {
            "user_writable_location: target binary is in a user-writable location".to_owned()
        } else {
            format!(
                "user_writable_location: {} loaded side-by-side file(s) are user-writable ({})",
                ctx.writable_side_by_side_files.len(),
                ctx.writable_side_by_side_files.join(", ")
            )
        };

        RiskCheckResult::new(self.id(), self.outcome.clone(), evidence)
    }
}

// ---------------------------------------------------------------------------
// 5. device_risk_level
// ---------------------------------------------------------------------------

/// Enforces SOC/server-driven device risk levels (`low | medium | high`).
///
/// Defaults: `medium` -> `escalate: mfa`; `high` -> `deny` ALL elevation and
/// flag active JIT grants for immediate revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRiskLevelCheck {
    /// Verdict for `low` device risk (default `pass`).
    #[serde(default)]
    pub low_outcome: RiskVerdict,
    /// Verdict for `medium` device risk (default `escalate: mfa`).
    #[serde(default = "default_mfa")]
    pub medium_outcome: RiskVerdict,
    /// Verdict for `high` device risk (default `deny`).
    #[serde(default = "default_deny")]
    pub high_outcome: RiskVerdict,
    /// Revoke active JIT elevation grants when device risk is `high` (default `true`).
    #[serde(default = "default_true")]
    pub revoke_jit_on_high: bool,
}

impl Default for DeviceRiskLevelCheck {
    fn default() -> Self {
        Self {
            low_outcome: RiskVerdict::Pass,
            medium_outcome: default_mfa(),
            high_outcome: RiskVerdict::Deny,
            revoke_jit_on_high: true,
        }
    }
}

const fn default_mfa() -> RiskVerdict {
    RiskVerdict::Escalate(EscalateTarget::Mfa)
}

impl RiskCheck for DeviceRiskLevelCheck {
    fn id(&self) -> &'static str {
        "device_risk_level"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        match ctx.device_risk {
            DeviceRiskLevel::Low => RiskCheckResult::new(
                self.id(),
                self.low_outcome.clone(),
                "device_risk_level: device risk is low",
            ),
            DeviceRiskLevel::Medium => RiskCheckResult::new(
                self.id(),
                self.medium_outcome.clone(),
                "device_risk_level: device risk is medium; additional verification required",
            ),
            DeviceRiskLevel::High => {
                let mut result = RiskCheckResult::new(
                    self.id(),
                    self.high_outcome.clone(),
                    "device_risk_level: device risk is high; all elevation denied and active JIT grants flagged for revocation",
                );
                result.revoke_active_jit = self.revoke_jit_on_high;
                result
                    .annotations
                    .insert("device_risk".to_owned(), "high".to_owned());
                result
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. recent_detections
// ---------------------------------------------------------------------------

/// Denies or downgrades elevation when the endpoint had recent antimalware or
/// EDR detections within the last `lookback_days` (default 7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentDetectionsCheck {
    /// Lookback window in days (default 7).
    #[serde(default = "default_lookback_days")]
    pub lookback_days: u32,
    /// Also trigger when local antimalware / security-centre status is unhealthy (default `true`).
    #[serde(default = "default_true")]
    pub require_healthy_antimalware: bool,
    /// Verdict when detections exist or antimalware is unhealthy (default `deny`;
    /// may be `downgrade: drop_admin`).
    #[serde(default = "default_deny")]
    pub outcome: RiskVerdict,
}

impl Default for RecentDetectionsCheck {
    fn default() -> Self {
        Self {
            lookback_days: DEFAULT_DETECTION_LOOKBACK_DAYS,
            require_healthy_antimalware: true,
            outcome: RiskVerdict::Deny,
        }
    }
}

const fn default_lookback_days() -> u32 {
    DEFAULT_DETECTION_LOOKBACK_DAYS
}

impl RiskCheck for RecentDetectionsCheck {
    fn id(&self) -> &'static str {
        "recent_detections"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let matching: Vec<_> = ctx
            .recent_detections
            .iter()
            .filter(|d| d.age_days <= self.lookback_days)
            .collect();

        if !matching.is_empty() {
            let mut result = RiskCheckResult::new(
                self.id(),
                self.outcome.clone(),
                format!(
                    "recent_detections: {} detection(s) within the last {} day(s)",
                    matching.len(),
                    self.lookback_days
                ),
            );
            result.annotations.insert(
                "recent_detection_count".to_owned(),
                matching.len().to_string(),
            );
            return result;
        }

        if self.require_healthy_antimalware && ctx.antimalware_unhealthy {
            return RiskCheckResult::new(
                self.id(),
                self.outcome.clone(),
                "recent_detections: local antimalware or security centre reports unhealthy status",
            );
        }

        RiskCheckResult::pass(
            self.id(),
            format!(
                "recent_detections: no detections in the last {} day(s) and endpoint health is normal",
                self.lookback_days
            ),
        )
    }
}

// ---------------------------------------------------------------------------
// 7. vulnerability_context
// ---------------------------------------------------------------------------

/// Checks known vulnerabilities (CVSS) for the target product + version.
///
/// Above the threshold (default `7.0`), disables auto-approval and marks the
/// approver queue with a high-severity warning. Never auto-grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityContextCheck {
    /// CVSS threshold at or above which auto-approval is disabled (default 7.0).
    #[serde(default = "default_cvss_threshold")]
    pub cvss_threshold: CvssScore,
    /// Verdict when `max_cvss >= cvss_threshold` (default `escalate: request`).
    #[serde(default = "default_escalate_request")]
    pub on_high_severity: RiskVerdict,
}

impl Default for VulnerabilityContextCheck {
    fn default() -> Self {
        Self {
            cvss_threshold: DEFAULT_CVSS_THRESHOLD,
            on_high_severity: default_escalate_request(),
        }
    }
}

const fn default_cvss_threshold() -> CvssScore {
    DEFAULT_CVSS_THRESHOLD
}

const fn default_escalate_request() -> RiskVerdict {
    RiskVerdict::Escalate(EscalateTarget::Request)
}

impl RiskCheck for VulnerabilityContextCheck {
    fn id(&self) -> &'static str {
        "vulnerability_context"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let Some(vuln) = ctx.vulnerability.as_ref() else {
            return RiskCheckResult::pass(
                self.id(),
                "vulnerability_context: no vulnerability data reported (never auto-grants)",
            );
        };

        if vuln.max_cvss >= self.cvss_threshold {
            let mut result = RiskCheckResult::new(
                self.id(),
                self.on_high_severity.clone(),
                format!(
                    "vulnerability_context: known vulnerability CVSS {} >= threshold {}; auto-approval disabled",
                    vuln.max_cvss, self.cvss_threshold
                ),
            );
            result.disable_auto_approval = true;
            result.approver_warning = true;
            result
                .annotations
                .insert("max_cvss".to_owned(), vuln.max_cvss.to_string());
            result
                .annotations
                .insert("approval_queue_status".to_owned(), "red".to_owned());
            if !vuln.cve_ids.is_empty() {
                result
                    .annotations
                    .insert("cve_ids".to_owned(), vuln.cve_ids.join(","));
            }
            result
        } else {
            let mut result = RiskCheckResult::pass(
                self.id(),
                format!(
                    "vulnerability_context: max CVSS {} is below threshold {}",
                    vuln.max_cvss, self.cvss_threshold
                ),
            );
            result
                .annotations
                .insert("max_cvss".to_owned(), vuln.max_cvss.to_string());
            result
        }
    }
}

// ---------------------------------------------------------------------------
// 8. reputation
// ---------------------------------------------------------------------------

/// Optional pluggable file-reputation provider score (0–100).
///
/// Missing or unknown scores default to `pass` with an informational annotation.
/// Per ASD E8-IAC guidance, reputation never grants elevation on its own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationCheck {
    /// Minimum acceptable reputation score (`0..=100`, default 50).
    #[serde(default = "default_rep_min")]
    pub min_score: u8,
    /// Verdict when score is strictly below `min_score` (default `escalate: request`).
    #[serde(default = "default_escalate_request")]
    pub below_threshold_outcome: RiskVerdict,
    /// Verdict when reputation score is missing or unknown (default `pass`).
    #[serde(default)]
    pub on_unknown: RiskVerdict,
}

impl Default for ReputationCheck {
    fn default() -> Self {
        Self {
            min_score: DEFAULT_REPUTATION_MIN_SCORE,
            below_threshold_outcome: default_escalate_request(),
            on_unknown: RiskVerdict::Pass,
        }
    }
}

const fn default_rep_min() -> u8 {
    DEFAULT_REPUTATION_MIN_SCORE
}

impl RiskCheck for ReputationCheck {
    fn id(&self) -> &'static str {
        "reputation"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        match ctx.reputation_score {
            None => {
                let mut result = RiskCheckResult::new(
                    self.id(),
                    self.on_unknown.clone(),
                    "reputation: provider score unknown (informational only; never grants)",
                );
                result
                    .annotations
                    .insert("reputation".to_owned(), "unknown".to_owned());
                result
            }
            Some(score) if score < self.min_score => {
                let mut result = RiskCheckResult::new(
                    self.id(),
                    self.below_threshold_outcome.clone(),
                    format!(
                        "reputation: score {score}/100 is below threshold {}",
                        self.min_score
                    ),
                );
                result
                    .annotations
                    .insert("reputation_score".to_owned(), score.to_string());
                result
            }
            Some(score) => {
                let mut result = RiskCheckResult::pass(
                    self.id(),
                    format!(
                        "reputation: score {score}/100 meets threshold {} (informational; never grants)",
                        self.min_score
                    ),
                );
                result
                    .annotations
                    .insert("reputation_score".to_owned(), score.to_string());
                result
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 9. local_reputation_score
// ---------------------------------------------------------------------------

/// Offline 0–10 local reputation check with per-band outcomes
/// (high 7–10 / medium 5–6 / low 0–4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalReputationScoreCheck {
    /// Verdict for the high band (7–10, default `pass`).
    #[serde(default)]
    pub high_band_outcome: RiskVerdict,
    /// Verdict for the medium band (5–6, default `escalate: justification`).
    #[serde(default = "default_escalate_justification")]
    pub medium_band_outcome: RiskVerdict,
    /// Verdict for the low band (0–4, default `escalate: request`).
    #[serde(default = "default_escalate_request")]
    pub low_band_outcome: RiskVerdict,
}

impl Default for LocalReputationScoreCheck {
    fn default() -> Self {
        Self {
            high_band_outcome: RiskVerdict::Pass,
            medium_band_outcome: default_escalate_justification(),
            low_band_outcome: default_escalate_request(),
        }
    }
}

const fn default_escalate_justification() -> RiskVerdict {
    RiskVerdict::Escalate(EscalateTarget::Justification)
}

impl RiskCheck for LocalReputationScoreCheck {
    fn id(&self) -> &'static str {
        "local_reputation_score"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let computed = LocalReputationScore::compute(ctx.local_reputation);
        let verdict = match computed.band {
            LocalReputationBand::High => self.high_band_outcome.clone(),
            LocalReputationBand::Medium => self.medium_band_outcome.clone(),
            LocalReputationBand::Low => self.low_band_outcome.clone(),
        };

        let mut result = RiskCheckResult::new(
            self.id(),
            verdict,
            format!("local_reputation_score: {}", computed.summary()),
        );
        result.annotations.insert(
            "local_reputation_score".to_owned(),
            computed.score.to_string(),
        );
        result.annotations.insert(
            "local_reputation_band".to_owned(),
            computed.band.as_str().to_owned(),
        );
        result
    }
}

// ---------------------------------------------------------------------------
// 10. user_risk
// ---------------------------------------------------------------------------

/// Evaluates the user's risk level from IdP risk claims and server-side flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRiskCheck {
    /// Verdict for `low` user risk (default `pass`).
    #[serde(default)]
    pub low_outcome: RiskVerdict,
    /// Verdict for `medium` user risk (default `escalate: mfa`).
    #[serde(default = "default_mfa")]
    pub medium_outcome: RiskVerdict,
    /// Verdict for `high` user risk (default `deny`).
    #[serde(default = "default_deny")]
    pub high_outcome: RiskVerdict,
}

impl Default for UserRiskCheck {
    fn default() -> Self {
        Self {
            low_outcome: RiskVerdict::Pass,
            medium_outcome: default_mfa(),
            high_outcome: RiskVerdict::Deny,
        }
    }
}

impl RiskCheck for UserRiskCheck {
    fn id(&self) -> &'static str {
        "user_risk"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let effective = ctx.effective_user_risk();
        let (verdict, label) = match effective {
            UserRiskLevel::Low => (self.low_outcome.clone(), "low"),
            UserRiskLevel::Medium => (self.medium_outcome.clone(), "medium"),
            UserRiskLevel::High => (self.high_outcome.clone(), "high"),
        };

        let mut result = RiskCheckResult::new(
            self.id(),
            verdict,
            format!("user_risk: effective user risk level is {label}"),
        );
        result
            .annotations
            .insert("user_risk".to_owned(), label.to_owned());
        result
    }
}

// ---------------------------------------------------------------------------
// 11. rate_limit
// ---------------------------------------------------------------------------

/// Escalates when a user exceeds `max_per_hour` elevations in the rolling hour
/// (default 30 -> `escalate: request`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitCheck {
    /// Maximum allowed elevations per user per hour before escalating (default 30).
    #[serde(default = "default_rate_limit")]
    pub max_per_hour: u32,
    /// Verdict when the hourly rate limit is exceeded (default `escalate: request`).
    #[serde(default = "default_escalate_request")]
    pub on_exceeded: RiskVerdict,
}

impl Default for RateLimitCheck {
    fn default() -> Self {
        Self {
            max_per_hour: DEFAULT_RATE_LIMIT_PER_HOUR,
            on_exceeded: default_escalate_request(),
        }
    }
}

const fn default_rate_limit() -> u32 {
    DEFAULT_RATE_LIMIT_PER_HOUR
}

impl RiskCheck for RateLimitCheck {
    fn id(&self) -> &'static str {
        "rate_limit"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        if ctx.user_elevations_last_hour >= self.max_per_hour {
            let mut result = RiskCheckResult::new(
                self.id(),
                self.on_exceeded.clone(),
                format!(
                    "rate_limit: user already performed {} elevation(s) in the last hour (limit {})",
                    ctx.user_elevations_last_hour, self.max_per_hour
                ),
            );
            result.annotations.insert(
                "user_elevations_last_hour".to_owned(),
                ctx.user_elevations_last_hour.to_string(),
            );
            result
        } else {
            RiskCheckResult::pass(
                self.id(),
                format!(
                    "rate_limit: {} elevation(s) in the last hour within limit {}",
                    ctx.user_elevations_last_hour, self.max_per_hour
                ),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// 12. time_and_network
// ---------------------------------------------------------------------------

/// Pure UTC weekday and minute-of-day schedule window for [`TimeAndNetworkCheck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    /// Permitted days of the week (empty = every day).
    #[serde(default)]
    pub allowed_days: Vec<Weekday>,
    /// Inclusive start minute of day (`0..=1439`).
    pub start_minute_utc: u16,
    /// Exclusive end minute of day (`1..=1440`). Supports overnight wrap when
    /// `start_minute_utc > end_minute_utc`.
    pub end_minute_utc: u16,
}

impl TimeWindow {
    /// Returns `true` if `(day, minute_of_day)` falls inside this window.
    #[must_use]
    pub fn contains(&self, day: Weekday, minute_of_day: u16) -> bool {
        if !self.allowed_days.is_empty() && !self.allowed_days.contains(&day) {
            return false;
        }
        if self.start_minute_utc <= self.end_minute_utc {
            minute_of_day >= self.start_minute_utc && minute_of_day < self.end_minute_utc
        } else {
            minute_of_day >= self.start_minute_utc || minute_of_day < self.end_minute_utc
        }
    }
}

/// Restricts elevation to an allowed schedule window and/or corporate networks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeAndNetworkCheck {
    /// Optional permitted UTC schedule window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<TimeWindow>,
    /// Require the endpoint to be connected to a corporate network.
    #[serde(default)]
    pub require_corporate_network: bool,
    /// Optional allowlist of network zone labels (case-insensitive).
    #[serde(default)]
    pub allowed_network_zones: Vec<String>,
    /// Verdict when outside the allowed schedule or network (default `escalate: request`).
    #[serde(default = "default_escalate_request")]
    pub on_violation: RiskVerdict,
}

impl Default for TimeAndNetworkCheck {
    fn default() -> Self {
        Self {
            schedule: None,
            require_corporate_network: false,
            allowed_network_zones: Vec::new(),
            on_violation: default_escalate_request(),
        }
    }
}

impl RiskCheck for TimeAndNetworkCheck {
    fn id(&self) -> &'static str {
        "time_and_network"
    }

    fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        let mut violations = Vec::new();

        if let Some(window) = self.schedule.as_ref() {
            match ctx.time {
                Some(now) if window.contains(now.weekday, now.minute_of_day_utc) => {}
                Some(_) => violations.push("outside allowed schedule"),
                None => violations.push("trusted time unavailable"),
            }
        }

        if self.require_corporate_network && !ctx.network.is_corporate {
            violations.push("not on corporate network");
        }

        if !self.allowed_network_zones.is_empty() {
            let zone_ok = ctx.network.zone.as_deref().is_some_and(|z| {
                self.allowed_network_zones
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(z))
            });
            if !zone_ok {
                violations.push("network zone not allowlisted");
            }
        }

        if violations.is_empty() {
            RiskCheckResult::pass(
                self.id(),
                "time_and_network: within permitted schedule and network context",
            )
        } else {
            let detail = violations.join("; ");
            RiskCheckResult::new(
                self.id(),
                self.on_violation.clone(),
                format!("time_and_network: {detail}"),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Configured check enum & chain evaluation
// ---------------------------------------------------------------------------

/// Declarative configuration of one check in a rule's `risk_checks` chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "check")]
pub enum RiskCheckConfig {
    /// Deny or escalate OS shells, admin consoles and LOLBins.
    DenyOsShells(DenyOsShellsCheck),
    /// Require valid signature, chain, catalog and revocation check.
    SignatureRequired(SignatureRequiredCheck),
    /// Restrict internet, removable, or network-share provenance.
    Provenance(ProvenanceCheck),
    /// Restrict user-writable target or side-by-side files.
    UserWritableLocation(UserWritableLocationCheck),
    /// Enforce SOC-driven device risk levels.
    DeviceRiskLevel(DeviceRiskLevelCheck),
    /// Check recent antimalware/EDR detections and endpoint health.
    RecentDetections(RecentDetectionsCheck),
    /// Check product/version vulnerability CVSS context.
    VulnerabilityContext(VulnerabilityContextCheck),
    /// Check optional pluggable file reputation score (0–100).
    Reputation(ReputationCheck),
    /// Check offline 0–10 local reputation score and band.
    LocalReputationScore(LocalReputationScoreCheck),
    /// Check IdP or server-side user risk level.
    UserRisk(UserRiskCheck),
    /// Enforce per-user hourly elevation rate limit.
    RateLimit(RateLimitCheck),
    /// Enforce schedule window and corporate network requirements.
    TimeAndNetwork(TimeAndNetworkCheck),
}

impl RiskCheckConfig {
    /// Returns a trait-object view of this check.
    #[must_use]
    pub fn as_check(&self) -> &dyn RiskCheck {
        match self {
            Self::DenyOsShells(c) => c,
            Self::SignatureRequired(c) => c,
            Self::Provenance(c) => c,
            Self::UserWritableLocation(c) => c,
            Self::DeviceRiskLevel(c) => c,
            Self::RecentDetections(c) => c,
            Self::VulnerabilityContext(c) => c,
            Self::Reputation(c) => c,
            Self::LocalReputationScore(c) => c,
            Self::UserRisk(c) => c,
            Self::RateLimit(c) => c,
            Self::TimeAndNetwork(c) => c,
        }
    }

    /// Evaluates this configured check against `ctx`.
    #[must_use]
    pub fn evaluate_detailed(&self, ctx: &ElevationContext) -> RiskCheckResult {
        self.as_check().evaluate_detailed(ctx)
    }

    /// Stable check identifier.
    #[must_use]
    pub fn id(&self) -> &'static str {
        self.as_check().id()
    }
}

/// Combined outcome of running an ordered chain of risk checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainOutcome {
    /// Original base action on the elevation rule.
    pub base_action: ElevationAction,
    /// Effective action after applying every check (never less restrictive than `base_action`).
    pub effective_action: ElevationAction,
    /// Ordered per-check results (`risk_results[]`) for decision traces and events.
    pub risk_results: Vec<RiskCheckResult>,
    /// `true` if any check required launching from a protected copy (#154).
    pub protected_copy_required: bool,
    /// `true` if any check flagged active JIT elevation grants for revocation (#158).
    pub revoke_active_jit: bool,
    /// `true` if auto-approval was disabled (e.g. high-severity CVSS).
    pub disable_auto_approval: bool,
    /// `true` if approvers must be shown a high-severity warning.
    pub approver_warning: bool,
    /// Merged non-authoritative annotations across all checks.
    pub annotations: BTreeMap<String, String>,
    /// Human-readable denial message naming the denying check(s), when denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_message: Option<String>,
}

/// Evaluates an ordered chain of risk checks against `ctx`.
///
/// Every check is evaluated in order and recorded in `risk_results[]`.
/// The `effective_action` monotonically tightens from `base_action` and can
/// never become less restrictive than `base_action` or an earlier verdict.
#[must_use]
pub fn evaluate_chain(
    base_action: &ElevationAction,
    checks: &[RiskCheckConfig],
    ctx: &ElevationContext,
) -> ChainOutcome {
    let mut effective_action = base_action.clone();
    let mut risk_results = Vec::with_capacity(checks.len());
    let mut protected_copy_required = false;
    let mut revoke_active_jit = false;
    let mut disable_auto_approval = false;
    let mut approver_warning = false;
    let mut annotations = BTreeMap::new();
    let mut deny_reasons = Vec::new();

    for check in checks {
        let result = check.evaluate_detailed(ctx);

        if matches!(
            result.verdict,
            RiskVerdict::Downgrade(DowngradeTarget::LaunchFromProtectedCopy)
        ) {
            protected_copy_required = true;
        }
        if result.verdict == RiskVerdict::Deny {
            deny_reasons.push(result.evidence.clone());
        }
        if let Some(candidate) = result.verdict.to_action()
            && candidate.restrictiveness_rank() > effective_action.restrictiveness_rank()
        {
            effective_action = candidate;
        }

        revoke_active_jit |= result.revoke_active_jit;
        disable_auto_approval |= result.disable_auto_approval;
        approver_warning |= result.approver_warning;
        for (k, v) in &result.annotations {
            annotations.insert(k.clone(), v.clone());
        }
        risk_results.push(result);
    }

    let denial_message = if effective_action == ElevationAction::Deny {
        if deny_reasons.is_empty() {
            Some("elevation denied by base rule action".to_owned())
        } else {
            Some(deny_reasons.join("; "))
        }
    } else {
        None
    };

    ChainOutcome {
        base_action: base_action.clone(),
        effective_action,
        risk_results,
        protected_copy_required,
        revoke_active_jit,
        disable_auto_approval,
        approver_warning,
        annotations,
        denial_message,
    }
}
