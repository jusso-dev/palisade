//! Threshold auto-approval engine for JIT per-process elevation (#158).
//!
//! Tracks distinct administrator approvals per file SHA-256 or
//! `(publisher, product, version)` within a tenant. Once `N` distinct
//! administrators have approved the same identity without any prior
//! rejection, subsequent requests are automatically approved subject to
//! mandatory security guardrails:
//!
//! - Auto-approval is disabled by default (`enabled: false`).
//! - Unsigned binaries are **never** auto-approved.
//! - OS shells and living-off-the-land binaries (LOLBins such as `cmd.exe`
//!   and `powershell.exe`) are **never** auto-approved.
//! - Devices at `High` risk or with failed risk checks are **never**
//!   auto-approved.
//! - `FullAdmin` token profiles are **never** auto-approved.
//! - Any prior rejection for the identity permanently blocks auto-approval
//!   for that identity.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::grants::{ChildProcessPolicy, DeviceRiskLevel, TokenProfile};

/// Minimum allowed threshold `N` for auto-approval (#158).
pub const MIN_AUTO_APPROVAL_THRESHOLD: u32 = 3;
/// Maximum allowed threshold `N` for auto-approval (#158).
pub const MAX_AUTO_APPROVAL_THRESHOLD: u32 = 50;
/// Default threshold `N` when an administrator enables auto-approval.
pub const DEFAULT_AUTO_APPROVAL_THRESHOLD: u32 = 5;
/// Default maximum duration for auto-approved grants (24 hours).
pub const DEFAULT_AUTO_APPROVAL_MAX_DURATION_SECS: u64 = 24 * 3600;

/// Built-in denylist of OS shells and living-off-the-land binaries that may
/// never be auto-approved for elevation (#158).
pub const DENIED_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "wmic.exe",
    "net.exe",
    "net1.exe",
    "sc.exe",
    "schtasks.exe",
    "reg.exe",
    "bcdedit.exe",
    "vssadmin.exe",
    "bash.exe",
    "wsl.exe",
    "conhost.exe",
    "odbcconf.exe",
    "forfiles.exe",
    "pcalua.exe",
    "msbuild.exe",
    "installutil.exe",
    "cmstp.exe",
    "control.exe",
];

/// Returns `true` if `file_name` (basename or full path) names a built-in OS
/// shell or LOLBin that is never eligible for auto-approval.
#[must_use]
pub fn is_denied_lolbin(file_name: &str) -> bool {
    let base = file_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(file_name)
        .trim()
        .to_ascii_lowercase();
    DENIED_LOLBINS.iter().any(|denied| *denied == base)
}

/// Per-tenant auto-approval policy (#158).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AutoApprovalPolicy {
    /// Disabled by default; tenants must opt in explicitly.
    pub enabled: bool,
    /// Number of distinct administrator approvals required (`3..=50`).
    pub threshold: u32,
    /// Upper bound on auto-approved grant duration in seconds.
    pub max_duration_secs: u64,
}

impl Default for AutoApprovalPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: DEFAULT_AUTO_APPROVAL_THRESHOLD,
            max_duration_secs: DEFAULT_AUTO_APPROVAL_MAX_DURATION_SECS,
        }
    }
}

impl AutoApprovalPolicy {
    /// Validates policy bounds.
    ///
    /// # Errors
    ///
    /// Returns a human-readable validation message if `threshold` is outside
    /// `3..=50` or `max_duration_secs` is zero.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_AUTO_APPROVAL_THRESHOLD..=MAX_AUTO_APPROVAL_THRESHOLD).contains(&self.threshold) {
            return Err(format!(
                "auto-approval threshold must be between {MIN_AUTO_APPROVAL_THRESHOLD} and {MAX_AUTO_APPROVAL_THRESHOLD}"
            ));
        }
        if self.max_duration_secs == 0 || self.max_duration_secs > 30 * 86_400 {
            return Err("auto-approval max_duration_secs must be between 1s and 30d".to_owned());
        }
        Ok(())
    }
}

/// Identity key over which distinct admin approvals are counted.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AutoApprovalKey {
    /// Exact lowercase SHA-256 hex digest of the executable.
    FileHash {
        /// Lowercase 64-character SHA-256 hex digest.
        sha256: String,
    },
    /// Signed publisher + product + optional version identity.
    PublisherProduct {
        /// Normalized publisher subject string.
        publisher: String,
        /// Normalized product name.
        product: String,
        /// Optional product version string.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
    },
}

impl AutoApprovalKey {
    /// Constructs a normalized file-hash key.
    #[must_use]
    pub fn file_hash(sha256: &str) -> Self {
        Self::FileHash {
            sha256: sha256.trim().to_ascii_lowercase(),
        }
    }

    /// Constructs a normalized publisher+product(+version) key.
    #[must_use]
    pub fn publisher_product(publisher: &str, product: &str, version: Option<&str>) -> Self {
        Self::PublisherProduct {
            publisher: publisher.trim().to_ascii_lowercase(),
            product: product.trim().to_ascii_lowercase(),
            version: version
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_ascii_lowercase),
        }
    }
}

/// Parameters inherited from prior administrator approvals when auto-approving.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovedTemplate {
    /// Launch window duration in seconds.
    pub duration_secs: u64,
    /// Token profile (always downgraded/capped to `ReducedAdmin` for auto-approval).
    pub token_profile: TokenProfile,
    /// Child-process elevation inheritance policy.
    pub children: ChildProcessPolicy,
}

/// Context evaluated when checking whether a new request qualifies for
/// threshold auto-approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoApprovalCandidate {
    /// Identity key (`FileHash` or `PublisherProduct`).
    pub key: AutoApprovalKey,
    /// Executable file name or path used for LOLBin checks.
    pub file_name: String,
    /// Whether the executable has a verified digital signature.
    pub is_signed: bool,
    /// Explicit caller-supplied LOLBin classification (OR'd with built-in list).
    pub is_lolbin: bool,
    /// Current device risk classification.
    pub device_risk: DeviceRiskLevel,
    /// Whether any risk check failed on this request.
    pub risk_check_failed: bool,
    /// Requested token profile.
    pub requested_token_profile: TokenProfile,
}

/// Specific guardrail reason why a candidate was denied auto-approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AutoApprovalDenial {
    /// Auto-approval is turned off for this tenant.
    PolicyDisabled,
    /// Unsigned binaries are never eligible for auto-approval.
    UnsignedBinary,
    /// OS shells and LOLBins are never eligible for auto-approval.
    LolbinOrShell,
    /// Devices at `High` risk are never eligible for auto-approval.
    HighRiskDevice,
    /// A request with failed risk checks cannot be auto-approved.
    RiskCheckFailed,
    /// Full administrator token profiles cannot be auto-approved.
    FullAdminDisallowed,
    /// At least one administrator has previously rejected this identity.
    PriorRejectionExists,
    /// No prior approval template is recorded for this identity.
    NoPriorTemplate,
}

/// Outcome of evaluating a candidate request for threshold auto-approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AutoApprovalDecision {
    /// Threshold met and all security guardrails passed.
    AutoApprove {
        /// Parameters cloned from prior approvals (duration capped by policy).
        template: ApprovedTemplate,
        /// Number of distinct administrators who previously approved this identity.
        distinct_approvers: usize,
    },
    /// Not yet enough distinct administrator approvals.
    BelowThreshold {
        /// Distinct administrator approvals recorded so far.
        current: usize,
        /// Required threshold from policy.
        required: u32,
    },
    /// Disqualified by policy or a mandatory security guardrail.
    Denied {
        /// Guardrail reason.
        reason: AutoApprovalDenial,
    },
}

/// Accumulated approval/rejection evidence for one `(tenant, key)` pair.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalEvidenceRecord {
    /// Distinct approving administrator IDs.
    pub distinct_approvers: BTreeSet<String>,
    /// Number of prior rejections recorded for this identity.
    pub rejection_count: u32,
    /// Most recent administrator-approved parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_template: Option<ApprovedTemplate>,
    /// Number of grants auto-approved from this record.
    pub auto_approved_count: u64,
}

mod evidence_map {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::de::{MapAccess, SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};

    use super::{ApprovalEvidenceRecord, AutoApprovalKey};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<(String, AutoApprovalKey), ApprovalEvidenceRecord>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(map.len()))?;
        for (k, v) in map {
            seq.serialize_element(&(k, v))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<(String, AutoApprovalKey), ApprovalEvidenceRecord>, D::Error> {
        struct EvidenceVisitor;

        impl<'de> Visitor<'de> for EvidenceVisitor {
            type Value = BTreeMap<(String, AutoApprovalKey), ApprovalEvidenceRecord>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of ((tenant_id, key), record) entries or an empty map")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) =
                    seq.next_element::<((String, AutoApprovalKey), ApprovalEvidenceRecord)>()?
                {
                    out.insert(k, v);
                }
                Ok(out)
            }

            // Backward compatibility with previously persisted empty JSON maps (`"evidence":{}`).
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                if map.next_entry::<String, serde_json::Value>()?.is_some() {
                    return Err(serde::de::Error::custom(
                        "non-empty map encoding is unsupported for auto-approval evidence",
                    ));
                }
                Ok(BTreeMap::new())
            }
        }

        deserializer.deserialize_any(EvidenceVisitor)
    }
}

/// Per-tenant tracker of distinct administrator approvals and rejections.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct AutoApprovalTracker {
    policies: BTreeMap<String, AutoApprovalPolicy>,
    #[serde(default, with = "evidence_map")]
    evidence: BTreeMap<(String, AutoApprovalKey), ApprovalEvidenceRecord>,
}

impl AutoApprovalTracker {
    /// Returns the effective policy for `tenant_id` (disabled by default).
    #[must_use]
    pub fn policy(&self, tenant_id: &str) -> AutoApprovalPolicy {
        self.policies.get(tenant_id).cloned().unwrap_or_default()
    }

    /// Updates the auto-approval policy for `tenant_id` after validating bounds.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy bounds are invalid.
    pub fn set_policy(
        &mut self,
        tenant_id: &str,
        policy: AutoApprovalPolicy,
    ) -> Result<AutoApprovalPolicy, String> {
        policy.validate()?;
        self.policies.insert(tenant_id.to_owned(), policy.clone());
        Ok(policy)
    }

    /// Records an administrator approval for `(tenant_id, key)`.
    ///
    /// Repeated approvals by the same `approver_id` do not inflate the distinct
    /// approver count.
    pub fn record_approval(
        &mut self,
        tenant_id: &str,
        key: AutoApprovalKey,
        approver_id: &str,
        template: ApprovedTemplate,
    ) -> usize {
        let entry = self
            .evidence
            .entry((tenant_id.to_owned(), key))
            .or_default();
        let norm_approver = approver_id.trim().to_ascii_lowercase();
        if !norm_approver.is_empty() {
            entry.distinct_approvers.insert(norm_approver);
        }
        entry.last_template = Some(template);
        entry.distinct_approvers.len()
    }

    /// Records an administrator rejection for `(tenant_id, key)`, permanently
    /// disqualifying that identity from auto-approval.
    pub fn record_rejection(&mut self, tenant_id: &str, key: AutoApprovalKey) {
        let entry = self
            .evidence
            .entry((tenant_id.to_owned(), key))
            .or_default();
        entry.rejection_count = entry.rejection_count.saturating_add(1);
    }

    /// Evaluates whether `candidate` qualifies for auto-approval under the
    /// tenant's current policy and mandatory guardrails.
    #[must_use]
    pub fn evaluate(
        &self,
        tenant_id: &str,
        candidate: &AutoApprovalCandidate,
    ) -> AutoApprovalDecision {
        let policy = self.policy(tenant_id);
        if !policy.enabled {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::PolicyDisabled,
            };
        }
        if !candidate.is_signed {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::UnsignedBinary,
            };
        }
        if candidate.is_lolbin || is_denied_lolbin(&candidate.file_name) {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::LolbinOrShell,
            };
        }
        if candidate.device_risk == DeviceRiskLevel::High {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::HighRiskDevice,
            };
        }
        if candidate.risk_check_failed {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::RiskCheckFailed,
            };
        }
        if candidate.requested_token_profile == TokenProfile::FullAdmin {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::FullAdminDisallowed,
            };
        }

        let Some(rec) = self
            .evidence
            .get(&(tenant_id.to_owned(), candidate.key.clone()))
        else {
            return AutoApprovalDecision::BelowThreshold {
                current: 0,
                required: policy.threshold,
            };
        };

        if rec.rejection_count > 0 {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::PriorRejectionExists,
            };
        }

        let current = rec.distinct_approvers.len();
        let required_usize = usize::try_from(policy.threshold).unwrap_or(usize::MAX);
        if current < required_usize {
            return AutoApprovalDecision::BelowThreshold {
                current,
                required: policy.threshold,
            };
        }

        let Some(mut template) = rec.last_template.clone() else {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::NoPriorTemplate,
            };
        };
        if template.token_profile == TokenProfile::FullAdmin {
            return AutoApprovalDecision::Denied {
                reason: AutoApprovalDenial::FullAdminDisallowed,
            };
        }
        template.duration_secs = template.duration_secs.min(policy.max_duration_secs).max(60);

        AutoApprovalDecision::AutoApprove {
            template,
            distinct_approvers: current,
        }
    }

    /// Increments the auto-approved counter for `(tenant_id, key)`.
    pub fn record_auto_approved(&mut self, tenant_id: &str, key: &AutoApprovalKey) {
        if let Some(rec) = self.evidence.get_mut(&(tenant_id.to_owned(), key.clone())) {
            rec.auto_approved_count = rec.auto_approved_count.saturating_add(1);
        }
    }

    /// Lists all recorded evidence entries for `tenant_id`.
    #[must_use]
    pub fn list_evidence(&self, tenant_id: &str) -> Vec<(AutoApprovalKey, ApprovalEvidenceRecord)> {
        self.evidence
            .iter()
            .filter(|((tid, _), _)| tid == tenant_id)
            .map(|((_, key), rec)| (key.clone(), rec.clone()))
            .collect()
    }
}
