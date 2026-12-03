//! Per-group recommendation profiles, scoring weights, schedules, and
//! prevalence hints (#74, #75).

use palisade_policy::ops::Version;
use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::{Deserialize, Serialize};

use super::{Config, Identity, Risk, Subject, guard, review};
use crate::analytics::{PrevalenceReport, Rarity};

/// How minimum file versions are chosen for publisher+product+version rules
/// (`recommend.version_floor_policy`, #74).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionFloorPolicy {
    /// Do not add a version floor criterion.
    None,
    /// Use the lowest observed numeric version (`min_version = observed_min`).
    #[default]
    ObservedMin,
    /// Relax the floor by one major version (`max(major - 1, 0).0.0.0`).
    ObservedMinMinusMajor,
}

impl VersionFloorPolicy {
    /// Computes the version floor string for `versions` under this policy.
    #[must_use]
    pub fn floor(self, versions: &[Version]) -> Option<String> {
        let min = versions.iter().copied().min()?;
        match self {
            Self::None => None,
            Self::ObservedMin => Some(min.to_string()),
            Self::ObservedMinMinusMajor => {
                let major = min.0[0].saturating_sub(1);
                Some(format!("{major}.0.0.0"))
            }
        }
    }
}

/// How path rules use wildcards (`recommend.wildcard_preference`, #74).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WildcardPreference {
    /// Avoid wildcards: use exact file paths (`path.full equals`) or directory
    /// prefix (`starts_with`) where needed.
    #[default]
    Avoid,
    /// Allow a trailing recursive wildcard (`C:\Program Files\Vendor\App\**`)
    /// on safe, deep fixed-disk folders.
    AllowTrailingRecursive,
    /// Allow wildcards in any safe position below the depth floor.
    AllowAnyPosition,
}

/// Deterministic scoring weights for ranking candidate proposals (#74).
///
/// Higher scores are preferred when comparing proposals under update-tolerant
/// or set-cover selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringWeights {
    /// Weight for fraction of cluster files/executions covered.
    pub coverage: u32,
    /// Weight for precision (penalising `also_allows` over-match).
    pub precision: u32,
    /// Weight for update tolerance (publisher/package/catalog > hash).
    pub update_tolerance: u32,
    /// Weight for identity strength (#55).
    pub identity_strength: u32,
    /// Penalty per risk flag on the proposal.
    pub risk_penalty: u32,
}

impl Default for ScoringWeights {
    fn default() -> Self {
        Self {
            coverage: 30,
            precision: 25,
            update_tolerance: 20,
            identity_strength: 20,
            risk_penalty: 15,
        }
    }
}

impl ScoringWeights {
    /// Computes a deterministic score (0..=1000) for a candidate proposal.
    #[must_use]
    pub fn score(
        self,
        identity: Identity,
        covered_files: usize,
        total_files: usize,
        also_allows: usize,
        risks: &[Risk],
    ) -> u32 {
        let cov_pct = covered_files
            .saturating_mul(100)
            .checked_div(total_files)
            .map_or(0, |v| u32::try_from(v).unwrap_or(100).min(100));
        // Precision degrades smoothly with extra matched repository files.
        let prec_pct = 100u32.saturating_sub(
            u32::try_from(also_allows.saturating_mul(10))
                .unwrap_or(100)
                .min(100),
        );
        let update_tol: u32 = match identity {
            Identity::PublisherProductVersion
            | Identity::PublisherInPath
            | Identity::CatalogSigner
            | Identity::PackageFamily
            | Identity::PackagePublisher
            | Identity::InstallerProduct => 90,
            Identity::PublisherProduct => 85,
            Identity::ParentContext | Identity::GrandparentContext => 70,
            Identity::Path => 60,
            Identity::Hash => 15,
        };
        let strength: u32 = match identity {
            Identity::Hash => 100,
            Identity::PublisherProductVersion
            | Identity::PublisherInPath
            | Identity::CatalogSigner
            | Identity::InstallerProduct
            | Identity::PackageFamily => 85,
            Identity::PublisherProduct | Identity::PackagePublisher => 70,
            Identity::ParentContext | Identity::GrandparentContext => 65,
            Identity::Path => 45,
        };
        let positive = cov_pct
            .saturating_mul(self.coverage)
            .saturating_add(prec_pct.saturating_mul(self.precision))
            .saturating_add(update_tol.saturating_mul(self.update_tolerance))
            .saturating_add(strength.saturating_mul(self.identity_strength))
            / 10;
        let penalty = u32::try_from(risks.len())
            .unwrap_or(u32::MAX)
            .saturating_mul(self.risk_penalty)
            .saturating_mul(2);
        positive.saturating_sub(penalty).min(1000)
    }
}

/// Recurring schedule cadence for a group's recommendation runs (#74).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleCadence {
    /// On-demand runs only.
    #[default]
    Disabled,
    /// Run once per day at `hour_utc`.
    Daily,
    /// Run once per week on `weekday` (0 = Sunday .. 6 = Saturday) at `hour_utc`.
    Weekly,
}

/// Recurring schedule configuration for incremental recommendation runs (#74).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Schedule {
    /// How often scheduled runs execute.
    pub cadence: ScheduleCadence,
    /// UTC hour of day (0..=23).
    pub hour_utc: u8,
    /// UTC day of week for [`ScheduleCadence::Weekly`] (0 = Sunday .. 6 = Saturday).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday: Option<u8>,
}

impl Schedule {
    /// Validates the schedule bounds.
    ///
    /// # Errors
    ///
    /// Returns a message if `hour_utc >= 24` or `weekday >= 7`.
    pub fn check(&self) -> Result<(), String> {
        if self.hour_utc >= 24 {
            return Err("schedule hour_utc must be 0..=23".to_owned());
        }
        if let Some(day) = self.weekday
            && day >= 7
        {
            return Err("schedule weekday must be 0..=6 (Sunday..Saturday)".to_owned());
        }
        Ok(())
    }

    /// Whether a scheduled run is due at `now`, given `last_run_at`.
    #[must_use]
    pub fn is_due(&self, last_run_at: Option<Timestamp>, now: Timestamp) -> bool {
        if self.cadence == ScheduleCadence::Disabled || self.check().is_err() {
            return false;
        }
        let secs = now.unix_micros().div_euclid(1_000_000);
        let day_num = secs.div_euclid(86_400);
        let hour = u8::try_from(secs.rem_euclid(86_400) / 3_600).unwrap_or(0);
        // 1970-01-01 was Thursday (weekday 4).
        let weekday = u8::try_from((day_num + 4).rem_euclid(7)).unwrap_or(0);
        if hour < self.hour_utc {
            return false;
        }
        if self.cadence == ScheduleCadence::Weekly {
            let target_day = self.weekday.unwrap_or(1); // Monday default
            if weekday != target_day {
                return false;
            }
        }
        let Some(last) = last_run_at else {
            return true;
        };
        let min_gap_micros = match self.cadence {
            ScheduleCadence::Disabled => return false,
            ScheduleCadence::Daily => 20 * 3_600 * 1_000_000i64,
            ScheduleCadence::Weekly => 6 * 86_400 * 1_000_000i64,
        };
        now.unix_micros().saturating_sub(last.unix_micros()) >= min_gap_micros
    }
}

/// Persisted per-group recommendation profile combining engine configuration,
/// guardrail settings, auto-apply settings and schedule (#74, #75).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GroupProfile {
    /// Engine configuration for this group.
    pub config: Config,
    /// Guardrail settings (floors enforced on load and save).
    pub guardrails: guard::Settings,
    /// Auto-apply settings (disabled by default).
    pub auto_apply: review::AutoApply,
    /// Scheduled incremental run configuration.
    pub schedule: Schedule,
    /// Last scheduled run timestamp, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scheduled_run_at: Option<Timestamp>,
}

impl GroupProfile {
    /// Validates every sub-configuration before saving or running.
    ///
    /// # Errors
    ///
    /// Returns the first validation failure.
    pub fn check(&self) -> Result<(), String> {
        self.guardrails.check().map_err(|e| e.to_string())?;
        self.auto_apply.check()?;
        self.schedule.check()?;
        Ok(())
    }
}

/// Advisory tenant-local prevalence context from #76 attached to a
/// recommendation. Never grants trust by itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PrevalenceHint {
    /// Active devices in the tenant over the last 30 days.
    pub active_devices: usize,
    /// Distinct devices where this application or file is present.
    pub devices_present: usize,
    /// Share of active devices (`0.0..=100.0`).
    pub prevalence_pct: f64,
    /// Tenant-local rarity classification.
    pub rarity: Rarity,
    /// Observed executions in the last 7 days.
    pub executions_7d: u64,
    /// Observed executions in the last 30 days.
    pub executions_30d: u64,
}

impl PrevalenceHint {
    /// Looks up the prevalence summary for `subject` (falling back to the
    /// highest-prevalence member file in `files`).
    #[must_use]
    pub fn from_report(
        report: &PrevalenceReport,
        subject: &Subject,
        files: &[Sha256Hex],
    ) -> Option<Self> {
        let entry = match subject {
            Subject::Application { id, .. } => {
                let key = format!("app:{id}");
                report.applications.iter().find(|p| p.key == key)
            }
            Subject::File { sha256 } => {
                let key = format!("sha256:{sha256}");
                report.files.iter().find(|p| p.key == key)
            }
        }
        .or_else(|| {
            files
                .iter()
                .filter_map(|sha| {
                    let key = format!("sha256:{sha}");
                    report.files.iter().find(|p| p.key == key)
                })
                .max_by_key(|p| p.devices_present)
        })?;
        Some(Self {
            active_devices: report.active_devices,
            devices_present: entry.devices_present,
            prevalence_pct: entry.prevalence_pct,
            rarity: entry.rarity,
            executions_7d: entry.executions_7d,
            executions_30d: entry.executions_30d,
        })
    }
}
