//! Resource and performance budgets (`perf.*`) and scoped performance
//! exclusions (`exclusions.*`) (#65, #446).
//!
//! Budgets override the agent's per-device-class defaults (workstation,
//! server, multi-session). Exclusions only ever narrow background scanning
//! and telemetry; no performance exclusion can bypass an execution decision.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use super::Timestamp;
use super::settings::unique_keys;

/// Limits on performance budgets and exclusions, used by the schema and
/// validation.
pub mod limits {
    /// Minimum CPU share, in hundredths of a percent (0.01%).
    pub const CPU_BP_MIN: u16 = 1;
    /// Maximum CPU share, in hundredths of a percent (100%).
    pub const CPU_BP_MAX: u16 = 10_000;
    /// Minimum soft memory limit, in MB.
    pub const MEMORY_SOFT_MIN_MB: u32 = 16;
    /// Minimum hard memory limit, in MB.
    pub const MEMORY_HARD_MIN_MB: u32 = 17;
    /// Minimum background read rate, in MB/s.
    pub const IO_READ_MIN_MBPS: u32 = 1;
    /// Maximum background read rate, in MB/s.
    pub const IO_READ_MAX_MBPS: u32 = 10_000;
    /// Maximum minimum-free-space threshold, in MB (1 TB).
    pub const DISK_MIN_FREE_MAX_MB: u32 = 1_048_576;
    /// Most exclusions in each list.
    pub const MAX_EXCLUSIONS: usize = 256;
    /// Longest exclusion pattern, in Unicode scalar values.
    pub const MAX_PATTERN_CHARS: usize = 2048;
    /// Longest exclusion owner, in Unicode scalar values.
    pub const MAX_OWNER_CHARS: usize = 128;
    /// Longest exclusion reason, in Unicode scalar values.
    pub const MAX_REASON_CHARS: usize = 1024;
    /// Longest lifetime of an exclusion, in seconds (one year).
    pub const MAX_EXCLUSION_LIFETIME_SECS: i64 = 366 * 86_400;
}

use limits::{
    CPU_BP_MAX, CPU_BP_MIN, DISK_MIN_FREE_MAX_MB, IO_READ_MAX_MBPS, IO_READ_MIN_MBPS,
    MAX_EXCLUSIONS, MAX_OWNER_CHARS, MAX_PATTERN_CHARS, MAX_REASON_CHARS, MEMORY_HARD_MIN_MB,
    MEMORY_SOFT_MIN_MB,
};

/// A share of whole-machine CPU, from `0.01` to `100` percent, stored in
/// hundredths of a percent (basis points: `100` is `1%`, `50` is `0.5%`).
///
/// Written canonically as a decimal string without trailing fractional
/// zeros (for example `"0.5"`, `"1"`, `"25"`) so binary bundles remain
/// deterministic and free of floating point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CpuPercent(u16);

impl CpuPercent {
    /// Constructs a percentage from basis points (`1..=10_000`).
    #[must_use]
    pub const fn from_bp(bp: u16) -> Option<Self> {
        if bp >= CPU_BP_MIN && bp <= CPU_BP_MAX {
            Some(Self(bp))
        } else {
            None
        }
    }

    /// The value in hundredths of a percent (basis points).
    #[must_use]
    pub const fn as_bp(self) -> u16 {
        self.0
    }

    /// Parses a decimal percentage string from `0.01` to `100` with at most
    /// two fractional digits (such as `"0.5"`, `"1"`, `"25"`, `"0.01"`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.is_empty() {
            return None;
        }
        let (whole_str, frac_str) = match text.split_once('.') {
            Some((w, f)) => {
                if f.is_empty() || f.len() > 2 || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                (w, Some(f))
            }
            None => (text, None),
        };
        if whole_str.is_empty()
            || whole_str.len() > 3
            || !whole_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        if whole_str.len() > 1 && whole_str.starts_with('0') {
            return None;
        }
        let whole: u16 = whole_str.parse().ok()?;
        let frac: u16 = match frac_str {
            None => 0,
            Some(f) if f.len() == 1 => f.parse::<u16>().ok()? * 10,
            Some(f) => f.parse::<u16>().ok()?,
        };
        let bp = whole.checked_mul(100)?.checked_add(frac)?;
        Self::from_bp(bp)
    }
}

impl fmt::Display for CpuPercent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / 100;
        let frac = self.0 % 100;
        if frac == 0 {
            write!(f, "{whole}")
        } else if frac.is_multiple_of(10) {
            write!(f, "{whole}.{}", frac / 10)
        } else {
            write!(f, "{whole}.{frac:02}")
        }
    }
}

impl FromStr for CpuPercent {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or("expected a percentage from 0.01 to 100 with at most 2 decimals")
    }
}

impl Serialize for CpuPercent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CpuPercent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = CpuPercent;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a percentage from 0.01 to 100 (for example \"0.5\" or \"25\")")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<CpuPercent, E> {
                v.parse().map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<CpuPercent, E> {
                let bp = v
                    .checked_mul(100)
                    .and_then(|n| u16::try_from(n).ok())
                    .and_then(CpuPercent::from_bp)
                    .ok_or_else(|| E::custom("percentage must be 0.01 to 100"))?;
                Ok(bp)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<CpuPercent, E> {
                let u =
                    u64::try_from(v).map_err(|_| E::custom("percentage must be 0.01 to 100"))?;
                self.visit_u64(u)
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<CpuPercent, E> {
                if !v.is_finite() || v <= 0.0 || v > 100.0 {
                    return Err(E::custom("percentage must be 0.01 to 100"));
                }
                let scaled = v * 100.0;
                let rounded = scaled.round();
                if (scaled - rounded).abs() > 1e-6 {
                    return Err(E::custom("percentage may have at most 2 decimal places"));
                }
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let bp = rounded as u16;
                CpuPercent::from_bp(bp).ok_or_else(|| E::custom("percentage must be 0.01 to 100"))
            }
        }
        deserializer.deserialize_any(V)
    }
}

impl JsonSchema for CpuPercent {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "CpuPercent".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "CPU share from `0.01` to `100` percent, with at most two decimal places (for example `\"0.5\"`, `\"1\"`, `\"25\"`).",
            "type": "string",
            "pattern": "^(100(\\.0{1,2})?|[1-9][0-9]?(\\.[0-9]{1,2})?|0\\.(0[1-9]|[1-9][0-9]?))$"
        })
    }
}

/// What background work does when the device is on battery below 20%.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OnBattery {
    /// Pause background work until the device is charging or above 20%.
    #[default]
    Pause,
    /// Run background work at a quarter of the burst budget.
    Reduce,
    /// Run background work as usual.
    Normal,
}

/// The device class a performance budget override targets (#65, #68).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PerfDeviceClass {
    /// Single-user laptop or desktop.
    Workstation,
    /// Windows Server.
    Server,
    /// Multi-session host (RDSH / AVD).
    MultiSession,
}

impl PerfDeviceClass {
    /// Every device class, in canonical order.
    pub const ALL: [Self; 3] = [Self::Workstation, Self::Server, Self::MultiSession];

    /// The `snake_case` name used in policy documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::Server => "server",
            Self::MultiSession => "multi_session",
        }
    }

    /// The default `(cpu_avg_bp, cpu_burst_bp, memory_soft_mb, memory_hard_mb, io_read_mbps_background, disk_space_min_free_mb)`
    /// for this device class (#65).
    #[must_use]
    pub const fn default_values(self) -> (u16, u16, u32, u32, u32, u32) {
        let (avg, burst, io) = match self {
            Self::Workstation => (100, 2_500, 20),
            Self::Server => (50, 1_000, 10),
            Self::MultiSession => (50, 500, 10),
        };
        (avg, burst, 150, 400, io, 1_024)
    }
}

/// Optional overrides for the agent's resource budgets (#65, #446).
/// Unset fields keep the device class's built-in defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfBudgets {
    /// Steady-state average CPU target over 5 minutes, in percent (`0.01`
    /// to `100`). It applies once the first scan of the files is complete;
    /// until then background work keeps to `cpu_burst_pct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_avg_pct: Option<CpuPercent>,
    /// Maximum CPU share background work may use while running, in percent
    /// (`0.01` to `100`, at least `cpu_avg_pct`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_burst_pct: Option<CpuPercent>,
    /// Optional OS-enforced hard CPU ceiling for the agent process tree
    /// (Windows Job Object `JOB_OBJECT_CPU_RATE_CONTROL`), in percent (`0.01`
    /// to `100`, at least `cpu_avg_pct`). Acts as a coarse backstop alongside
    /// cooperative pacing; unset disables the hard ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_hard_cap_pct: Option<CpuPercent>,
    /// Resident memory threshold above which caches shrink, in MB (at
    /// least 16, below `memory_hard_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = MEMORY_SOFT_MIN_MB))]
    pub memory_soft_mb: Option<u32>,
    /// Resident memory threshold above which background work pauses and an
    /// alert is raised, in MB (above `memory_soft_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = MEMORY_HARD_MIN_MB))]
    pub memory_hard_mb: Option<u32>,
    /// Maximum background read rate for inventory and consistency scans,
    /// in MB/s (`1` to `10000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = IO_READ_MIN_MBPS, max = IO_READ_MAX_MBPS))]
    pub io_read_mbps_background: Option<u32>,
    /// Minimum free space on the agent's data volume before background
    /// work pauses, in MB (`0` to `1048576`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = DISK_MIN_FREE_MAX_MB))]
    pub disk_space_min_free_mb: Option<u32>,
    /// Behaviour of background work when on battery below 20%.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_battery: Option<OnBattery>,
}

impl PerfBudgets {
    /// Whether no override is set.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

/// Resource and performance budget overrides (`perf.*`) (#65, #446).
///
/// Top-level fields apply to every device class unless overridden in
/// `by_device_class`. Unset fields keep the agent's built-in defaults for
/// the device's class.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfSettings {
    /// Steady-state average CPU target over 5 minutes, in percent (`0.01`
    /// to `100`). It applies once the first scan of the files is complete;
    /// until then background work keeps to `cpu_burst_pct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_avg_pct: Option<CpuPercent>,
    /// Maximum CPU share background work may use while running, in percent
    /// (`0.01` to `100`, at least `cpu_avg_pct`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_burst_pct: Option<CpuPercent>,
    /// Optional OS-enforced hard CPU ceiling for the agent process tree
    /// (Windows Job Object `JOB_OBJECT_CPU_RATE_CONTROL`), in percent (`0.01`
    /// to `100`, at least `cpu_avg_pct`). Acts as a coarse backstop alongside
    /// cooperative pacing; unset disables the hard ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_hard_cap_pct: Option<CpuPercent>,
    /// Resident memory threshold above which caches shrink, in MB (at
    /// least 16, below `memory_hard_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = MEMORY_SOFT_MIN_MB))]
    pub memory_soft_mb: Option<u32>,
    /// Resident memory threshold above which background work pauses and an
    /// alert is raised, in MB (above `memory_soft_mb`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = MEMORY_HARD_MIN_MB))]
    pub memory_hard_mb: Option<u32>,
    /// Maximum background read rate for inventory and consistency scans,
    /// in MB/s (`1` to `10000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = IO_READ_MIN_MBPS, max = IO_READ_MAX_MBPS))]
    pub io_read_mbps_background: Option<u32>,
    /// Minimum free space on the agent's data volume before background
    /// work pauses, in MB (`0` to `1048576`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = DISK_MIN_FREE_MAX_MB))]
    pub disk_space_min_free_mb: Option<u32>,
    /// Behaviour of background work when on battery below 20%.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_battery: Option<OnBattery>,
    /// Per-device-class overrides, applied on top of the policy-wide
    /// fields above.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "unique_keys")]
    #[schemars(transform = device_class_keys)]
    pub by_device_class: BTreeMap<PerfDeviceClass, PerfBudgets>,
}

impl PerfSettings {
    /// Whether no performance overrides are set.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// The policy-wide overrides as a [`PerfBudgets`].
    #[must_use]
    pub const fn base(&self) -> PerfBudgets {
        PerfBudgets {
            cpu_avg_pct: self.cpu_avg_pct,
            cpu_burst_pct: self.cpu_burst_pct,
            cpu_hard_cap_pct: self.cpu_hard_cap_pct,
            memory_soft_mb: self.memory_soft_mb,
            memory_hard_mb: self.memory_hard_mb,
            io_read_mbps_background: self.io_read_mbps_background,
            disk_space_min_free_mb: self.disk_space_min_free_mb,
            on_battery: self.on_battery,
        }
    }

    /// The merged overrides for `class`: per-class fields take precedence
    /// over top-level fields.
    #[must_use]
    pub fn effective(&self, class: PerfDeviceClass) -> PerfBudgets {
        let base = self.base();
        let Some(over) = self.by_device_class.get(&class) else {
            return base;
        };
        PerfBudgets {
            cpu_avg_pct: over.cpu_avg_pct.or(base.cpu_avg_pct),
            cpu_burst_pct: over.cpu_burst_pct.or(base.cpu_burst_pct),
            cpu_hard_cap_pct: over.cpu_hard_cap_pct.or(base.cpu_hard_cap_pct),
            memory_soft_mb: over.memory_soft_mb.or(base.memory_soft_mb),
            memory_hard_mb: over.memory_hard_mb.or(base.memory_hard_mb),
            io_read_mbps_background: over
                .io_read_mbps_background
                .or(base.io_read_mbps_background),
            disk_space_min_free_mb: over.disk_space_min_free_mb.or(base.disk_space_min_free_mb),
            on_battery: over.on_battery.or(base.on_battery),
        }
    }
}

/// One scoped, accountable performance exclusion (`exclusions.*`) (#65,
/// #446).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfExclusion {
    /// An absolute path prefix (such as `D:\Data\Builds`), or for
    /// `monitoring_exclusions` an image path or `sha256:<64 hex>`.
    #[schemars(length(min = 1, max = MAX_PATTERN_CHARS))]
    pub pattern: String,
    /// Who is accountable for this exclusion. Required by validation; stays
    /// on the server (stripped into `metadata_digest` when compiling a
    /// bundle).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[schemars(length(max = MAX_OWNER_CHARS))]
    pub owner: String,
    /// Why this exclusion is needed.
    #[schemars(length(min = 1, max = MAX_REASON_CHARS))]
    pub reason: String,
    /// When the exclusion was created, if recorded. When set, `expires_at`
    /// must be after `created_at` and at most one year later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    /// When the exclusion expires.
    pub expires_at: Timestamp,
}

/// Scoped performance exclusions (`exclusions.*`) (#65, #446).
///
/// Only the three background-only kinds below are permitted; any other
/// exclusion kind is rejected so no performance exclusion can bypass an
/// execution decision. Every exclusion weakens visibility and is flagged
/// during validation and in the console (#10).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfExclusions {
    /// Paths the background inventory and consistency scans do not visit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = MAX_EXCLUSIONS))]
    pub inventory_exclusions: Vec<PerfExclusion>,
    /// Large data paths whose non-executable files are classified by
    /// extension only. Executable files are still hashed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = MAX_EXCLUSIONS))]
    pub hash_skip_paths: Vec<PerfExclusion>,
    /// Processes (by image path or `sha256:<64 hex>`) whose child activity
    /// and image loads are not identity-resolved for events. Never bypasses
    /// enforcement decisions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = MAX_EXCLUSIONS))]
    pub monitoring_exclusions: Vec<PerfExclusion>,
}

impl PerfExclusions {
    /// Whether no exclusions are configured.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

/// The schema of `by_device_class` keys: the device class names.
fn device_class_keys(schema: &mut schemars::Schema) {
    let names: Vec<&str> = PerfDeviceClass::ALL.iter().map(|c| c.as_str()).collect();
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": names }),
    );
}
