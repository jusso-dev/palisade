//! Validation of performance budgets (`perf.*`) and performance exclusions (`exclusions.*`) (#65, #446).

use super::{ErrorCode, Validator};
use crate::model::perf::limits::{
    DISK_MIN_FREE_MAX_MB, IO_READ_MAX_MBPS, IO_READ_MIN_MBPS, MAX_EXCLUSION_LIFETIME_SECS,
    MAX_EXCLUSIONS, MAX_OWNER_CHARS, MAX_PATTERN_CHARS, MAX_REASON_CHARS, MEMORY_HARD_MIN_MB,
    MEMORY_SOFT_MIN_MB,
};
use crate::model::{CpuPercent, PerfBudgets, PerfDeviceClass, PerfExclusion, PolicyDocument};

/// Folders no exclusion may overlap at all, relative to a drive root.
const NEVER_DIRS: &[&str] = &[
    r"program files\palisade",
    r"programdata\palisade",
    r"windows",
];

/// Folders an exclusion may be inside of, but not equal or contain, relative to a drive root.
const ROOT_DIRS: &[&str] = &[
    r"program files",
    r"program files (x86)",
    r"programdata",
    r"users",
    r"temp",
];

impl Validator {
    pub(super) fn perf_and_exclusions(&mut self, doc: &PolicyDocument) {
        self.perf_settings(doc);
        self.perf_exclusions(doc);
    }

    fn perf_settings(&mut self, doc: &PolicyDocument) {
        let perf = &doc.policy.perf;
        self.perf_budget_fields("/policy/perf", &perf.base());
        for (class, overrides) in &perf.by_device_class {
            self.perf_budget_fields(
                &format!("/policy/perf/by_device_class/{}", class.as_str()),
                overrides,
            );
        }
        // Check effective budgets per device class after merging with defaults.
        for class in PerfDeviceClass::ALL {
            let eff = perf.effective(class);
            let (def_avg, def_burst, def_soft, def_hard, _, _) = class.default_values();
            let avg = eff.cpu_avg_pct.map_or(def_avg, CpuPercent::as_bp);
            let burst = eff.cpu_burst_pct.map_or(def_burst, CpuPercent::as_bp);
            let cls = class.as_str();
            let has_override = perf.by_device_class.contains_key(&class);
            let path = |cls_field, base_field| {
                if has_override {
                    format!("/policy/perf/by_device_class/{cls}/{cls_field}")
                } else {
                    format!("/policy/perf/{base_field}")
                }
            };
            if burst < avg {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path("cpu_burst_pct", "cpu_avg_pct"),
                    format!(
                        "for device class `{cls}` effective cpu_burst_pct ({:.2}%) is below cpu_avg_pct ({:.2}%)",
                        f64::from(burst) / 100.0,
                        f64::from(avg) / 100.0,
                    ),
                );
            }
            if let Some(cap) = eff.cpu_hard_cap_pct.map(CpuPercent::as_bp)
                && cap < avg
            {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path("cpu_hard_cap_pct", "cpu_hard_cap_pct"),
                    format!(
                        "for device class `{cls}` effective cpu_hard_cap_pct ({:.2}%) is below cpu_avg_pct ({:.2}%)",
                        f64::from(cap) / 100.0,
                        f64::from(avg) / 100.0,
                    ),
                );
            }
            let soft = eff.memory_soft_mb.unwrap_or(def_soft);
            let hard = eff.memory_hard_mb.unwrap_or(def_hard);
            if hard <= soft {
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path("memory_hard_mb", "memory_soft_mb"),
                    format!(
                        "for device class `{cls}` effective memory_hard_mb ({hard}) must be above memory_soft_mb ({soft})",
                    ),
                );
            }
        }
    }

    fn perf_budget_fields(&mut self, base: &str, b: &PerfBudgets) {
        let mut out_of_range = |field: &str, msg: String| {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/{field}"),
                msg,
            );
        };
        if let (Some(avg), Some(burst)) = (b.cpu_avg_pct, b.cpu_burst_pct)
            && burst < avg
        {
            out_of_range(
                "cpu_burst_pct",
                format!("cpu_burst_pct ({burst}%) must be at least cpu_avg_pct ({avg}%)"),
            );
        }
        if let (Some(avg), Some(cap)) = (b.cpu_avg_pct, b.cpu_hard_cap_pct)
            && cap < avg
        {
            out_of_range(
                "cpu_hard_cap_pct",
                format!("cpu_hard_cap_pct ({cap}%) must be at least cpu_avg_pct ({avg}%)"),
            );
        }
        if let Some(soft) = b.memory_soft_mb
            && soft < MEMORY_SOFT_MIN_MB
        {
            out_of_range(
                "memory_soft_mb",
                format!("{soft} is below {MEMORY_SOFT_MIN_MB}"),
            );
        }
        if let Some(hard) = b.memory_hard_mb
            && hard < MEMORY_HARD_MIN_MB
        {
            out_of_range(
                "memory_hard_mb",
                format!("{hard} is below {MEMORY_HARD_MIN_MB}"),
            );
        }
        if let (Some(soft), Some(hard)) = (b.memory_soft_mb, b.memory_hard_mb)
            && hard <= soft
        {
            out_of_range(
                "memory_hard_mb",
                format!("memory_hard_mb ({hard}) must be above memory_soft_mb ({soft})"),
            );
        }
        if let Some(io) = b.io_read_mbps_background
            && !(IO_READ_MIN_MBPS..=IO_READ_MAX_MBPS).contains(&io)
        {
            out_of_range(
                "io_read_mbps_background",
                format!("{io} is outside {IO_READ_MIN_MBPS}..={IO_READ_MAX_MBPS}"),
            );
        }
        if let Some(disk) = b.disk_space_min_free_mb
            && disk > DISK_MIN_FREE_MAX_MB
        {
            out_of_range(
                "disk_space_min_free_mb",
                format!("{disk} is above {DISK_MIN_FREE_MAX_MB}"),
            );
        }
    }

    fn perf_exclusions(&mut self, doc: &PolicyDocument) {
        let ex = &doc.policy.exclusions;
        for (path, items, allow_sha256, weakens) in [
            (
                "/policy/exclusions/inventory_exclusions",
                ex.inventory_exclusions.as_slice(),
                false,
                "inventory visibility",
            ),
            (
                "/policy/exclusions/hash_skip_paths",
                ex.hash_skip_paths.as_slice(),
                false,
                "content hashing of non-executable files",
            ),
            (
                "/policy/exclusions/monitoring_exclusions",
                ex.monitoring_exclusions.as_slice(),
                true,
                "event visibility of child activity",
            ),
        ] {
            self.exclusion_list(path, items, allow_sha256, weakens);
        }
    }

    fn exclusion_list(
        &mut self,
        path: &str,
        items: &[PerfExclusion],
        allow_sha256: bool,
        weakens: &str,
    ) {
        if items.len() > MAX_EXCLUSIONS {
            self.push(
                ErrorCode::InvalidExclusion,
                path,
                format!(
                    "{} exclusions; at most {MAX_EXCLUSIONS} are allowed",
                    items.len()
                ),
            );
        }
        for (i, item) in items.iter().enumerate() {
            let item_path = format!("{path}/{i}");
            let before = self.findings.len();
            self.check_exclusion(&item_path, item, allow_sha256);
            if self.findings.len() == before {
                self.push(
                    ErrorCode::ExclusionWeakensVisibility,
                    &item_path,
                    format!(
                        "performance exclusion `{}` weakens {weakens} (owner: {}, expires: {})",
                        item.pattern, item.owner, item.expires_at
                    ),
                );
            }
        }
    }

    fn check_exclusion(&mut self, base: &str, item: &PerfExclusion, allow_sha256: bool) {
        let stripped_metadata = self.stripped_metadata;
        let mut invalid = |field: &str, msg: String| {
            self.push(ErrorCode::InvalidExclusion, &format!("{base}/{field}"), msg);
        };
        let owner_invalid = if stripped_metadata {
            item.owner.chars().count() > MAX_OWNER_CHARS
        } else {
            item.owner.trim().is_empty() || item.owner.chars().count() > MAX_OWNER_CHARS
        };
        if owner_invalid {
            invalid(
                "owner",
                format!("an exclusion needs an owner of 1 to {MAX_OWNER_CHARS} characters"),
            );
        }
        if item.reason.trim().is_empty() || item.reason.chars().count() > MAX_REASON_CHARS {
            invalid(
                "reason",
                format!("an exclusion needs a reason of 1 to {MAX_REASON_CHARS} characters"),
            );
        }
        if let Some(created) = item.created_at {
            let life = item.expires_at.0.saturating_sub(created.0);
            if life <= 0 || life > MAX_EXCLUSION_LIFETIME_SECS {
                invalid(
                    "expires_at",
                    "an exclusion must expire after it is made, within a year".to_owned(),
                );
            }
        }
        if item.pattern.is_empty() || item.pattern.chars().count() > MAX_PATTERN_CHARS {
            invalid(
                "pattern",
                format!("pattern must be 1 to {MAX_PATTERN_CHARS} characters"),
            );
            return;
        }
        if allow_sha256 && is_sha256(&item.pattern) {
            return;
        }
        if let Err(msg) = validate_exclusion_path(&item.pattern) {
            invalid("pattern", msg);
        }
    }
}

fn is_sha256(p: &str) -> bool {
    p.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn within(inner: &str, outer: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Validates an exclusion path prefix against `palisade_agent::perf::exclusions::Exclusion::validate` (#65, #446).
fn validate_exclusion_path(pattern: &str) -> Result<(), String> {
    const BAD_ABS: &str = "bad pattern: an absolute path on a drive, such as D:\\Data\\Builds";
    if pattern
        .chars()
        .any(|c| c.is_control() || super::is_bidi_control(c))
    {
        return Err(
            "bad pattern: must not contain control or bidirectional formatting characters"
                .to_owned(),
        );
    }
    let raw = pattern.replace('/', "\\").to_lowercase();
    let b = raw.as_bytes();
    let drive = b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':');
    if drive && (b.len() == 2 || (b.len() == 3 && b[2] == b'\\')) {
        return Err(format!(
            "the pattern overlaps the protected location {pattern}"
        ));
    }
    if !drive || b.get(2) != Some(&b'\\') {
        return Err(BAD_ABS.to_owned());
    }
    if raw.contains(['*', '?', '<', '>', '"', '|']) {
        return Err("bad pattern: no wildcards".to_owned());
    }
    let rest: Vec<&str> = raw[3..].split('\\').collect();
    let last = rest.len().saturating_sub(1);
    for (i, c) in rest.iter().enumerate() {
        if c.is_empty() && i != last {
            return Err("bad pattern: must not contain an empty component (`\\\\`)".to_owned());
        }
        if matches!(*c, "." | "..") {
            return Err("bad pattern: no . or .. components".to_owned());
        }
        if c.ends_with(['.', ' ']) {
            return Err("bad pattern: a component must not end with `.` or a space".to_owned());
        }
        if c.contains(':') {
            return Err("bad pattern: `:` is only allowed after the drive letter".to_owned());
        }
    }
    let p = raw.strip_suffix('\\').unwrap_or(&raw);
    if p.split('\\').count() < 3 {
        return Err(format!(
            "the pattern overlaps the protected location {pattern}"
        ));
    }
    let drive_prefix = &p[..2];
    for dir in NEVER_DIRS {
        let protected = format!("{drive_prefix}\\{dir}");
        if within(p, &protected) || within(&protected, p) {
            return Err(format!(
                "the pattern overlaps the protected location {protected}"
            ));
        }
    }
    for dir in ROOT_DIRS {
        let root = format!("{drive_prefix}\\{dir}");
        if within(&root, p) {
            return Err(format!(
                "the pattern overlaps the protected location {root}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use crate::bundle::{
        Body, BundleLimits, Header, PolicyBundle, SourceRevisions, Target, TargetScope,
    };
    use crate::model::{
        CpuPercent, OnBattery, PerfBudgets, PerfDeviceClass, PerfExclusion, PolicyDocument,
        Timestamp,
    };
    use crate::test_util::PolicyBuilder;
    use crate::validate::{ErrorCode, Severity};

    fn pct(s: &str) -> Option<CpuPercent> {
        Some(s.parse().unwrap())
    }

    fn excl(pattern: impl Into<String>) -> PerfExclusion {
        PerfExclusion {
            pattern: pattern.into(),
            owner: "ops".to_owned(),
            reason: "test".to_owned(),
            created_at: None,
            expires_at: Timestamp(1_800_000_000 + 86_400),
        }
    }

    fn round_trip_bundle(doc: &PolicyDocument, id_byte: u8) -> PolicyDocument {
        let mut b = [0u8; 16];
        b[0] = id_byte;
        b[6] = 0x70;
        b[8] = 0x80;
        let tenant = palisade_core::Uuid7::from_bytes(b).unwrap();
        let header = Header::new(
            Target {
                tenant,
                scope: TargetScope::Group(tenant),
            },
            1,
            1_800_000_000_000_000,
        );
        let sources = SourceRevisions {
            policies: vec![(doc.policy.id, doc.policy.revision)],
            libraries: Vec::new(),
        };
        let bundle =
            PolicyBundle::new(header, Body::new(doc.clone(), Vec::new(), sources).unwrap());
        let bytes = bundle.to_bytes().unwrap();
        PolicyBundle::decode(&bytes, &BundleLimits::DEFAULT)
            .unwrap()
            .body
            .document()
            .clone()
    }

    #[test]
    fn cpu_percent_parses_formats_and_round_trips_without_floats() {
        for (input, bp, canonical) in [
            ("0.01", 1, "0.01"),
            ("0.5", 50, "0.5"),
            ("0.50", 50, "0.5"),
            ("1", 100, "1"),
            ("1.0", 100, "1"),
            ("12.34", 1234, "12.34"),
            ("25", 2500, "25"),
            ("100", 10_000, "100"),
            ("100.00", 10_000, "100"),
        ] {
            let parsed: CpuPercent = input.parse().unwrap();
            assert_eq!(
                (parsed.as_bp(), parsed.to_string().as_str()),
                (bp, canonical)
            );
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{canonical}\""));
            assert_eq!(serde_json::from_str::<CpuPercent>(&json).unwrap(), parsed);
        }
        assert_eq!(
            serde_json::from_str::<CpuPercent>("0.5").unwrap().as_bp(),
            50
        );
        assert_eq!(
            serde_json::from_str::<CpuPercent>("25").unwrap().as_bp(),
            2500
        );
        for bad in ["", "0", "0.0", "0.00", "0.001", "100.01", "101", "-1", "01"] {
            assert!(bad.parse::<CpuPercent>().is_err(), "{bad}");
        }
    }

    #[test]
    fn perf_budgets_validate_and_round_trip_through_bundles() {
        let mut doc = PolicyBuilder::new().build();
        doc.policy.perf.cpu_avg_pct = pct("0.75");
        doc.policy.perf.cpu_burst_pct = pct("15");
        doc.policy.perf.memory_soft_mb = Some(128);
        doc.policy.perf.memory_hard_mb = Some(384);
        doc.policy.perf.io_read_mbps_background = Some(15);
        doc.policy.perf.disk_space_min_free_mb = Some(2048);
        doc.policy.perf.on_battery = Some(OnBattery::Reduce);
        doc.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_avg_pct: pct("0.25"),
                cpu_burst_pct: pct("5"),
                ..Default::default()
            },
        );
        let _validated = doc.clone().validate().unwrap();
        assert_eq!(round_trip_bundle(&doc, 1).policy.perf, doc.policy.perf);

        // Policy-wide avg 15% exceeds server default burst 10%.
        let mut bad = PolicyBuilder::new().build();
        bad.policy.perf.cpu_avg_pct = pct("15");
        assert!(
            bad.validate()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::SettingOutOfRange)
        );
    }

    #[test]
    fn exclusions_reject_unknown_kinds_and_protected_paths_and_warn_on_valid() {
        let mut val = serde_json::to_value(PolicyBuilder::new().build()).unwrap();
        val["policy"]["exclusions"] = serde_json::json!({
            "execution_exclusions": [{"pattern": "D:\\Data\\Builds", "owner": "ops", "reason": "test", "expires_at": "2027-01-01T00:00:00Z"}]
        });
        assert!(serde_json::from_value::<PolicyDocument>(val).is_err());

        let mut doc = PolicyBuilder::new().build();
        doc.policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                pattern: r"D:\Data\Builds".to_owned(),
                owner: "build-team".to_owned(),
                reason: "ephemeral build artifacts".to_owned(),
                created_at: Some(Timestamp(1_800_000_000)),
                expires_at: Timestamp(1_800_000_000 + 30 * 86_400),
            });
        doc.policy
            .exclusions
            .monitoring_exclusions
            .push(PerfExclusion {
                pattern: format!("sha256:{}", "a".repeat(64)),
                owner: "dba-team".to_owned(),
                reason: "high-churn database helper".to_owned(),
                created_at: None,
                expires_at: Timestamp(1_800_000_000 + 30 * 86_400),
            });
        let validated = doc.clone().validate().unwrap();
        let vis_warnings = validated
            .warnings()
            .iter()
            .filter(|w| {
                w.code == ErrorCode::ExclusionWeakensVisibility && w.severity == Severity::Warning
            })
            .count();
        assert_eq!(vis_warnings, 2);

        let mut expected = doc.policy.exclusions.clone();
        for e in expected
            .inventory_exclusions
            .iter_mut()
            .chain(&mut expected.hash_skip_paths)
            .chain(&mut expected.monitoring_exclusions)
        {
            e.owner.clear();
            e.created_at = None;
        }
        assert_eq!(round_trip_bundle(&doc, 2).policy.exclusions, expected);

        for bad_pattern in [
            r"C:\Program Files\Palisade",
            r"C:\ProgramData\Palisade\spool",
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Users",
            r"C:\",
            r"D:\Builds",
            r"D:\Data\*\Builds",
            r"D:\Data\..\Windows\System32",
            "relative\\path",
        ] {
            let mut bad = PolicyBuilder::new().build();
            bad.policy
                .exclusions
                .inventory_exclusions
                .push(excl(bad_pattern));
            assert!(
                bad.validate()
                    .unwrap_err()
                    .iter()
                    .any(|e| e.code == ErrorCode::InvalidExclusion),
                "{bad_pattern}"
            );
        }

        // SHA-256 only accepted in monitoring_exclusions; lifetime > 1 year rejected.
        let mut bad_hash = PolicyBuilder::new().build();
        bad_hash
            .policy
            .exclusions
            .inventory_exclusions
            .push(excl(format!("sha256:{}", "b".repeat(64))));
        assert!(bad_hash.validate().is_err());

        let mut bad_life = PolicyBuilder::new().build();
        bad_life
            .policy
            .exclusions
            .hash_skip_paths
            .push(PerfExclusion {
                created_at: Some(Timestamp(1_800_000_000)),
                expires_at: Timestamp(1_800_000_000 + 400 * 86_400),
                ..excl(r"D:\Data\Media")
            });
        assert!(bad_life.validate().is_err());
    }

    #[test]
    fn cpu_percent_deserialisation_and_perf_range_errors_cover_all_bounds() {
        assert_eq!(
            serde_json::from_value::<CpuPercent>(serde_json::json!(12))
                .unwrap()
                .as_bp(),
            1200
        );
        for bad_json in [
            "-1", "0", "101", "0.0", "100.01", "0.001", "true", "[]", "\"1.\"", "\"1.a\"",
            "\"1234\"", "\"a\"",
        ] {
            assert!(
                serde_json::from_str::<CpuPercent>(bad_json).is_err(),
                "{bad_json}"
            );
        }
        assert!(serde_json::from_value::<CpuPercent>(serde_json::json!(-5)).is_err());
        assert!(CpuPercent::from_bp(0).is_none() && CpuPercent::from_bp(10_001).is_none());
        assert!(PerfBudgets::default().is_default());

        let mut bad = PolicyBuilder::new().build();
        bad.policy.perf.cpu_avg_pct = pct("20");
        bad.policy.perf.cpu_burst_pct = pct("10");
        bad.policy.perf.memory_soft_mb = Some(8);
        bad.policy.perf.memory_hard_mb = Some(8);
        bad.policy.perf.io_read_mbps_background = Some(0);
        bad.policy.perf.disk_space_min_free_mb = Some(2_000_000);
        bad.policy.perf.by_device_class.insert(
            PerfDeviceClass::MultiSession,
            PerfBudgets {
                cpu_avg_pct: pct("8"),
                cpu_burst_pct: pct("4"),
                cpu_hard_cap_pct: None,
                memory_soft_mb: Some(500),
                memory_hard_mb: Some(400),
                io_read_mbps_background: Some(20_000),
                disk_space_min_free_mb: None,
                on_battery: Some(OnBattery::Normal),
            },
        );
        let errs = bad.validate().unwrap_err();
        let out_of_range = errs
            .iter()
            .filter(|e| e.code == ErrorCode::SettingOutOfRange)
            .count();
        assert!(out_of_range >= 9, "expected >=9 range errors, got {errs:?}");

        let mut soft_only = PolicyBuilder::new().build();
        soft_only.policy.perf.memory_soft_mb = Some(400);
        assert!(
            soft_only
                .validate()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::SettingOutOfRange)
        );
    }

    #[test]
    fn cpu_hard_cap_pct_validates_against_cpu_avg_pct() {
        let mut ok = PolicyBuilder::new().build();
        ok.policy.perf.cpu_hard_cap_pct = pct("30");
        ok.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_hard_cap_pct: pct("15"),
                ..Default::default()
            },
        );
        assert!(ok.validate().is_ok());

        let mut too_low = PolicyBuilder::new().build();
        too_low.policy.perf.cpu_hard_cap_pct = pct("0.5");
        let mut block_low = PolicyBuilder::new().build();
        block_low.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_avg_pct: pct("5"),
                cpu_burst_pct: pct("10"),
                cpu_hard_cap_pct: pct("4"),
                ..Default::default()
            },
        );
        for bad in [too_low, block_low] {
            let errs = bad.validate().unwrap_err();
            assert!(
                errs.iter().any(|e| e.code == ErrorCode::SettingOutOfRange
                    && e.path.contains("cpu_hard_cap_pct"))
            );
        }
    }

    #[test]
    fn exclusion_validation_checks_owner_reason_pattern_limits_and_root_dirs() {
        let mut doc = PolicyBuilder::new().build();
        doc.policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                pattern: String::new(),
                owner: "   ".to_owned(),
                reason: String::new(),
                created_at: Some(Timestamp(1_800_000_000)),
                expires_at: Timestamp(1_800_000_000),
            });
        for pat in [
            "C:",
            r"D:\Data\.\Builds",
            r"C:\Program Files\Palisade\bin",
            r"C:\Program Files\Vendor\Data",
        ] {
            doc.policy.exclusions.hash_skip_paths.push(excl(pat));
        }
        let errs = doc.validate().unwrap_err();
        let invalid = errs
            .iter()
            .filter(|e| e.code == ErrorCode::InvalidExclusion)
            .count();
        assert!(
            invalid >= 7,
            "expected >=7 invalid exclusion errors, got {errs:?}"
        );

        let mut too_many = PolicyBuilder::new().build();
        for i in 0..=crate::model::perf::limits::MAX_EXCLUSIONS {
            too_many
                .policy
                .exclusions
                .inventory_exclusions
                .push(excl(format!(r"D:\Data\Dir{i}")));
        }
        assert!(
            too_many
                .validate()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::InvalidExclusion)
        );
    }

    #[test]
    fn exclusion_path_hardening_rejects_traversal_ads_trailing_and_controls() {
        for valid in [r"D:\Data\Builds", r"D:\Data\Builds\", "D:/Data/Builds/"] {
            let mut doc = PolicyBuilder::new().build();
            doc.policy.exclusions.inventory_exclusions.push(excl(valid));
            doc.validate()
                .unwrap_or_else(|e| panic!("expected {valid} valid, got {e:?}"));
        }

        for bad in [
            r"C:\\Windows",
            r"C:\\Users",
            r"C:\Program Files\\Palisade",
            r"D:\\Data",
            r"D:\Data\Builds\\",
            r"C:\\",
            r"C:\Windows.\System32",
            r"C:\Program Files\Palisade ",
            r"D:\Data\Builds.",
            r"D:\Data\Builds ",
            r"D:\Data\Builds:stream",
            r"C:\Windows:ads\System32",
            "D:\\Data\\Builds\0",
            "D:\\Data\\\nBuilds",
            "D:\\Data\\\rBuilds",
            "D:\\Data\\\u{202e}Builds",
            r"D:\Builds\",
            "C:foo\\bar",
        ] {
            let mut doc = PolicyBuilder::new().build();
            doc.policy.exclusions.inventory_exclusions.push(excl(bad));
            assert!(
                doc.validate()
                    .unwrap_err()
                    .iter()
                    .any(|e| e.code == ErrorCode::InvalidExclusion),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_bundle_allows_stripped_owner_but_enforces_length_and_path_rules() {
        let mut stripped = PolicyBuilder::new().build();
        stripped
            .policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                owner: String::new(),
                ..excl(r"D:\Data\Builds")
            });
        assert!(
            stripped
                .clone()
                .validate()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::InvalidExclusion && e.path.ends_with("/owner"))
        );
        stripped.clone().validate_bundle().unwrap();

        let mut overlong = PolicyBuilder::new().build();
        overlong
            .policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                owner: "x".repeat(crate::model::perf::limits::MAX_OWNER_CHARS + 1),
                ..excl(r"D:\Data\Builds")
            });
        assert!(
            overlong
                .validate_bundle()
                .unwrap_err()
                .iter()
                .any(|e| e.code == ErrorCode::InvalidExclusion && e.path.ends_with("/owner"))
        );
    }
}
