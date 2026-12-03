//! Validation of performance budgets (`perf.*`) and performance exclusions
//! (`exclusions.*`) (#65, #446).

use super::{ErrorCode, Validator};
use crate::model::perf::limits::{
    DISK_MIN_FREE_MAX_MB, IO_READ_MAX_MBPS, IO_READ_MIN_MBPS, MAX_EXCLUSION_LIFETIME_SECS,
    MAX_EXCLUSIONS, MAX_OWNER_CHARS, MAX_PATTERN_CHARS, MAX_REASON_CHARS, MEMORY_HARD_MIN_MB,
    MEMORY_SOFT_MIN_MB,
};
use crate::model::{PerfBudgets, PerfDeviceClass, PerfExclusion, PolicyDocument};

/// Folders no exclusion may overlap at all, relative to a drive root.
const NEVER_DIRS: &[&str] = &[
    r"program files\palisade",
    r"programdata\palisade",
    r"windows",
];

/// Folders an exclusion may be inside of, but not equal or contain,
/// relative to a drive root.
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
            let path = format!("/policy/perf/by_device_class/{}", class.as_str());
            self.perf_budget_fields(&path, overrides);
        }
        // Check effective budgets per device class after merging with defaults
        // so that e.g. a policy-wide cpu_avg_pct above a class's default burst
        // without a matching cpu_burst_pct is rejected at policy validation.
        for class in PerfDeviceClass::ALL {
            let eff = perf.effective(class);
            let (def_avg, def_burst, def_soft, def_hard, _, _) = class.default_values();
            let avg = eff.cpu_avg_pct.map_or(def_avg, |p| p.as_bp());
            let burst = eff.cpu_burst_pct.map_or(def_burst, |p| p.as_bp());
            if burst < avg {
                let path = if perf.by_device_class.contains_key(&class) {
                    format!(
                        "/policy/perf/by_device_class/{}/cpu_burst_pct",
                        class.as_str()
                    )
                } else {
                    "/policy/perf/cpu_avg_pct".to_owned()
                };
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path,
                    format!(
                        "for device class `{}` effective cpu_burst_pct ({:.2}%) is below cpu_avg_pct ({:.2}%)",
                        class.as_str(),
                        f64::from(burst) / 100.0,
                        f64::from(avg) / 100.0,
                    ),
                );
            }
            if let Some(cap) = eff.cpu_hard_cap_pct.map(crate::model::CpuPercent::as_bp)
                && cap < avg
            {
                let path = if perf.by_device_class.contains_key(&class) {
                    format!(
                        "/policy/perf/by_device_class/{}/cpu_hard_cap_pct",
                        class.as_str()
                    )
                } else {
                    "/policy/perf/cpu_hard_cap_pct".to_owned()
                };
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path,
                    format!(
                        "for device class `{}` effective cpu_hard_cap_pct ({:.2}%) is below cpu_avg_pct ({:.2}%)",
                        class.as_str(),
                        f64::from(cap) / 100.0,
                        f64::from(avg) / 100.0,
                    ),
                );
            }
            let soft = eff.memory_soft_mb.unwrap_or(def_soft);
            let hard = eff.memory_hard_mb.unwrap_or(def_hard);
            if hard <= soft {
                let path = if perf.by_device_class.contains_key(&class) {
                    format!(
                        "/policy/perf/by_device_class/{}/memory_hard_mb",
                        class.as_str()
                    )
                } else {
                    "/policy/perf/memory_soft_mb".to_owned()
                };
                self.push(
                    ErrorCode::SettingOutOfRange,
                    &path,
                    format!(
                        "for device class `{}` effective memory_hard_mb ({hard}) must be above memory_soft_mb ({soft})",
                        class.as_str(),
                    ),
                );
            }
        }
    }

    fn perf_budget_fields(&mut self, base: &str, b: &PerfBudgets) {
        if let (Some(avg), Some(burst)) = (b.cpu_avg_pct, b.cpu_burst_pct)
            && burst < avg
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/cpu_burst_pct"),
                format!("cpu_burst_pct ({burst}%) must be at least cpu_avg_pct ({avg}%)"),
            );
        }
        if let (Some(avg), Some(cap)) = (b.cpu_avg_pct, b.cpu_hard_cap_pct)
            && cap < avg
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/cpu_hard_cap_pct"),
                format!("cpu_hard_cap_pct ({cap}%) must be at least cpu_avg_pct ({avg}%)"),
            );
        }
        if let Some(soft) = b.memory_soft_mb
            && soft < MEMORY_SOFT_MIN_MB
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/memory_soft_mb"),
                format!("{soft} is below {MEMORY_SOFT_MIN_MB}"),
            );
        }
        if let Some(hard) = b.memory_hard_mb
            && hard < MEMORY_HARD_MIN_MB
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/memory_hard_mb"),
                format!("{hard} is below {MEMORY_HARD_MIN_MB}"),
            );
        }
        if let (Some(soft), Some(hard)) = (b.memory_soft_mb, b.memory_hard_mb)
            && hard <= soft
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/memory_hard_mb"),
                format!("memory_hard_mb ({hard}) must be above memory_soft_mb ({soft})"),
            );
        }
        if let Some(io) = b.io_read_mbps_background
            && !(IO_READ_MIN_MBPS..=IO_READ_MAX_MBPS).contains(&io)
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/io_read_mbps_background"),
                format!("{io} is outside {IO_READ_MIN_MBPS}..={IO_READ_MAX_MBPS}"),
            );
        }
        if let Some(disk) = b.disk_space_min_free_mb
            && disk > DISK_MIN_FREE_MAX_MB
        {
            self.push(
                ErrorCode::SettingOutOfRange,
                &format!("{base}/disk_space_min_free_mb"),
                format!("{disk} is above {DISK_MIN_FREE_MAX_MB}"),
            );
        }
    }

    fn perf_exclusions(&mut self, doc: &PolicyDocument) {
        let ex = &doc.policy.exclusions;
        self.exclusion_list(
            "/policy/exclusions/inventory_exclusions",
            &ex.inventory_exclusions,
            false,
            "inventory visibility",
        );
        self.exclusion_list(
            "/policy/exclusions/hash_skip_paths",
            &ex.hash_skip_paths,
            false,
            "content hashing of non-executable files",
        );
        self.exclusion_list(
            "/policy/exclusions/monitoring_exclusions",
            &ex.monitoring_exclusions,
            true,
            "event visibility of child activity",
        );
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
                // Every valid performance exclusion weakens visibility (#65, #446, #10).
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
        if item.owner.trim().is_empty() || item.owner.chars().count() > MAX_OWNER_CHARS {
            self.push(
                ErrorCode::InvalidExclusion,
                &format!("{base}/owner"),
                format!("an exclusion needs an owner of 1 to {MAX_OWNER_CHARS} characters"),
            );
        }
        if item.reason.trim().is_empty() || item.reason.chars().count() > MAX_REASON_CHARS {
            self.push(
                ErrorCode::InvalidExclusion,
                &format!("{base}/reason"),
                format!("an exclusion needs a reason of 1 to {MAX_REASON_CHARS} characters"),
            );
        }
        if let Some(created) = item.created_at {
            let life = item.expires_at.0.saturating_sub(created.0);
            if life <= 0 || life > MAX_EXCLUSION_LIFETIME_SECS {
                self.push(
                    ErrorCode::InvalidExclusion,
                    &format!("{base}/expires_at"),
                    "an exclusion must expire after it is made, within a year",
                );
            }
        }
        if item.pattern.is_empty() || item.pattern.chars().count() > MAX_PATTERN_CHARS {
            self.push(
                ErrorCode::InvalidExclusion,
                &format!("{base}/pattern"),
                format!("pattern must be 1 to {MAX_PATTERN_CHARS} characters"),
            );
            return;
        }
        if allow_sha256 && is_sha256(&item.pattern) {
            return;
        }
        if let Err(msg) = validate_exclusion_path(&item.pattern) {
            self.push(ErrorCode::InvalidExclusion, &format!("{base}/pattern"), msg);
        }
    }
}

fn is_sha256(p: &str) -> bool {
    p.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn norm(path: &str) -> String {
    path.replace('/', "\\")
        .to_lowercase()
        .trim_end_matches('\\')
        .to_owned()
}

fn within(inner: &str, outer: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('\\'))
}

/// Validates an exclusion path prefix against the same rules as
/// `palisade_agent::perf::exclusions::Exclusion::validate` (#65, #446).
fn validate_exclusion_path(pattern: &str) -> Result<(), String> {
    let p = norm(pattern);
    let b = p.as_bytes();
    let drive = b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':');
    if drive && b.len() == 2 {
        return Err(format!(
            "the pattern overlaps the protected location {pattern}"
        ));
    }
    if !drive || b.get(2) != Some(&b'\\') {
        return Err(
            "bad pattern: an absolute path on a drive, such as D:\\Data\\Builds".to_owned(),
        );
    }
    if p.contains(['*', '?', '<', '>', '"', '|']) {
        return Err("bad pattern: no wildcards".to_owned());
    }
    if p.split('\\').any(|c| c == ".." || c == ".") {
        return Err("bad pattern: no . or .. components".to_owned());
    }
    if p.split('\\').count() < 3 {
        return Err(format!(
            "the pattern overlaps the protected location {pattern}"
        ));
    }
    let Some(drive_prefix) = p.get(..2) else {
        return Err(
            "bad pattern: an absolute path on a drive, such as D:\\Data\\Builds".to_owned(),
        );
    };
    for dir in NEVER_DIRS {
        let protected = format!("{drive_prefix}\\{dir}");
        if within(&p, &protected) || within(&protected, &p) {
            return Err(format!(
                "the pattern overlaps the protected location {protected}"
            ));
        }
    }
    for dir in ROOT_DIRS {
        let root = format!("{drive_prefix}\\{dir}");
        if within(&root, &p) {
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

    use crate::model::{
        CpuPercent, OnBattery, PerfBudgets, PerfDeviceClass, PerfExclusion, PolicyDocument,
        Timestamp,
    };
    use crate::test_util::PolicyBuilder;
    use crate::validate::{ErrorCode, Severity};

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
            assert_eq!(parsed.as_bp(), bp);
            assert_eq!(parsed.to_string(), canonical);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{canonical}\""));
            assert_eq!(serde_json::from_str::<CpuPercent>(&json).unwrap(), parsed);
        }
        // JSON numbers are also accepted on input.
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
        doc.policy.perf.cpu_avg_pct = Some("0.75".parse().unwrap());
        doc.policy.perf.cpu_burst_pct = Some("15".parse().unwrap());
        doc.policy.perf.memory_soft_mb = Some(128);
        doc.policy.perf.memory_hard_mb = Some(384);
        doc.policy.perf.io_read_mbps_background = Some(15);
        doc.policy.perf.disk_space_min_free_mb = Some(2048);
        doc.policy.perf.on_battery = Some(OnBattery::Reduce);
        doc.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_avg_pct: Some("0.25".parse().unwrap()),
                cpu_burst_pct: Some("5".parse().unwrap()),
                ..PerfBudgets::default()
            },
        );
        let _validated = doc.clone().validate().unwrap();
        let mut b = [0u8; 16];
        b[0] = 1;
        b[6] = 0x70;
        b[8] = 0x80;
        let tenant = palisade_core::Uuid7::from_bytes(b).unwrap();
        let header = crate::bundle::Header::new(
            crate::bundle::Target {
                tenant,
                scope: crate::bundle::TargetScope::Group(tenant),
            },
            1,
            1_800_000_000_000_000,
        );
        let sources = crate::bundle::SourceRevisions {
            policies: vec![(doc.policy.id, doc.policy.revision)],
            libraries: Vec::new(),
        };
        let bundle = crate::bundle::PolicyBundle::new(
            header,
            crate::bundle::Body::new(doc.clone(), Vec::new(), sources).unwrap(),
        );
        let bytes = bundle.to_bytes().unwrap();
        let decoded =
            crate::bundle::PolicyBundle::decode(&bytes, &crate::bundle::BundleLimits::DEFAULT)
                .unwrap();
        assert_eq!(decoded.body.document().policy.perf, doc.policy.perf);

        // Invalid effective budget: policy-wide avg 15% exceeds server default burst 10%.
        let mut bad = PolicyBuilder::new().build();
        bad.policy.perf.cpu_avg_pct = Some("15".parse().unwrap());
        let errs = bad.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.code == ErrorCode::SettingOutOfRange));
    }

    #[test]
    fn exclusions_reject_unknown_kinds_and_protected_paths_and_warn_on_valid() {
        // Unknown exclusion kind is rejected at deserialisation.
        let mut val = serde_json::to_value(PolicyBuilder::new().build()).unwrap();
        val["policy"]["exclusions"] = serde_json::json!({
            "execution_exclusions": [{
                "pattern": "D:\\Data\\Builds",
                "owner": "ops",
                "reason": "test",
                "expires_at": "2027-01-01T00:00:00Z"
            }]
        });
        assert!(serde_json::from_value::<PolicyDocument>(val).is_err());

        // Valid exclusions validate, round-trip through a bundle, and emit
        // ExclusionWeakensVisibility warnings.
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
        let vis_warnings: Vec<_> = validated
            .warnings()
            .iter()
            .filter(|w| {
                w.code == ErrorCode::ExclusionWeakensVisibility && w.severity == Severity::Warning
            })
            .collect();
        assert_eq!(vis_warnings.len(), 2);

        let mut b = [0u8; 16];
        b[0] = 2;
        b[6] = 0x70;
        b[8] = 0x80;
        let tenant = palisade_core::Uuid7::from_bytes(b).unwrap();
        let header = crate::bundle::Header::new(
            crate::bundle::Target {
                tenant,
                scope: crate::bundle::TargetScope::Group(tenant),
            },
            1,
            1_800_000_000_000_000,
        );
        let sources = crate::bundle::SourceRevisions {
            policies: vec![(doc.policy.id, doc.policy.revision)],
            libraries: Vec::new(),
        };
        let bundle = crate::bundle::PolicyBundle::new(
            header,
            crate::bundle::Body::new(doc.clone(), Vec::new(), sources).unwrap(),
        );
        let bytes = bundle.to_bytes().unwrap();
        let decoded =
            crate::bundle::PolicyBundle::decode(&bytes, &crate::bundle::BundleLimits::DEFAULT)
                .unwrap();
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
        assert_eq!(decoded.body.document().policy.exclusions, expected);

        // Protected OS and agent folders are rejected.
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
                .push(PerfExclusion {
                    pattern: bad_pattern.to_owned(),
                    owner: "ops".to_owned(),
                    reason: "test".to_owned(),
                    created_at: None,
                    expires_at: Timestamp(1_800_000_000 + 86_400),
                });
            let errs = bad.validate().unwrap_err();
            assert!(
                errs.iter().any(|e| e.code == ErrorCode::InvalidExclusion),
                "{bad_pattern}"
            );
        }

        // SHA-256 pattern is only accepted in monitoring_exclusions, not inventory.
        let mut bad_hash = PolicyBuilder::new().build();
        bad_hash
            .policy
            .exclusions
            .inventory_exclusions
            .push(PerfExclusion {
                pattern: format!("sha256:{}", "b".repeat(64)),
                owner: "ops".to_owned(),
                reason: "test".to_owned(),
                created_at: None,
                expires_at: Timestamp(1_800_000_000 + 86_400),
            });
        assert!(bad_hash.validate().is_err());

        // Lifetime over a year is rejected when created_at is set.
        let mut bad_life = PolicyBuilder::new().build();
        bad_life
            .policy
            .exclusions
            .hash_skip_paths
            .push(PerfExclusion {
                pattern: r"D:\Data\Media".to_owned(),
                owner: "ops".to_owned(),
                reason: "large media".to_owned(),
                created_at: Some(Timestamp(1_800_000_000)),
                expires_at: Timestamp(1_800_000_000 + 400 * 86_400),
            });
        assert!(bad_life.validate().is_err());
    }

    #[test]
    fn cpu_percent_deserialisation_and_perf_range_errors_cover_all_bounds() {
        // Deserialise from signed integers, floats, and invalid shapes.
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
        assert!(CpuPercent::from_bp(0).is_none());
        assert!(CpuPercent::from_bp(10_001).is_none());
        assert!(PerfBudgets::default().is_default());

        // Exercise every range check on base and per-device-class overrides.
        let mut bad = PolicyBuilder::new().build();
        bad.policy.perf.cpu_avg_pct = Some("20".parse().unwrap());
        bad.policy.perf.cpu_burst_pct = Some("10".parse().unwrap());
        bad.policy.perf.memory_soft_mb = Some(8);
        bad.policy.perf.memory_hard_mb = Some(8);
        bad.policy.perf.io_read_mbps_background = Some(0);
        bad.policy.perf.disk_space_min_free_mb = Some(2_000_000);
        bad.policy.perf.by_device_class.insert(
            PerfDeviceClass::MultiSession,
            PerfBudgets {
                cpu_avg_pct: Some("8".parse().unwrap()),
                cpu_burst_pct: Some("4".parse().unwrap()),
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

        // Effective memory_hard_mb <= memory_soft_mb when only soft is overridden.
        let mut soft_only = PolicyBuilder::new().build();
        soft_only.policy.perf.memory_soft_mb = Some(400);
        let errs = soft_only.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.code == ErrorCode::SettingOutOfRange));
    }

    #[test]
    fn cpu_hard_cap_pct_validates_against_cpu_avg_pct() {
        let mut ok = PolicyBuilder::new().build();
        ok.policy.perf.cpu_hard_cap_pct = Some("30".parse().unwrap());
        ok.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_hard_cap_pct: Some("15".parse().unwrap()),
                ..PerfBudgets::default()
            },
        );
        assert!(ok.validate().is_ok());

        // Below workstation default cpu_avg_pct (1%).
        let mut too_low = PolicyBuilder::new().build();
        too_low.policy.perf.cpu_hard_cap_pct = Some("0.5".parse().unwrap());
        let errs = too_low.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.code == ErrorCode::SettingOutOfRange
                    && e.path.contains("cpu_hard_cap_pct"))
        );

        // Explicitly below block's cpu_avg_pct.
        let mut block_low = PolicyBuilder::new().build();
        block_low.policy.perf.by_device_class.insert(
            PerfDeviceClass::Server,
            PerfBudgets {
                cpu_avg_pct: Some("5".parse().unwrap()),
                cpu_burst_pct: Some("10".parse().unwrap()),
                cpu_hard_cap_pct: Some("4".parse().unwrap()),
                ..PerfBudgets::default()
            },
        );
        let errs = block_low.validate().unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.code == ErrorCode::SettingOutOfRange
                    && e.path.contains("cpu_hard_cap_pct"))
        );
    }

    #[test]
    fn exclusion_validation_checks_owner_reason_pattern_limits_and_root_dirs() {
        let mut doc = PolicyBuilder::new().build();
        // Empty owner, empty reason, empty pattern, and `expires_at <= created_at`.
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
        // Drive-only `C:` and `.` component.
        for bad_pat in ["C:", r"D:\Data\.\Builds", r"C:\Program Files\Palisade\bin"] {
            doc.policy.exclusions.hash_skip_paths.push(PerfExclusion {
                pattern: bad_pat.to_owned(),
                owner: "ops".to_owned(),
                reason: "test".to_owned(),
                created_at: None,
                expires_at: Timestamp(1_800_086_400),
            });
        }
        // Valid hash_skip_paths entry and `C:\Program Files\Vendor\Data` (inside root dir).
        doc.policy.exclusions.hash_skip_paths.push(PerfExclusion {
            pattern: r"C:\Program Files\Vendor\Data".to_owned(),
            owner: "ops".to_owned(),
            reason: "vendor cache".to_owned(),
            created_at: None,
            expires_at: Timestamp(1_800_086_400),
        });
        let errs = doc.validate().unwrap_err();
        let invalid = errs
            .iter()
            .filter(|e| e.code == ErrorCode::InvalidExclusion)
            .count();
        assert!(
            invalid >= 7,
            "expected >=7 invalid exclusion errors, got {errs:?}"
        );

        // Exceeding MAX_EXCLUSIONS (256) is rejected.
        let mut too_many = PolicyBuilder::new().build();
        for i in 0..=crate::model::perf::limits::MAX_EXCLUSIONS {
            too_many
                .policy
                .exclusions
                .inventory_exclusions
                .push(PerfExclusion {
                    pattern: format!(r"D:\Data\Dir{i}"),
                    owner: "ops".to_owned(),
                    reason: "bulk".to_owned(),
                    created_at: None,
                    expires_at: Timestamp(1_800_086_400),
                });
        }
        let errs = too_many.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.code == ErrorCode::InvalidExclusion));
    }
}
