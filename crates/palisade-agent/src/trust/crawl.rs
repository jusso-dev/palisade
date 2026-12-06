//! Trusted location continuous ACL validation, hash-snapshot crawling,
//! and bounded archive deep-crawl (#116).
//!
//! Uses `palisade_fileid::fsctx::writable` for continuous non-admin ACL
//! verification and `palisade_fileid::archive` (`miniz_oxide`) for bounded,
//! zip-bomb-safe archive expansion (depth ≤ 4, entry count and uncompressed
//! byte caps).

use std::collections::BTreeMap;

use palisade_core::platform::UtcTime;
use palisade_fileid::archive::{ArchiveKind, CrawlBudget, CrawlLimits, CrawlOutput, crawl_archive};
use palisade_fileid::fsctx::acl::{EvaluationOptions, ObjectKind};
use palisade_fileid::fsctx::writable::{
    AncestorRead, AssessOptions, ReadDescriptor, WritabilityCache, assess_ancestors,
};
use palisade_policy::trust::location::{
    MAX_DEEP_CRAWL_DEPTH, TrustedLocation, UnsafeLocationAction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Alert raised when a [`TrustedLocation`] fails continuous ACL validation (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationUnsafeAlert {
    /// Identifier of the affected [`TrustedLocation`].
    pub location_id: String,
    /// Configured location path.
    pub location_path: String,
    /// Specific offending target or ancestor path that is writable or ACL-changeable.
    pub offending_path: String,
    /// Human-readable reason.
    pub reason: String,
    /// Action taken (`suspend_trust` or `warn_only`).
    pub action: UnsafeLocationAction,
    /// UTC timestamp when the unsafe ACL was detected.
    pub detected_at_micros: i64,
}

/// Outcome of validating a [`TrustedLocation`]'s ACL state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocationAclState {
    /// Target directory and all inspected ancestors are safe against non-approved writes.
    Safe {
        /// When this check ran.
        checked_at: UtcTime,
        /// Scheduled time of the next periodic re-check.
        next_check_at: UtcTime,
    },
    /// Target or an ancestor allows non-approved write, delete, `WRITE_DAC`, or `WRITE_OWNER`.
    Unsafe {
        /// Alert raised for telemetry and console notification.
        alert: LocationUnsafeAlert,
        /// Scheduled time of the next periodic re-check.
        next_check_at: UtcTime,
    },
}

impl LocationAclState {
    /// Returns whether trust remains active under this ACL state.
    #[must_use]
    pub const fn is_trust_active(&self) -> bool {
        match self {
            Self::Safe { .. } => true,
            Self::Unsafe { alert, .. } => matches!(alert.action, UnsafeLocationAction::WarnOnly),
        }
    }

    /// Returns whether a periodic re-check is due at `now`.
    #[must_use]
    pub const fn needs_recheck(&self, now: UtcTime) -> bool {
        let next = match self {
            Self::Safe { next_check_at, .. } | Self::Unsafe { next_check_at, .. } => *next_check_at,
        };
        now.0 >= next.0
    }
}

/// Continuous ACL validator for [`TrustedLocation`]s backed by [`WritabilityCache`] (#116).
#[derive(Debug, Default)]
pub struct LocationAclValidator {
    cache: WritabilityCache,
    states: BTreeMap<String, LocationAclState>,
}

impl LocationAclValidator {
    /// Creates a new validator with a fresh [`WritabilityCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates the security descriptor of `location` and its ancestor directories
    /// against `options`, updating cached state and returning the resulting [`LocationAclState`].
    pub fn validate(
        &mut self,
        location: &TrustedLocation,
        target_sd: Option<&ReadDescriptor>,
        ancestors: Vec<AncestorRead>,
        options: &EvaluationOptions,
        now: UtcTime,
    ) -> LocationAclState {
        let writability = assess_ancestors(
            target_sd,
            ObjectKind::Directory,
            ancestors,
            options,
            AssessOptions {
                stop_at_first_writable: true,
            },
            &mut self.cache,
        );

        let interval_micros = i64::try_from(location.acl_recheck_interval_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        let next_check_at = UtcTime(now.0.saturating_add(interval_micros));

        let is_unsafe = writability.file_user_writable
            || writability.first_user_writable_ancestor.is_some()
            || writability.change_perms_by_non_admin;

        let state = if is_unsafe {
            let offending_path = if writability.file_user_writable {
                location.path.clone()
            } else {
                writability
                    .first_user_writable_ancestor
                    .clone()
                    .unwrap_or_else(|| location.path.clone())
            };
            let reason = if writability.target.unreadable {
                "location security descriptor is unreadable (fail-closed)".to_owned()
            } else if writability.change_perms_by_non_admin {
                "non-approved principal holds WRITE_DAC or WRITE_OWNER on location or ancestor"
                    .to_owned()
            } else {
                "non-approved principal holds write/delete rights on location or ancestor"
                    .to_owned()
            };
            LocationAclState::Unsafe {
                alert: LocationUnsafeAlert {
                    location_id: location.id.clone(),
                    location_path: location.path.clone(),
                    offending_path,
                    reason,
                    action: location.on_unsafe_acl,
                    detected_at_micros: now.0,
                },
                next_check_at,
            }
        } else {
            LocationAclState::Safe {
                checked_at: now,
                next_check_at,
            }
        };

        self.states.insert(location.id.clone(), state.clone());
        state
    }

    /// Looks up the last recorded ACL state for `location_id`.
    #[must_use]
    pub fn state_of(&self, location_id: &str) -> Option<&LocationAclState> {
        self.states.get(location_id)
    }
}

/// One file supplied to [`crawl_location_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrawlFileInput {
    /// Full path of the file inside the trusted location.
    pub path: String,
    /// Raw file bytes.
    pub bytes: Vec<u8>,
}

/// One hashed entry harvested during a [`TrustedLocation`] snapshot crawl (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// File path (or `archive!member` virtual path for archive entries).
    pub virtual_path: String,
    /// SHA-256 content digest.
    pub sha256: [u8; 32],
    /// Size in bytes.
    pub size: u64,
    /// Whether the entry appears to be executable or script content.
    pub is_executable: bool,
    /// Whether the entry is an installer container (MSI/MSP) eligible for installer designation.
    pub is_installer: bool,
    /// True if extracted from inside an archive.
    pub from_archive: bool,
}

/// Completed hash-snapshot crawl result for one [`TrustedLocation`] (#116).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationSnapshot {
    /// Identifier of the crawled [`TrustedLocation`].
    pub location_id: String,
    /// UTC timestamp when the snapshot was built.
    pub crawled_at_micros: i64,
    /// Harvested entries keyed by virtual path.
    pub entries: Vec<SnapshotEntry>,
    /// Non-fatal crawl warnings.
    pub warnings: Vec<String>,
    /// Archives rejected due to zip-bomb bounds, depth limits, or corruption.
    pub rejected_archives: Vec<String>,
    /// Total bytes hashed / expanded across the crawl.
    pub total_bytes_inspected: u64,
}

/// Structured diff between two [`LocationSnapshot`]s (#116).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    /// Entries newly added in the current snapshot.
    pub added: Vec<String>,
    /// Entries removed since the previous snapshot.
    pub removed: Vec<String>,
    /// Entries whose SHA-256 changed since the previous snapshot.
    pub changed: Vec<String>,
}

/// Error returned when a snapshot crawl cannot start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocationCrawlError {
    /// Location failed ACL validation and trust is suspended.
    LocationUnsafe(LocationUnsafeAlert),
    /// Removable media locations are never crawled automatically (#116).
    RemovableMediaNotCrawlable,
}

impl std::fmt::Display for LocationCrawlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocationUnsafe(a) => write!(
                f,
                "refusing to crawl unsafe location `{}` ({}): {}",
                a.location_id, a.offending_path, a.reason
            ),
            Self::RemovableMediaNotCrawlable => {
                f.write_str("removable media locations cannot be crawled automatically")
            }
        }
    }
}

impl std::error::Error for LocationCrawlError {}

/// Produces a hash snapshot (with optional bounded archive deep-crawl) for `location` (#116).
///
/// Refuses to crawl if `acl_state` has suspended trust or if `location.is_removable` is set.
/// Archive expansion is hard-bounded to depth ≤ 4 ([`MAX_DEEP_CRAWL_DEPTH`]), entry count,
/// per-entry size, and total uncompressed byte caps to defeat zip bombs.
pub fn crawl_location_snapshot(
    location: &TrustedLocation,
    acl_state: &LocationAclState,
    files: &[CrawlFileInput],
    now: UtcTime,
) -> Result<LocationSnapshot, LocationCrawlError> {
    if location.is_removable {
        return Err(LocationCrawlError::RemovableMediaNotCrawlable);
    }
    if let LocationAclState::Unsafe { alert, .. } = acl_state
        && !acl_state.is_trust_active()
    {
        return Err(LocationCrawlError::LocationUnsafe(alert.clone()));
    }

    let capped_depth = location.deep_crawl.max_depth.clamp(1, MAX_DEEP_CRAWL_DEPTH);
    let limits = CrawlLimits {
        max_total_bytes: location.deep_crawl.max_total_bytes,
        max_entry_bytes: location.deep_crawl.max_entry_bytes,
        max_depth: capped_depth,
        max_entries: location.deep_crawl.max_entries,
    };
    let mut budget = CrawlBudget::new(limits);

    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut rejected_archives = Vec::new();
    let mut total_bytes_inspected: u64 = 0;

    for file in files {
        if !location.matches_path(&file.path) {
            continue;
        }
        let sha256: [u8; 32] = Sha256::digest(&file.bytes).into();
        let size = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
        total_bytes_inspected = total_bytes_inspected.saturating_add(size);

        let archive_kind = ArchiveKind::detect(&file.bytes);
        let is_installer =
            archive_kind == Some(ArchiveKind::Msi) || is_installer_extension(&file.path);
        let is_executable = is_executable_content(&file.path, &file.bytes);

        if is_executable || is_installer {
            entries.push(SnapshotEntry {
                virtual_path: file.path.clone(),
                sha256,
                size,
                is_executable,
                is_installer,
                from_archive: false,
            });
        }

        if location.deep_crawl.enabled && archive_kind.is_some() {
            let mut out = CrawlOutput::default();
            match crawl_archive(&file.path, &file.bytes, &mut budget, &mut out) {
                Ok(()) => {
                    for w in out.warnings {
                        warnings.push(format!("{}: {}", w.path, w.reason));
                    }
                    for item in out.entries {
                        let item_size = u64::try_from(item.bytes.len()).unwrap_or(u64::MAX);
                        let item_exec = is_executable_content(&item.virtual_path, &item.bytes);
                        let item_inst = ArchiveKind::detect(&item.bytes) == Some(ArchiveKind::Msi)
                            || is_installer_extension(&item.virtual_path);
                        if item_exec || item_inst {
                            let digest: [u8; 32] = Sha256::digest(&item.bytes).into();
                            entries.push(SnapshotEntry {
                                virtual_path: item.virtual_path,
                                sha256: digest,
                                size: item_size,
                                is_executable: item_exec,
                                is_installer: item_inst,
                                from_archive: true,
                            });
                        }
                    }
                }
                Err(err) => {
                    rejected_archives.push(format!("{}: {err}", file.path));
                }
            }
        }
    }

    total_bytes_inspected = total_bytes_inspected.saturating_add(budget.extracted_bytes());

    Ok(LocationSnapshot {
        location_id: location.id.clone(),
        crawled_at_micros: now.0,
        entries,
        warnings,
        rejected_archives,
        total_bytes_inspected,
    })
}

/// Computes a structured diff between two [`LocationSnapshot`]s.
#[must_use]
pub fn diff_snapshots(previous: &LocationSnapshot, current: &LocationSnapshot) -> SnapshotDiff {
    let prev: BTreeMap<&str, [u8; 32]> = previous
        .entries
        .iter()
        .map(|e| (e.virtual_path.as_str(), e.sha256))
        .collect();
    let curr: BTreeMap<&str, [u8; 32]> = current
        .entries
        .iter()
        .map(|e| (e.virtual_path.as_str(), e.sha256))
        .collect();

    let mut diff = SnapshotDiff::default();
    for (path, hash) in &curr {
        match prev.get(path) {
            None => diff.added.push((*path).to_owned()),
            Some(old_hash) if old_hash != hash => diff.changed.push((*path).to_owned()),
            Some(_) => {}
        }
    }
    for path in prev.keys() {
        if !curr.contains_key(path) {
            diff.removed.push((*path).to_owned());
        }
    }
    diff
}

fn is_executable_content(path: &str, bytes: &[u8]) -> bool {
    if bytes.get(..2) == Some(b"MZ") {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    [
        ".exe", ".dll", ".sys", ".ocx", ".com", ".cpl", ".ps1", ".psm1", ".psd1", ".bat", ".cmd",
        ".vbs", ".js", ".wsf", ".hta", ".msi", ".msp", ".mst",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_installer_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".msi") || lower.ends_with(".msp")
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_fileid::fsctx::acl::{Ace, SecurityDescriptor, mask};
    use palisade_fileid::fsctx::sid::well_known as wk;
    use palisade_policy::trust::location::{
        DEFAULT_ACL_RECHECK_INTERVAL_SECS, DeepCrawlConfig, LocationGrant,
    };

    const RX: u32 = 0x0012_00A9;
    const MODIFY: u32 = 0x0013_01BF;

    fn read_sd(sd: &SecurityDescriptor) -> ReadDescriptor {
        ReadDescriptor::parse(&sd.to_self_relative().unwrap()).unwrap()
    }

    fn locked_sd() -> ReadDescriptor {
        read_sd(&SecurityDescriptor::new(
            Some(wk::ADMINISTRATORS),
            Some(vec![
                Ace::allow(wk::ADMINISTRATORS, mask::FILE_ALL_ACCESS),
                Ace::allow(wk::USERS, RX),
            ]),
        ))
    }

    fn writable_sd() -> ReadDescriptor {
        read_sd(&SecurityDescriptor::new(
            Some(wk::ADMINISTRATORS),
            Some(vec![Ace::allow(wk::AUTHENTICATED_USERS, MODIFY)]),
        ))
    }

    fn sample_location() -> TrustedLocation {
        TrustedLocation {
            id: "loc-repo".to_owned(),
            name: "Managed Software Repo".to_owned(),
            path: r"C:\SoftwareRepo".to_owned(),
            include_subfolders: true,
            exclude_paths: Vec::new(),
            grants: vec![LocationGrant::Execute],
            process_qualifier: None,
            require_signature: false,
            hash_snapshot: true,
            deep_crawl: DeepCrawlConfig {
                enabled: true,
                max_depth: 3,
                max_total_bytes: 64 * 1024,
                max_entry_bytes: 16 * 1024,
                max_entries: 100,
                designate_installers: true,
            },
            on_unsafe_acl: UnsafeLocationAction::SuspendTrust,
            warn_only_reason: None,
            acl_recheck_interval_secs: DEFAULT_ACL_RECHECK_INTERVAL_SECS,
            is_removable: false,
            removable_device_id: None,
            expires_at_unix_secs: None,
            register: None,
        }
    }

    fn build_zip(entries: &[(&str, u16, &[u8], u32, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, method, payload, uncomp_len, crc) in entries {
            let local_off = u32::try_from(out.len()).unwrap();
            let comp_len = u32::try_from(payload.len()).unwrap();
            let name_len = u16::try_from(name.len()).unwrap();

            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&comp_len.to_le_bytes());
            out.extend_from_slice(&uncomp_len.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(payload);

            // Central directory header
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&comp_len.to_le_bytes());
            central.extend_from_slice(&uncomp_len.to_le_bytes());
            central.extend_from_slice(&name_len.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = u32::try_from(out.len()).unwrap();
        let cd_len = u32::try_from(central.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        out.extend_from_slice(&central);
        // EOCD
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    /// Generates a raw RFC 1951 fixed-Huffman DEFLATE stream expanding to
    /// `1 + 258 * repeats` zero bytes (high compression ratio zip-bomb payload).
    fn deflate_zero_bomb(repeats: usize) -> Vec<u8> {
        struct BitWriter {
            buf: Vec<u8>,
            cur: u8,
            bits: u8,
        }
        impl BitWriter {
            fn push_lsb(&mut self, mut val: u32, count: u8) {
                for _ in 0..count {
                    self.cur |= ((val & 1) as u8) << self.bits;
                    val >>= 1;
                    self.bits += 1;
                    if self.bits == 8 {
                        self.buf.push(self.cur);
                        self.cur = 0;
                        self.bits = 0;
                    }
                }
            }
            fn push_msb(&mut self, val: u32, count: u8) {
                for i in (0..count).rev() {
                    self.push_lsb((val >> i) & 1, 1);
                }
            }
            fn finish(mut self) -> Vec<u8> {
                if self.bits > 0 {
                    self.buf.push(self.cur);
                }
                self.buf
            }
        }
        let mut bw = BitWriter {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        };
        // BFINAL = 1, BTYPE = 01 (fixed Huffman)
        bw.push_lsb(1, 1);
        bw.push_lsb(1, 2);
        // Literal 0x00 -> fixed code 00110000 (0x30, 8 bits MSB-first)
        bw.push_msb(0b0011_0000, 8);
        // Length 258 -> code 285 -> fixed code 11000101 (8 bits MSB-first), dist 1 -> 00000 (5 bits)
        for _ in 0..repeats {
            bw.push_msb(0b1100_0101, 8);
            bw.push_msb(0b00000, 5);
        }
        // End-of-block (256) -> fixed code 0000000 (7 bits MSB-first)
        bw.push_msb(0, 7);
        bw.finish()
    }

    #[test]
    fn writable_location_is_rejected_and_blocks_crawl() {
        let loc = sample_location();
        let opts = EvaluationOptions::default();
        let mut validator = LocationAclValidator::new();

        // Writable target directory -> Unsafe + SuspendTrust -> crawl refused!
        let unsafe_state = validator.validate(
            &loc,
            Some(&writable_sd()),
            vec![AncestorRead {
                path: r"C:\".to_owned(),
                descriptor: Some(locked_sd()),
            }],
            &opts,
            UtcTime(1_000_000),
        );
        assert!(!unsafe_state.is_trust_active());
        assert!(matches!(unsafe_state, LocationAclState::Unsafe { .. }));

        let err =
            crawl_location_snapshot(&loc, &unsafe_state, &[], UtcTime(1_000_000)).unwrap_err();
        assert!(matches!(err, LocationCrawlError::LocationUnsafe(_)));

        // Locked target and ancestor -> Safe
        let safe_state = validator.validate(
            &loc,
            Some(&locked_sd()),
            vec![AncestorRead {
                path: r"C:\".to_owned(),
                descriptor: Some(locked_sd()),
            }],
            &opts,
            UtcTime(2_000_000),
        );
        assert!(safe_state.is_trust_active());
    }

    #[test]
    fn deep_crawl_hashes_nested_zip_and_stops_zip_bomb() {
        let loc = sample_location();
        let opts = EvaluationOptions::default();
        let mut validator = LocationAclValidator::new();
        let safe_state = validator.validate(
            &loc,
            Some(&locked_sd()),
            Vec::new(),
            &opts,
            UtcTime(1_000_000),
        );

        let fake_exe = b"MZ\x90\x00test-binary-payload";
        let good_zip = build_zip(&[(
            "bin/tool.exe",
            0,
            fake_exe,
            u32::try_from(fake_exe.len()).unwrap(),
            crc32(fake_exe),
        )]);

        // Craft a deceptive DEFLATE zip bomb: claims 100 bytes in CD, actually inflates to > 25 KiB (> 16 KiB cap)
        let bomb_deflate = deflate_zero_bomb(120); // 1 + 120 * 258 = 30,961 bytes!
        let bomb_zip = build_zip(&[("bomb.exe", 8, &bomb_deflate, 100, 0)]);

        let files = vec![
            CrawlFileInput {
                path: r"C:\SoftwareRepo\good.zip".to_owned(),
                bytes: good_zip,
            },
            CrawlFileInput {
                path: r"C:\SoftwareRepo\bomb.zip".to_owned(),
                bytes: bomb_zip,
            },
        ];

        let snap = crawl_location_snapshot(&loc, &safe_state, &files, UtcTime(2_000_000)).unwrap();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(
            snap.entries[0].virtual_path,
            r"C:\SoftwareRepo\good.zip!bin\tool.exe"
        );
        assert!(snap.entries[0].from_archive && snap.entries[0].is_executable);
        assert_eq!(snap.rejected_archives.len(), 1);
        assert!(snap.rejected_archives[0].contains("bomb.zip"));
    }
}
