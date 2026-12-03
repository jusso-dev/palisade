//! Implicit baseline on enforce: visible, time-bounded device-local allows (#69).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::ImplicitBaselineOnEnforce;

/// Default lifetime (and review horizon) for implicit device-local allows, in days (90 days, #69).
pub const DEFAULT_LOCAL_ALLOW_REVIEW_DAYS: u32 = 90;
/// Minimum lifetime for a device-local allow, in seconds (1 day).
pub const MIN_LOCAL_ALLOW_TTL_SECS: i64 = 86_400;
/// Maximum lifetime for a device-local allow, in seconds (365 days).
pub const MAX_LOCAL_ALLOW_TTL_SECS: i64 = 365 * 86_400;

/// How a device-local allow was created during a transition to `enforce`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalAllowOrigin {
    /// File was present at the initial baseline inventory scan (#60) and remained unchanged.
    ExistingAtInstall,
    /// File was observed and learned during the learning window.
    SeenDuringLearning,
}

impl LocalAllowOrigin {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExistingAtInstall => "existing_at_install",
            Self::SeenDuringLearning => "seen_during_learning",
        }
    }
}

/// One candidate file eligible to become a device-local allow when transitioning to `enforce`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BaselineCandidate {
    /// Content SHA-256 hex digest (64 ASCII hex characters).
    pub sha256: String,
    /// Normalised path observed on the device, for operator visibility.
    pub path: String,
    /// Whether the file was discovered during the initial baseline scan (#60).
    pub existing_at_install: bool,
    /// Whether the file has remained unchanged since discovery.
    pub unchanged: bool,
}

/// A visible, time-bounded device-local allow created on transition to `enforce` (#69).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLocalAllow {
    /// Lowercase SHA-256 hex digest pinning the exact file content.
    pub sha256: String,
    /// Path observed when the allow was created.
    pub path: String,
    /// Which implicit baseline policy produced this allow.
    pub origin: LocalAllowOrigin,
    /// Trusted unix timestamp (seconds) when the allow was created.
    pub created_at: i64,
    /// Explicit expiry unix timestamp (seconds); inactive at or after this.
    pub expires_at: i64,
    /// Explicit review date unix timestamp (seconds), at or before `expires_at`.
    pub review_by: i64,
    /// Policy version active when the transition occurred.
    pub policy_version: u64,
    /// Always `true`: implicit device-local allows are never hidden.
    pub visible: bool,
    /// Human-readable reason for the exception register and audit log.
    pub reason: String,
}

impl DeviceLocalAllow {
    /// Whether this allow is active at trusted time `now` (fails closed when `now` is `None`).
    #[must_use]
    pub const fn is_active(&self, now: Option<i64>) -> bool {
        matches!(now, Some(t) if t >= self.created_at && t < self.expires_at)
    }

    /// Whether this allow has expired at trusted time `now`.
    #[must_use]
    pub const fn is_expired(&self, now: Option<i64>) -> bool {
        matches!(now, Some(t) if t >= self.expires_at)
    }

    /// Whether this allow has reached or passed its review date at `now`.
    #[must_use]
    pub const fn is_review_due(&self, now: Option<i64>) -> bool {
        matches!(now, Some(t) if t >= self.review_by)
    }

    /// Projects this allow into an [`ExceptionRegisterEntry`] for audit and governance enumeration.
    #[must_use]
    pub fn to_exception_entry(&self, now: Option<i64>) -> ExceptionRegisterEntry {
        ExceptionRegisterEntry {
            sha256: self.sha256.clone(),
            path: self.path.clone(),
            origin: self.origin,
            created_at: self.created_at,
            expires_at: self.expires_at,
            review_by: self.review_by,
            policy_version: self.policy_version,
            visible: self.visible,
            active: self.is_active(now),
            expired: self.is_expired(now),
            review_due: self.is_review_due(now),
            reason: self.reason.clone(),
        }
    }
}

/// One row exported for the exception register (#69).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptionRegisterEntry {
    /// Pinned content SHA-256 hex digest.
    pub sha256: String,
    /// Observed path.
    pub path: String,
    /// How the device-local allow was created.
    pub origin: LocalAllowOrigin,
    /// Creation timestamp (unix seconds).
    pub created_at: i64,
    /// Explicit expiry timestamp (unix seconds).
    pub expires_at: i64,
    /// Explicit review timestamp (unix seconds).
    pub review_by: i64,
    /// Policy version at creation.
    pub policy_version: u64,
    /// Always `true`: visible in the exception register.
    pub visible: bool,
    /// Whether the entry is currently active at the evaluation timestamp.
    pub active: bool,
    /// Whether the entry has passed its expiry timestamp.
    pub expired: bool,
    /// Whether the entry has reached or passed its review date.
    pub review_due: bool,
    /// Provenance reason.
    pub reason: String,
}

/// In-memory collection of visible, time-bounded device-local allows (#69).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLocalAllowStore {
    entries: Vec<DeviceLocalAllow>,
}

impl DeviceLocalAllowStore {
    /// Creates an empty store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Materialises device-local allows for a transition into `enforce` under `setting`; returns count added.
    pub fn materialize_on_enforce(
        &mut self,
        setting: ImplicitBaselineOnEnforce,
        existing_at_install: &[BaselineCandidate],
        seen_during_learning: &[BaselineCandidate],
        now: i64,
        policy_version: u64,
        ttl_secs: Option<i64>,
    ) -> usize {
        let (origin, candidates, reason_label) = match setting {
            ImplicitBaselineOnEnforce::None => return 0,
            ImplicitBaselineOnEnforce::ExistingAtInstall => (
                LocalAllowOrigin::ExistingAtInstall,
                existing_at_install,
                "Implicit baseline on enforce: file present at initial scan and unchanged",
            ),
            ImplicitBaselineOnEnforce::SeenDuringLearning => (
                LocalAllowOrigin::SeenDuringLearning,
                seen_during_learning,
                "Implicit baseline on enforce: file observed and learned during learning window",
            ),
        };
        let default_ttl = i64::from(DEFAULT_LOCAL_ALLOW_REVIEW_DAYS).saturating_mul(86_400);
        let ttl = ttl_secs
            .unwrap_or(default_ttl)
            .clamp(MIN_LOCAL_ALLOW_TTL_SECS, MAX_LOCAL_ALLOW_TTL_SECS);
        let expires_at = now.saturating_add(ttl);
        let review_offset = if ttl > MIN_LOCAL_ALLOW_TTL_SECS {
            (ttl / 3).saturating_mul(2).max(MIN_LOCAL_ALLOW_TTL_SECS)
        } else {
            ttl
        };
        let review_by = now.saturating_add(review_offset).min(expires_at);

        let mut existing_hashes: BTreeSet<String> =
            self.entries.iter().map(|e| e.sha256.clone()).collect();
        let mut added = 0usize;

        for c in candidates {
            if (origin == LocalAllowOrigin::ExistingAtInstall
                && (!c.existing_at_install || !c.unchanged))
                || !is_valid_sha256(&c.sha256)
            {
                continue;
            }
            let sha256 = c.sha256.to_ascii_lowercase();
            if !existing_hashes.insert(sha256.clone()) {
                continue;
            }
            self.entries.push(DeviceLocalAllow {
                sha256,
                path: c.path.clone(),
                origin,
                created_at: now,
                expires_at,
                review_by,
                policy_version,
                visible: true,
                reason: reason_label.to_owned(),
            });
            added = added.saturating_add(1);
        }
        added
    }

    /// Returns the matching active device-local allow for `sha256` at trusted time `now`.
    #[must_use]
    pub fn active_allow(&self, sha256: &str, now: Option<i64>) -> Option<&DeviceLocalAllow> {
        let target = sha256.to_ascii_lowercase();
        self.entries
            .iter()
            .find(|e| e.sha256 == target && e.is_active(now))
    }

    /// All stored device-local allows (both active and expired), visible for inspection.
    #[must_use]
    pub fn all(&self) -> &[DeviceLocalAllow] {
        &self.entries
    }

    /// All currently active device-local allows at trusted time `now`.
    #[must_use]
    pub fn active(&self, now: Option<i64>) -> Vec<&DeviceLocalAllow> {
        self.entries.iter().filter(|e| e.is_active(now)).collect()
    }

    /// Enumerates every device-local allow as an [`ExceptionRegisterEntry`].
    #[must_use]
    pub fn exception_register(&self, now: Option<i64>) -> Vec<ExceptionRegisterEntry> {
        self.entries
            .iter()
            .map(|e| e.to_exception_entry(now))
            .collect()
    }

    /// Removes entries expired at trusted time `now` and returns how many were removed.
    pub fn prune_expired(&mut self, now: i64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| !e.is_expired(Some(now)));
        before.saturating_sub(self.entries.len())
    }

    /// Number of stored device-local allows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no device-local allows are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn cand(
        sha256: String,
        path: &str,
        existing_at_install: bool,
        unchanged: bool,
    ) -> BaselineCandidate {
        BaselineCandidate {
            sha256,
            path: path.to_owned(),
            existing_at_install,
            unchanged,
        }
    }

    #[test]
    fn none_creates_no_local_allows() {
        let mut store = DeviceLocalAllowStore::new();
        let existing = [cand(sha(1), r"C:\Program Files\App\app.exe", true, true)];
        assert_eq!(
            store.materialize_on_enforce(
                ImplicitBaselineOnEnforce::None,
                &existing,
                &existing,
                10_000,
                1,
                None
            ),
            0
        );
        assert!(store.is_empty() && store.exception_register(Some(10_000)).is_empty());
    }

    #[test]
    fn existing_at_install_keeps_only_unchanged_initial_scan_files_with_expiry_and_visibility() {
        let mut store = DeviceLocalAllowStore::new();
        let candidates = [
            cand(
                sha(1).to_uppercase(),
                r"C:\Program Files\App\unchanged.exe",
                true,
                true,
            ),
            cand(sha(2), r"C:\Program Files\App\modified.exe", true, false),
            cand(sha(3), r"C:\Program Files\App\added_later.exe", false, true),
            cand(
                "not-a-hash".to_owned(),
                r"C:\Program Files\App\bad.exe",
                true,
                true,
            ),
        ];
        let (now, ttl) = (1_700_000_000i64, 30 * 86_400);
        assert_eq!(
            store.materialize_on_enforce(
                ImplicitBaselineOnEnforce::ExistingAtInstall,
                &candidates,
                &[],
                now,
                4,
                Some(ttl)
            ),
            1
        );
        assert_eq!(store.len(), 1);

        let allow = store.active_allow(&sha(1), Some(now)).unwrap().clone();
        assert!(allow.visible && allow.review_by > now && allow.review_by <= allow.expires_at);
        assert_eq!(
            (allow.origin, allow.expires_at, allow.policy_version),
            (LocalAllowOrigin::ExistingAtInstall, now + ttl, 4)
        );
        assert!(store.active_allow(&sha(1), None).is_none());
        assert!(
            store.active_allow(&sha(2), Some(now)).is_none()
                && store.active_allow(&sha(3), Some(now)).is_none()
        );

        for (at, active, review_due, expired) in [
            (now, true, false, false),
            (allow.review_by, true, true, false),
            (allow.expires_at, false, true, true),
        ] {
            let reg = store.exception_register(Some(at));
            assert_eq!(
                (
                    reg.len(),
                    reg[0].visible,
                    reg[0].active,
                    reg[0].review_due,
                    reg[0].expired
                ),
                (1, true, active, review_due, expired)
            );
        }
        assert!(
            store
                .active_allow(&sha(1), Some(allow.expires_at))
                .is_none()
        );
        assert_eq!(store.prune_expired(allow.expires_at), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn seen_during_learning_materialises_learned_files_only() {
        let mut store = DeviceLocalAllowStore::new();
        let learned = [
            cand(sha(10), r"C:\Program Files\Vendor\tool.exe", false, true),
            cand(
                sha(10),
                r"C:\Program Files\Vendor\tool-copy.exe",
                false,
                true,
            ),
        ];
        let now = 2_000_000_000i64;
        assert_eq!(
            store.materialize_on_enforce(
                ImplicitBaselineOnEnforce::SeenDuringLearning,
                &[],
                &learned,
                now,
                9,
                None
            ),
            1
        );
        let reg = store.exception_register(Some(now));
        assert_eq!(reg.len(), 1);
        assert_eq!(
            (reg[0].origin, reg[0].expires_at, reg[0].visible),
            (
                LocalAllowOrigin::SeenDuringLearning,
                now + i64::from(DEFAULT_LOCAL_ALLOW_REVIEW_DAYS) * 86_400,
                true
            )
        );
    }
}
