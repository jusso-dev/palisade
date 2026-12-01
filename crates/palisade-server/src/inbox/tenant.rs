//! Distinct tenant subjects and files under each enrolled group's published policy.
use std::collections::BTreeMap;

use super::scan::{Coverage, Scan};
use palisade_proto::events::Sha256Hex;

/// A single unmanaged occurrence keeps a subject unmanaged tenant-wide.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SubjectState {
    Denied,
    Decided,
    Unmanaged,
}

#[derive(Default)]
pub(super) struct TenantCoverage {
    groups: usize,
    groups_with_policy: usize,
    subjects: BTreeMap<String, SubjectState>,
    files: BTreeMap<Sha256Hex, bool>,
    coverage: Coverage,
}

impl TenantCoverage {
    /// Each enrolled device belongs to a single group. A subject or file
    /// seen in several groups is covered only where every group decides it.
    pub(super) fn include(&mut self, scan: Scan) {
        let c = scan.coverage;
        self.groups += 1;
        self.groups_with_policy += usize::from(c.policy);
        self.coverage.executions += c.executions;
        self.coverage.executions_decided += c.executions_decided;
        self.coverage.executions_allowed += c.executions_allowed;
        self.coverage.executions_denied += c.executions_denied;
        self.coverage.devices += c.devices;
        self.coverage.devices_decided += c.devices_decided;
        for subject in scan.decided {
            let state = if subject.denied {
                SubjectState::Denied
            } else {
                SubjectState::Decided
            };
            self.subjects
                .entry(subject.key)
                .and_modify(|s| *s = (*s).max(state))
                .or_insert(state);
            for hash in subject.files {
                self.files.entry(hash).or_insert(true);
            }
        }
        for subject in scan.candidates {
            self.subjects.insert(subject.key, SubjectState::Unmanaged);
            for hash in subject.dimensions.files {
                self.files.entry(hash).or_insert(true);
            }
            for hash in subject.files {
                self.files.insert(hash, false);
            }
        }
    }

    pub(super) fn finish(mut self) -> Coverage {
        let c = &mut self.coverage;
        c.policy = self.groups > 0 && self.groups == self.groups_with_policy;
        c.apps_detected = self.subjects.len();
        c.apps_unmanaged = self
            .subjects
            .values()
            .filter(|&&s| s == SubjectState::Unmanaged)
            .count();
        c.apps_decided = c.apps_detected - c.apps_unmanaged;
        c.apps_denied = self
            .subjects
            .values()
            .filter(|&&s| s == SubjectState::Denied)
            .count();
        c.files_detected = self.files.len();
        c.files_decided = self.files.values().filter(|&&v| v).count();
        c.update_percentages();
        self.coverage
    }
}
