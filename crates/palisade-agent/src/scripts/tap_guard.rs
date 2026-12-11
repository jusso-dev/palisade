//! Agent-side trusted-application protection guard (#182).
//!
//! Resolves the spoof-aware creator chain of a new process from
//! [`LineageTracker`] (#100, #173) and hands it to
//! [`palisade_policy::tap::TapEvaluator`]. Runs before the general execution
//! policy when `evaluate_first` is set, so only TAP exceptions can relax it.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use palisade_policy::tap::{
    ChildLaunch, DescendantTrust, ImageIdentity, MAX_TAP_LINEAGE_DEPTH, MainPolicyDecision,
    TapEvaluator, TapVerdict,
};

use super::lolbin_guard::{LineageTracker, ProcessCreationEvent, TrackedProcess};

/// Runtime guard wrapping a compiled [`TapEvaluator`].
#[derive(Clone, Debug)]
pub struct TapRuntimeGuard {
    evaluator: TapEvaluator,
    /// Verified publishers whose signature counts as the operating system's.
    os_publishers: BTreeSet<String>,
}

impl TapRuntimeGuard {
    /// Builds a guard. `os_publishers` are the verified publisher names the
    /// device's OS images are signed with.
    #[must_use]
    pub fn new(evaluator: TapEvaluator, os_publishers: impl IntoIterator<Item = String>) -> Self {
        Self {
            evaluator,
            os_publishers: os_publishers
                .into_iter()
                .map(|p| p.trim().to_ascii_lowercase())
                .collect(),
        }
    }

    /// The compiled evaluator.
    #[must_use]
    pub fn evaluator(&self) -> &TapEvaluator {
        &self.evaluator
    }

    /// Converts a tracked process into the identity the evaluator reads.
    #[must_use]
    pub fn identity(&self, p: &TrackedProcess) -> ImageIdentity {
        ImageIdentity {
            path: p.image_path.clone(),
            original_filename: p.original_filename.clone(),
            publisher: p.publisher.clone(),
            product: p.product_name.clone(),
            os_signed: p
                .publisher
                .as_deref()
                .is_some_and(|pb| self.os_publishers.contains(&pb.trim().to_ascii_lowercase())),
            sha256: p.sha256.clone(),
        }
    }

    /// Spoof-aware creator chain of `child`, nearest first. Follows the real
    /// creator, or the declared parent only when no creator was recorded; an
    /// unresolvable creator ends the walk rather than trusting the declared parent.
    #[must_use]
    pub fn creator_chain(
        &self,
        tracker: &LineageTracker,
        child: &TrackedProcess,
    ) -> Vec<ImageIdentity> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::from([child.key]);
        let mut cursor = child.creator.or(child.declared_parent);
        while let Some(key) = cursor
            && out.len() < MAX_TAP_LINEAGE_DEPTH
            && seen.insert(key)
        {
            let Some(node) = tracker.get(key) else {
                break;
            };
            out.push(self.identity(node));
            cursor = node.creator.or(node.declared_parent);
        }
        out
    }

    /// Validates a process launch against trusted-application protection.
    #[must_use]
    pub fn evaluate_launch(
        &self,
        tracker: &LineageTracker,
        event: &ProcessCreationEvent,
        main_policy: MainPolicyDecision,
        trust: DescendantTrust,
        remote_session: bool,
    ) -> TapVerdict {
        let child = self.identity(&event.process);
        let ancestors = self.creator_chain(tracker, &event.process);
        self.evaluator.evaluate_child(&ChildLaunch {
            child: &child,
            command_line: Some(&event.command_line),
            ancestors: &ancestors,
            main_policy,
            trust,
            remote_session,
        })
    }
}

#[cfg(test)]
mod tests {
    use palisade_policy::model::ControlLevel;
    use palisade_policy::tap::{TapOutcome, TapReason, TapStrength, TrustedAppProtection};

    use super::*;
    use crate::scripts::ProcessLineageKey;

    fn node(
        pid: u32,
        image: &str,
        orig: &str,
        publisher: Option<&str>,
        creator: Option<ProcessLineageKey>,
        declared: Option<ProcessLineageKey>,
    ) -> TrackedProcess {
        TrackedProcess {
            key: ProcessLineageKey {
                pid,
                start_time_ms: i64::from(pid),
            },
            image_path: image.to_owned(),
            file_name: String::new(),
            original_filename: Some(orig.to_owned()),
            product_name: None,
            file_version: None,
            sha256: None,
            publisher: publisher.map(str::to_owned),
            is_trusted: false,
            declared_parent: declared,
            creator,
            logical_parent: None,
            exited_at_ms: None,
        }
    }

    fn event(process: TrackedProcess, command_line: &str) -> ProcessCreationEvent {
        ProcessCreationEvent {
            process,
            command_line: command_line.to_owned(),
            user_sid: None,
            is_admin: false,
            device_hostname: None,
            device_groups: Vec::new(),
            now_ms: 0,
            active_relaxations: Vec::new(),
        }
    }

    fn guard(strength: TapStrength) -> TapRuntimeGuard {
        let cfg = TrustedAppProtection {
            mode: ControlLevel::Enforce,
            strength,
            ..TrustedAppProtection::default()
        };
        TapRuntimeGuard::new(
            TapEvaluator::new(cfg).expect("valid"),
            ["OS Vendor".to_owned()],
        )
    }

    #[test]
    fn spoofed_parent_does_not_hide_word_processor_creator() {
        let mut t = LineageTracker::default();
        let explorer = node(
            10,
            r"C:\Windows\explorer.exe",
            "EXPLORER.EXE",
            Some("OS Vendor"),
            None,
            None,
        );
        let word = node(
            20,
            r"C:\Suite\WINWORD.EXE",
            "WinWord.exe",
            None,
            Some(explorer.key),
            None,
        );
        let ps = node(
            30,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "PowerShell.EXE",
            Some("OS Vendor"),
            Some(word.key),
            Some(explorer.key),
        );
        t.record_start(explorer);
        t.record_start(word);
        t.record_start(ps.clone());
        let g = guard(TapStrength::Flexibility);
        let v = g.evaluate_launch(
            &t,
            &event(ps, "powershell -enc AAAA"),
            MainPolicyDecision::Allowed,
            DescendantTrust::default(),
            false,
        );
        assert_eq!(v.outcome, TapOutcome::Block);
        assert_eq!(v.reason, Some(TapReason::Exploitable));
        assert_eq!(v.lineage, ["WinWord.exe", "PowerShell.EXE"]);
    }

    #[test]
    fn security_strength_walks_tracker_descendants() {
        let mut t = LineageTracker::default();
        let word = node(20, r"C:\Suite\WINWORD.EXE", "WinWord.exe", None, None, None);
        let helper = node(
            21,
            r"C:\Apps\helper.exe",
            "helper.exe",
            Some("Helper Vendor"),
            Some(word.key),
            None,
        );
        let gc = node(
            22,
            r"C:\Temp\tool.exe",
            "tool.exe",
            Some("Other Vendor"),
            Some(helper.key),
            None,
        );
        t.record_start(word);
        t.record_start(helper);
        t.record_start(gc.clone());
        let ev = event(gc, "tool.exe");
        let v = guard(TapStrength::Security).evaluate_launch(
            &t,
            &ev,
            MainPolicyDecision::Allowed,
            DescendantTrust::default(),
            false,
        );
        assert_eq!(v.outcome, TapOutcome::Block);
        assert_eq!(v.lineage, ["WinWord.exe", "helper.exe", "tool.exe"]);
        let v = guard(TapStrength::Flexibility).evaluate_launch(
            &t,
            &ev,
            MainPolicyDecision::Allowed,
            DescendantTrust::default(),
            false,
        );
        assert_eq!(v.outcome, TapOutcome::Allow);
    }

    #[test]
    fn os_publisher_marks_images_os_signed() {
        let g = guard(TapStrength::Flexibility);
        let n = node(
            1,
            r"C:\Windows\System32\cmd.exe",
            "Cmd.Exe",
            Some("os vendor"),
            None,
            None,
        );
        assert!(g.identity(&n).os_signed);
        let n = node(
            2,
            r"C:\Temp\cmd.exe",
            "Cmd.Exe",
            Some("Someone"),
            None,
            None,
        );
        assert!(!g.identity(&n).os_signed);
    }
}
