//! The elevated-process tree (#154).
//!
//! [`ProcessTree`] follows which processes run under which elevation. A
//! process is keyed by [`ProcessKey`] (process ID and creation time), so a
//! reused process ID is a different process: a parent ID resolves only to
//! the process with that ID that was created at or before the child and had
//! not exited before it ([`ProcessTree::resolve`]). An unrelated process
//! that later gets an elevated process's ID never inherits its elevation,
//! and its children are never children of the elevated process.
//!
//! Exited processes stay in a least-recently-used set (default
//! [`DEFAULT_EXITED_CAPACITY`]) so that late-arriving start events and
//! indirect-launch correlations still resolve; resolving an exited process
//! refreshes it. Live processes are never evicted.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::child_process::ImageFacts;
use palisade_policy::elevation_hardening::{ChildDecision, ChildLaunch, ChildOutcome};

use super::indirect::Attribution;

/// The default number of exited processes kept.
pub const DEFAULT_EXITED_CAPACITY: usize = 10_000;

/// Settings of a [`ProcessTree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeConfig {
    /// The most exited processes kept (at least one).
    pub exited_capacity: usize,
}

impl Default for TreeConfig {
    fn default() -> Self {
        Self {
            exited_capacity: DEFAULT_EXITED_CAPACITY,
        }
    }
}

/// That a process runs under an elevation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// The elevation ID.
    pub elevation_id: String,
    /// The process the elevation was granted to.
    pub root: ProcessKey,
    /// How far below the root this process is (`0` for the root).
    pub depth: u32,
}

/// One process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeNode {
    /// The process.
    pub key: ProcessKey,
    /// The parent, resolved.
    pub parent: Option<ProcessKey>,
    /// The image path.
    pub image_path: String,
    /// The elevation it runs under, if any.
    pub membership: Option<Membership>,
    /// The process that asked a broker to start it, if correlated.
    pub attribution: Option<Attribution>,
    /// When it exited.
    pub exited_at: Option<UtcTime>,
    /// Position in the exited LRU.
    lru: Option<u64>,
}

/// What [`ProcessTree::start`] recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// Recorded, with the resolved parent.
    Recorded {
        /// The parent, if it resolved.
        parent: Option<ProcessKey>,
    },
    /// The key was already known.
    Duplicate,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeMetrics {
    /// Processes held.
    pub nodes: usize,
    /// Of them, exited.
    pub exited: usize,
    /// Exited processes evicted from the LRU.
    pub evicted: u64,
    /// Parent IDs that did not resolve.
    pub unresolved_parents: u64,
}

/// The process tree.
#[derive(Clone, Debug)]
pub struct ProcessTree {
    config: TreeConfig,
    nodes: BTreeMap<ProcessKey, TreeNode>,
    /// Exited processes by LRU stamp, least recent first.
    exited: BTreeMap<u64, ProcessKey>,
    next_stamp: u64,
    metrics: TreeMetrics,
}

impl Default for ProcessTree {
    fn default() -> Self {
        Self::new(TreeConfig::default())
    }
}

impl ProcessTree {
    /// An empty tree.
    #[must_use]
    pub fn new(config: TreeConfig) -> Self {
        Self {
            config: TreeConfig {
                exited_capacity: config.exited_capacity.max(1),
            },
            nodes: BTreeMap::new(),
            exited: BTreeMap::new(),
            next_stamp: 0,
            metrics: TreeMetrics::default(),
        }
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> TreeConfig {
        self.config
    }

    /// The counters.
    #[must_use]
    pub fn metrics(&self) -> TreeMetrics {
        TreeMetrics {
            nodes: self.nodes.len(),
            exited: self.exited.len(),
            ..self.metrics
        }
    }

    /// One process.
    #[must_use]
    pub fn get(&self, key: ProcessKey) -> Option<&TreeNode> {
        self.nodes.get(&key)
    }

    /// The process with ID `pid` that existed at `at`: created at or before
    /// it, and not exited before it. A reused ID resolves to the process
    /// that held it at `at`, never to an earlier or later holder.
    #[must_use]
    pub fn resolve(&self, pid: u32, at: UtcTime) -> Option<ProcessKey> {
        let low = ProcessKey {
            pid,
            created: UtcTime(i64::MIN),
        };
        let high = ProcessKey { pid, created: at };
        self.nodes
            .range(low..=high)
            .next_back()
            .filter(|(_, n)| n.exited_at.is_none_or(|e| e >= at))
            .map(|(k, _)| *k)
    }

    /// Like [`Self::resolve`], and refreshes an exited process in the LRU.
    pub fn resolve_and_touch(&mut self, pid: u32, at: UtcTime) -> Option<ProcessKey> {
        let key = self.resolve(pid, at)?;
        self.touch(key);
        Some(key)
    }

    fn touch(&mut self, key: ProcessKey) {
        let stamp = self.stamp();
        if let Some(node) = self.nodes.get_mut(&key)
            && let Some(old) = node.lru.replace(stamp)
        {
            self.exited.remove(&old);
            self.exited.insert(stamp, key);
        }
    }

    const fn stamp(&mut self) -> u64 {
        self.next_stamp += 1;
        self.next_stamp
    }

    /// Records a process start. `parent_pid` resolves at the child's
    /// creation time.
    pub fn start(
        &mut self,
        key: ProcessKey,
        parent_pid: Option<u32>,
        image_path: impl Into<String>,
    ) -> StartOutcome {
        if self.nodes.contains_key(&key) {
            return StartOutcome::Duplicate;
        }
        let parent = parent_pid.and_then(|pid| self.resolve_and_touch(pid, key.created));
        if parent_pid.is_some() && parent.is_none() {
            self.metrics.unresolved_parents += 1;
        }
        self.nodes.insert(
            key,
            TreeNode {
                key,
                parent,
                image_path: image_path.into(),
                membership: None,
                attribution: None,
                exited_at: None,
                lru: None,
            },
        );
        StartOutcome::Recorded { parent }
    }

    /// Records that `key` was granted elevation `elevation_id`, as its
    /// root. Returns whether `key` is known and live.
    pub fn elevate(&mut self, key: ProcessKey, elevation_id: impl Into<String>) -> bool {
        match self.nodes.get_mut(&key) {
            Some(node) if node.exited_at.is_none() => {
                node.membership = Some(Membership {
                    elevation_id: elevation_id.into(),
                    root: key,
                    depth: 0,
                });
                true
            }
            _ => false,
        }
    }

    /// The elevated parent of `key`, if its parent runs under an
    /// elevation.
    #[must_use]
    pub fn elevated_parent(&self, key: ProcessKey) -> Option<&Membership> {
        let parent = self.nodes.get(&key)?.parent?;
        self.nodes.get(&parent)?.membership.as_ref()
    }

    /// The inheritance question for `key`, when its parent runs elevated:
    /// the parent's elevation ID and the child's depth below the root.
    #[must_use]
    pub fn child_launch(&self, key: ProcessKey, child: ImageFacts) -> Option<ChildLaunch> {
        let m = self.elevated_parent(key)?;
        Some(ChildLaunch {
            parent_elevation_id: m.elevation_id.clone(),
            child,
            depth: m.depth.saturating_add(1),
            ..ChildLaunch::default()
        })
    }

    /// Applies the policy's decision for `key`: an inheriting child joins
    /// its parent's elevation one level deeper. Returns whether it joined.
    pub fn apply(&mut self, key: ProcessKey, decision: &ChildDecision) -> bool {
        if decision.outcome != ChildOutcome::Inherit {
            return false;
        }
        let Some(parent) = self.elevated_parent(key).cloned() else {
            return false;
        };
        let Some(node) = self.nodes.get_mut(&key) else {
            return false;
        };
        node.membership = Some(Membership {
            depth: parent.depth.saturating_add(1),
            ..parent
        });
        true
    }

    /// Records that a broker started `key` for `attribution.requester`.
    /// Returns the requester's elevation ID when it runs elevated: the
    /// launch is an indirect launch from that elevation.
    pub fn attribute(&mut self, key: ProcessKey, attribution: Attribution) -> Option<String> {
        let elevation = self
            .nodes
            .get(&attribution.requester)
            .and_then(|n| n.membership.as_ref())
            .map(|m| m.elevation_id.clone());
        self.nodes.get_mut(&key)?.attribution = Some(attribution);
        elevation
    }

    /// Records that `key` exited at `at`. Exited processes beyond the LRU
    /// capacity are evicted, least recently used first.
    pub fn exit(&mut self, key: ProcessKey, at: UtcTime) {
        let stamp = self.stamp();
        let Some(node) = self.nodes.get_mut(&key) else {
            return;
        };
        if node.exited_at.is_some() {
            return;
        }
        node.exited_at = Some(at);
        node.lru = Some(stamp);
        self.exited.insert(stamp, key);
        while self.exited.len() > self.config.exited_capacity {
            if let Some((_, old)) = self.exited.pop_first() {
                self.nodes.remove(&old);
                self.metrics.evicted += 1;
            }
        }
    }

    /// The live processes running under `elevation_id`, deepest first, so
    /// that terminating them in order ends children before parents.
    #[must_use]
    pub fn members(&self, elevation_id: &str) -> Vec<ProcessKey> {
        let mut out: Vec<(u32, ProcessKey)> = self
            .nodes
            .values()
            .filter(|n| n.exited_at.is_none())
            .filter_map(|n| {
                n.membership
                    .as_ref()
                    .filter(|m| m.elevation_id == elevation_id)
                    .map(|m| (m.depth, n.key))
            })
            .collect();
        out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        out.into_iter().map(|(_, k)| k).collect()
    }

    /// Whether any process of `elevation_id` is still live.
    #[must_use]
    pub fn tree_live(&self, elevation_id: &str) -> bool {
        !self.members(elevation_id).is_empty()
    }
}
