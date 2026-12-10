//! The child-process decision cache (#175).
//!
//! Process creation is hot (the issue's budget is 1,000 creations a
//! second with 200 rules), and most launches repeat. Decisions are cached
//! per `(parent image id, child image id, command-line hash)`, plus a
//! digest of the rest of what can change a decision: every image fact a
//! rule can test (path, file name, original file name, digest, publisher,
//! product, writability) of the child, the parent, the ancestors and the
//! brokered requester, and the user facts. An image's digest says what it
//! is, not where it runs from, so the facts are hashed even when the digest
//! is known. The cache is bounded, and is dropped whole when the policy
//! changes.

use std::collections::{HashMap, VecDeque};

use palisade_policy::child_process::{Decision, ImageFacts, LaunchRequest};
use sha2::{Digest, Sha256};

/// The default number of cached decisions.
pub const DEFAULT_CAPACITY: usize = 4096;

/// A stable identity for a process image: its SHA-256 when known, its
/// lower-case path otherwise.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ImageId(String);

impl ImageId {
    /// The identity of `facts`.
    #[must_use]
    pub fn of(facts: &ImageFacts) -> Self {
        if let Some(h) = facts.sha256.as_deref().filter(|h| !h.is_empty()) {
            return Self(format!("sha256:{}", h.to_ascii_lowercase()));
        }
        let path = facts
            .path
            .as_deref()
            .or(facts.file_name.as_deref())
            .unwrap_or("")
            .replace('/', "\\")
            .to_lowercase();
        let mut id = format!("path:{path}");
        // A path alone does not say whether the image was replaced; the
        // facts the rules read are part of the identity.
        for part in [
            facts.original_filename.as_deref(),
            facts.publisher.as_deref(),
            facts.product.as_deref(),
        ] {
            id.push('|');
            id.push_str(part.unwrap_or(""));
        }
        id.push('|');
        id.push_str(match facts.user_writable {
            Some(true) => "w",
            Some(false) => "r",
            None => "?",
        });
        Self(id)
    }

    /// The identity text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The cache key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// The creating process's image.
    pub parent_image_id: ImageId,
    /// The image being started.
    pub child_image_id: ImageId,
    /// SHA-256 of the command line, or zeros when it was not captured.
    pub cmdline_hash: [u8; 32],
    /// SHA-256 of every image fact of the child, the parent, the ancestors
    /// and the requester, and the user facts.
    pub context_hash: [u8; 32],
}

impl CacheKey {
    /// The key for `req`.
    #[must_use]
    pub fn of(req: &LaunchRequest) -> Self {
        let cmdline_hash = req
            .command_line
            .as_deref()
            .map_or([0; 32], |c| Sha256::digest(c.as_bytes()).into());
        let mut h = Sha256::new();
        field(&mut h, "|child");
        image_facts(&mut h, &req.child);
        field(&mut h, "|parent");
        image_facts(&mut h, &req.parent);
        field(&mut h, "|ancestors");
        for a in &req.ancestors {
            image_facts(&mut h, a);
        }
        field(&mut h, "|requester");
        if let Some(r) = &req.requester {
            field(&mut h, r.broker.as_str());
            image_facts(&mut h, &r.requester);
            field(&mut h, "|requester_ancestors");
            for a in &r.ancestors {
                image_facts(&mut h, a);
            }
        }
        field(&mut h, "|user");
        let u = &req.user;
        field(&mut h, u.sid.as_deref().unwrap_or(""));
        for g in u.groups.iter().flatten() {
            field(&mut h, g);
        }
        field(&mut h, flag(u.is_admin));
        field(&mut h, flag(u.is_elevated));
        Self {
            parent_image_id: ImageId::of(&req.parent),
            child_image_id: ImageId::of(&req.child),
            cmdline_hash,
            context_hash: h.finalize().into(),
        }
    }
}

/// Hashes one length-prefixed field.
fn field(h: &mut Sha256, s: &str) {
    h.update(u64::try_from(s.len()).unwrap_or(u64::MAX).to_le_bytes());
    h.update(s.as_bytes());
}

const fn flag(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "1",
        Some(false) => "0",
        None => "?",
    }
}

/// Hashes every image fact a rule can test, so two images that differ in
/// any of them (the same digest run from another path, say) never share a
/// decision. An absent fact differs from an empty one.
fn image_facts(h: &mut Sha256, f: &ImageFacts) {
    for part in [
        f.path.as_deref(),
        f.file_name.as_deref(),
        f.original_filename.as_deref(),
        f.sha256.as_deref(),
        f.publisher.as_deref(),
        f.product.as_deref(),
    ] {
        match part {
            Some(v) => {
                field(h, "+");
                field(h, v);
            }
            None => field(h, "-"),
        }
    }
    field(h, flag(f.user_writable));
}

/// Hit and miss counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Lookups answered from the cache.
    pub hits: u64,
    /// Lookups that were evaluated.
    pub misses: u64,
    /// Entries dropped to stay within capacity.
    pub evictions: u64,
}

/// A bounded, first-in-first-out decision cache, tied to one policy
/// generation.
#[derive(Debug)]
pub struct DecisionCache {
    capacity: usize,
    generation: u64,
    map: HashMap<CacheKey, Decision>,
    order: VecDeque<CacheKey>,
    stats: CacheStats,
}

impl DecisionCache {
    /// An empty cache holding at most `capacity` decisions (at least one).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            generation: 0,
            map: HashMap::with_capacity(capacity.min(DEFAULT_CAPACITY)),
            order: VecDeque::with_capacity(capacity.min(DEFAULT_CAPACITY)),
            stats: CacheStats::default(),
        }
    }

    /// Drops every decision if the policy generation changed.
    pub fn set_generation(&mut self, generation: u64) {
        if generation != self.generation {
            self.generation = generation;
            self.clear();
        }
    }

    /// Drops every decision.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// The cached decision for `key`, or `evaluate`'s, which is cached.
    pub fn get_or_insert_with(
        &mut self,
        key: CacheKey,
        evaluate: impl FnOnce() -> Decision,
    ) -> Decision {
        if let Some(d) = self.map.get(&key) {
            self.stats.hits += 1;
            return d.clone();
        }
        self.stats.misses += 1;
        let d = evaluate();
        while self.map.len() >= self.capacity {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if self.map.remove(&old).is_some() {
                self.stats.evictions += 1;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, d.clone());
        d
    }

    /// The number of cached decisions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The counters.
    #[must_use]
    pub const fn stats(&self) -> CacheStats {
        self.stats
    }
}

impl Default for DecisionCache {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}
