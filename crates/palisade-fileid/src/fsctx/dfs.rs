//! Timed, cached DFS namespace resolution (#54).

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use super::path::{NormalizedPath, Root};

/// Default DFS lookup timeout (2 s).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum chained namespace referrals followed per path.
pub const MAX_HOPS: usize = 4;

/// DFS referral mapping a namespace `entry` prefix to an active `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfsReferral {
    /// Namespace entry prefix (`\\domain\dfs\apps`).
    pub entry: NormalizedPath,
    /// Active target share/path (`\\server\apps`).
    pub target: NormalizedPath,
}

impl DfsReferral {
    /// Returns whether this referral covers a namespace root (`\\domain\dfs`) rather than a link.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.entry.components().is_empty()
    }
}

/// Blocking OS DFS referral lookup backend.
pub trait DfsResolver: Send + Sync + 'static {
    /// Returns the referral covering UNC `path`, or `Ok(None)` if not in DFS.
    fn referral(&self, path: &NormalizedPath) -> io::Result<Option<DfsReferral>>;
}

/// Outcome of [`DfsCache::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DfsOutcome {
    /// Path is not in a DFS namespace (or not UNC).
    NotDfs,
    /// Resolved target path.
    Resolved(NormalizedPath),
    /// Lookup exceeded the timeout or in-flight cap.
    TimedOut,
    /// Lookup failed, looped, or exceeded [`MAX_HOPS`].
    Failed(String),
}

#[derive(Debug, Clone)]
enum Negative {
    TimedOut,
    Failed(String),
}

#[derive(Debug, Clone)]
enum Exact {
    Root(Box<DfsReferral>),
    NotDfs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Slot {
    Share(String),
    Path(String),
}

/// Bounded, timed cache over a [`DfsResolver`].
pub struct DfsCache<R: DfsResolver> {
    resolver: Arc<R>,
    /// Per-lookup timeout.
    pub timeout: Duration,
    /// TTL for positive referrals.
    pub ttl: Duration,
    /// TTL for per-path `NotDfs` and per-share errors/timeouts.
    pub negative_ttl: Duration,
    /// Maximum concurrent timed-out lookup threads.
    pub max_in_flight: usize,
    /// Maximum total cached entries across all tables.
    pub max_entries: usize,
    referrals: Vec<(Instant, DfsReferral)>,
    exact: HashMap<String, (Instant, Exact)>,
    negatives: HashMap<String, (Instant, Negative)>,
    order: VecDeque<Slot>,
    in_flight: Arc<AtomicUsize>,
}

impl<R: DfsResolver> std::fmt::Debug for DfsCache<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DfsCache")
            .field("timeout", &self.timeout)
            .field("referrals", &self.referrals.len())
            .field("exact", &self.exact.len())
            .field("negatives", &self.negatives.len())
            .finish_non_exhaustive()
    }
}

fn share_key(path: &NormalizedPath) -> Option<String> {
    matches!(path.root(), Root::Unc { .. }).then(|| {
        let mut key = path.case_folded();
        if let Some((i, _)) = key.match_indices('\\').nth(3) {
            key.truncate(i);
        }
        key
    })
}

impl<R: DfsResolver> DfsCache<R> {
    /// Creates a cache with default timeout (2 s), TTLs (5 min / 1 min), and bounds (4 / 1024).
    #[must_use]
    pub fn new(resolver: R) -> Self {
        Self {
            resolver: Arc::new(resolver),
            timeout: DEFAULT_TIMEOUT,
            ttl: Duration::from_secs(300),
            negative_ttl: Duration::from_secs(60),
            max_in_flight: 4,
            max_entries: 1024,
            referrals: Vec::new(),
            exact: HashMap::new(),
            negatives: HashMap::new(),
            order: VecDeque::new(),
            in_flight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Drops all cached entries.
    pub fn clear(&mut self) {
        self.referrals.clear();
        self.exact.clear();
        self.negatives.clear();
        self.order.clear();
    }

    /// Resolves `path` through up to [`MAX_HOPS`] DFS referrals.
    pub fn resolve(&mut self, path: &NormalizedPath) -> DfsOutcome {
        self.resolve_at(path, Instant::now())
    }

    /// Resolves `path` using explicit clock `now` (for tests).
    pub fn resolve_at(&mut self, path: &NormalizedPath, now: Instant) -> DfsOutcome {
        let mut current = path.clone();
        for hop in 0..=MAX_HOPS {
            match self.step(&current, now) {
                Ok(Some(next)) => current = next,
                Ok(None) if hop == 0 => return DfsOutcome::NotDfs,
                Ok(None) => return DfsOutcome::Resolved(current),
                Err(Negative::TimedOut) => return DfsOutcome::TimedOut,
                Err(Negative::Failed(e)) => return DfsOutcome::Failed(e),
            }
        }
        DfsOutcome::Failed("DFS referral chain too long or looping".into())
    }

    fn step(
        &mut self,
        path: &NormalizedPath,
        now: Instant,
    ) -> Result<Option<NormalizedPath>, Negative> {
        let Some(share) = share_key(path) else {
            return Ok(None);
        };
        self.referrals
            .retain(|(at, _)| now.saturating_duration_since(*at) < self.ttl);
        if let Some((_, r)) = self
            .referrals
            .iter()
            .filter(|(_, r)| path.starts_with(&r.entry))
            .max_by_key(|(_, r)| r.entry.components().len())
            .cloned()
        {
            return rebase(path, &r);
        }
        let key = path.case_folded();
        if let Some((at, answer)) = self.exact.get(&key) {
            let ttl = match answer {
                Exact::Root(_) => self.ttl,
                Exact::NotDfs => self.negative_ttl,
            };
            if now.saturating_duration_since(*at) < ttl {
                return match answer.clone() {
                    Exact::Root(r) => rebase(path, &r),
                    Exact::NotDfs => Ok(None),
                };
            }
        }
        if let Some((at, neg)) = self.negatives.get(&share)
            && now.saturating_duration_since(*at) < self.negative_ttl
        {
            return Err(neg.clone());
        }
        match self.lookup(path) {
            Ok(Some(r)) if path.starts_with(&r.entry) => {
                if r.is_root() {
                    self.remember(
                        Slot::Path(key),
                        Some((now, Exact::Root(Box::new(r.clone())))),
                        None,
                    );
                } else {
                    self.referrals.push((now, r.clone()));
                    self.remember(Slot::Path(key), None, None);
                }
                rebase(path, &r)
            }
            Ok(Some(_)) => {
                let neg = Negative::Failed("DFS referral does not cover the path".into());
                self.remember(Slot::Share(share), None, Some((now, neg.clone())));
                Err(neg)
            }
            Ok(None) => {
                self.remember(Slot::Path(key), Some((now, Exact::NotDfs)), None);
                Ok(None)
            }
            Err(neg) => {
                self.remember(Slot::Share(share), None, Some((now, neg.clone())));
                Err(neg)
            }
        }
    }

    fn remember(
        &mut self,
        slot: Slot,
        exact: Option<(Instant, Exact)>,
        negative: Option<(Instant, Negative)>,
    ) {
        let new = match (&slot, exact, negative) {
            (Slot::Path(k), Some(e), _) => self.exact.insert(k.clone(), e).is_none(),
            (Slot::Share(k), _, Some(n)) => self.negatives.insert(k.clone(), n).is_none(),
            _ => false,
        };
        if new {
            self.order.push_back(slot);
        }
        while self.exact.len() + self.negatives.len() + self.referrals.len()
            > self.max_entries.max(1)
        {
            match self.order.pop_front() {
                Some(Slot::Path(k)) => {
                    self.exact.remove(&k);
                }
                Some(Slot::Share(k)) => {
                    self.negatives.remove(&k);
                }
                None if !self.referrals.is_empty() => {
                    self.referrals.remove(0);
                }
                None => break,
            }
        }
    }

    fn lookup(&self, path: &NormalizedPath) -> Result<Option<DfsReferral>, Negative> {
        if self.in_flight.load(Ordering::Acquire) >= self.max_in_flight.max(1) {
            return Err(Negative::TimedOut);
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        let (tx, rx) = mpsc::channel();
        let (resolver, in_flight, p) = (
            Arc::clone(&self.resolver),
            Arc::clone(&self.in_flight),
            path.clone(),
        );
        if let Err(e) = std::thread::Builder::new()
            .name("palisade-dfs".into())
            .spawn(move || {
                let r = resolver.referral(&p);
                in_flight.fetch_sub(1, Ordering::AcqRel);
                let _ = tx.send(r);
            })
        {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return Err(Negative::Failed(e.to_string()));
        }
        match rx.recv_timeout(self.timeout) {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(Negative::Failed(e.to_string())),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(Negative::TimedOut),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(Negative::Failed("DFS lookup thread ended".into()))
            }
        }
    }
}

fn rebase(path: &NormalizedPath, r: &DfsReferral) -> Result<Option<NormalizedPath>, Negative> {
    match path.rebase(&r.entry, &r.target) {
        Some(Ok(p)) => Ok(Some(p)),
        Some(Err(e)) => Err(Negative::Failed(e.to_string())),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsctx::normalize_win32;
    use std::sync::Mutex;

    fn p(s: &str) -> NormalizedPath {
        normalize_win32(s).unwrap()
    }

    struct Fake {
        referrals: Vec<(&'static str, &'static str)>,
        gate: Option<Arc<Mutex<()>>>,
        calls: Arc<Mutex<usize>>,
        asked: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }

    impl DfsResolver for Fake {
        fn referral(&self, path: &NormalizedPath) -> io::Result<Option<DfsReferral>> {
            *self.calls.lock().unwrap() += 1;
            self.asked.lock().unwrap().push(path.case_folded());
            let _gate = self.gate.as_ref().map(|g| g.lock().unwrap());
            if self.fail {
                return Err(io::Error::other("server unreachable"));
            }
            Ok(self
                .referrals
                .iter()
                .map(|(e, t)| (p(e), p(t)))
                .filter(|(e, _)| path.starts_with(e))
                .max_by_key(|(e, _)| e.components().len())
                .map(|(entry, target)| DfsReferral { entry, target }))
        }
    }

    type FakeSetup = (Fake, Arc<Mutex<usize>>, Arc<Mutex<Vec<String>>>);

    fn fake(referrals: Vec<(&'static str, &'static str)>) -> FakeSetup {
        let (calls, asked) = (Arc::new(Mutex::new(0)), Arc::new(Mutex::new(Vec::new())));
        (
            Fake {
                referrals,
                gate: None,
                calls: Arc::clone(&calls),
                asked: Arc::clone(&asked),
                fail: false,
            },
            calls,
            asked,
        )
    }

    fn asked_under(log: &Arc<Mutex<Vec<String>>>, prefix: &str) -> usize {
        log.lock()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with(prefix))
            .count()
    }

    #[test]
    fn resolution_caching_roots_and_scoping() {
        let (f, calls, log) = fake(vec![
            (r"\\corp\dfs\apps", r"\\srv1\apps$"),
            (r"\\corp\dfs\tools", r"\\srv2\x64"),
        ]);
        let (mut c, now) = (DfsCache::new(f), Instant::now());
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\Tool\a.exe"), now),
            DfsOutcome::Resolved(p(r"\\srv1\apps$\Tool\a.exe"))
        );
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\tools\b.exe"), now),
            DfsOutcome::Resolved(p(r"\\srv2\x64\b.exe"))
        );
        let before = asked_under(&log, r"\\CORP\");
        assert_eq!(
            c.resolve_at(&p(r"\\CORP\DFS\APPS\Other\c.exe"), now),
            DfsOutcome::Resolved(p(r"\\srv1\apps$\Other\c.exe"))
        );
        assert_eq!(asked_under(&log, r"\\CORP\"), before);
        assert_eq!(
            c.resolve_at(&p(r"\\plain\share\x.exe"), now),
            DfsOutcome::NotDfs
        );
        assert_eq!(c.resolve_at(&p(r"C:\x.exe"), now), DfsOutcome::NotDfs);
        let n = *calls.lock().unwrap();
        assert_eq!(
            c.resolve_at(&p(r"\\PLAIN\SHARE\X.EXE"), now),
            DfsOutcome::NotDfs
        );
        assert_eq!(*calls.lock().unwrap(), n);
        assert_eq!(
            c.resolve_at(
                &p(r"\\plain\share\x.exe"),
                now + c.negative_ttl + Duration::from_secs(1)
            ),
            DfsOutcome::NotDfs
        );
        assert_eq!(*calls.lock().unwrap(), n + 1);

        let (f, calls, log) = fake(vec![
            (r"\\corp\dfs", r"\\ns\root"),
            (r"\\corp\dfs\apps", r"\\srv\apps"),
        ]);
        let mut c = DfsCache::new(f);
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs"), now),
            DfsOutcome::Resolved(p(r"\\ns\root"))
        );
        let n = *calls.lock().unwrap();
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\f"), now),
            DfsOutcome::Resolved(p(r"\\srv\apps\f"))
        );
        assert!(*calls.lock().unwrap() > n);
        let n = *calls.lock().unwrap();
        assert_eq!(
            c.resolve_at(&p(r"\\CORP\DFS"), now),
            DfsOutcome::Resolved(p(r"\\ns\root"))
        );
        assert_eq!(*calls.lock().unwrap(), n);
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\docs\g"), now),
            DfsOutcome::Resolved(p(r"\\ns\root\docs\g"))
        );
        let before = asked_under(&log, r"\\CORP\");
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\deeper\h"), now),
            DfsOutcome::Resolved(p(r"\\srv\apps\deeper\h"))
        );
        assert_eq!(asked_under(&log, r"\\CORP\"), before);
        assert!(
            DfsReferral {
                entry: p(r"\\corp\dfs"),
                target: p(r"\\ns\root")
            }
            .is_root()
        );

        let (f, calls, log) = fake(vec![(r"\\corp\dfs\apps", r"\\srv\apps")]);
        let mut c = DfsCache::new(f);
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\other\f"), now),
            DfsOutcome::NotDfs
        );
        let before = asked_under(&log, r"\\CORP\");
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\f"), now),
            DfsOutcome::Resolved(p(r"\\srv\apps\f"))
        );
        assert_eq!(asked_under(&log, r"\\CORP\"), before + 1);
        let n = *calls.lock().unwrap();
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\other\f"), now),
            DfsOutcome::NotDfs
        );
        assert_eq!(*calls.lock().unwrap(), n);
    }

    #[test]
    fn chains_timeouts_failures_and_bounds() {
        let (f, _, _) = fake(vec![
            (r"\\corp\dfs\apps", r"\\corp\inner\apps"),
            (r"\\corp\inner\apps", r"\\srv\apps"),
        ]);
        assert_eq!(
            DfsCache::new(f).resolve(&p(r"\\corp\dfs\apps\a.exe")),
            DfsOutcome::Resolved(p(r"\\srv\apps\a.exe"))
        );
        let (f, _, _) = fake(vec![
            (r"\\a\dfs\x", r"\\b\dfs\x"),
            (r"\\b\dfs\x", r"\\a\dfs\x"),
        ]);
        assert!(matches!(
            DfsCache::new(f).resolve(&p(r"\\a\dfs\x\f.exe")),
            DfsOutcome::Failed(_)
        ));

        let (mut f, _, _) = fake(vec![(r"\\corp\dfs\apps", r"\\srv\apps")]);
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().unwrap();
        f.gate = Some(Arc::clone(&gate));
        let mut c = DfsCache::new(f);
        c.timeout = Duration::from_millis(20);
        let (now, started) = (Instant::now(), Instant::now());
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\a.exe"), now),
            DfsOutcome::TimedOut
        );
        assert!(started.elapsed() < Duration::from_millis(400));
        assert_eq!(
            c.resolve_at(&p(r"\\corp\dfs\apps\b.exe"), now),
            DfsOutcome::TimedOut
        );
        assert_eq!(c.in_flight.load(Ordering::Acquire), 1);
        c.max_in_flight = 1;
        assert_eq!(
            c.resolve_at(&p(r"\\other\dfs\c.exe"), now),
            DfsOutcome::TimedOut
        );
        assert_eq!(c.in_flight.load(Ordering::Acquire), 1);
        drop(held);

        let (mut f, _, _) = fake(vec![]);
        f.fail = true;
        assert!(matches!(
            DfsCache::new(f).resolve(&p(r"\\corp\dfs\a.exe")),
            DfsOutcome::Failed(_)
        ));

        let (f, _, _) = fake(vec![]);
        let mut c = DfsCache::new(f);
        c.max_entries = 3;
        for i in 0..10 {
            assert_eq!(
                c.resolve_at(&p(&format!(r"\\srv{i}\share\x.exe")), now),
                DfsOutcome::NotDfs
            );
        }
        assert!(c.exact.len() + c.negatives.len() + c.referrals.len() <= 3);
        assert_eq!(c.order.len(), c.exact.len() + c.negatives.len());
        c.clear();
        assert!(c.negatives.is_empty() && c.exact.is_empty());
    }
}
