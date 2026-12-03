//! A single large file crosses several read allowances inside one listing entry.

use super::*;
use crate::inventory::store::sqlite::{SqliteStore, tests::TestDb};
use crate::perf::schedule::{Decision, PauseReason};
use crate::perf::throttle::{BudgetThrottle, Meter, Metered, SharedDecision, Sleeper};
use crate::platform::SystemClock;
use palisade_core::platform::Clock as _;
use palisade_fileid::identity::{
    ContentReadBudget, IdentifyError, IdentityContext, Tier, Tiers, identify_open,
    identify_open_with_read_budget,
};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, atomic::AtomicBool};
use std::time::Instant;

const SIZE: usize = 4_000_000;
const RATE: u64 = SIZE as u64;

#[derive(Default)]
struct Observations {
    read: u64,
    largest_read: u64,
    waits: Vec<(u64, Duration)>,
}

struct RecordReads<'a> {
    limits: &'a mut dyn ContentReadBudget,
    log: Arc<Mutex<Observations>>,
}

impl ContentReadBudget for RecordReads<'_> {
    fn grant(&mut self, requested: NonZeroUsize) -> Option<NonZeroUsize> {
        self.limits.grant(requested)
    }
    fn cancelled(&mut self) -> bool {
        self.limits.cancelled()
    }
    fn record(&mut self, bytes: u64) {
        let mut log = self.log.lock().unwrap();
        log.read += bytes;
        log.largest_read = log.largest_read.max(bytes);
        self.limits.record(bytes);
    }
}

struct File {
    path: PathBuf,
    log: Arc<Mutex<Observations>>,
}

impl File {
    fn identify_open(&self, budget: Option<&mut dyn ContentReadBudget>) -> Option<Identified> {
        let ctx = IdentityContext::untrusted(0);
        let tiers = Tiers::only(Tier::Hash).union(Tiers::only(Tier::Classify));
        let mut file = std::fs::File::open(&self.path).unwrap();
        let result = match budget {
            Some(limits) => identify_open_with_read_budget(
                &self.path,
                &mut file,
                tiers,
                &ctx,
                &mut RecordReads {
                    limits,
                    log: self.log.clone(),
                },
            ),
            None => identify_open(&self.path, &mut file, tiers, &ctx),
        };
        match result {
            Err(IdentifyError::ReadPaused) => None,
            r => Some(Identified::Known {
                summary: Box::new(IdentitySummary::from_identity(&r.unwrap())),
                user_writable: None,
            }),
        }
    }
}

impl Identifier for File {
    fn identify(&mut self, _: EntryKey) -> Identified {
        self.identify_open(None).unwrap()
    }

    fn identify_for_scan(
        &mut self,
        _: EntryKey,
        budget: &mut dyn ContentReadBudget,
    ) -> Option<Identified> {
        self.identify_open(Some(budget))
    }
}

struct Wait {
    log: Arc<Mutex<Observations>>,
    pause: Option<Arc<SharedDecision>>,
}

impl Sleeper for Wait {
    fn sleep(&mut self, duration: Duration) {
        {
            let mut log = self.log.lock().unwrap();
            let bytes = log.read;
            log.waits.push((bytes, duration));
        }
        std::thread::sleep(duration);
        if let Some(d) = self.pause.take() {
            d.set(Decision::Pause(PauseReason::UserActive));
        }
    }
}

#[test]
fn large_file_pause_replays_the_uncommitted_file_and_charges_each_read_once() {
    let temp = TestDb::new("within-file");
    let db = temp.path();
    let path = db.with_file_name("large.ps1");
    let mut body = vec![b' '; SIZE];
    body[..8].copy_from_slice(b"# large ");
    std::fs::write(&path, &body).unwrap();
    let sha = palisade_proto::comms::repo::content_sha256(&body).to_string();
    assert_eq!(
        sha,
        "f69c0d35f05c2590de08eda5e1a53f41726b0e37068e27d0681ed443a9824500"
    );
    let log = Arc::new(Mutex::new(Observations::default()));
    let mut file = File {
        path,
        log: log.clone(),
    };
    let Identified::Known { summary, .. } = file.identify(key(1)) else {
        panic!("fixture must have an identity")
    };
    assert_eq!(summary.sha256.as_deref(), Some(sha.as_str()));

    let mut store = SqliteStore::open(&db).unwrap();
    let mut volume = FakeVolume::with_journal().file(1, r"C:\Tools\large.ps1");
    let mut engine = Engine::new(&InventoryScope::default());
    let meter = Arc::new(Meter::default());
    let decision = Arc::new(SharedDecision::new(10_000));
    let stop = Arc::new(AtomicBool::new(false));
    let mut identifier = Metered::new(Box::new(file), meter.clone());
    let mut run = |store: &mut SqliteStore, pause| {
        let mut throttle = BudgetThrottle::new(
            stop.clone(),
            decision.clone(),
            meter.clone(),
            &SystemClock,
            RATE,
        )
        .with_sleeper(
            Box::new(Wait {
                log: log.clone(),
                pause,
            }),
            1,
        );
        engine
            .scan(
                &mut volume,
                store,
                &mut identifier,
                &mut throttle,
                &|| (SystemClock.now_utc(), SystemClock.monotonic()),
                Discovery::InitialScan,
            )
            .unwrap()
    };

    let partial = run(&mut store, Some(decision.clone()));
    assert!(!partial.complete && partial.deltas.is_empty());
    drop(store);
    let mut store = SqliteStore::open(&db).unwrap();
    assert!(store.get(&key(1)).unwrap().is_none());
    let checkpoint = store.checkpoint(SERIAL).unwrap().unwrap();
    assert_eq!((checkpoint.next_reference, checkpoint.files_seen), (0, 0));
    assert_eq!(log.lock().unwrap().read, RATE / 4);
    *log.lock().unwrap() = Observations::default();
    decision.set(Decision::Run {
        cpu_bp: 10_000,
        shrink_caches: false,
    });

    let start = Instant::now();
    let completed = run(&mut store, None);
    let elapsed = start.elapsed();
    assert!(completed.complete && completed.added == 1);
    assert_eq!(
        store.get(&key(1)).unwrap().unwrap().identity.as_ref(),
        Some(summary.as_ref())
    );
    let log = log.lock().unwrap();
    assert_eq!(log.read, RATE);
    assert!(log.largest_read <= 64 * 1024);
    assert_eq!(
        log.waits,
        (1..=4)
            .map(|n| (n * RATE / 4, Duration::from_millis(250)))
            .collect::<Vec<_>>()
    );
    assert!(elapsed >= Duration::from_secs(1));
    assert_eq!(meter.take(), 0);
    eprintln!(
        "4,000,000 bytes; largest read {}; waits {:?}; elapsed {elapsed:?}; SHA-256 {sha}",
        log.largest_read, log.waits
    );
}

#[test]
fn paused_consistency_read_preserves_the_previous_entry_and_rename_for_replay() {
    use crate::inventory::scope::ScanPriority;
    use crate::inventory::subsystem::PacedThrottle;
    use std::sync::atomic::Ordering;

    struct Paused;
    impl Identifier for Paused {
        fn identify(&mut self, _: EntryKey) -> Identified {
            panic!("scan must use the read budget")
        }
        fn identify_for_scan(
            &mut self,
            _: EntryKey,
            _: &mut dyn ContentReadBudget,
        ) -> Option<Identified> {
            None
        }
    }
    let mut entry = InvEntry::new(
        key(1),
        r"C:\Tools\previous.ps1".into(),
        UtcTime(1),
        Discovery::InitialScan,
    );
    entry.identity = Some(IdentitySummary {
        sha256: Some("previous digest".into()),
        ..Default::default()
    });
    let mut store = MemoryStore::default();
    store.put(entry.clone()).unwrap();
    let mut volume = FakeVolume::with_journal().file(1, r"C:\Tools\renamed.ps1");
    let stop = Arc::new(AtomicBool::new(false));
    let mut throttle = PacedThrottle::new(stop.clone(), ScanPriority::Normal);
    let partial = Engine::new(&InventoryScope::default())
        .scan(
            &mut volume,
            &mut store,
            &mut Paused,
            &mut throttle,
            &|| (UtcTime(2), MonotonicTime(0)),
            Discovery::Rescan,
        )
        .unwrap();
    assert!(!partial.complete && partial.deltas.is_empty());
    assert_eq!(store.get(&key(1)).unwrap(), Some(entry));
    let checkpoint = store.checkpoint(SERIAL).unwrap().unwrap();
    assert!(checkpoint.reconcile);
    assert_eq!((checkpoint.next_reference, checkpoint.files_seen), (0, 0));
    // The worker with no explicit I/O cap still checks cancellation between reads.
    let read = NonZeroUsize::new(65_536).unwrap();
    let budget = throttle.read_budget().unwrap();
    assert_eq!(budget.grant(read), Some(read));
    stop.store(true, Ordering::Relaxed);
    assert!(budget.cancelled());
    assert_eq!(budget.grant(read), None);
}
