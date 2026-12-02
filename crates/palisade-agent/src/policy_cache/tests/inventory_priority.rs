//! Observe page arrivals on the running budgeted subsystem while replacing its signed policy.
use std::sync::Mutex;
use std::time::{Duration, Instant};

use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_policy::model::{InventorySettings, ScanPriority};
use tokio::sync::oneshot;

use super::*;
use crate::inventory::{
    engine::{Identified, Identifier, Listed, SourceError, VolumeSource},
    entry::{Discovery, EntryKey},
    scope::InventoryScope,
    store::JournalCursor,
    subsystem::{InventorySubsystem, Volume, VolumeProvider},
    track::Change,
};
use crate::perf::throttle::SharedDecision;
use crate::subsystem::{Subsystem, test_context};

const PAGES: usize = 9;

struct Pages {
    cache: Arc<PolicyCache>,
    policies: Vec<Vec<u8>>,
    previous: Option<Instant>,
    intervals: Vec<Duration>,
    result: Option<oneshot::Sender<Vec<Duration>>>,
}

impl VolumeSource for Pages {
    fn serial(&self) -> u64 {
        1
    }

    fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
        Ok(None)
    }

    fn list(&mut self, start: u64, _: i64) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
        if let Some(previous) = self.previous {
            self.intervals.push(previous.elapsed());
        }
        let page = usize::try_from(start).unwrap();
        if page.is_multiple_of(PAGES) {
            let Some(next) = self.policies.get(page / PAGES) else {
                self.result
                    .take()
                    .unwrap()
                    .send(std::mem::take(&mut self.intervals))
                    .unwrap();
                return Ok(None);
            };
            self.cache.activate(next, ts(T0)).unwrap();
        }
        // Exclude activation time. The next list call occurs only after the real
        // scheduler admits the page. Directory records require no content reads.
        self.previous = Some(Instant::now());
        Ok(Some((
            start + 1,
            vec![Listed {
                file_id: [0; 16],
                path: None,
                directory: true,
            }],
        )))
    }

    fn changes(&mut self, _: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
        unreachable!("no journal on fixture volume")
    }

    fn resolve(&mut self, _: [u8; 16]) -> Option<String> {
        None
    }
}

struct DirectoriesOnly;
impl Identifier for DirectoriesOnly {
    fn identify(&mut self, _: EntryKey) -> Identified {
        unreachable!("directories have no content identity")
    }
}

struct Provider(Mutex<Option<Pages>>);
impl VolumeProvider for Provider {
    fn volumes(&self, _: &InventoryScope) -> Vec<Volume> {
        vec![Volume {
            source: Box::new(self.0.lock().unwrap().take().unwrap()),
            identifier: Box::new(DirectoriesOnly),
            watcher: None,
            drive_letter: Some('C'),
            initial_discovery: Discovery::InitialScan,
        }]
    }
}

#[tokio::test]
async fn signed_priority_changes_page_admission_during_a_running_baseline() {
    let dir = TempDir::new("inventory-priority");
    let cache = Arc::new(started(dir.path()).0);
    let mut policies = Vec::new();
    for (i, selected) in [
        Some(ScanPriority::Low),
        Some(ScanPriority::Normal),
        Some(ScanPriority::High),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let mut document = doc(0);
        document.policy.settings.inventory = selected.map(|scan_priority| InventorySettings {
            scan_priority,
            ..InventorySettings::default()
        });
        let bundle = bundle_for(TargetScope::Device(uuid(2)), i as u64 + 1, document);
        policies.push(sign(&bundle.to_bytes().unwrap()));
    }
    let (tx, rx) = oneshot::channel();
    let provider = Provider(Mutex::new(Some(Pages {
        cache: Arc::clone(&cache),
        policies,
        previous: None,
        intervals: Vec::new(),
        result: Some(tx),
    })));
    let inventory = InventorySubsystem::new(InventoryScope::default(), Arc::new(provider))
        .with_policy_cache(cache)
        .with_live_budgets(
            Arc::new(SharedDecision::new(10_000)),
            Arc::new(std::sync::atomic::AtomicU64::new(20_000_000)),
            Default::default(),
        );
    let (ctx, stop) = test_context("inventory");
    let run = tokio::spawn(Arc::new(inventory).run(ctx));
    let mut intervals = tokio::time::timeout(Duration::from_secs(15), rx)
        .await
        .unwrap()
        .unwrap();
    stop();
    run.await.unwrap().unwrap();
    assert_eq!(intervals.len(), 4 * PAGES);
    let (groups, _) = intervals.as_chunks_mut::<PAGES>();
    let medians: Vec<_> = groups
        .iter_mut()
        .map(|group| {
            group.sort_unstable();
            group[PAGES / 2]
        })
        .collect();
    eprintln!("median page admission intervals [low, normal, high, legacy]: {medians:?}");
    assert!(medians[0] >= Duration::from_millis(20) && medians[3] >= Duration::from_millis(20));
    assert!(medians[1] >= Duration::from_millis(2));
    assert!(
        medians[0] > medians[1] && medians[1] > medians[2],
        "{medians:?}"
    );
}
