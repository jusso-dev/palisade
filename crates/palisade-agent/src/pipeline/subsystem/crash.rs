//! Process-kill qualification of the real pipeline worker and its intake queue.

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use super::{EventPipeline, TICK};
use crate::pipeline::core::new_event;
use crate::pipeline::segment::Class;
use crate::pipeline::spool::{SegmentSpool, Spool, SpoolLimits};
use crate::pipeline::storage::{FileStorage, MemoryStorage, Storage as _};
use crate::pipeline::upload::{Ack, Batch, OfflineUploader, UploadError, Uploader};
use crate::platform::SystemClock;
use crate::subsystem::{Subsystem, test_context};
use palisade_core::platform::Clock as _;
use palisade_proto::events::{Event, EventType, Outcome, Process, Timestamp};

struct SlowUpload {
    started: mpsc::SyncSender<Batch>,
    retry: bool,
}

impl Uploader for SlowUpload {
    fn normal_interval(&self) -> Duration {
        Duration::from_millis(40)
    }

    fn upload(&self, batch: &Batch) -> Result<Ack, UploadError> {
        let _ = self.started.try_send(batch.clone());
        let delay = if self.retry { 100 } else { 10_000 };
        std::thread::sleep(Duration::from_millis(delay));
        Err(UploadError::Offline)
    }
}

async fn writer(dir: &Path, mode: &str) {
    let (tx, rx) = mpsc::sync_channel(1);
    let uploader: Arc<dyn Uploader> = match mode {
        "offline" => Arc::new(OfflineUploader),
        "stall" | "retry" => Arc::new(SlowUpload {
            started: tx,
            retry: mode == "retry",
        }),
        _ => panic!("unknown trial {mode}"),
    };
    let pipeline = Arc::new(EventPipeline::new(
        SystemClock,
        Some(dir.to_owned()),
        uploader,
    ));
    let intake = pipeline.intake();
    let (ctx, _stop) = test_context("event-pipeline");
    let _worker = tokio::spawn(pipeline.run(ctx));
    let now = || Timestamp::from_unix_micros(SystemClock.now_utc().0).unwrap();
    let mut marker = new_event(
        EventType::AgentTamper,
        Outcome::Info,
        "tamper",
        "sync marker",
        now(),
    )
    .unwrap();
    marker.agent = Some(Default::default());
    assert!(intake.offer(marker.clone()));
    let first = (mode != "offline").then(|| rx.recv_timeout(Duration::from_secs(5)).unwrap());
    for i in 0..1024 {
        if i == 40 {
            if mode == "retry" {
                let retry = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(Some(retry), first, "retry the durable marker byte for byte");
            }
            marker.description = "marker during intake".parse().unwrap();
            assert!(intake.offer(marker.clone()));
        }
        let mut event = new_event(
            EventType::ProcessCreated,
            Outcome::Info,
            "start",
            &i.to_string(),
            now(),
        )
        .unwrap();
        event.process = Some(Process::default());
        let before_offer = SystemClock.now_utc().0;
        assert!(intake.offer(event));
        println!("WITNESS {i} {before_offer}");
        std::thread::sleep(Duration::from_millis(4));
    }
    panic!("parent did not kill writer");
}

struct TrialDir(std::path::PathBuf);
impl Drop for TrialDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Writer(Child);
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "kills disposable writer processes; run explicitly"]
async fn process_kill_during_intake() {
    const ROOT: &str = "PALISADE_CRASH_TRIAL_CHILD";
    if let Some(path) = std::env::var_os(ROOT) {
        let spool = Path::new(&path).join("spool");
        std::fs::create_dir(&spool).unwrap();
        writer(&spool, &std::env::var("PALISADE_CRASH_UPLOAD").unwrap()).await;
        return;
    }
    for (cut, mode) in [
        (90, "offline"),
        (113, "offline"),
        (145, "offline"),
        (125, "stall"),
        (125, "retry"),
    ] {
        let path =
            std::env::temp_dir().join(format!("palisade-crash-{}-{cut}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let files = TrialDir(path);
        let mut child = Writer(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "pipeline::subsystem::crash::process_kill_during_intake",
                    "--ignored",
                    "--nocapture",
                ])
                .env(ROOT, &files.0)
                .env("PALISADE_CRASH_UPLOAD", mode)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = child.0.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some((index, time)) = line
                    .split_once("WITNESS ")
                    .and_then(|(_, tail)| tail.split_once(' '))
                {
                    let _ = tx.send((
                        index.parse::<usize>().unwrap(),
                        time.parse::<i64>().unwrap(),
                    ));
                }
            }
        });
        let mut offered = Vec::new();
        for expected in 0..cut {
            let (index, time) = rx.recv_timeout(Duration::from_secs(20)).unwrap();
            assert_eq!(index, expected);
            offered.push(time);
        }
        let requested = SystemClock.now_utc().0;
        child.0.kill().unwrap();
        assert!(!child.0.wait().unwrap().success());
        let stopped = SystemClock.now_utc().0;
        let mut storage = FileStorage::open(files.0.join("spool")).unwrap();
        // Reopen the state alone to get the last synced head. Ordinary process
        // termination can leave newer, unsynced segment pages readable too.
        let mut checkpoint = MemoryStorage::default();
        checkpoint
            .write_state(&storage.read_state().unwrap().unwrap())
            .unwrap();
        let (_, checkpoint) = SegmentSpool::open(checkpoint, SpoolLimits::default()).unwrap();
        let (synced_seq, _) = checkpoint.head.unwrap();
        let (mut spool, recovery) = SegmentSpool::open(storage, SpoolLimits::default()).unwrap();
        assert!(recovery.damaged.is_empty(), "{recovery:?}");
        let priority = spool.pending(Class::Security, None, 3, usize::MAX).unwrap();
        assert_eq!(priority.len(), 2);
        assert!(
            priority[1].seq <= synced_seq,
            "both priority markers were synced"
        );
        let info = spool.pending(Class::Info, None, 1024, usize::MAX).unwrap();
        let mut recovered = BTreeSet::new();
        let mut synced = BTreeSet::new();
        for row in info {
            let e = Event::from_json(std::str::from_utf8(&row.payload).unwrap()).unwrap();
            assert!(e.validate().is_ok());
            let i = e.description.as_str().parse::<usize>().unwrap();
            assert!(recovered.insert(i));
            if row.seq <= synced_seq {
                synced.insert(i);
            }
        }
        let missing: Vec<_> = offered
            .iter()
            .enumerate()
            .filter(|(i, _)| !recovered.contains(i))
            .map(|(_, ts)| stopped - ts)
            .collect();
        let oldest = missing.iter().max().copied().unwrap_or(0);
        let before_kill = (oldest - (stopped - requested)).max(0);
        assert!(
            stopped - offered[0] > 250_000,
            "trial did not cross a sync interval"
        );
        let oldest_unconfirmed = offered
            .iter()
            .enumerate()
            .filter(|(i, _)| !synced.contains(i))
            .map(|(_, ts)| requested - ts)
            .max()
            .unwrap_or(0);
        eprintln!(
            "mode={mode} offered={cut} recovered={} missing={} oldest_missing_us={before_kill}..{oldest} synced={} oldest_unconfirmed_at_kill_us={oldest_unconfirmed}",
            cut - missing.len(),
            missing.len(),
            synced.range(..cut).count()
        );
        assert!(u128::try_from(oldest).unwrap() <= TICK.as_micros());
        assert!(u128::try_from(oldest_unconfirmed).unwrap() <= TICK.as_micros());
    }
}
