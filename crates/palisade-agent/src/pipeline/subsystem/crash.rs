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
use crate::pipeline::storage::FileStorage;
use crate::pipeline::upload::{Ack, Batch, OfflineUploader, UploadError, Uploader};
use crate::platform::SystemClock;
use crate::subsystem::{Subsystem, test_context};
use palisade_core::platform::Clock as _;
use palisade_proto::events::{Event, EventType, Outcome, Process, Timestamp};

struct Stall(mpsc::SyncSender<()>);
impl Uploader for Stall {
    fn upload(&self, _: &Batch) -> Result<Ack, UploadError> {
        let _ = self.0.try_send(());
        std::thread::sleep(Duration::from_secs(10));
        Err(UploadError::Offline)
    }
}

async fn writer(dir: &Path, stalled: bool) {
    let (tx, rx) = mpsc::sync_channel(1);
    let uploader: Arc<dyn Uploader> = if stalled {
        Arc::new(Stall(tx))
    } else {
        Arc::new(OfflineUploader)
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
    assert!(intake.offer(marker));
    if stalled {
        // Worker has synchronously spooled the marker and is inside upload.
        rx.recv_timeout(Duration::from_secs(15)).unwrap();
    }
    for i in 0..1024 {
        let mut event = new_event(
            EventType::ProcessCreated,
            Outcome::Info,
            "start",
            &i.to_string(),
            now(),
        )
        .unwrap();
        event.process = Some(Process::default());
        assert!(intake.offer(event));
        println!("WITNESS {i} {}", SystemClock.now_utc().0);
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
        writer(&spool, std::env::var_os("PALISADE_CRASH_STALL").is_some()).await;
        return;
    }
    for (cut, stalled) in [(90, false), (113, false), (145, false), (125, true)] {
        let path =
            std::env::temp_dir().join(format!("palisade-crash-{}-{cut}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let files = TrialDir(path);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "pipeline::subsystem::crash::process_kill_during_intake",
                "--ignored",
                "--nocapture",
            ])
            .env(ROOT, &files.0)
            .env_remove("PALISADE_CRASH_STALL")
            .stdout(Stdio::piped());
        if stalled {
            command.env("PALISADE_CRASH_STALL", "1");
        }
        let mut child = Writer(command.spawn().unwrap());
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
        let (mut spool, recovery) = SegmentSpool::open(
            FileStorage::open(files.0.join("spool")).unwrap(),
            SpoolLimits::default(),
        )
        .unwrap();
        assert!(recovery.damaged.is_empty(), "{recovery:?}");
        assert_eq!(
            spool
                .pending(Class::Security, None, 2, usize::MAX)
                .unwrap()
                .len(),
            1
        );
        let info = spool.pending(Class::Info, None, 1024, usize::MAX).unwrap();
        let mut recovered = BTreeSet::new();
        for row in info {
            let e = Event::from_json(std::str::from_utf8(&row.payload).unwrap()).unwrap();
            assert!(e.validate().is_ok());
            assert!(recovered.insert(e.description.as_str().parse::<usize>().unwrap()));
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
        eprintln!(
            "stalled={stalled} offered={cut} recovered={} missing={} oldest_missing_us={before_kill}..{oldest}",
            recovered.len(),
            missing.len()
        );
        if !stalled {
            assert!(u128::try_from(oldest).unwrap() <= TICK.as_micros());
        }
    }
}
