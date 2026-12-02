//! Orderly service STOP on either side of a real mTLS acknowledgement.
use std::path::Path;

use super::*;
use crate::control::Control;
use crate::host::{self, StopRequest};
use crate::pipeline::core::EventOwner;
use crate::pipeline::testing::TrialDir;
use crate::pipeline::upload::{Ack, Batch, DeliverySettings, UploadError, Uploader};
use crate::supervisor::{StopOutcome, Supervisor};
use palisade_proto::comms::ingest::{Item, read_batch};
use tokio::sync::{Notify, mpsc, watch};

// Hold a successful mTLS reply at the transport-to-spool boundary. STOP must
// settle it even when the worker has already entered its final drain.
struct HoldFinalAck {
    live: events::LiveEventUploader,
    seq: u64,
    received: Arc<Notify>,
}

impl Uploader for HoldFinalAck {
    fn event_owner(&self) -> Option<EventOwner> {
        self.live.event_owner()
    }

    fn event_owner_since(&self) -> Option<(EventOwner, i64)> {
        self.live.event_owner_since()
    }

    fn normal_interval(&self) -> Duration {
        // Exercise timer-driven replay on an idle restart without a 30 s wait.
        Duration::from_millis(100)
    }

    fn upload(&self, batch: &Batch) -> Result<Ack, UploadError> {
        self.live.upload(batch)
    }

    fn upload_cancellable(
        &self,
        batch: &Batch,
        stop: &mut watch::Receiver<bool>,
    ) -> Result<Ack, UploadError> {
        let ack = self.live.upload_cancellable(batch, stop)?;
        if ack == Ack::UpTo(self.seq) {
            self.received.notify_one();
            tokio::runtime::Handle::current().block_on(async {
                let _ = stop.wait_for(|stopping| *stopping).await;
            });
        }
        Ok(ack)
    }
}

async fn wait_for(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(45), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

fn received(state: &State) -> Vec<Event> {
    state
        .batches
        .iter()
        .flat_map(|body| {
            read_batch(body).unwrap().into_iter().map(|item| {
                let Item::Event(e) = item else {
                    panic!("invalid event in mTLS batch")
                };
                assert!(state.devices.contains_key(&e.host.id));
                assert_eq!(e.tenant_id, TenantId(uuid(TENANT)));
                *e
            })
        })
        .collect()
}

// Same control loop and ordered shutdown as the SCM service, with a disposable
// identity store and spool. Each invocation constructs a fresh supervised host.
async fn run_service(
    config: &CommsConfig,
    machine: &Machine,
    dir: &Path,
    hold_ack: Option<(u64, Arc<Notify>)>,
    exercise: impl AsyncFnOnce(&EventPipeline<SystemClock>),
) {
    let live = events::LiveEventUploader::new();
    let uploader: Arc<dyn Uploader> = match hold_ack {
        Some((seq, received)) => Arc::new(HoldFinalAck {
            live: live.clone(),
            seq,
            received,
        }),
        None => Arc::new(live.clone()),
    };
    let pipe = Arc::new(
        EventPipeline::new(SystemClock, Some(dir.to_owned()), uploader).with_delivery(
            DeliverySettings {
                batch_events: 1,
                ..Default::default()
            },
        ),
    );
    let machine = machine.clone();
    let comms = subsystem::CommsSubsystem::new(
        config.clone(),
        Box::new(move || Ok(Box::new(machine.clone()))),
        Arc::new(SystemClock),
        "ws-01".into(),
    )
    .with_event_uploader(live.clone());
    let supervisor = Supervisor::new(
        vec![
            Arc::new(host::ConfigSubsystem::new(Default::default())),
            pipe.clone(),
            Arc::new(comms),
        ],
        Default::default(),
    )
    .unwrap();
    let events = supervisor.host_events();
    let (tx, rx) = mpsc::unbounded_channel();
    let service = tokio::spawn(async move {
        let guard = crate::control::default_guard();
        host::run_until(
            supervisor,
            || {},
            host::serve_controls(rx, events, guard.as_ref(), |_| {}),
        )
        .await
    });
    wait_for(|| live.is_attached()).await;
    let retained = pipe.intake();
    exercise(&pipe).await;
    tx.send(Control::Stop(StopRequest::REQUESTED)).unwrap();
    let (request, report) = tokio::time::timeout(host::STOP_BUDGET, service)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request, StopRequest::REQUESTED);
    assert!(
        report
            .outcomes
            .iter()
            .all(|(_, o)| *o == StopOutcome::Clean),
        "{report:?}"
    );
    assert!(
        !retained.offer(audit_event()),
        "retained intake accepted an event after final drain"
    );
    let (stats, spool) = pipe.stats();
    assert_eq!((stats.lost, spool.unsynced), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_stop_replays_every_accepted_id_over_enrolled_transport() {
    const COUNT: usize = 24;
    let env = start("ABCDEFGHJKMN").await;
    let root = TrialDir(data_dir("graceful-stop"));
    std::fs::create_dir(&root.0).unwrap();
    let dir = root.0.join("spool");
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let config = CommsConfig {
        data_dir: root.0.join("device"),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        ..Default::default()
    };
    let (bulk, priority) = (template(false), template(true));
    let event = |id| workload_event(id, &bulk, &priority);
    let reopen = || {
        let (spool, recovery) =
            SegmentSpool::open(FileStorage::open(&dir).unwrap(), Default::default()).unwrap();
        assert_eq!(recovery.state, StateStatus::Intact);
        assert!(recovery.damaged.is_empty());
        (spool, recovery)
    };

    run_service(&config, &machine, &dir, None, async |pipe| {
        let intake = pipe.intake();
        // First ACK advances the bulk cursor. The peer then receives a priority
        // batch and holds its ACK while more producer IDs enter the queues.
        assert!(intake.offer(event(1)));
        wait_for(|| {
            let (stats, spool) = pipe.stats();
            stats.spooled == 1 && spool.total_pending() == 0
        })
        .await;
        env.server.state.lock().unwrap().withhold_event_ack = true;
        assert!(intake.offer(event(0)));
        wait_for(|| env.server.state.lock().unwrap().batches.len() == 2).await;
        for id in 2..COUNT {
            assert!(intake.offer(event(id)));
        }
    })
    .await;

    let mut pending = Vec::new();
    let mut chain = {
        let mut state = env.server.state.lock().unwrap();
        let mut delivered = received(&state);
        assert_eq!(
            delivered.iter().map(workload_id).collect::<Vec<_>>(),
            [Some(1), Some(0)]
        );
        state.batches.clear();
        state.withhold_event_ack = false;
        let (mut spool, _) = reopen();
        visit_pending(&mut spool, |e| pending.push(e.clone()));
        pending.sort_by_key(|e| e.seq);
        assert_eq!(pending.first(), delivered.get(1), "lost ACK must replay");
        delivered.truncate(1);
        delivered.extend_from_slice(&pending);
        delivered
    };
    assert!(crate::pipeline::chain::verify(None, &chain));
    let mut ids: Vec<_> = chain.iter().map(|e| workload_id(e).unwrap()).collect();
    ids.sort_unstable();
    assert_eq!(ids, (0..COUNT).collect::<Vec<_>>());

    let final_ack = Arc::new(Notify::new());
    run_service(
        &config,
        &machine,
        &dir,
        Some((COUNT as u64, final_ack.clone())),
        async |pipe| {
            wait_for(|| env.server.state.lock().unwrap().batches.len() == pending.len()).await;
            assert!(pipe.intake().offer(event(COUNT)));
            tokio::time::timeout(Duration::from_secs(45), final_ack.notified())
                .await
                .unwrap();
        },
    )
    .await;
    assert_eq!(reopen().1.pending, 0);
    let state = env.server.state.lock().unwrap();
    assert_eq!(state.enrolments, 1);
    let mut replay = received(&state);
    replay.sort_by_key(|e| e.seq);
    let new_event = replay.pop().unwrap();
    assert_eq!(workload_id(&new_event), Some(COUNT));
    assert_eq!(
        replay, pending,
        "every pending record must replay intact exactly once"
    );
    chain.push(new_event);
    assert!(crate::pipeline::chain::verify(None, &chain));
}
