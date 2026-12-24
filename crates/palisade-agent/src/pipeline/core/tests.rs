use super::*;
use crate::pipeline::aggregate::AllowedMode;
use crate::pipeline::chain;
use crate::pipeline::spool::{SegmentSpool, SpoolLimits};
use crate::pipeline::storage::MemoryStorage;
use crate::pipeline::testing::{at, event, exec};

fn pipeline_with(
    storage: &MemoryStorage,
    settings: PipelineSettings,
    limits: SpoolLimits,
) -> Pipeline {
    let (spool, recovery) = SegmentSpool::open(storage.clone(), limits).unwrap();
    Pipeline::new(
        Identity::unenrolled(),
        settings,
        Box::new(spool),
        &recovery,
        [1, 2, 3, 4],
    )
}

fn pipeline(storage: &MemoryStorage) -> Pipeline {
    pipeline_with(storage, PipelineSettings::default(), SpoolLimits::default())
}

/// Every spooled event, in sequence order.
fn spooled(p: &mut Pipeline) -> Vec<Event> {
    let mut all = Vec::new();
    for class in Class::ALL {
        all.extend(
            p.spool_mut()
                .pending(class, None, usize::MAX, usize::MAX)
                .unwrap(),
        );
    }
    all.sort_by_key(|r| r.seq);
    all.iter()
        .map(|r| Event::from_json(std::str::from_utf8(&r.payload).unwrap()).unwrap())
        .collect()
}

#[test]
fn events_are_stamped_chained_and_spooled_by_class() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.submit(exec(Outcome::Blocked, 0, "C:\\x.exe"), 10);
    p.submit(event(EventType::AgentTamper, Outcome::Info, 1), 11);
    p.submit(event(EventType::ProcessCreated, Outcome::Info, 2), 12);
    // An allowed event is folded into a summary: nothing yet.
    p.submit(exec(Outcome::Allowed, 3, "C:\\a.exe"), 13);
    p.tick(at(4), 14);
    let events = spooled(&mut p);
    assert_eq!(
        events.iter().map(|e| e.event_type).collect::<Vec<_>>(),
        [
            EventType::ExecDecision,
            EventType::AgentTamper,
            EventType::ProcessCreated
        ]
    );
    assert!(chain::verify(None, &events));
    for (i, e) in events.iter().enumerate() {
        assert_eq!(e.validate(), Ok(()), "{e:?}");
        assert_eq!(e.ts_agent_monotonic, Some(10 + u64::try_from(i).unwrap()));
        assert_eq!(e.tenant_id, Identity::unenrolled().tenant);
        assert!(e.clock_synced);
    }
    // Event IDs are unique.
    let ids: std::collections::BTreeSet<_> = events.iter().map(|e| e.event_id).collect();
    assert_eq!(ids.len(), events.len());
    let stats = p.stats();
    assert_eq!(stats.spooled, 3);
    assert_eq!(stats.submitted.get(&Class::Allowed), Some(&1));
    assert_eq!(p.aggregate_stats().folded, 1);
    // The summary arrives when its window closes.
    p.tick(at(3 + 3600), 15);
    let events = spooled(&mut p);
    let summary = events.last().unwrap();
    assert_eq!(
        summary.aggregate.as_ref().unwrap().kind,
        palisade_proto::events::AggregateKind::Summary
    );
    assert_eq!(summary.schema_version, palisade_proto::events::CURRENT);
    assert!(chain::verify(None, &events));
    assert!(format!("{p:?}").contains("Pipeline"));
}

#[test]
fn full_bulk_batch_survives_loss_of_all_unsynced_bytes_without_a_tick() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    let bulk = event(EventType::ProcessCreated, Outcome::Info, 0);
    for i in 0..999 {
        p.submit(bulk.clone(), i);
    }
    drop(p);
    storage.crash(|_| 0);
    let mut reopened = pipeline(&storage);
    let recovered = spooled(&mut reopened);
    assert_eq!(recovered.len(), 500);
    assert!(chain::verify(None, &recovered));
}

mod mirror {
    use std::io;
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;

    use super::*;

    struct Sink {
        sequences: mpsc::Sender<u64>,
        flush_gate: Option<(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)>,
    }

    impl LocalEventSink for Sink {
        fn write_event(&self, bytes: &[u8]) -> io::Result<()> {
            let event = Event::from_json(std::str::from_utf8(bytes).unwrap()).unwrap();
            self.sequences.send(event.seq).unwrap();
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            if let Some((entered, release)) = &self.flush_gate {
                let _ = entered.send(());
                assert_ne!(
                    release.lock().unwrap().recv_timeout(Duration::from_secs(5)),
                    Err(mpsc::RecvTimeoutError::Timeout),
                    "mirror blocked pipeline"
                );
            }
            Ok(())
        }
    }

    struct Stalled {
        pipeline: Pipeline,
        release: mpsc::Sender<()>,
        sequences: mpsc::Receiver<u64>,
    }

    fn stalled_flush() -> Stalled {
        let (started, entered) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let (tx, sequences) = mpsc::channel();
        let mut pipeline = pipeline(&MemoryStorage::default()).with_local_sink(Arc::new(Sink {
            sequences: tx,
            flush_gate: Some((started, Mutex::new(gate))),
        }));
        pipeline.submit(event(EventType::ProcessCreated, Outcome::Info, 0), 0);
        pipeline.tick(at(0), 0);
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        Stalled {
            pipeline,
            release,
            sequences,
        }
    }

    #[test]
    fn a_decision_from_the_os_log_is_mirrored_once() {
        let (tx, sequences) = mpsc::channel();
        let mut pipeline = pipeline(&MemoryStorage::default()).with_local_sink(Arc::new(Sink {
            sequences: tx,
            flush_gate: None,
        }));
        let record = pipeline
            .prepare_native(exec(Outcome::Blocked, 1, r"C:\Apps\a.exe"), 0)
            .unwrap()
            .unwrap();
        assert!(pipeline.commit_native(record.clone()).unwrap());
        let written = sequences.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(written, record.seq);
        // The journal commits again after a crash; the record is already there.
        assert!(pipeline.commit_native(record).unwrap());
        drop(pipeline);
        assert!(sequences.recv_timeout(Duration::from_secs(2)).is_err());
    }

    #[test]
    fn queued_records_follow_original_sink_and_overflow_only_affects_mirror() {
        let Stalled {
            mut pipeline,
            release,
            sequences,
        } = stalled_flush();
        let event = event(EventType::ProcessCreated, Outcome::Info, 1);
        pipeline.submit(event.clone(), 1);
        pipeline.set_local_sink(None);
        pipeline.submit(event.clone(), 2);
        let (tx, replacement) = mpsc::channel();
        pipeline.set_local_sink(Some(Arc::new(Sink {
            sequences: tx,
            flush_gate: None,
        })));
        for i in 3..130 {
            pipeline.submit(event.clone(), i);
        }
        pipeline.tick(at(1), 130);
        assert_eq!(pipeline.spool_mut().unsynced(), 0);
        assert_eq!(pipeline.stats().spooled, 130);
        assert_eq!(pipeline.stats().lost, 0);
        let skipped = pipeline.stats().mirror_skipped;
        assert!(skipped > 0);
        drop(release);
        drop(pipeline);
        assert_eq!(sequences.into_iter().collect::<Vec<_>>(), [0, 1]);
        assert!(replacement.into_iter().eq(3..130 - skipped));
    }

    #[test]
    fn teardown_returns_while_mirror_flush_is_still_blocked() {
        let Stalled {
            mut pipeline,
            release,
            sequences,
        } = stalled_flush();
        pipeline.submit(event(EventType::ProcessCreated, Outcome::Info, 1), 1);
        let (finished, done) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            drop(pipeline);
            finished.send(()).unwrap();
        });
        done.recv_timeout(Duration::from_secs(2)).unwrap();
        drop(release);
        assert_eq!(sequences.into_iter().collect::<Vec<_>>(), [0]);
        thread.join().unwrap();
    }
}

#[test]
fn the_chain_continues_after_a_restart() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.submit(exec(Outcome::Blocked, 0, "C:\\x.exe"), 1);
    p.tick(at(1), 2);
    let head = p.spool_mut().head();
    drop(p);
    let mut p = pipeline(&storage);
    p.submit(exec(Outcome::Blocked, 2, "C:\\y.exe"), 3);
    p.tick(at(3), 4);
    let events = spooled(&mut p);
    assert_eq!(events.len(), 2);
    assert!(chain::verify(None, &events));
    assert_eq!(events[1].seq, head.unwrap().0 + 1);
}

#[test]
fn spool_losses_are_reported_as_agent_dropped() {
    let storage = MemoryStorage::default();
    // Room for very little: allowed events in full evict each other.
    let limits = SpoolLimits {
        segment_bytes: 1,
        max_bytes: 6000,
        soft_percent: 50,
        ..SpoolLimits::default()
    };
    let settings = PipelineSettings {
        aggregate: crate::pipeline::aggregate::AggregateSettings {
            allowed: AllowedMode::Complete,
            ..Default::default()
        },
        ..PipelineSettings::default()
    };
    let mut p = pipeline_with(&storage, settings, limits);
    for i in 0..20 {
        p.submit(exec(Outcome::Allowed, i, &format!("C:\\{i}.exe")), 1);
    }
    assert!(p.stats().lost > 0);
    p.tick(at(30), 2);
    let events = spooled(&mut p);
    let dropped: Vec<&Event> = events
        .iter()
        .filter(|e| e.event_type == EventType::AgentDropped)
        .collect();
    assert_eq!(dropped.len(), 1);
    let agent = dropped[0].agent.as_ref().unwrap();
    assert_eq!(agent.dropped_count, Some(p.stats().lost));
    let loss = &agent.losses.as_slice()[0];
    assert_eq!(loss.class, LossClass::Allowed);
    assert_eq!(loss.reason, LossReason::SpoolFull);
    assert!(loss.from_seq.is_some() && loss.to_seq >= loss.from_seq);
    assert_eq!(dropped[0].validate(), Ok(()));
    // Reported once.
    p.tick(at(31), 3);
    assert_eq!(
        spooled(&mut p)
            .iter()
            .filter(|e| e.event_type == EventType::AgentDropped)
            .count(),
        1
    );
}

// The peer commits before returning the ACK. A partial retry crosses a
// whole-segment eviction, including records outside the committed prefix.
#[test]
fn eviction_during_committed_upload_reports_only_missing_sequences() {
    use crate::pipeline::upload::{Ack, Delivery, DeliverySettings, Pumped, UploadError};

    let peer = rusqlite::Connection::open_in_memory().unwrap();
    peer.execute("CREATE TABLE receipts(seq INTEGER PRIMARY KEY)", [])
        .unwrap();
    let commit = |records: &[StoredRecord]| {
        let tx = peer.unchecked_transaction().unwrap();
        for record in records {
            tx.execute(
                "INSERT OR IGNORE INTO receipts VALUES (?1)",
                [i64::try_from(record.seq).unwrap()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    };
    let storage = MemoryStorage::default();
    let limits = SpoolLimits {
        segment_bytes: 4096,
        max_bytes: 12_000,
        soft_percent: 75,
        ..SpoolLimits::default()
    };
    let mut p = pipeline_with(&storage, PipelineSettings::default(), limits);
    let mut delivery = Delivery::new(DeliverySettings {
        batch_events: 4,
        ..Default::default()
    });
    let mut out = Pumped::default();
    for i in 0..5 {
        p.submit(event(EventType::ProcessCreated, Outcome::Info, i), 1);
    }
    let first = delivery
        .next_batch(p.spool_mut(), 1, Some(u64::MAX), &mut out)
        .unwrap();
    assert_eq!(first.events.len(), 4);
    commit(&first.events[..2]);
    assert!(!delivery.finish_batch(
        p.spool_mut(),
        &first,
        Err(UploadError::Transport("lost ACK".into())),
        1,
        &mut out
    ));
    let retry = delivery
        .next_batch(p.spool_mut(), 2, Some(u64::MAX), &mut out)
        .unwrap();
    assert_eq!(first, retry);
    commit(&retry.events[..3]);

    // Hold the reply while the writer evicts the entire snapshot, ticks,
    // and emits its loss report. The security marker must survive pressure.
    for i in 5..45 {
        let ty = if i == 15 {
            EventType::AgentTamper
        } else {
            EventType::ProcessCreated
        };
        p.submit(event(ty, Outcome::Info, i), 2);
        assert!(p.spool_stats().bytes <= limits.max_bytes);
        assert!(u64::try_from(storage.stored_bytes()).unwrap() <= limits.max_bytes);
    }
    assert!(
        spooled(&mut p)
            .iter()
            .all(|e| e.seq > retry.last_seq().unwrap())
    );
    p.tick(at(46), 3);
    assert!(delivery.finish_batch(
        p.spool_mut(),
        &retry,
        Ok(Ack::UpTo(retry.events[2].seq)),
        3,
        &mut out
    ));
    assert_eq!(out.dropped.len(), 1);
    assert_eq!(out.dropped[0].from_seq, retry.events[3].seq);
    for d in &out.dropped {
        p.spool_dropped(d);
    }
    p.tick(at(47), 4);
    let mut reported = 0;
    let mut marker_received = false;
    while let Some(batch) = delivery.next_batch(p.spool_mut(), 5, Some(u64::MAX), &mut out) {
        for row in &batch.events {
            let e = Event::from_json(std::str::from_utf8(&row.payload).unwrap()).unwrap();
            if e.event_type == EventType::AgentDropped {
                let info = e.agent.unwrap();
                reported += info.dropped_count.unwrap();
                assert!(
                    info.losses
                        .as_slice()
                        .iter()
                        .all(|loss| loss.class == LossClass::Info
                            && loss.reason == LossReason::SpoolFull
                            && loss.from_seq.unwrap() > retry.events[2].seq)
                );
            } else {
                marker_received |= e.event_type == EventType::AgentTamper;
                commit(std::slice::from_ref(row));
            }
        }
        assert!(delivery.finish_batch(
            p.spool_mut(),
            &batch,
            Ok(Ack::UpTo(batch.last_seq().unwrap())),
            5,
            &mut out
        ));
    }
    assert!(marker_received, "priority marker delivered");
    let unique: u32 = peer
        .query_row("SELECT COUNT(*) FROM receipts", [], |r| r.get(0))
        .unwrap();
    assert!(unique < 45);
    assert_eq!(p.stats().lost, 45 - u64::from(unique));
    assert_eq!(reported, 45 - u64::from(unique));
}

#[test]
fn queue_losses_and_write_failures_are_reported() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.record_queue_loss(Class::Info, 5);
    p.record_queue_loss(Class::Info, 0);
    storage.fail_writes(true);
    p.submit(exec(Outcome::Blocked, 0, "C:\\x.exe"), 1);
    assert_eq!(p.stats().spool_errors, 1);
    assert!(p.stats().last_error.is_some());
    storage.fail_writes(false);
    p.tick(at(1), 2);
    let events = spooled(&mut p);
    let dropped = events
        .iter()
        .find(|e| e.event_type == EventType::AgentDropped)
        .unwrap();
    let losses = dropped.agent.as_ref().unwrap().losses.as_slice();
    let kinds: Vec<_> = losses
        .iter()
        .map(|l| (l.class, l.reason, l.count.get()))
        .collect();
    assert!(kinds.contains(&(LossClass::Info, LossReason::QueueFull, 5)));
    assert!(kinds.contains(&(LossClass::Blocked, LossReason::Corrupt, 1)));
    // The failed write did not use up a sequence number.
    assert!(chain::verify(None, &events));
}

#[test]
fn a_throttle_storm_never_suppresses_a_block() {
    let storage = MemoryStorage::default();
    let settings = PipelineSettings {
        aggregate: crate::pipeline::aggregate::AggregateSettings {
            allowed: AllowedMode::Complete,
            ..Default::default()
        },
        throttle: ThrottleSettings {
            per_hour: 50,
            ..ThrottleSettings::default()
        },
    };
    let mut p = pipeline_with(&storage, settings, SpoolLimits::default());
    // A fork bomb of distinct allowed binaries.
    for i in 0..500 {
        p.submit(exec(Outcome::Allowed, 0, &format!("C:\\bomb{i}.exe")), 1);
    }
    p.submit(exec(Outcome::Blocked, 0, "C:\\evil.exe"), 2);
    p.tick(at(1), 3);
    let events = spooled(&mut p);
    assert!(events.iter().any(|e| e.outcome == Outcome::Blocked
        && e.file.as_ref().unwrap().path.as_ref().unwrap().as_str() == "C:\\evil.exe"));
    let types: Vec<EventType> = events.iter().map(|e| e.event_type).collect();
    assert!(types.contains(&EventType::AgentThrottled));
    assert!(types.contains(&EventType::AgentDropped));
    assert!(p.stats().throttling);
    // Once throttling, allowed events are summarised rather than sent.
    let allowed_full = events
        .iter()
        .filter(|e| e.outcome == Outcome::Allowed && e.aggregate.is_none())
        .count();
    assert!(allowed_full < 50, "{allowed_full}");
    // Counts stay exact: every allowed occurrence is in a full event, a
    // summary or the loss report.
    p.flush(at(2), 4);
    let events = spooled(&mut p);
    let allowed: u64 = events
        .iter()
        .filter(|e| e.outcome == Outcome::Allowed)
        .map(|e| e.aggregate.as_ref().map_or(1, |a| a.count.get()))
        .sum();
    let lost: u64 = events
        .iter()
        .filter_map(|e| e.agent.as_ref())
        .flat_map(|a| a.losses.as_slice())
        .filter(|l| l.class == LossClass::Allowed)
        .map(|l| l.count.get())
        .sum();
    assert_eq!(allowed + lost, 500);
    assert!(chain::verify(None, &events));
}

#[test]
fn clock_identity_and_settings_changes_apply() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.set_clock(ClockState {
        synced: false,
        skew_ms: Some(-400_000),
    });
    let mut identity = Identity::unenrolled();
    identity.tenant = TenantId(crate::pipeline::testing::uuid(7));
    identity.host.name = palisade_proto::events::Name::new("pc1").ok();
    p.set_identity(identity.clone());
    p.submit(exec(Outcome::Allowed, 0, "C:\\a.exe"), 1);
    // A new policy flushes the open summary into the spool.
    p.reconfigure(PipelineSettings::default(), at(1), 2);
    let events = spooled(&mut p);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        e.ts_agent_monotonic,
        Some(2),
        "re-enveloped with its own ID"
    );
    assert!(!e.clock_synced);
    assert_eq!(e.clock_skew_ms, Some(-400_000));
    assert_eq!(e.tenant_id, identity.tenant);
    assert_eq!(e.host.name.as_ref().unwrap().as_str(), "pc1");
}

#[test]
fn damaged_spool_segments_are_reported_at_the_first_tick() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.submit(exec(Outcome::Blocked, 0, "C:\\x.exe"), 1);
    p.tick(at(1), 2);
    drop(p);
    let id = storage.list_ids()[0];
    storage.corrupt(id, |b| b.extend_from_slice(&[9, 9, 9]));
    let mut p = pipeline(&storage);
    p.tick(at(2), 3);
    let events = spooled(&mut p);
    let dropped = events
        .iter()
        .find(|e| e.event_type == EventType::AgentDropped)
        .unwrap();
    let loss = &dropped.agent.as_ref().unwrap().losses.as_slice()[0];
    assert_eq!(
        (loss.class, loss.reason),
        (LossClass::Blocked, LossReason::Corrupt)
    );
}

#[test]
fn many_kinds_of_loss_fit_in_one_report() {
    let mut losses = Losses::default();
    for class in Class::ALL {
        for reason in [
            LossReason::QueueFull,
            LossReason::Throttled,
            LossReason::SpoolFull,
            LossReason::Expired,
        ] {
            losses.add(class, reason, 1, Some((1, 2)));
        }
    }
    assert_eq!(losses.total(), 28);
    let taken = losses.take();
    assert_eq!(taken.len(), 16);
    assert_eq!(taken.iter().map(|l| l.count.get()).sum::<u64>(), 28);
    // The highest classes are kept apart.
    assert_eq!(taken.last().unwrap().class, LossClass::Security);
    assert_eq!(losses.total(), 0);
}

#[test]
fn event_ids_are_valid_and_distinct() {
    let mut ids = EventIds::new([9, 9, 9, 9]);
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..10_000 {
        assert!(seen.insert(ids.next(at(0))));
    }
    // The time prefix orders IDs across milliseconds.
    let a = ids.next(at(0));
    let b = ids.next(at(1));
    assert!(a.as_bytes()[..6] < b.as_bytes()[..6]);
    assert!(new_event(EventType::AgentStarted, Outcome::Info, "Bad", "x", at(0)).is_none());
}

#[test]
fn redaction_strips_secrets_hashes_usernames_and_drops_selected_fields() {
    use crate::pipeline::filter::DropField;
    use palisade_proto::events::{LongText, Name, Process, User};
    use std::collections::BTreeSet;

    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    let mut drops = BTreeSet::new();
    drops.insert(DropField::UserDomain);
    drops.insert(DropField::ClientHostname);
    drops.insert(DropField::ClientIp);
    drops.insert(DropField::HostName);
    let profile =
        RedactionProfile::new(&[r"corp-secret-\d+"], true, "salt-1".to_owned(), drops).unwrap();
    p.set_redaction(profile);

    let mut ev = exec(Outcome::Blocked, 0, r"C:\Apps\tool.exe");
    ev.host.name = Some(Name::new("laptop-01").unwrap());
    ev.process = Some(Process {
        cmdline: Some(LongText::new("tool.exe password=supersecret corp-secret-999 --ok").unwrap()),
        ..Process::default()
    });
    ev.user = Some(User {
        name: Some(Name::new("Alice").unwrap()),
        session: Some(palisade_proto::events::TerminalSession {
            kind: palisade_proto::events::TerminalSessionKind::RemoteDesktop,
            client_hostname: Some(Name::new("client-1").unwrap()),
            client_ip: Some("192.0.2.1".parse().unwrap()),
            client_build: Some(12),
        }),
        domain: Some(Name::new("CORP").unwrap()),
        ..User::default()
    });
    p.submit(ev, 1);

    let events = spooled(&mut p);
    assert_eq!(events.len(), 1);
    let out = &events[0];
    let cmd = out
        .process
        .as_ref()
        .and_then(|pr| pr.cmdline.as_ref())
        .map(palisade_proto::events::Text::as_str)
        .unwrap();
    assert!(!cmd.contains("supersecret"), "default secret leaked: {cmd}");
    assert!(
        !cmd.contains("corp-secret-999"),
        "policy secret leaked: {cmd}"
    );
    assert!(cmd.contains("--ok"));

    let user = out.user.as_ref().unwrap();
    let hashed = user.name.as_ref().unwrap().as_str();
    assert!(hashed.starts_with("sha256:"));
    assert_ne!(hashed, "Alice");
    assert!(user.domain.is_none());
    let session = user.session.as_ref().unwrap();
    assert!(session.client_hostname.is_none() && session.client_ip.is_none());
    assert_eq!(session.client_build, Some(12));
    assert!(out.host.name.is_none());
}

#[test]
fn native_powershell_context_obeys_redaction_and_privacy_drops() {
    use crate::pipeline::filter::DropField;
    let mut event = Event::from_json(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../palisade-proto/tests/fixtures/mappings/ps_4103.expected.json"
    )))
    .unwrap();
    event
        .native
        .as_mut()
        .unwrap()
        .diagnostics
        .as_mut()
        .unwrap()
        .context_info = Some(
        "HostApplication=powershell.exe password=fixture-value policy-sample"
            .parse()
            .unwrap(),
    );
    let mut pipeline = pipeline(&MemoryStorage::default());
    for (drop, hash_usernames) in [
        (None, false),
        (Some(DropField::ScriptText), false),
        (Some(DropField::ProcessCmdline), false),
        (Some(DropField::UserName), false),
        (None, true),
    ] {
        pipeline.set_redaction(
            RedactionProfile::new(
                &["policy-sample"],
                hash_usernames,
                String::new(),
                drop.into_iter().collect(),
            )
            .unwrap(),
        );
        let record = pipeline.prepare_native(event.clone(), 0).unwrap().unwrap();
        let stored = Event::from_json(std::str::from_utf8(&record.payload).unwrap()).unwrap();
        let context = stored.native.unwrap().diagnostics.unwrap().context_info;
        if drop.is_none() && !hash_usernames {
            let text = context.unwrap();
            assert!(text.as_str().contains("HostApplication=powershell.exe"));
            assert!(!text.as_str().contains("fixture-value"));
            assert!(!text.as_str().contains("policy-sample"));
        } else {
            assert!(context.is_none());
        }
    }
}

#[test]
fn event_filter_per_rule_log_allowed_and_rule_hit_counts() {
    use palisade_proto::events::{PolicyId, PolicyRef, RuleId, Sha256Hex};

    let storage = MemoryStorage::default();
    let mut settings = PipelineSettings::default();
    settings.aggregate.allowed = AllowedMode::Summary;
    let mut p = pipeline_with(&storage, settings, SpoolLimits::default());

    let rule_complete = RuleId(crate::pipeline::fixed_uuid(10));
    let rule_ignore = RuleId(crate::pipeline::fixed_uuid(11));

    let mut filter = EventFilter::default();
    filter.exclude_extension(".tmp");
    filter
        .per_rule_log_allowed
        .insert(rule_complete, AllowedMode::Complete);
    filter.ignore_filters_rules.insert(rule_ignore);
    filter
        .per_rule_log_allowed
        .insert(rule_ignore, AllowedMode::Complete);
    p.set_filter(filter);

    let with_rule = |mut ev: Event, rule: RuleId| {
        ev.policy = Some(PolicyRef {
            id: Some(PolicyId(crate::pipeline::fixed_uuid(1))),
            version: Some(1),
            hash: Some(Sha256Hex::from_bytes([1u8; 32])),
            rule_id: Some(rule),
            ..PolicyRef::default()
        });
        ev
    };

    // 1. Allowed `.tmp` file is filtered out (counted in `filtered` and `rule_hits`).
    let tmp_allowed = with_rule(
        exec(Outcome::Allowed, 0, r"C:\Temp\scratch.tmp"),
        rule_complete,
    );
    p.submit(tmp_allowed, 1);
    assert_eq!(p.stats().filtered, 1);
    assert!(spooled(&mut p).is_empty());

    // 2. Blocked `.tmp` file is NEVER filtered out (hard security invariant).
    let tmp_blocked = with_rule(
        exec(Outcome::Blocked, 1, r"C:\Temp\evil.tmp"),
        rule_complete,
    );
    p.submit(tmp_blocked, 2);

    // 3. Allowed `.tmp` matching an `ignore_filters` rule with `Complete`
    // override bypasses extension filter AND global `Summary` mode.
    let kept = with_rule(
        exec(Outcome::Allowed, 2, r"C:\Temp\critical.tmp"),
        rule_ignore,
    );
    p.submit(kept, 3);

    let events = spooled(&mut p);
    assert_eq!(events.len(), 2);

    // Rule hit counts recorded every decision accurately (including filtered ones).
    let hits = p.take_rule_hit_counts();
    assert_eq!(hits[&rule_complete].allowed, 1);
    assert_eq!(hits[&rule_complete].blocked, 1);
    assert_eq!(hits[&rule_ignore].allowed, 1);
    assert!(p.rule_hit_counts().counts().is_empty());
}

#[test]
fn server_time_skew_over_five_minutes_emits_clock_unsynced() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);

    // Within 5 minutes stays synced and emits no alert.
    let state = p.apply_server_time(at(100), at(100 + 60), 10);
    assert!(state.synced);
    assert_eq!(state.skew_ms, Some(-60_000));
    assert!(spooled(&mut p).is_empty());

    // 10 minutes skew flips synced -> false and emits `agent.clock_unsynced`.
    let state = p.apply_server_time(at(700), at(100), 20);
    assert!(!state.synced);
    assert_eq!(state.skew_ms, Some(600_000));

    // Subsequent events carry `clock_synced = false` and `clock_skew_ms = Some(600_000)`.
    p.submit(exec(Outcome::Blocked, 701, r"C:\Apps\a.exe"), 30);

    let events = spooled(&mut p);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EventType::AgentClockUnsynced);
    assert!(!events[1].clock_synced);
    assert_eq!(events[1].clock_skew_ms, Some(600_000));
}

/// A day behind the server: `ts` is corrected a day forward, so the windows
/// must be closed by the corrected time too.
#[test]
fn a_slow_clock_does_not_hold_back_summaries_and_repeat_counts() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.set_clock(ClockState {
        synced: false,
        skew_ms: Some(-86_400_000),
    });
    p.submit(exec(Outcome::Allowed, 0, r"C:\Apps\a.exe"), 1);
    p.submit(exec(Outcome::Blocked, 0, r"C:\Apps\b.exe"), 1);
    p.submit(exec(Outcome::Blocked, 1, r"C:\Apps\b.exe"), 1);
    p.tick(at(2), 2);
    let aggregates = |p: &mut Pipeline| {
        spooled(p)
            .iter()
            .filter_map(|e| Some((e.outcome, e.aggregate.as_ref()?.count.get())))
            .collect::<Vec<_>>()
    };
    assert!(aggregates(&mut p).is_empty(), "no window has ended yet");
    p.tick(at(11 * 60), 3);
    let mut sent = aggregates(&mut p);
    sent.sort_by_key(|(outcome, _)| *outcome == Outcome::Blocked);
    assert_eq!(sent, [(Outcome::Allowed, 1), (Outcome::Blocked, 1)]);
}

/// A summary opened while the clock was a year ahead is reported once the
/// clock is right, not when it reaches that year.
#[test]
fn a_clock_set_back_closes_the_windows_opened_before_it() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.submit(exec(Outcome::Allowed, 365 * 86_400, r"C:\Apps\a.exe"), 1);
    p.tick(at(0), 2);
    let events = spooled(&mut p);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].aggregate.as_ref().unwrap().count.get(), 1);
}

/// Forty days ahead of the server: records are dated by the corrected time,
/// so expiry must not measure their age with the local clock.
#[test]
fn a_fast_clock_does_not_expire_events_that_were_just_recorded() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.set_clock(ClockState {
        synced: false,
        skew_ms: Some(40 * 86_400_000),
    });
    p.submit(event(EventType::ProcessCreated, Outcome::Info, 0), 1);
    p.tick(at(1), 2);
    assert_eq!(p.stats().lost, 0);
    let events = spooled(&mut p);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, EventType::ProcessCreated);
}

/// A clock that was a year ahead and is then set right must not leave the
/// hourly quota full until that year has passed.
#[test]
fn a_clock_set_back_does_not_jam_the_hourly_quota() {
    const HOUR: u64 = 3_600_000_000;
    let storage = MemoryStorage::default();
    let settings = PipelineSettings {
        throttle: ThrottleSettings {
            per_hour: 10,
            ..ThrottleSettings::default()
        },
        ..PipelineSettings::default()
    };
    let mut p = pipeline_with(&storage, settings, SpoolLimits::default());
    let year = 365 * 86_400;
    for _ in 0..10 {
        p.submit(exec(Outcome::Allowed, year, r"C:\Apps\a.exe"), HOUR);
    }
    p.submit(exec(Outcome::Allowed, year, r"C:\Apps\a.exe"), HOUR);
    assert_eq!(p.stats().lost, 1, "the quota is full");
    // Two hours later by the monotonic clock, with the wall clock corrected.
    p.submit(exec(Outcome::Allowed, 7200, r"C:\Apps\a.exe"), 3 * HOUR);
    assert_eq!(p.stats().lost, 1, "the hour has passed");
}

/// The native journal makes a prepared record durable before it is spooled.
/// The records it is chained to must be durable by then: a power loss that
/// took them would leave a record no spool can ever continue with.
#[test]
fn a_prepared_native_record_still_follows_the_spool_after_a_power_loss() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    p.submit(event(EventType::ProcessCreated, Outcome::Info, 0), 1);
    let prepared = p
        .prepare_native(exec(Outcome::Blocked, 1, r"C:\Apps\a.exe"), 2)
        .unwrap()
        .unwrap();
    storage.crash(|_| 0);
    let mut p = pipeline(&storage);
    assert!(p.commit_native(prepared).unwrap());
    let events = spooled(&mut p);
    assert_eq!(events.len(), 2);
    assert!(chain::verify(None, &events));
}

/// A record can be appended without reaching the disk, and an event can follow
/// it before the journal tries again. Then the journal forgets the record.
#[test]
fn a_record_the_journal_may_forget_survives_a_power_loss() {
    let storage = MemoryStorage::default();
    let mut p = pipeline(&storage);
    let record = p
        .prepare_native(event(EventType::ProcessCreated, Outcome::Info, 1), 1)
        .unwrap()
        .unwrap();
    p.spool_mut().append(record.clone()).unwrap();
    p.chainer = Chainer::resume(p.spool.head());
    p.submit(event(EventType::ProcessExited, Outcome::Info, 2), 2);
    let prepared = Event::from_json(std::str::from_utf8(&record.payload).unwrap()).unwrap();
    assert_eq!(
        p.native_handoff(&record, &prepared).unwrap(),
        NativeHandoff::Stored
    );
    drop(p);
    storage.crash(|_| 0);
    assert_eq!(spooled(&mut pipeline(&storage)).len(), 2);
}

#[test]
fn aggregate_flush_preserves_each_original_owner_across_enrolment() {
    let mut pipeline = pipeline(&MemoryStorage::default());
    let owners = [
        EventOwner::UNENROLLED,
        EventOwner {
            tenant: TenantId(crate::pipeline::fixed_uuid(1)),
            device: palisade_proto::events::HostId(crate::pipeline::fixed_uuid(2)),
        },
        EventOwner {
            tenant: TenantId(crate::pipeline::fixed_uuid(3)),
            device: palisade_proto::events::HostId(crate::pipeline::fixed_uuid(2)),
        },
    ];
    let rule = palisade_proto::events::RuleId(crate::pipeline::fixed_uuid(11));
    let mut previous = None;
    for (i, owner) in owners.iter().enumerate() {
        pipeline.set_owner(*owner);
        assert!(pipeline.rule_hit_counts().counts().is_empty());
        if let Some(stale) = previous.take() {
            pipeline.submit_captured(stale, 0);
            assert!(pipeline.rule_hit_counts().counts().is_empty());
        }
        let mut event = exec(Outcome::Allowed, i64::try_from(i).unwrap(), "same.exe");
        event.tenant_id = owner.tenant;
        event.host.id = owner.device;
        event.policy = Some(palisade_proto::events::PolicyRef {
            rule_id: Some(rule),
            ..Default::default()
        });
        previous = Some(event.clone());
        let monotonic = u64::try_from(i).unwrap();
        pipeline.submit_captured(event.clone(), monotonic);
        pipeline.submit_captured(event, monotonic);
        assert_eq!(pipeline.rule_hit_counts().counts()[&rule].allowed, 2);
    }
    pipeline.flush(at(4), 4);
    let records = spooled(&mut pipeline);
    assert!(chain::verify(None, &records));
    assert_eq!(
        records.iter().map(EventOwner::of).collect::<Vec<_>>(),
        owners
    );
    let counts: Vec<_> = records
        .iter()
        .map(|e| e.aggregate.as_ref().unwrap().count.get())
        .collect();
    // Late occurrences still belong to the first two owners' summaries.
    assert_eq!(counts, [3, 3, 2]);
}

/// Write canonical spool records for the xtask's independent server meter check.
#[test]
#[ignore = "run cargo xtask analytics-fleet"]
fn spool_summary_meter_fixture() {
    use std::io::Write as _;

    let started = std::time::Instant::now();
    let mut output =
        std::fs::File::create_new(std::env::var_os("PALISADE_FLEET_RECORDS").unwrap()).unwrap();
    // 2026-11-02 00:00:00 UTC
    let midnight =
        |offset: i64| Timestamp::from_unix_micros((1_793_577_600 + offset) * 1_000_000).unwrap();
    for dev in 1..=4_u8 {
        let mut raw = exec(Outcome::Allowed, 0, r"C:\app.exe");
        raw.host.id = palisade_proto::events::HostId(crate::pipeline::fixed_uuid(dev));
        raw.file.as_mut().unwrap().hashes.sha256 =
            Some(palisade_proto::events::Sha256Hex::from_bytes([7; 32]));
        raw.user = Some(
            serde_json::from_value(serde_json::json!({
                "sid": format!("S-1-5-21-{}", dev % 2)
            }))
            .unwrap(),
        );
        let (spool, recovery) =
            SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
        let mut agent = Pipeline::new(
            Identity {
                tenant: raw.tenant_id,
                host: raw.host.clone(),
            },
            PipelineSettings::default(),
            Box::new(spool),
            &recovery,
            u32::from(dev).to_be_bytes(),
        );
        // 200 * dev launches each side of midnight, with a partial at
        // -100s. No tick at midnight: offers alone must keep the days apart.
        for (offset, count) in [(-400, 60), (-80, 100), (-1, 40), (0, 140), (1, 60)] {
            raw.ts = midnight(offset);
            let mono = u64::try_from(400 + offset).unwrap();
            for _ in 0..count * u32::from(dev) {
                agent.submit(raw.clone(), mono);
            }
            if offset == -400 {
                agent.tick(midnight(-100), mono + 300);
            }
        }
        agent.flush(midnight(2), 402);
        assert_eq!(agent.stats().lost, 0);
        assert_eq!(agent.stats().spooled, 3);
        let records = agent
            .spool_mut()
            .pending(Class::Summary, None, usize::MAX, usize::MAX)
            .unwrap();
        assert_eq!(records.len(), 3);
        for record in records {
            output.write_all(&record.payload).unwrap();
            output.write_all(b"\n").unwrap();
        }
    }
    println!(
        "Summary agent: 4000 allowed launches spooled in {:?}",
        started.elapsed()
    );
}
