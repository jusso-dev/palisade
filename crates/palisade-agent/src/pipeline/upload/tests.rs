use super::*;
use crate::pipeline::spool::{SegmentSpool, SpoolLimits};
use crate::pipeline::storage::MemoryStorage;

const SEC: u64 = 1_000_000;

fn spool_with(classes: &[(Class, u64)]) -> SegmentSpool<MemoryStorage> {
    let (mut spool, _) =
        SegmentSpool::open(MemoryStorage::default(), SpoolLimits::default()).unwrap();
    let mut seq = 0;
    for &(class, n) in classes {
        for _ in 0..n {
            spool
                .append(StoredRecord {
                    seq,
                    class,
                    time: 0,
                    chain: [0; 32],
                    payload: format!("{{\"seq\":{seq}}}").into_bytes(),
                })
                .unwrap();
            seq += 1;
        }
    }
    spool
}

fn pending(spool: &mut dyn Spool) -> u64 {
    spool.stats().total_pending()
}

#[test]
fn priority_classes_go_first_in_batches_and_are_acknowledged() {
    // A backlog of allowed events, then one block.
    let mut spool = spool_with(&[(Class::Allowed, 25), (Class::Blocked, 1), (Class::Info, 3)]);
    let uploader = RecordingUploader::default();
    let mut d = Delivery::new(DeliverySettings {
        batch_events: 10,
        ..DeliverySettings::default()
    });
    let out = d.pump(&mut spool, &uploader, 0);
    assert!(!out.offline);
    let batches = uploader.batches();
    assert_eq!(batches[0].class, Class::Blocked, "the block goes first");
    assert_eq!(batches[1].class, Class::Info);
    assert_eq!(
        batches[2..]
            .iter()
            .map(|b| b.events.len())
            .collect::<Vec<_>>(),
        [10, 10, 5]
    );
    assert!(
        batches
            .iter()
            .all(|b| b.events.windows(2).all(|w| w[0].seq < w[1].seq))
    );
    assert_eq!(out.acked.get(&Class::Allowed), Some(&25));
    assert_eq!(out.batches, 5);
    assert_eq!(pending(&mut spool), 0);
    assert!(batches[0].bytes() > 0);
}

#[test]
fn a_partial_acknowledgement_resends_the_rest() {
    let mut spool = spool_with(&[(Class::Blocked, 5)]);
    let uploader = RecordingUploader::default();
    uploader.script([Scripted::First(2), Scripted::First(0)]);
    let mut d = Delivery::new(DeliverySettings::default());
    let out = d.pump(&mut spool, &uploader, 0);
    // 2 acknowledged, then a batch of the other 3 with nothing stored.
    assert_eq!(out.acked.get(&Class::Blocked), Some(&2));
    assert!(out.offline);
    assert_eq!(pending(&mut spool), 3);
    let out = d.pump(&mut spool, &uploader, SEC);
    assert_eq!(out.acked.get(&Class::Blocked), Some(&3));
    let batches = uploader.batches();
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[1].events[0].seq, 2);
    assert_eq!(batches[2].events[0].seq, 2, "sent again");
}

#[test]
fn late_ack_covers_only_the_snapshot_and_new_priority_goes_next() {
    let mut spool = spool_with(&[(Class::Info, 1)]);
    let mut delivery = Delivery::new(DeliverySettings::default());
    let mut out = Pumped::default();
    let first = delivery
        .next_batch(&mut spool, 0, Some(0), &mut out)
        .unwrap();
    for (seq, class) in [(1, Class::Info), (2, Class::Blocked)] {
        spool
            .append(StoredRecord {
                seq,
                class,
                ..first.events[0].clone()
            })
            .unwrap();
    }
    assert!(delivery.finish_batch(&mut spool, &first, Ok(Ack::UpTo(u64::MAX)), SEC, &mut out));
    assert_eq!(pending(&mut spool), 2);
    let priority = delivery
        .next_batch(&mut spool, SEC, Some(0), &mut out)
        .unwrap();
    assert_eq!(priority.events[0].seq, 2);
    assert!(delivery.finish_batch(&mut spool, &priority, Ok(Ack::UpTo(2)), SEC, &mut out));
    assert!(
        delivery
            .next_batch(&mut spool, SEC, Some(0), &mut out)
            .is_none()
    );
    let next = delivery
        .next_batch(&mut spool, SEC, Some(2), &mut out)
        .unwrap();
    assert_eq!(next.events[0].seq, 1);
}

#[test]
fn offline_and_failures_keep_everything() {
    let mut spool = spool_with(&[(Class::Security, 2)]);
    let uploader = RecordingUploader::default();
    uploader.set_offline(true);
    let mut d = Delivery::new(DeliverySettings::default());
    assert!(d.pump(&mut spool, &uploader, 0).offline);
    assert_eq!(pending(&mut spool), 2);
    uploader.set_offline(false);
    uploader.script([Scripted::Fail]);
    assert!(d.pump(&mut spool, &uploader, 0).offline);
    assert_eq!(pending(&mut spool), 2);
    assert!(!d.pump(&mut spool, &uploader, 0).offline);
    assert_eq!(pending(&mut spool), 0);
    // The placeholder uploader is always offline.
    let mut spool = spool_with(&[(Class::Info, 1)]);
    assert!(d.pump(&mut spool, &OfflineUploader, 0).offline);
    assert!(UploadError::Offline.to_string().contains("no connection"));
    assert!(
        UploadError::Transport("x".into())
            .to_string()
            .contains("failed")
    );
}

#[test]
fn a_batch_exposed_to_the_server_survives_an_unacknowledged_crash() {
    let storage = MemoryStorage::default();
    let limits = SpoolLimits::default();
    let (mut spool, _) = SegmentSpool::open(storage.clone(), limits).unwrap();
    let record = StoredRecord {
        seq: 0,
        class: Class::Allowed,
        time: 0,
        chain: [1; 32],
        payload: b"event".to_vec(),
    };
    spool.append(record.clone()).unwrap();
    let uploader = RecordingUploader::default();
    uploader.script([Scripted::First(0)]);
    let mut delivery = Delivery::new(DeliverySettings::default());
    assert!(delivery.pump(&mut spool, &uploader, 0).offline);
    assert_eq!(
        uploader.batches()[0].events.as_slice(),
        std::slice::from_ref(&record)
    );
    drop(spool);
    // The peer saw these bytes. A lost response plus loss of volatile writes
    // must never allow a different event to claim the same device sequence.
    storage.crash(|_| 0);
    let (mut recovered, state) = SegmentSpool::open(storage, limits).unwrap();
    assert_eq!(state.head, Some((record.seq, record.chain)));
    assert_eq!(
        recovered.pending(Class::Allowed, None, 1, 1024).unwrap(),
        [record]
    );
}

#[test]
fn expired_snapshot_is_resolved_once_for_each_reply() {
    use crate::pipeline::spool::DropReason;

    for (reply, lost) in [
        (Err(UploadError::Transport("lost reply".into())), vec![0, 1]),
        (Ok(Ack::Nothing), vec![0, 1]),
        (
            Ok(Ack::Throttle {
                retry_after: Duration::from_secs(1),
            }),
            vec![0, 1],
        ),
        (
            Ok(Ack::WithRejections {
                seq: 0,
                rejected: 1,
                unowned: 0,
            }),
            vec![1],
        ),
        (Ok(Ack::UpTo(1)), vec![]),
    ] {
        let mut spool = spool_with(&[(Class::Info, 3)]);
        let mut delivery = Delivery::new(DeliverySettings {
            batch_events: 2,
            ..Default::default()
        });
        let mut out = Pumped::default();
        let batch = delivery
            .next_batch(&mut spool, 0, Some(2), &mut out)
            .unwrap();
        let expired = spool.expire(i64::MAX).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(
            (expired[0].count, expired[0].from_seq, expired[0].to_seq),
            (1, 2, 2)
        );
        delivery.finish_batch(&mut spool, &batch, reply, SEC, &mut out);
        assert!(
            out.dropped
                .iter()
                .all(|d| d.class == Class::Info && d.reason == DropReason::Expired)
        );
        assert_eq!(
            out.dropped.iter().map(|d| d.from_seq).collect::<Vec<_>>(),
            lost
        );
        assert!(spool.finish_upload(None).is_empty());
    }
}

#[test]
fn a_server_throttle_holds_delivery() {
    let mut spool = spool_with(&[(Class::Info, 2)]);
    let uploader = RecordingUploader::default();
    uploader.script([Scripted::Throttle(Duration::from_secs(30))]);
    let mut d = Delivery::new(DeliverySettings::default());
    let out = d.pump(&mut spool, &uploader, 0);
    assert_eq!(out.throttled, Some(Duration::from_secs(30)));
    // Held: nothing is sent.
    let out = d.pump(&mut spool, &uploader, 10 * SEC);
    assert_eq!(out.throttled, Some(Duration::from_secs(20)));
    assert_eq!(uploader.batches().len(), 1);
    let out = d.pump(&mut spool, &uploader, 30 * SEC);
    assert_eq!(out.acked.get(&Class::Info), Some(&2));
}

#[test]
fn replay_is_rate_limited_but_priority_events_are_not() {
    let mut spool = spool_with(&[(Class::Allowed, 30), (Class::Blocked, 30)]);
    let uploader = RecordingUploader::default();
    let mut d = Delivery::new(DeliverySettings {
        replay_per_sec: 10,
        ..DeliverySettings::default()
    });
    let out = d.pump(&mut spool, &uploader, 0);
    assert_eq!(out.acked.get(&Class::Blocked), Some(&30));
    assert_eq!(out.acked.get(&Class::Allowed), Some(&10));
    // Half a second later: 5 more.
    let out = d.pump(&mut spool, &uploader, SEC / 2);
    assert_eq!(out.acked.get(&Class::Allowed), Some(&5));
    // The bucket holds at most one second's worth.
    let out = d.pump(&mut spool, &uploader, 100 * SEC);
    assert_eq!(out.acked.get(&Class::Allowed), Some(&10));
    // 0 removes the limit.
    let mut d = Delivery::new(DeliverySettings {
        replay_per_sec: 0,
        ..DeliverySettings::default()
    });
    let out = d.pump(&mut spool, &uploader, 0);
    assert_eq!(out.acked.get(&Class::Allowed), Some(&5));
}

#[test]
fn online_bulk_uses_the_normal_window_and_reconnect_replay_keeps_its_budget() {
    let mut spool = spool_with(&[(Class::Security, 1)]);
    let mut delivery = Delivery::new(DeliverySettings {
        replay_per_sec: 2,
        ..DeliverySettings::default()
    });
    let mut out = Pumped::default();
    let window = Some(u64::MAX);
    let marker = delivery
        .next_batch(&mut spool, 0, window, &mut out)
        .unwrap();
    delivery.finish_batch(&mut spool, &marker, Ok(Ack::UpTo(0)), 0, &mut out);

    let append = |spool: &mut SegmentSpool<MemoryStorage>, seq, class| {
        spool
            .append(StoredRecord {
                seq,
                class,
                ..marker.events[0].clone()
            })
            .unwrap();
    };
    for seq in 1..=6 {
        append(&mut spool, seq, Class::Info);
    }
    assert!(delivery.next_batch(&mut spool, 0, None, &mut out).is_none());
    let live = delivery
        .next_batch(&mut spool, 0, Some(5), &mut out)
        .unwrap();
    assert_eq!((live.events.len(), live.last_seq()), (5, Some(5)));
    // Lost reply. Reconnect must retry from the durable ACK at the replay rate.
    assert!(!delivery.finish_batch(&mut spool, &live, Err(UploadError::Offline), 0, &mut out));
    let retry = delivery
        .next_batch(&mut spool, 0, window, &mut out)
        .unwrap();
    assert_eq!(retry.events, live.events[..2]);
    append(&mut spool, 7, Class::Info);
    delivery.finish_batch(&mut spool, &retry, Ok(Ack::UpTo(2)), 0, &mut out);
    append(&mut spool, 8, Class::Blocked);
    for seq in 9..=13 {
        append(&mut spool, seq, Class::Info);
    }
    let urgent = delivery
        .next_batch(&mut spool, 0, window, &mut out)
        .unwrap();
    assert_eq!(urgent.last_seq(), Some(8));
    delivery.finish_batch(&mut spool, &urgent, Ok(Ack::UpTo(8)), 0, &mut out);
    assert!(
        delivery
            .next_batch(&mut spool, 0, window, &mut out)
            .is_none()
    );

    for (second, through) in [(1, 4), (2, 6)] {
        let batch = delivery
            .next_batch(&mut spool, second * SEC, window, &mut out)
            .unwrap();
        assert_eq!((batch.events.len(), batch.last_seq()), (2, Some(through)));
        delivery.finish_batch(
            &mut spool,
            &batch,
            Ok(Ack::UpTo(through)),
            second * SEC,
            &mut out,
        );
    }
    // The record appended before the reconnect ACK is still replay. Once
    // its token is available, later online records can share the batch.
    assert!(
        delivery
            .next_batch(&mut spool, 2 * SEC, window, &mut out)
            .is_none()
    );
    let last = delivery
        .next_batch(&mut spool, 2 * SEC + SEC / 2, window, &mut out)
        .unwrap();
    assert_eq!(
        (last.events[0].seq, last.last_seq(), last.events.len()),
        (7, Some(13), 6)
    );
    delivery.finish_batch(
        &mut spool,
        &last,
        Ok(Ack::UpTo(13)),
        2 * SEC + SEC / 2,
        &mut out,
    );
    assert_eq!(pending(&mut spool), 0);
}

#[test]
fn a_locally_rejected_prefix_cannot_establish_online_delivery() {
    let mut spool = spool_with(&[(Class::Info, 4)]);
    let mut delivery = Delivery::new(DeliverySettings {
        replay_per_sec: 2,
        ..Default::default()
    });
    let mut out = Pumped::default();
    let first = delivery
        .next_batch(&mut spool, 0, Some(3), &mut out)
        .unwrap();
    delivery.finish_batch(
        &mut spool,
        &first,
        Ok(Ack::WithRejections {
            seq: 1,
            rejected: 2,
            unowned: 0,
        }),
        0,
        &mut out,
    );
    for seq in 4..8 {
        spool
            .append(StoredRecord {
                seq,
                ..first.events[0].clone()
            })
            .unwrap();
    }
    // Only another two replay tokens accrue in a second, even for records
    // appended after the local rejection.
    let second = delivery
        .next_batch(&mut spool, SEC, Some(7), &mut out)
        .unwrap();
    delivery.finish_batch(
        &mut spool,
        &second,
        Ok(Ack::WithRejections {
            seq: 3,
            rejected: 2,
            unowned: 0,
        }),
        SEC,
        &mut out,
    );
    let third = delivery
        .next_batch(&mut spool, 2 * SEC, Some(7), &mut out)
        .unwrap();
    assert_eq!((third.events.len(), third.last_seq()), (2, Some(5)));
}

#[test]
fn a_large_backlog_never_delays_a_new_block() {
    // #63: a block is delivered while a large allowed backlog replays.
    let mut spool = spool_with(&[(Class::Allowed, 5000)]);
    let uploader = RecordingUploader::default();
    let mut d = Delivery::new(DeliverySettings::default());
    d.pump(&mut spool, &uploader, 0);
    assert!(
        pending(&mut spool) > 0,
        "the replay limit holds the backlog"
    );
    spool
        .append(StoredRecord {
            seq: 5000,
            class: Class::Blocked,
            time: 0,
            chain: [0; 32],
            payload: b"{}".to_vec(),
        })
        .unwrap();
    let before = uploader.batches().len();
    let out = d.pump(&mut spool, &uploader, SEC / 1000);
    assert_eq!(out.acked.get(&Class::Blocked), Some(&1));
    assert_eq!(uploader.batches()[before].class, Class::Blocked);
}

#[test]
fn defaults_match_the_issue() {
    let d = DeliverySettings::default();
    assert_eq!(
        (d.batch_events, d.batch_bytes, d.replay_per_sec),
        (1000, 1 << 20, 2000)
    );
    let b = Batch {
        class: Class::Info,
        events: Vec::new(),
    };
    assert_eq!(b.last_seq(), None);
}

#[test]
fn seventy_two_simulated_hours_of_network_flaps_keep_the_spool_bounded_and_deliver_every_sequence()
{
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    };

    const MINUTES: usize = 72 * 60;
    struct Receiver {
        online: AtomicBool,
        lose_reply: AtomicBool,
        received: Mutex<Vec<bool>>,
    }
    impl Uploader for Receiver {
        fn upload(&self, batch: &Batch) -> Result<Ack, UploadError> {
            if !self.online.load(Ordering::Relaxed) {
                return Err(UploadError::Offline);
            }
            let mut received = self.received.lock().unwrap();
            for item in &batch.events {
                received[usize::try_from(item.seq).unwrap()] = true;
            }
            if self.lose_reply.swap(false, Ordering::Relaxed) {
                return Err(UploadError::Transport(
                    "connection closed before acknowledgement".into(),
                ));
            }
            Ok(Ack::UpTo(batch.last_seq().unwrap()))
        }
    }
    let net = Receiver {
        online: AtomicBool::new(true),
        lose_reply: AtomicBool::new(false),
        received: Mutex::new(vec![false; MINUTES]),
    };
    let mut spool = spool_with(&[]);
    let mut pump = Delivery::new(DeliverySettings::default());
    let mut random = 0x3efa_25cd_u32;
    let mut changes = 0;
    let mut lost_replies = 0;
    for minute in 0..MINUTES {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        if random.is_multiple_of(7) {
            net.online.fetch_xor(true, Ordering::Relaxed);
            changes += 1;
        }
        if random.is_multiple_of(31) && net.online.load(Ordering::Relaxed) {
            net.lose_reply.store(true, Ordering::Relaxed);
            lost_replies += 1;
        }
        let seq = u64::try_from(minute).unwrap();
        let time = seq * 60 * SEC;
        spool
            .append(StoredRecord {
                seq,
                class: if minute.is_multiple_of(11) {
                    Class::Blocked
                } else {
                    Class::Allowed
                },
                time: i64::try_from(time).unwrap(),
                chain: [0; 32],
                payload: seq.to_string().into_bytes(),
            })
            .unwrap();
        pump.pump(&mut spool, &net, time);
        let stats = spool.stats();
        // Independently bound the retained indexes and their backing segment data.
        assert!(
            stats.total_pending() < 100 && stats.bytes < 32 * 1024,
            "{stats:?}"
        );
    }
    assert!(changes > 400 && lost_replies > 40);
    net.online.store(true, Ordering::Relaxed);
    net.lose_reply.store(false, Ordering::Relaxed);
    pump.pump(&mut spool, &net, u64::try_from(MINUTES).unwrap() * 60 * SEC);
    assert_eq!(pending(&mut spool), 0);
    assert!(
        net.received
            .lock()
            .unwrap()
            .iter()
            .all(|received| *received)
    );
}

#[test]
fn priority_delivery_leaves_normal_events_for_their_separate_timer() {
    let mut spool = spool_with(&[(Class::Allowed, 1), (Class::Blocked, 1)]);
    let target = RecordingUploader::default();
    let mut delivery = Delivery::new(DeliverySettings::default());
    assert_eq!(target.normal_interval(), Duration::from_secs(30));
    delivery.pump_classes(&mut spool, &target, 5 * SEC, true);
    assert_eq!(target.batches().len(), 1);
    assert_eq!(target.batches()[0].class, Class::Blocked);
    delivery.pump_classes(&mut spool, &target, 30 * SEC, false);
    assert_eq!(target.batches()[1].class, Class::Allowed);
}
