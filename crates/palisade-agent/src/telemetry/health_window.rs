//! Current session health. Only a complete loss-free interval with successful
//! decoding can establish health or clear a previously observed loss.

use super::{Health, loss_health, loss_totals, output::Counters};
use std::time::{Duration, Instant};

pub(super) const AWAITING_PROGRESS: &str = "awaiting decoded ETW records";
pub(super) const TICK: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Default)]
struct Sample {
    losses: [u64; 4],
    decoded: u64,
}

pub(super) struct HealthWindow {
    since: Instant,
    baseline: Sample,
    last: Health,
    progressed: bool,
}

impl HealthWindow {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            since: now,
            baseline: Sample::default(),
            last: Health::Degraded(AWAITING_PROGRESS.into()),
            progressed: false,
        }
    }

    pub(super) fn observe(
        &mut self,
        now: Instant,
        c: &Counters,
        os_lost: Option<u64>,
        liveness: bool,
    ) -> Health {
        if let Some(lost) = os_lost {
            c.os_lost.store(lost, std::sync::atomic::Ordering::Relaxed);
        }
        let sample = Sample {
            losses: loss_totals(c),
            decoded: Counters::get(&c.decoded),
        };
        if os_lost.is_none() {
            self.baseline = sample;
            self.since = now;
            self.progressed = false;
            self.last = Health::Degraded(palisade_proto::comms::health::ETW_SESSION_LOST.into());
            return self.last.clone();
        }
        let deltas =
            std::array::from_fn(|i| sample.losses[i].saturating_sub(self.baseline.losses[i]));
        let loss = loss_health(deltas, None);
        let progressed = sample.decoded > self.baseline.decoded;

        if now.duration_since(self.since) >= TICK {
            tracing::debug!(
                received = Counters::get(&c.received),
                decoded = sample.decoded,
                os_lost = sample.losses[0],
                queue_dropped = sample.losses[1],
                decode_errors = sample.losses[2],
                sink_dropped = sample.losses[3],
                "ETW session counters"
            );
            self.progressed = progressed;
            let accounted = sample
                .decoded
                .saturating_add(Counters::get(&c.decode_errors))
                .saturating_add(Counters::get(&c.queue_dropped));
            self.last = if loss != Health::Healthy {
                loss.clone()
            } else if progressed {
                Health::Healthy
            } else if self.last != Health::Healthy || Counters::get(&c.received) > accounted {
                Health::Degraded(AWAITING_PROGRESS.into())
            } else {
                // A proven monitor may be idle when there is no work queued.
                Health::Healthy
            };
            self.baseline = sample;
            self.since = now;
        }
        if loss != Health::Healthy {
            return loss;
        }
        if liveness && !self.progressed && !progressed && self.last == Health::Healthy {
            return Health::Degraded(AWAITING_PROGRESS.into());
        }
        self.last.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_requires_clean_progress_and_reads_cannot_erase_loss() {
        let c = Counters::default();
        let start = Instant::now();
        let mut window = HealthWindow::new(start);
        let read = |window: &mut HealthWindow, tick| {
            window.observe(
                start + TICK * tick,
                &c,
                Some(Counters::get(&c.os_lost)),
                true,
            )
        };
        assert_ne!(read(&mut window, 0), Health::Healthy);
        Counters::bump(&c.os_lost);
        Counters::bump(&c.decoded);
        assert_ne!(read(&mut window, 1), Health::Healthy);
        Counters::bump(&c.decode_errors);
        Counters::bump(&c.decoded);
        assert_ne!(read(&mut window, 2), Health::Healthy);
        assert_ne!(read(&mut window, 2), Health::Healthy);
        assert_ne!(read(&mut window, 3), Health::Healthy);
        Counters::bump(&c.decoded);
        assert_eq!(read(&mut window, 4), Health::Healthy);
        for counter in [&c.queue_dropped, &c.dropped, &c.os_lost] {
            Counters::bump(counter);
            assert_ne!(read(&mut window, 4), Health::Healthy);
        }
        Counters::bump(&c.decoded);
        assert_ne!(read(&mut window, 5), Health::Healthy);
        assert_eq!(Counters::get(&c.os_lost), 2);
    }

    #[test]
    fn continuing_loss_at_any_stage_rejects_an_otherwise_progressing_monitor() {
        for stage in 0..4 {
            let c = Counters::default();
            let start = Instant::now();
            let mut window = HealthWindow::new(start);
            let losses = [&c.os_lost, &c.queue_dropped, &c.decode_errors, &c.dropped];
            for tick in 1..=4 {
                Counters::bump(losses[stage]);
                Counters::bump(&c.decoded);
                let now = start + TICK * tick;
                let os_lost = Some(Counters::get(&c.os_lost));
                assert_ne!(window.observe(now, &c, os_lost, false), Health::Healthy);
                assert_ne!(window.observe(now, &c, os_lost, true), Health::Healthy);
            }
        }
    }

    #[test]
    fn a_lost_session_overrides_progress_and_requires_new_evidence_after_recovery() {
        let c = Counters::default();
        let start = Instant::now();
        let mut window = HealthWindow::new(start);
        Counters::bump(&c.decoded);
        assert_eq!(
            window.observe(start + TICK, &c, Some(0), true),
            Health::Healthy
        );
        Counters::bump(&c.decoded);
        assert_eq!(
            window.observe(start + TICK, &c, None, true),
            Health::Degraded(palisade_proto::comms::health::ETW_SESSION_LOST.into())
        );
        assert_ne!(
            window.observe(start + TICK * 2, &c, Some(0), true),
            Health::Healthy
        );
        Counters::bump(&c.decoded);
        assert_eq!(
            window.observe(start + TICK * 3, &c, Some(0), true),
            Health::Healthy
        );
    }

    #[test]
    fn liveness_needs_recent_work_and_a_stuck_queue_degrades_the_monitor() {
        let c = Counters::default();
        let start = Instant::now();
        let mut window = HealthWindow::new(start);
        Counters::bump(&c.received);
        Counters::bump(&c.decoded);
        assert_eq!(
            window.observe(start + TICK, &c, Some(0), true),
            Health::Healthy
        );
        assert_eq!(
            window.observe(start + TICK * 2, &c, Some(0), false),
            Health::Healthy
        );
        assert_ne!(
            window.observe(start + TICK * 2, &c, Some(0), true),
            Health::Healthy
        );
        Counters::bump(&c.received);
        assert_ne!(
            window.observe(start + TICK * 3, &c, Some(0), false),
            Health::Healthy
        );
        Counters::bump(&c.decoded);
        assert_eq!(
            window.observe(start + TICK * 4, &c, Some(0), true),
            Health::Healthy
        );
    }
}
