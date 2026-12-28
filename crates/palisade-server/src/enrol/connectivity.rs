//! Per-device connectivity for the Computers view (#137, #239): how each
//! device last reached the server and whether its push channel is up.
//!
//! The state is derived, never stored: a device is `online` while it holds a
//! gRPC push stream, `polling` while its check-ins arrive on schedule
//! without one, `offline` once check-ins are overdue, and `stale` once the
//! cleanup policy has marked it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use palisade_proto::comms::overlay::Via;
use palisade_proto::events::{HostId, Timestamp};
use serde::Serialize;

/// Check-ins this many intervals late make a device `offline` (#239).
pub const OFFLINE_AFTER_INTERVALS: i64 = 3;

/// Maximum concurrent push streams permitted for a single device.
///
/// Allows brief reconnect overlap while bounding per-device task and
/// broadcast-receiver growth.
pub const MAX_STREAMS_PER_DEVICE: u32 = 4;

/// A device's connectivity state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Connectivity {
    /// The push channel is up.
    Online,
    /// Check-ins are on schedule, without a push channel.
    Polling,
    /// No check-in for [`OFFLINE_AFTER_INTERVALS`] check-in intervals, or
    /// never checked in.
    Offline,
    /// Marked stale by the cleanup policy (#223).
    Stale,
}

/// Classifies a device. `push` is whether it holds a push stream now.
#[must_use]
pub fn classify(
    push: bool,
    last_seen: Option<Timestamp>,
    stale: bool,
    now: Timestamp,
    checkin_interval_s: u32,
) -> Connectivity {
    if stale {
        return Connectivity::Stale;
    }
    if push {
        return Connectivity::Online;
    }
    let grace = i64::from(checkin_interval_s.max(1))
        .saturating_mul(OFFLINE_AFTER_INTERVALS)
        .saturating_mul(1_000_000);
    match last_seen {
        Some(seen) if now.unix_micros().saturating_sub(seen.unix_micros()) <= grace => {
            Connectivity::Polling
        }
        _ => Connectivity::Offline,
    }
}

/// The route a device's last authenticated connection arrived on, from its
/// source address.
#[must_use]
pub fn via(last_ip: Option<IpAddr>) -> Option<Via> {
    last_ip.map(Via::of_source)
}

/// Devices that hold an open push stream, counted per device so a
/// reconnect that overlaps the old stream keeps the device online.
#[derive(Debug, Default)]
pub struct PushRegistry(Mutex<BTreeMap<HostId, u32>>);

impl PushRegistry {
    /// Records an opened stream if `device` has fewer than
    /// [`MAX_STREAMS_PER_DEVICE`] active streams. The device counts as
    /// connected until the returned guard drops.
    pub fn open(self: &Arc<Self>, device: HostId) -> Option<PushGuard> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = map.get(&device).copied().unwrap_or(0);
        if count >= MAX_STREAMS_PER_DEVICE {
            return None;
        }
        map.insert(device, count + 1);
        drop(map);
        Some(PushGuard {
            registry: Arc::clone(self),
            device,
        })
    }

    /// Whether `device` holds at least one push stream.
    #[must_use]
    pub fn connected(&self, device: HostId) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&device)
    }
}

/// Keeps a device counted as connected while its push stream is open.
#[derive(Debug)]
pub struct PushGuard {
    registry: Arc<PushRegistry>,
    device: HostId,
}

impl Drop for PushGuard {
    fn drop(&mut self) {
        let mut map = self
            .registry
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = map.get_mut(&self.device) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.device);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::events::Uuid7;
    use std::str::FromStr;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    #[test]
    fn states_follow_push_schedule_and_staleness() {
        let now = ts(10_000);
        assert_eq!(
            classify(true, Some(ts(9_990)), false, now, 60),
            Connectivity::Online
        );
        // A push stream counts even when the last check-in is old.
        assert_eq!(classify(true, None, false, now, 60), Connectivity::Online);
        assert_eq!(
            classify(false, Some(ts(10_000 - 180)), false, now, 60),
            Connectivity::Polling
        );
        assert_eq!(
            classify(false, Some(ts(10_000 - 181)), false, now, 60),
            Connectivity::Offline
        );
        assert_eq!(classify(false, None, false, now, 60), Connectivity::Offline);
        assert_eq!(
            classify(true, Some(ts(9_999)), true, now, 60),
            Connectivity::Stale
        );
        // A zero interval cannot make every device offline at once.
        assert_eq!(
            classify(false, Some(ts(9_998)), false, now, 0),
            Connectivity::Polling
        );
        assert_eq!(
            serde_json::to_value(Connectivity::Polling).unwrap(),
            "polling"
        );
    }

    #[test]
    fn via_follows_the_source_address() {
        assert_eq!(via(None), None);
        assert_eq!(via(Some("100.64.1.2".parse().unwrap())), Some(Via::Overlay));
        assert_eq!(
            via(Some("fd7a:115c:a1e0::2".parse().unwrap())),
            Some(Via::Overlay)
        );
        assert_eq!(via(Some("192.0.2.1".parse().unwrap())), Some(Via::Direct));
    }

    #[test]
    fn overlapping_streams_keep_a_device_connected_until_the_last_closes() {
        let registry = Arc::new(PushRegistry::default());
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        let other = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000002").unwrap());
        assert!(!registry.connected(device));
        let first = registry.open(device).unwrap();
        let second = registry.open(device).unwrap();
        assert!(registry.connected(device));
        assert!(!registry.connected(other));
        drop(first);
        assert!(registry.connected(device), "the reconnect is still open");
        drop(second);
        assert!(!registry.connected(device));
    }

    #[test]
    fn open_enforces_per_device_stream_cap() {
        let registry = Arc::new(PushRegistry::default());
        let device = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        let other = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000002").unwrap());

        let mut guards = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DEVICE {
            guards.push(registry.open(device).expect("within per-device cap"));
        }
        assert!(
            registry.open(device).is_none(),
            "exceeding MAX_STREAMS_PER_DEVICE must be refused"
        );
        // Another device keeps its own independent quota.
        let other_guard = registry.open(other).expect("independent device cap");
        assert!(registry.connected(other));
        drop(other_guard);
        assert!(!registry.connected(other));

        // Dropping one guard immediately frees a slot.
        guards.pop();
        assert!(registry.connected(device));
        let replacement = registry.open(device).expect("slot freed after drop");
        assert!(registry.open(device).is_none());
        drop(replacement);
        drop(guards);
        assert!(!registry.connected(device));
    }
}
