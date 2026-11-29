//! Whether a policy's time box is in force (#69).
//!
//! A [`ModeTimeBox`] in `mode_options.time_box` replaces the policy's
//! `mode` with a weaker one (`learning` or `audit`) from `from` until
//! `until`. When it ends the device is back in the policy's `mode`, with no
//! server involved, so a device that is offline reverts too.
//!
//! The box is a grant scheduled in the policy bundle, so it follows the
//! time rules of ADR 0018: it is in force only while the agent holds
//! **trusted time** (anchored time: the server time of its last
//! authenticated check-in, advanced by the monotonic clock) and
//! `from <= trusted time < until`. The wall clock plays no part, so setting
//! it back cannot extend a box, and setting it forward cannot start one.
//! Without trusted time (after a restart or an uncounted sleep, before the
//! next check-in) the box is not in force and the device is in the
//! policy's `mode`, which validation requires to be stricter. A time box
//! that cannot be evaluated therefore never relaxes a device.
//!
//! Everything here is a pure function of the policy and the time the
//! caller passes.

use crate::model::{Mode, ModeTimeBox, Policy};

/// Where a policy's time box stands at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BoxState {
    /// The policy has no time box.
    None,
    /// It has not started yet.
    Pending,
    /// It is in force.
    Active,
    /// It has ended.
    Ended,
    /// There is no trusted time, so it is not in force.
    Untrusted,
}

/// The state of `time_box` at trusted time `now` (seconds since the
/// epoch), or with no trusted time when `now` is `None`.
#[must_use]
pub const fn state(time_box: &ModeTimeBox, now: Option<i64>) -> BoxState {
    match now {
        None => BoxState::Untrusted,
        Some(t) if t < time_box.from.0 => BoxState::Pending,
        Some(t) if t < time_box.until.0 => BoxState::Active,
        Some(_) => BoxState::Ended,
    }
}

/// The device's base mode under `policy` at trusted time `now`: the time
/// box's mode while it is [`BoxState::Active`], and the policy's `mode`
/// otherwise. Also returns the box's state.
#[must_use]
pub fn base_mode(policy: &Policy, now: Option<i64>) -> (Mode, BoxState) {
    match &policy.mode_options.time_box {
        None => (policy.mode, BoxState::None),
        Some(b) => {
            let s = state(b, now);
            if s == BoxState::Active {
                (b.mode, s)
            } else {
                (policy.mode, s)
            }
        }
    }
}

/// Seconds from trusted time `now` until the box next changes state (it
/// starts or ends), or `None` if it never will again or there is no
/// trusted time.
#[must_use]
pub fn next_change(policy: &Policy, now: Option<i64>) -> Option<u64> {
    let b = policy.mode_options.time_box.as_ref()?;
    let now = now?;
    let at = match state(b, Some(now)) {
        BoxState::Pending => b.from.0,
        BoxState::Active => b.until.0,
        _ => return None,
    };
    u64::try_from(at.saturating_sub(now)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PolicyDocument, Timestamp};

    fn policy(time_box: Option<ModeTimeBox>) -> Policy {
        let json = serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Boxed",
                "revision": 1,
                "mode": "enforce",
            },
        });
        let mut p = PolicyDocument::from_json(&json.to_string()).unwrap().policy;
        p.mode_options.time_box = time_box;
        p
    }

    fn boxed(mode: Mode) -> ModeTimeBox {
        ModeTimeBox {
            mode,
            from: Timestamp(1_000),
            until: Timestamp(8_200),
            reason: "pilot".to_owned(),
            ticket: None,
        }
    }

    #[test]
    fn the_box_is_in_force_only_between_from_and_until_on_trusted_time() {
        let p = policy(Some(boxed(Mode::Learning)));
        let cases = [
            (Some(999), Mode::Enforce, BoxState::Pending, Some(1)),
            (Some(1_000), Mode::Learning, BoxState::Active, Some(7_200)),
            (Some(8_199), Mode::Learning, BoxState::Active, Some(1)),
            (Some(8_200), Mode::Enforce, BoxState::Ended, None),
            (Some(i64::MAX), Mode::Enforce, BoxState::Ended, None),
            (
                Some(i64::MIN),
                Mode::Enforce,
                BoxState::Pending,
                Some(9_223_372_036_854_775_807),
            ),
            // No trusted time: never the weaker mode.
            (None, Mode::Enforce, BoxState::Untrusted, None),
        ];
        for (now, mode, s, next) in cases {
            assert_eq!(base_mode(&p, now), (mode, s), "{now:?}");
            assert_eq!(next_change(&p, now), next, "{now:?}");
        }
    }

    #[test]
    fn without_a_box_the_policy_mode_applies() {
        let p = policy(None);
        for now in [None, Some(0), Some(i64::MAX)] {
            assert_eq!(base_mode(&p, now), (Mode::Enforce, BoxState::None));
            assert_eq!(next_change(&p, now), None);
        }
    }

    #[test]
    fn an_untrusted_clock_never_gives_a_weaker_mode() {
        for mode in [Mode::Learning, Mode::Audit] {
            let p = policy(Some(boxed(mode)));
            let (m, _) = base_mode(&p, None);
            assert!(crate::mode::strictness(m) >= crate::mode::strictness(p.mode));
        }
    }
}
